// SPDX-License-Identifier: AGPL-3.0-only

// Package admission manages self-hosted Tailcat DERP node enrollment.
package admission

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/uniclipboard/relay/internal/auth"
	"github.com/uniclipboard/relay/internal/relaycrypto"
)

const (
	discoveryPath = "/v1/relay/discovery"
	mapPath       = "/v1/p2p/derpmap.json"
	nodesPath     = "/v1/p2p/nodes"
	maxBodyBytes  = 4096
)

// Config supplies the public origin and one private-use DERP region.
type Config struct {
	Origin     string
	Hostname   string
	RegionID   int
	DERPPort   int
	STUNPort   int
	StateDir   string
	TTL        time.Duration
	Authorizer *auth.StaticAuthorizer
}

// Service exposes separate handlers for the public API and the derper callback.
type Service struct {
	api      http.Handler
	callback http.Handler
	config   Config
	store    *registry
	writes   chan struct{}
	checks   chan struct{}
}

// New opens the local registry and configures the two HTTP handlers.
func New(cfg Config) (*Service, error) {
	origin, err := relaycrypto.NormalizeRelayOrigin(cfg.Origin)
	if err != nil || !strings.HasPrefix(origin, "https://") || strings.Contains(strings.TrimPrefix(origin, "https://"), "/") {
		return nil, errors.New("P2P_ORIGIN must be an HTTPS origin")
	}
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Hostname() == "" {
		return nil, errors.New("P2P_ORIGIN must be an HTTPS origin")
	}
	if port := parsedOrigin.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return nil, errors.New("invalid P2P_ORIGIN port")
		}
	}
	cfg.Origin = origin
	cfg.Hostname = strings.ToLower(cfg.Hostname)
	if !validHostname(cfg.Hostname) {
		return nil, errors.New("P2P_DERP_HOSTNAME must be a DNS hostname")
	}
	if cfg.RegionID < 900 || cfg.RegionID > 999 {
		return nil, errors.New("P2P_DERP_REGION_ID must be within 900–999")
	}
	if cfg.DERPPort < 1 || cfg.DERPPort > 65535 || (cfg.STUNPort != -1 && (cfg.STUNPort < 1 || cfg.STUNPort > 65535)) {
		return nil, errors.New("invalid DERP or STUN port")
	}
	if cfg.TTL < time.Second || cfg.TTL > 24*time.Hour {
		return nil, errors.New("P2P_REGISTRATION_TTL must be between 1s and 24h")
	}
	credentialID := cfg.Authorizer.AccessKeyGeneration()
	if credentialID == "" {
		return nil, errors.New("DERP enrollment requires a relay access key")
	}
	generation := sha256.Sum256([]byte("unic/derp-registry/v1\x00" + origin + "\x00" + credentialID))
	store, err := openRegistry(cfg.StateDir, hex.EncodeToString(generation[:]), cfg.TTL)
	if err != nil {
		return nil, err
	}
	s := &Service{config: cfg, store: store, writes: make(chan struct{}, 16), checks: make(chan struct{}, 32)}
	api := http.NewServeMux()
	api.HandleFunc("GET /healthz", s.health)
	api.HandleFunc("GET "+discoveryPath, s.discovery)
	api.HandleFunc("GET "+mapPath, s.derpMap)
	api.HandleFunc("POST "+nodesPath, s.enroll)
	api.HandleFunc("DELETE "+nodesPath+"/{id}", s.revoke)
	callback := http.NewServeMux()
	callback.HandleFunc("GET /healthz", s.health)
	callback.HandleFunc("POST /admit", s.admit)
	s.api, s.callback = api, callback
	return s, nil
}

func (s *Service) PublicHandler() http.Handler { return s.api }

func (s *Service) CallbackHandler() http.Handler { return s.callback }

func (s *Service) Close() error { return s.store.lock.Close() }

func validHostname(hostname string) bool {
	if len(hostname) > 253 {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return false
			}
		}
	}
	return true
}

func (s *Service) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": 1,
		"managed_derp": map[string]any{
			"map_path": mapPath, "enrollment_path": nodesPath, "region_id": s.config.RegionID,
		},
	})
}

func (s *Service) derpMap(w http.ResponseWriter, _ *http.Request) {
	region := s.config.RegionID
	node := map[string]any{
		"Name": strconv.Itoa(region) + "a", "RegionID": region, "HostName": s.config.Hostname,
		"DERPPort": s.config.DERPPort, "STUNPort": s.config.STUNPort,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"omitDefaultRegions": true,
		"Regions": map[int]any{
			region: map[string]any{
				"RegionID": region, "RegionCode": "unic-self-hosted", "RegionName": "UniClipboard Self-Hosted",
				"Nodes": []any{node},
			},
		},
	})
}

func (s *Service) health(w http.ResponseWriter, _ *http.Request) {
	if !acquire(w, s.checks) {
		return
	}
	defer func() { <-s.checks }()
	if _, err := s.store.lookup(""); err != nil {
		writeError(w, http.StatusServiceUnavailable, "admission_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "p2p-admission"})
}

func (s *Service) enroll(w http.ResponseWriter, r *http.Request) {
	if r.URL.RequestURI() != nodesPath {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	body, owner, nonce, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var request struct {
		Node string `json:"node_key"`
		Role string `json:"role"`
	}
	if !decodeJSON(body, &request) || !validNodeKey(request.Node) || (request.Role != "listener" && request.Role != "dialer") {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !acquire(w, s.writes) {
		return
	}
	defer func() { <-s.writes }()
	reg, err := s.store.enroll(owner, nonce, request.Node, request.Role)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, reg)
}

func (s *Service) revoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validID(id, 16) || r.URL.RequestURI() != nodesPath+"/"+id {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	body, owner, nonce, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !acquire(w, s.writes) {
		return
	}
	defer func() { <-s.writes }()
	if err := s.store.revoke(owner, nonce, id); err != nil {
		writeStoreError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (body []byte, owner, nonce string, ok bool) {
	ctx := r.Context()
	dec := s.config.Authorizer.AuthorizeAccessKey(ctx, auth.Request{Service: auth.ServiceP2P, AccessKey: r.Header.Get(auth.AccessKeyHeader)})
	if !dec.Allowed {
		writeError(w, dec.StatusCode, dec.Reason)
		return nil, "", "", false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return nil, "", "", false
	}
	hdr := relaycrypto.OwnerAuthHeaders{
		PubKey: r.Header.Get("X-Unic-PubKey"), Timestamp: r.Header.Get("X-Unic-Timestamp"),
		Nonce: r.Header.Get("X-Unic-Nonce"), Sig: r.Header.Get("X-Unic-Sig"),
	}
	nonceBytes, err := base64.RawURLEncoding.Strict().DecodeString(hdr.Nonce)
	if err != nil || len(nonceBytes) != 16 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, "", "", false
	}
	pk, err := relaycrypto.VerifyOwnerSignature(s.config.Origin, r.Method, r.URL.RequestURI(), body, hdr, time.Now())
	if err != nil || base64.RawURLEncoding.EncodeToString(pk) != hdr.PubKey {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, "", "", false
	}
	// Reject nonsensical and small-order Ed25519 public keys before trusting the owner.
	if _, err := relaycrypto.Ed25519PublicToX25519(pk); err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, "", "", false
	}
	dec = s.config.Authorizer.AuthorizeDevicePubKey(ctx, auth.Request{Service: auth.ServiceP2P, PubKey: hdr.PubKey})
	if !dec.Allowed {
		writeError(w, dec.StatusCode, dec.Reason)
		return nil, "", "", false
	}
	return body, hdr.PubKey, hdr.Nonce, true
}

func (s *Service) admit(w http.ResponseWriter, r *http.Request) {
	var request struct {
		NodePublic string
		Source     json.RawMessage
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil || !decodeJSON(body, &request) || !validNodeKey(request.NodePublic) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !acquire(w, s.checks) {
		return
	}
	defer func() { <-s.checks }()
	reg, err := s.store.lookup(request.NodePublic)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	allowed := reg.Owner != "" && time.Now().Before(reg.ExpiresAt) &&
		s.config.Authorizer.AuthorizeDevicePubKey(r.Context(), auth.Request{Service: auth.ServiceP2P, PubKey: reg.Owner}).Allowed
	writeJSON(w, http.StatusOK, struct{ Allow bool }{Allow: allowed})
}

func validNodeKey(node string) bool {
	id, ok := strings.CutPrefix(node, "nodekey:")
	return ok && validID(id, 32) && strings.TrimLeft(id, "0") != ""
}

func validID(id string, size int) bool {
	if len(id) != size*2 {
		return false
	}
	for _, char := range id {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func decodeJSON(data []byte, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil && decoder.Decode(new(any)) == io.EOF
}

func acquire(w http.ResponseWriter, slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		writeError(w, http.StatusServiceUnavailable, "admission_unavailable")
		return false
	}
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errReplay):
		writeError(w, http.StatusUnauthorized, "replayed_nonce")
	case errors.Is(err, errRateLimit):
		writeError(w, http.StatusTooManyRequests, "rate_limited")
	case errors.Is(err, errRegistrationLimit):
		writeError(w, http.StatusTooManyRequests, "registration_limit")
	case errors.Is(err, errConflict):
		writeError(w, http.StatusConflict, "registration_conflict")
	case errors.Is(err, errNotFound):
		writeError(w, http.StatusNotFound, "registration_not_found")
	default:
		writeError(w, http.StatusServiceUnavailable, "admission_unavailable")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
