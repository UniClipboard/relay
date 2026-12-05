// SPDX-License-Identifier: AGPL-3.0-only

// Command derp checks signed enrollment against the real admission, derper and
// Tailcat processes. It prints only sanitized acceptance records.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/uniclipboard/relay/internal/relaycrypto"
)

const (
	enrollPath = "/v1/p2p/nodes"
	mapPath    = "/v1/p2p/derpmap.json"
	payload    = "unic-0049-derp-fixture\n"
)

type owner ed25519.PrivateKey

func (o owner) DeviceID() string                          { return "" }
func (o owner) Public() []byte                            { return ed25519.PrivateKey(o).Public().(ed25519.PublicKey) }
func (o owner) RelayX25519Key() (*ecdh.PrivateKey, error) { return nil, errors.New("unused") }
func (o owner) SignRelayEnvelope([]byte) []byte           { return nil }
func (o owner) SignRelayAuth(body []byte) []byte {
	return ed25519.Sign(ed25519.PrivateKey(o), append([]byte("unic/relay-auth/v1\x00"), body...))
}

type receipt struct {
	Case   string `json:"case"`
	Result string `json:"result"`
	Detail string `json:"detail,omitempty"`
}

type registration struct {
	ID     string    `json:"registration_id"`
	Expiry time.Time `json:"expires_at"`
}

type enrollment struct {
	origin string
	key    string
	client *http.Client
}

func (e enrollment) request(o owner, method, path string, body []byte, nonce, accessKey string, tamper bool) (int, registration) {
	h, err := relaycrypto.SignOwnerAuth(o, e.origin, method, path, body, time.Now(), nonce)
	require(err == nil, "sign request")
	if tamper {
		h.Sig = strings.Repeat("A", len(h.Sig))
	}
	req, err := http.NewRequest(method, e.origin+path, bytes.NewReader(body))
	require(err == nil, "build signed request")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Unic-Relay-Key", accessKey)
	req.Header.Set("X-Unic-Pubkey", h.PubKey)
	req.Header.Set("X-Unic-Timestamp", h.Timestamp)
	req.Header.Set("X-Unic-Nonce", h.Nonce)
	req.Header.Set("X-Unic-Sig", h.Sig)
	resp, err := e.client.Do(req)
	require(err == nil, "send signed request")
	defer resp.Body.Close()
	var result registration
	if resp.StatusCode == http.StatusOK {
		require(json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result) == nil, "decode registration")
		require(result.ID != "" && result.Expiry.After(time.Now()), "registration identity and expiry")
	}
	return resp.StatusCode, result
}

func (e enrollment) register(o owner, node, role string) registration {
	status, reg := e.request(o, "POST", enrollPath, nodeBody(node, role), "", e.key, false)
	require(status == http.StatusOK, fmt.Sprintf("registration status %d", status))
	return reg
}

func nodeBody(node, role string) []byte {
	b, _ := json.Marshal(map[string]string{"node_key": node, "role": role})
	return b
}

func main() {
	record := json.NewEncoder(os.Stdout)
	current := "startup"
	defer func() {
		if f := recover(); f != nil {
			detail, ok := f.(string)
			if !ok {
				detail = "unexpected process fixture failure"
			}
			_ = record.Encode(receipt{current, "FAIL", detail})
			os.Exit(1)
		}
	}()
	check := func(name string, verify func() string) {
		current = name
		detail := verify()
		_ = record.Encode(receipt{name, "PASS", detail})
	}
	run(check)
}

func run(check func(string, func() string)) {
	bin := os.Getenv("RELAY_E2E_BIN")
	require(bin != "", "set RELAY_E2E_BIN to admission, derper and tailcat binary directory")
	dir, err := os.MkdirTemp("", "relay-0049-derp-")
	require(err == nil, "create fixture directory")
	defer os.RemoveAll(dir)
	state := filepath.Join(dir, "state")
	require(os.Mkdir(state, 0700) == nil, "create fixture state")
	cert := filepath.Join(dir, "localhost.crt")
	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
		"-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
		"-out", cert, "-keyout", filepath.Join(dir, "localhost.key"))
	require(cmd.Run() == nil, "issue loopback TLS certificate")
	pem, err := os.ReadFile(cert)
	require(err == nil, "read loopback certificate")
	roots := x509.NewCertPool()
	require(roots.AppendCertsFromPEM(pem), "trust loopback certificate")
	defaultTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	client := &http.Client{Transport: defaultTransport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer defaultTransport.CloseIdleConnections()
	admission, callback, derper := freeAddress(), freeAddress(), freeAddress()
	derperPort := strings.Split(derper, ":")[1]
	derperURL := "https://localhost:" + derperPort

	upstream, _ := url.Parse("http://" + admission)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusServiceUnavailable) }
	ingress := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == enrollPath, r.URL.Path == mapPath, r.URL.Path == "/v1/relay/discovery", strings.HasPrefix(r.URL.Path, enrollPath+"/"):
			proxy.ServeHTTP(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	pair, err := tls.LoadX509KeyPair(cert, filepath.Join(dir, "localhost.key"))
	require(err == nil, "load loopback certificate")
	ingress.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	ingress.StartTLS()
	defer ingress.Close()
	origin := "https://localhost:" + strconv.Itoa(ingress.Listener.Addr().(*net.TCPAddr).Port)
	e := enrollment{origin: origin, key: secret(), client: client}

	startAdmission := func(key, ttl string) (stop func()) {
		env := []string{"P2P_ADDR=" + admission, "P2P_CALLBACK_ADDR=" + callback, "P2P_ORIGIN=" + origin,
			"P2P_STATE_DIR=" + state, "P2P_DERP_HOSTNAME=localhost", "P2P_DERP_PORT=" + derperPort,
			"P2P_REGISTRATION_TTL=" + ttl, "RELAY_ACCESS_KEY=" + key, "RELAY_ACCESS_KEY_FILE=", "RELAY_ALLOWED_PUBKEYS="}
		stop = start(filepath.Join(bin, "p2p-relay"), env)
		require(waitStatus(client, "http://"+admission+"/healthz", http.StatusOK), "admission readiness")
		return stop
	}
	stopAdmission := startAdmission(e.key, "10m")
	defer func() { stopAdmission() }()
	stopDERP := start(filepath.Join(bin, "derper"), nil, "-a="+derper, "-http-port=-1", "-hostname=localhost",
		"-certmode=manual", "-certdir="+dir, "-c="+filepath.Join(dir, "server.key"), "-stun=false",
		"-verify-client-url=http://"+callback+"/admit", "-verify-client-url-fail-open=false")
	defer stopDERP()
	require(waitStatus(client, derperURL+"/derp/probe", http.StatusOK), "DERP TLS readiness")

	check("same-origin-discovery-and-map", func() string {
		response, err := client.Get(origin + "/v1/relay/discovery")
		require(err == nil && response.StatusCode == http.StatusOK, "discovery status")
		defer response.Body.Close()
		var discovery struct {
			Version int `json:"version"`
			Managed struct {
				Region     int    `json:"region_id"`
				Map        string `json:"map_path"`
				Enrollment string `json:"enrollment_path"`
			} `json:"managed_derp"`
		}
		require(json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&discovery) == nil, "discovery format")
		require(discovery.Version == 1 && discovery.Managed.Region == 901 && discovery.Managed.Map == mapPath && discovery.Managed.Enrollment == enrollPath, "discovery capability")
		require(statusAt(client, origin+mapPath) == http.StatusOK, "map availability")
		require(statusAt(client, origin+"/admit") == http.StatusNotFound, "internal callback isolation")
		return "tls=verified region=901 callback=private"
	})

	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, payload) }))
	defer fixture.Close()
	fixturePort := strconv.Itoa(fixture.Listener.Addr().(*net.TCPAddr).Port)
	tailcat := filepath.Join(bin, "tailcat")
	mapArg := "--derpmap-url=" + origin + mapPath
	tailcatEnv := []string{"SSL_CERT_FILE=" + cert, "TS_DEBUG_ALWAYS_USE_DERP=true", "TAILCAT_DERPMAP_URL=", "NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1"}
	serverKey := filepath.Join(dir, "listener.json")
	_, ok := command(tailcat, tailcatEnv, nil, mapArg, "genkey", "--key="+serverKey, "--region=901", "--embed-derp-map")
	require(ok, "generate listener key from advertised map")
	serverJSON, err := os.ReadFile(serverKey)
	require(err == nil, "read listener key")
	var server struct{ Public struct{ ServerPublic string } }
	require(json.Unmarshal(serverJSON, &server) == nil && strings.HasPrefix(server.Public.ServerPublic, "nodekey:"), "parse listener public key")
	newDialKey := func(name string) (path, pub string) {
		path = filepath.Join(dir, name+".json")
		output, ok := command(tailcat, tailcatEnv, nil, mapArg, "genkey", "--key="+path, "--client")
		require(ok && bytes.HasPrefix(output, []byte("nodekey:")), "generate dialer key")
		return path, strings.TrimSpace(string(output))
	}
	dialer, dialPub := newDialKey("dialer")
	other, otherPub := newDialKey("other")
	_, pub1, err := ed25519.GenerateKey(rand.Reader)
	require(err == nil, "generate owner")
	_, pub2, err := ed25519.GenerateKey(rand.Reader)
	require(err == nil, "generate second owner")
	first, second := owner(pub1), owner(pub2)
	e.register(first, server.Public.ServerPublic, "listener")
	dial := e.register(second, dialPub, "dialer")

	check("registration-retry-and-ownership", func() string {
		retry := e.register(second, dialPub, "dialer")
		require(retry.ID == dial.ID, "use same registration across retries")
		status, _ := e.request(first, "POST", enrollPath, nodeBody(dialPub, "dialer"), "", e.key, false)
		require(status == http.StatusConflict, fmt.Sprintf("owner conflict status %d", status))
		status, _ = e.request(first, "DELETE", enrollPath+"/"+dial.ID, nil, "", e.key, false)
		require(status == http.StatusNotFound, fmt.Sprintf("unowned delete status %d", status))
		return "same registration; unowned mutation rejected"
	})
	check("concurrent-retries-and-owner-rate-limit", func() string {
		_, signer, err := ed25519.GenerateKey(rand.Reader)
		require(err == nil, "generate isolated quota owner")
		quotaOwner := owner(signer)
		_, node := newDialKey("quota")
		first := e.register(quotaOwner, node, "dialer")
		const concurrency = 8
		results := make(chan string, concurrency)
		for range concurrency {
			go func() {
				var id string
				defer func() {
					if recover() != nil {
						id = ""
					}
					results <- id
				}()
				id = e.register(quotaOwner, node, "dialer").ID
			}()
		}
		var same int
		for range concurrency {
			if <-results == first.ID {
				same++
			}
		}
		require(same == concurrency, "concurrent retries changed the registration identity")
		body := nodeBody(node, "dialer")
		const ownerNonceLimit = 256
		for request := 1 + concurrency; request < ownerNonceLimit; request++ {
			status, reg := e.request(quotaOwner, "POST", enrollPath, body, "", e.key, false)
			require(status == http.StatusOK && reg.ID == first.ID, "requests within the owner budget remain idempotent")
		}
		status, _ := e.request(quotaOwner, "POST", enrollPath, body, "", e.key, false)
		require(status == http.StatusTooManyRequests, "request beyond the owner budget was admitted")
		require(e.register(second, dialPub, "dialer").ID == dial.ID, "one owner exhausted another owner's budget")
		return fmt.Sprintf("%d concurrent replies reused one registration; the %d-request owner budget was isolated", concurrency, ownerNonceLimit)
	})
	nonce := base64.RawURLEncoding.EncodeToString([]byte("repeat-fixture!!"))
	check("reject-invalid-signatures-and-replay", func() string {
		body := nodeBody(otherPub, "dialer")
		status, _ := e.request(first, "POST", enrollPath, body, "", "invalid", false)
		require(status == http.StatusUnauthorized, fmt.Sprintf("wrong access key status %d", status))
		status, _ = e.request(first, "POST", enrollPath, body, "", e.key, true)
		require(status == http.StatusUnauthorized, fmt.Sprintf("bad signature status %d", status))
		status, _ = e.request(first, "POST", enrollPath, body, "malformed-nonce", e.key, false)
		require(status == http.StatusUnauthorized, fmt.Sprintf("invalid nonce status %d", status))
		status, _ = e.request(second, "POST", enrollPath, nodeBody(dialPub, "dialer"), nonce, e.key, false)
		require(status == http.StatusOK, fmt.Sprintf("initial nonce status %d", status))
		status, _ = e.request(second, "POST", enrollPath, nodeBody(dialPub, "dialer"), nonce, e.key, false)
		require(status == http.StatusUnauthorized, fmt.Sprintf("replay status %d", status))
		return "wrong access key, bad signature and replay rejected"
	})

	addressPath := filepath.Join(dir, "address")
	stopTailcat := start(tailcat, append(tailcatEnv, "TAILCAT_ADDR_FILE="+addressPath), mapArg, "--key="+serverKey, "serve", fixturePort)
	defer stopTailcat()
	var address string
	require(wait(func() bool {
		b, err := os.ReadFile(addressPath)
		address = strings.TrimSpace(string(b))
		return err == nil && address != ""
	}), "wait for Tailcat listener")
	ping := func(path, deadline string) bool {
		output, ok := command(tailcat, tailcatEnv, nil, mapArg, "--key="+path, "ping", "--timeout="+deadline, address)
		return ok && bytes.Contains(output, []byte("via DERP("))
	}
	check("forced-derp-delivery", func() string {
		require(ping(dialer, "12s"), "authorized Tailcat ping did not use DERP")
		before := packetsSent(client, derperURL)
		output, ok := command(tailcat, tailcatEnv, []byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"), mapArg, "--key="+dialer, address, fixturePort)
		_, body, found := bytes.Cut(output, []byte("\r\n\r\n"))
		require(ok && found && sha256.Sum256(body) == sha256.Sum256([]byte(payload)), "receiver fixture payload digest")
		delta := packetsSent(client, derperURL) - before
		require(delta > 0, "DERP packet sent counter did not increase")
		return fmt.Sprintf("route=DERP receiver_sha256=%x packets_sent_delta=%d", sha256.Sum256(body), delta)
	})
	check("reject-unknown-node", func() string {
		now := time.Now()
		require(!ping(other, "3s"), "unknown node reached listener")
		return fmt.Sprintf("latency_ms=%d", time.Since(now).Milliseconds())
	})
	check("registration-survives-restart", func() string {
		stopAdmission()
		stopAdmission = startAdmission(e.key, "10m")
		require(ping(dialer, "6s"), "valid registration lost across restart")
		status, _ := e.request(second, "POST", enrollPath, nodeBody(dialPub, "dialer"), nonce, e.key, false)
		require(status == http.StatusUnauthorized, fmt.Sprintf("replay after restart status %d", status))
		return "admission persisted; replay rejected"
	})
	check("revocation-and-expiration", func() string {
		status, _ := e.request(second, "DELETE", enrollPath+"/"+dial.ID, nil, "", e.key, false)
		require(status == http.StatusNoContent, fmt.Sprintf("revoke status %d", status))
		require(!ping(dialer, "3s"), "revoked node reached listener")
		stopAdmission()
		stopAdmission = startAdmission(e.key, "1s")
		short := e.register(second, dialPub, "dialer")
		time.Sleep(time.Until(short.Expiry) + 100*time.Millisecond)
		require(!ping(dialer, "3s"), "expired node reached listener")
		return "both reject new connections"
	})
	check("credential-rotation-and-admission-outage", func() string {
		stopAdmission()
		stopAdmission = startAdmission(e.key, "10m")
		e.register(second, dialPub, "dialer")
		require(ping(dialer, "6s"), "re-enrolled node did not reach listener")
		registry := filepath.Join(state, "state.json")
		require(os.Rename(registry, registry+".unavailable") == nil, "simulate registry unavailability")
		require(statusAt(client, "http://"+callback+"/healthz") == http.StatusServiceUnavailable, "registry outage is reported")
		require(!ping(dialer, "3s"), "registry outage allowed a new connection")
		require(os.Rename(registry+".unavailable", registry) == nil, "restore fixture registry")
		stopAdmission()
		require(!ping(dialer, "3s"), "admission outage allowed a new connection")
		e.key = secret()
		stopAdmission = startAdmission(e.key, "10m")
		require(!ping(dialer, "3s"), "previous credential generation allowed a new connection")
		return "registry outage, admission outage and old credential generation fail closed"
	})
}

func secret() string {
	var raw [24]byte
	_, err := rand.Read(raw[:])
	require(err == nil, "generate fixture access key")
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func packetsSent(client *http.Client, origin string) int64 {
	response, err := client.Get(origin + "/debug/vars")
	require(err == nil && response.StatusCode == http.StatusOK, "DERP loopback metrics")
	defer response.Body.Close()
	var stats struct {
		DERP struct {
			PacketsSent int64 `json:"packets_sent"`
		} `json:"derp"`
	}
	require(json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&stats) == nil, "decode DERP counters")
	return stats.DERP.PacketsSent
}

func statusAt(client *http.Client, url string) int {
	response, err := client.Get(url)
	if err != nil {
		return 0
	}
	_ = response.Body.Close()
	return response.StatusCode
}

func waitStatus(client *http.Client, url string, status int) bool {
	return wait(func() bool { return statusAt(client, url) == status })
}

func wait(ready func() bool) bool {
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func freeAddress() string {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require(err == nil, "reserve loopback port")
	addr := listener.Addr().String()
	require(listener.Close() == nil, "release loopback port")
	return addr
}

func start(bin string, env []string, args ...string) func() {
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	require(cmd.Start() == nil, "start "+filepath.Base(bin))
	return func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
}

func command(bin string, env []string, input []byte, args ...string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = bytes.NewReader(input)
	result, err := cmd.Output()
	return result, err == nil
}

func require(ok bool, assertion string) {
	if !ok {
		panic(assertion)
	}
}
