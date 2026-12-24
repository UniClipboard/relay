// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/uniclipboard/relay/internal/relaycrypto"
)

const cancelHeader = "X-Unic-Relay-Reservation-Cancel"

type ready struct {
	RelayOrigin   string `json:"relay_origin"`
	StorageOrigin string `json:"storage_origin"`
	TLSAddress    string `json:"tls_address"`
	CAFile        string `json:"ca_file"`
	ControlSocket string `json:"control_socket"`
	WorkerBundle  string `json:"worker_bundle_sha256"`
}

type state struct {
	Generation int `json:"generation"`
	Held       int `json:"held_bytes"`
	Used       int `json:"used_bytes"`
	Available  int `json:"available_bytes"`
	Objects    struct {
		Total int `json:"total"`
	} `json:"objects"`
	Requests struct {
		BackendPut int `json:"backend_put"`
		ClientPut  int `json:"client_put"`
	} `json:"requests"`
	Put struct {
		Waiting   bool `json:"waiting"`
		Started   int  `json:"started"`
		Completed int  `json:"completed"`
	} `json:"put"`
	Cloud struct {
		VerifyCalls  int `json:"verify_calls"`
		SettledCount int `json:"settled_count"`
		SettledBytes int `json:"settled_bytes"`
	} `json:"cloud"`
}

type identity ed25519.PrivateKey

func (i identity) Public() []byte   { return ed25519.PrivateKey(i).Public().(ed25519.PublicKey) }
func (i identity) DeviceID() string { return relaycrypto.DeviceID(i.Public()) }
func (i identity) SignRelayEnvelope(b []byte) []byte {
	return ed25519.Sign(ed25519.PrivateKey(i), append([]byte("unic/relay-envelope-sig/v1\x00"), b...))
}
func (i identity) SignRelayAuth(b []byte) []byte {
	return ed25519.Sign(ed25519.PrivateKey(i), append([]byte("unic/relay-auth/v1\x00"), b...))
}
func (i identity) RelayX25519Key() (*ecdh.PrivateKey, error) {
	return relaycrypto.Ed25519SeedToX25519(ed25519.PrivateKey(i).Seed())
}

type fixture struct {
	config   ready
	public   *http.Client
	control  *http.Client
	owner    identity
	path     string
	key      string
	delivery string
}

func main() {
	log.SetFlags(0)
	verifyLate := flag.Bool("late-cleanup", false, "wait for durable cleanup of a PUT released after cancellation")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("Usage: go run ./deploy/cloudflare/fixture [-late-cleanup] READY_JSON")
	}
	f := openFixture(flag.Arg(0))
	evidence := f.run(*verifyLate)
	assert(json.NewEncoder(os.Stdout).Encode(evidence) == nil, "write smoke evidence")
}

func assert(ok bool, category string) {
	if !ok {
		log.Fatalf("Fixture smoke failed: %s", category)
	}
}

func openFixture(path string) fixture {
	var cfg ready
	body, err := os.ReadFile(path)
	assert(err == nil && json.Unmarshal(body, &cfg) == nil, "read readiness file")
	global := cfg.RelayOrigin == "https://relay.uniclipboard.app" && cfg.StorageOrigin == "https://relay-storage.test"
	china := cfg.RelayOrigin == "https://relay.unic.z2blog.com" &&
		cfg.StorageOrigin == "https://fixture-chunks-1250000000.cos.accelerate.myqcloud.com"
	assert(global || china, "validate fixture origins")
	relayAddr := strings.TrimPrefix(cfg.RelayOrigin, "https://") + ":443"
	storageAddr := strings.TrimPrefix(cfg.StorageOrigin, "https://") + ":443"
	host, _, err := net.SplitHostPort(cfg.TLSAddress)
	assert(err == nil && host == "127.0.0.1", "validate loopback address")
	pem, err := os.ReadFile(cfg.CAFile)
	roots := x509.NewCertPool()
	assert(err == nil && roots.AppendCertsFromPEM(pem), "load fixture CA")

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	public := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != relayAddr && addr != storageAddr {
					return nil, errors.New("outside fixture host allowlist")
				}
				return dialer.DialContext(ctx, network, cfg.TLSAddress)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	control := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", cfg.ControlSocket)
			},
		},
	}
	_, owner, err := ed25519.GenerateKey(rand.Reader)
	assert(err == nil, "generate owner key")
	mailbox, err := relaycrypto.DeriveMailboxID(cfg.RelayOrigin, owner.Public().(ed25519.PublicKey))
	assert(err == nil, "derive fixture mailbox")
	return fixture{config: cfg, public: public, control: control, owner: identity(owner),
		path: "/v1/relay/mailboxes/" + mailbox, delivery: hex.EncodeToString(random(32))}
}

func random(size int) []byte {
	b := make([]byte, size)
	_, err := rand.Read(b)
	assert(err == nil, "generate fixture entropy")
	return b
}

func request(method, url string, body []byte) *http.Request {
	r, err := http.NewRequest(method, url, bytes.NewReader(body))
	assert(err == nil, "build HTTP request")
	return r
}

func send(client *http.Client, req *http.Request, status int, category string) *http.Response {
	res, err := client.Do(req)
	assert(err == nil, category+" HTTP transport")
	assert(res.StatusCode == status, fmt.Sprintf("%s HTTP status %d (want %d)", category, res.StatusCode, status))
	return res
}

func closeResponse(res *http.Response) {
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
}

func decode[T any](res *http.Response) T {
	defer res.Body.Close()
	var value T
	assert(json.NewDecoder(res.Body).Decode(&value) == nil, "decode fixture response")
	return value
}

func (f *fixture) controlRequest(method, path string, body []byte) *http.Response {
	return send(f.control, request(method, "http://fixture"+path, body), http.StatusOK, "control "+path)
}

func (f *fixture) reset() int {
	issued := decode[struct {
		AccessKey  string `json:"access_key"`
		Generation int    `json:"generation"`
	}](f.controlRequest("POST", "/reset", []byte(`{"quota_bytes":70}`)))
	assert(issued.AccessKey != "", "issue projected credential")
	f.key = issued.AccessKey
	return issued.Generation
}

func (f *fixture) ownerRequest(method, path, signingOrigin string) *http.Request {
	headers, err := relaycrypto.SignOwnerAuth(f.owner, signingOrigin, method, path, nil, time.Now(), "")
	assert(err == nil, "sign Owner Auth")
	req := request(method, f.config.RelayOrigin+path, nil)
	req.Header.Set("X-Unic-Relay-Key", f.key)
	req.Header.Set("X-Unic-PubKey", headers.PubKey)
	req.Header.Set("X-Unic-Timestamp", headers.Timestamp)
	req.Header.Set("X-Unic-Nonce", headers.Nonce)
	req.Header.Set("X-Unic-Sig", headers.Sig)
	return req
}

func (f *fixture) senderRequest(method, path string, body []byte) *http.Request {
	req := request(method, f.config.RelayOrigin+f.path+path, body)
	req.Header.Set("Authorization", "Bearer "+f.delivery)
	req.Header.Set("X-Unic-Relay-Key", f.key)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func (f *fixture) register() {
	deliveryHash := relaycrypto.TokenHash(f.delivery)
	path := f.path + "/senders/" + deliveryHash
	closeResponse(send(f.public, f.ownerRequest("PUT", path, f.config.StorageOrigin), 401, "reject wrong Owner Auth origin"))
	req := f.ownerRequest("PUT", path, f.config.RelayOrigin)
	req.Header.Del("X-Unic-Relay-Key")
	closeResponse(send(f.public, req, 401, "reject absent access credential"))
	closeResponse(send(f.public, f.ownerRequest("PUT", path, f.config.RelayOrigin), 204, "register sender"))
}

func (f *fixture) payload(ttl time.Duration) (string, []byte, []byte) {
	id := hex.EncodeToString(random(16))
	cek := random(relaycrypto.CEKSize)
	chunk := []byte("isolated Relay data")
	cipher, err := relaycrypto.NewChunkCipher(cek, id, f.owner.DeviceID(), f.owner.DeviceID(), 1)
	assert(err == nil, "create chunk cipher")
	ciphertext, hash, err := cipher.SealChunk(0, chunk)
	assert(err == nil, "seal ciphertext")
	now := time.Now()
	envelope, err := relaycrypto.SealEnvelope(f.owner, relaycrypto.SealEnvelopeInput{
		RelayOrigin: f.config.RelayOrigin, TransferID: id, RecipientPK: f.owner.Public(),
		CreatedMs: now.UnixMilli(), ExpiresMs: now.Add(ttl).UnixMilli(), ChunkSize: len(chunk),
		TotalChunks: 1, TotalCiphertextBytes: int64(len(ciphertext)),
		ChunkHashes: [][32]byte{hash}, CEK: cek,
	})
	assert(err == nil, "seal transfer envelope")
	body, err := json.Marshal(envelope)
	assert(err == nil, "encode transfer envelope")
	return "/transfers/" + id, body, ciphertext
}

func (f *fixture) create(body []byte) string {
	res := send(f.public, f.senderRequest("POST", "/reserved-transfers", body), 200, "reserved create")
	created := decode[struct {
		UploadURLs []struct {
			URL string `json:"url"`
		} `json:"upload_urls"`
	}](res)
	assert(len(created.UploadURLs) == 1, "receive single upload grant")
	return created.UploadURLs[0].URL
}

func (f *fixture) cancel(path string, expected int) {
	req := f.senderRequest("DELETE", path, nil)
	req.Header.Set(cancelHeader, "1")
	res := send(f.public, req, expected, "reserved cancel")
	assert(res.Header.Get(cancelHeader) == "1", "confirm Worker recognized explicit reservation cancellation")
	closeResponse(res)
}

func (f *fixture) wait(category string, timeout time.Duration, predicate func(state) bool) state {
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(25 * time.Millisecond) {
		s := decode[state](f.controlRequest("GET", "/state", nil))
		assert(s.Cloud.VerifyCalls == 0, "foreground remains local")
		if predicate(s) {
			return s
		}
	}
	assert(false, "wait for "+category)
	return state{}
}

func (f *fixture) subscribe() *websocket.Conn {
	req := f.ownerRequest("GET", f.path+"/events", f.config.RelayOrigin)
	conn, _, err := websocket.Dial(req.Context(), req.URL.String(), &websocket.DialOptions{
		HTTPClient: f.public, HTTPHeader: req.Header,
	})
	assert(err == nil, "open Owner Auth WebSocket")
	return conn
}

func (f *fixture) run(verifyLate bool) map[string]any {
	const dataBytes = 35
	evidence := map[string]any{"worker_bundle_sha256": f.config.WorkerBundle}
	generation := f.reset()
	f.register()

	stream := f.subscribe()
	path, body, ciphertext := f.payload(15 * time.Second)
	assert(len(ciphertext) == dataBytes, "fixture ciphertext size")
	grant := f.create(body)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, data, err := stream.Read(ctx)
	cancel()
	var message struct {
		Event string `json:"event"`
	}
	assert(err == nil && json.Unmarshal(data, &message) == nil && message.Event == "transfer_announced",
		"receive transfer announcement over live WebSocket")
	_ = stream.CloseNow()

	closeResponse(f.controlRequest("POST", "/put/arm", nil))
	uploaded := make(chan int, 1)
	go func() {
		response, err := f.public.Do(request("PUT", grant, ciphertext))
		if err != nil {
			uploaded <- 0
			return
		}
		closeResponse(response)
		uploaded <- response.StatusCode
	}()
	evidence["put_waiting"] = f.wait("staged PUT barrier", 4*time.Second, func(s state) bool {
		return s.Held == dataBytes && s.Available == dataBytes && s.Used == 0 && s.Put.Waiting && s.Objects.Total == 0
	})
	closeResponse(f.controlRequest("POST", "/put/release", nil))
	assert(<-uploaded == 200, "release the signed PUT")
	evidence["staged"] = f.wait("staged ciphertext", 2*time.Second, func(s state) bool {
		return s.Objects.Total == 1 && s.Held == dataBytes && s.Used == 0 && s.Cloud.SettledCount == 0
	})
	f.cancel(path, 204)
	evidence["released"] = f.wait("cancelled hold", 3*time.Second, func(s state) bool {
		return s.Available == dataBytes*2 && s.Held == 0 && s.Used == 0 && s.Objects.Total == 0 && s.Cloud.SettledCount == 0
	})

	path, body, _ = f.payload(15 * time.Second)
	f.cancel(path, 202)
	closeResponse(send(f.public, f.senderRequest("POST", "/reserved-transfers", body), 409, "reject delayed create"))
	evidence["pre_cancel"] = f.wait("pre-cancel leaves quota unchanged", 2*time.Second, func(s state) bool {
		return s.Available == dataBytes*2 && s.Held == 0 && s.Used == 0 && s.Cloud.SettledCount == 0
	})

	path, body, ciphertext = f.payload(15 * time.Second)
	grant = f.create(body)
	closeResponse(send(f.public, request("PUT", grant, ciphertext[:len(ciphertext)-1]), 403, "reject wrong signed Content-Length"))
	closeResponse(send(f.public, request("PUT", grant, ciphertext), 200, "signed direct PUT"))
	closeResponse(f.controlRequest("POST", "/fault/no-size", nil))
	closeResponse(send(f.public, f.senderRequest("POST", path+"/chunks/0/commit", nil), 502, "reject missing metadata"))
	evidence["retryable_metadata_failure"] = f.wait("retain the staged object for retry", 2*time.Second, func(s state) bool {
		return s.Held == dataBytes && s.Used == 0 && s.Objects.Total == 1 && s.Cloud.SettledCount == 0
	})
	closeResponse(f.controlRequest("POST", "/fault/none", nil))
	closeResponse(send(f.public, f.senderRequest("POST", path+"/chunks/0/commit", nil), 204, "commit ciphertext"))
	download := decode[struct {
		URL string `json:"url"`
	}](send(f.public, f.ownerRequest("GET", f.path+path+"/chunks/0", f.config.RelayOrigin), 200, "get download grant"))
	object := send(f.public, request("GET", download.URL, nil), 200, "read committed snapshot")
	got, err := io.ReadAll(object.Body)
	_ = object.Body.Close()
	assert(err == nil && bytes.Equal(got, ciphertext), "read the same committed ciphertext")
	f.cancel(path, 204)
	evidence["committed_and_cancelled"] = f.wait("final settled debit", 5*time.Second, func(s state) bool {
		return s.Available == dataBytes && s.Held == 0 && s.Used == dataBytes &&
			s.Objects.Total == 0 && s.Cloud.SettledCount == 1 && s.Cloud.SettledBytes == dataBytes
	})

	_, body, ciphertext = f.payload(3 * time.Second)
	grant = f.create(body)
	closeResponse(send(f.public, request("PUT", grant, ciphertext), 200, "stage expiring ciphertext"))
	evidence["expired"] = f.wait("real expiry and object cleanup", 8*time.Second, func(s state) bool {
		return s.Available == dataBytes && s.Held == 0 && s.Used == dataBytes && s.Objects.Total == 0
	})
	closeResponse(send(f.public, request("PUT", grant, ciphertext), 403, "reject expired grant"))

	if verifyLate {
		evidence["late_put_cleaned"] = f.lateCleanup()
	}

	stream = f.subscribe()
	_, body, ciphertext = f.payload(15 * time.Second)
	grant = f.create(body)
	closeResponse(f.controlRequest("POST", "/put/arm", nil))
	go func() {
		response, err := f.public.Do(request("PUT", grant, ciphertext))
		if err != nil {
			uploaded <- 0
			return
		}
		closeResponse(response)
		uploaded <- response.StatusCode
	}()
	f.wait("previous trial's blocked PUT", 4*time.Second, func(s state) bool { return s.Put.Waiting })
	previousKey := f.key
	assert(f.reset() == generation+1, "advance fixture generation")
	_ = stream.CloseNow()
	assert(<-uploaded == 503, "discard the previous trial's blocked PUT")
	req := f.ownerRequest("GET", f.path+"/transfers", f.config.RelayOrigin)
	req.Header.Set("X-Unic-Relay-Key", previousKey)
	closeResponse(send(f.public, req, 401, "reject credential from previous generation"))
	evidence["reset"] = f.wait("reset isolated storage and ledger", 2*time.Second, func(s state) bool {
		return s.Available == dataBytes*2 && s.Used == 0 && s.Held == 0 &&
			s.Objects.Total == 0 && s.Put.Started == 0 && s.Cloud.SettledCount == 0
	})
	f.register()
	path, body, ciphertext = f.payload(15 * time.Second)
	var envelope relaycrypto.Envelope
	assert(json.Unmarshal(body, &envelope) == nil, "read direct envelope")
	frame, err := relaycrypto.EncodeSingleFrame(envelope, ciphertext)
	assert(err == nil, "encode direct upload")
	direct := f.senderRequest("POST", "/transfers", frame)
	direct.Header.Set("Content-Type", "application/vnd.unic.relay-direct-v1")
	created := decode[struct {
		Mode string `json:"upload_mode"`
	}](send(f.public, direct, 200, "upload through the Worker"))
	assert(created.Mode == "direct", "avoid presigned downgrade")
	closeResponse(send(f.public, f.ownerRequest("POST", f.path+path+"/ack", f.config.RelayOrigin), 204, "ack direct upload"))
	evidence["server_upload"] = f.wait("server PUT and cleanup", 5*time.Second, func(s state) bool {
		return s.Requests.BackendPut == 1 && s.Requests.ClientPut == 0 && s.Objects.Total == 0 &&
			s.Held == 0 && s.Used == dataBytes && s.Cloud.SettledCount == 1 && s.Cloud.SettledBytes == dataBytes
	})
	return evidence
}

func (f *fixture) lateCleanup() state {
	path, body, ciphertext := f.payload(5 * time.Second)
	grant := f.create(body)
	closeResponse(f.controlRequest("POST", "/put/arm", nil))
	done := make(chan struct{})
	go func() {
		defer close(done)
		closeResponse(send(f.public, request("PUT", grant, ciphertext), 200, "late signed PUT"))
	}()
	f.wait("late PUT barrier", 4*time.Second, func(s state) bool { return s.Put.Waiting })
	f.cancel(path, 204)
	closeResponse(f.controlRequest("POST", "/put/release", nil))
	<-done
	f.wait("late object arrived", 2*time.Second, func(s state) bool { return s.Objects.Total == 1 && s.Held == 0 })
	return f.wait("durable cleanup of late PUT", 72*time.Second, func(s state) bool {
		return s.Objects.Total == 0 && s.Held == 0 && s.Used == 35 && s.Cloud.SettledCount == 1
	})
}
