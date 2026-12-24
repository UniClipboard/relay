// SPDX-License-Identifier: AGPL-3.0-only

// Package relayprobe checks the public Relay protocol with isolated senders and receivers.
package relayprobe

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/uniclipboard/relay/internal/auth"
	"github.com/uniclipboard/relay/internal/relaycrypto"
)

// Check is the complete logging schema. Never include request or response text,
// URLs, identifiers, headers, or errors returned by the HTTP client.
type Check struct {
	Flow         string `json:"flow"`
	Stage        string `json:"stage"`
	OK           bool   `json:"ok"`
	Status       int    `json:"status,omitempty"`
	StorageError bool   `json:"storage_error,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
	Bytes        int    `json:"bytes,omitempty"`
}

type Report struct {
	Node   string  `json:"node"`
	Checks []Check `json:"checks"`
}

func (report Report) Passed() bool {
	for _, c := range report.Checks {
		if !c.OK {
			return false
		}
	}
	return len(report.Checks) > 0
}

type Target struct {
	node, origin, storageSuffix, keyFile string
	owner, sender                        identity
	client                               *http.Client

	// Keep at most one unresolved sender digest for this ephemeral mailbox.
	runMu         sync.Mutex
	pendingRevoke string
}

func New(node, origin, storageSuffix, keyFile string, transport http.RoundTripper) *Target {
	return &Target{
		node: node, origin: origin, storageSuffix: storageSuffix, keyFile: keyFile,
		owner: newIdentity(), sender: newIdentity(),
		client: &http.Client{
			Transport: transport, Timeout: 12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type trial struct {
	*Target
	report        Report
	flow, mailbox string
	key           []byte
	delivery      string
}

func (r *trial) check(stage string, run func(*Check) bool) bool {
	c := Check{Flow: r.flow, Stage: stage}
	start := time.Now()
	c.OK = run(&c)
	c.DurationMS = time.Since(start).Milliseconds()
	r.report.Checks = append(r.report.Checks, c)
	return c.OK
}

func (t *Target) Run(ctx context.Context, matrix bool) Report {
	t.runMu.Lock()
	defer t.runMu.Unlock()
	r := &trial{Target: t, flow: "node", report: Report{Node: t.node}}
	// Probe both transfer paths even if healthz fails or reports a wrong profile.
	var health struct {
		Status   string   `json:"status"`
		Profiles []string `json:"storage_profiles"`
	}
	r.http(ctx, "health", "GET", t.origin+"/healthz", nil, nil, 200, func(b []byte) bool {
		return json.Unmarshal(b, &health) == nil && health.Status == "ok" && slices.Contains(health.Profiles, t.node)
	})
	if !r.check("identity", func(_ *Check) bool {
		var err error
		r.key, err = auth.ReadOwnerOnlySecretFile(t.keyFile)
		if err != nil {
			return false
		}
		id, err := relaycrypto.DeriveMailboxID(t.origin, t.owner.Public())
		if err != nil {
			return false
		}
		r.mailbox = "/v1/relay/mailboxes/" + id
		r.delivery, err = relaycrypto.NewDeliveryToken()
		return err == nil
	}) {
		return r.report
	}
	defer clear(r.key)
	// DELETE is idempotent, including after a lost response. Do not consume
	// another sender slot until the previous grant is confirmed absent.
	if t.pendingRevoke != "" && !r.revoke(ctx, "revoke_retry") {
		return r.report
	}
	t.pendingRevoke = relaycrypto.TokenHash(r.delivery)
	if r.ownerRequest(ctx, "register", "PUT", "/senders/"+t.pendingRevoke, 204, nil) {
		for _, s := range samples(matrix) {
			r.flow = s.flow
			r.transfer(ctx, s)
		}
	}
	r.flow = "node"
	r.revoke(context.WithoutCancel(ctx), "revoke")
	return r.report
}

func (r *trial) revoke(ctx context.Context, stage string) bool {
	cleanup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if !r.ownerRequest(cleanup, stage, "DELETE", "/senders/"+r.pendingRevoke, 204, nil) {
		return false
	}
	r.pendingRevoke = ""
	return true
}

type grant struct {
	Index  int    `json:"index"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Size   int    `json:"size"`
}

type announcement struct {
	ID       string               `json:"transfer_id"`
	Envelope relaycrypto.Envelope `json:"envelope"`
	Bitmap   string               `json:"available_bitmap"`
	Inline   string               `json:"inline_chunk_b64"`
}

func (r *trial) transfer(ctx context.Context, s sample) {
	var env relaycrypto.Envelope
	var chunks [][]byte
	if !r.check("seal", func(c *Check) bool {
		var err error
		c.Bytes = len(s.plain)
		env, chunks, err = r.seal(s.plain)
		return err == nil
	}) {
		return
	}
	path := "/transfers/" + env.TransferID
	inline := s.flow == "inline"
	var ws *websocket.Conn
	var body []byte
	kind, mode := "application/json", "presigned"
	if inline {
		ws = r.subscribe(ctx)
		if ws == nil {
			return
		}
		defer ws.CloseNow()
		kind, mode = "application/vnd.unic.relay-inline-v1", "inline"
	}
	if !r.check("encode", func(*Check) bool {
		var err error
		if inline {
			body, err = relaycrypto.EncodeSingleFrame(env, chunks[0])
		} else {
			body, err = json.Marshal(env)
		}
		return err == nil
	}) {
		return
	}
	var created struct {
		ID      string  `json:"transfer_id"`
		Mode    string  `json:"upload_mode"`
		Uploads []grant `json:"upload_urls"`
	}
	// Attempt cleanup even after a lost create/ACK response. Never hide the original failure.
	acked := false
	defer func() {
		if !acked {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			r.ownerRequest(cleanup, "cancel", "DELETE", path, 204, nil)
		}
	}()
	if !r.senderRequest(ctx, "create", "/transfers", kind, body, 200, func(b []byte) bool {
		return json.Unmarshal(b, &created) == nil && created.ID == env.TransferID && created.Mode == mode &&
			((inline && len(created.Uploads) == 0) || (!inline && len(created.Uploads) == len(chunks)))
	}) {
		return
	}
	for i, g := range created.Uploads {
		if g.Index != i || g.Method != "PUT" {
			r.check("put", func(*Check) bool { return false })
			return
		}
		if !r.object(ctx, "put", "PUT", g.URL, chunks[i], 200, nil) {
			return
		}
		chunk := fmt.Sprintf("%s/chunks/%d", path, i)
		if !r.senderRequest(ctx, "commit", chunk+"/commit", "", nil, 204, nil) {
			if r.report.Checks[len(r.report.Checks)-1].StorageError {
				r.ownerRequest(ctx, "unpublished", "GET", chunk, 404, notFound)
			}
			return
		}
	}
	got := make([][]byte, len(chunks))
	var received announcement
	var downloads []grant
	if inline {
		if !r.check("receive", func(_ *Check) bool {
			deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			var msg struct {
				Event string       `json:"event"`
				Data  announcement `json:"data"`
			}
			_, data, e := ws.Read(deadline)
			if e != nil || json.Unmarshal(data, &msg) != nil || msg.Event != "transfer_announced" {
				return false
			}
			received = msg.Data
			got[0], e = base64.RawURLEncoding.DecodeString(received.Inline)
			return e == nil && received.ID == env.TransferID
		}) {
			return
		}
	} else {
		if !r.ownerRequest(ctx, "receive", "GET", "/transfers", 200, func(b []byte) bool {
			var list struct {
				Transfers []announcement `json:"transfers"`
			}
			if json.Unmarshal(b, &list) != nil {
				return false
			}
			for _, a := range list.Transfers {
				if a.ID != env.TransferID {
					continue
				}
				received = a
				bm, e := relaycrypto.DecodeBitmap(a.Bitmap, len(chunks))
				if e != nil {
					return false
				}
				for i := range chunks {
					if !relaycrypto.HasBit(bm, i) {
						return false
					}
				}
				return true
			}
			return false
		}) {
			return
		}
		for i := range chunks {
			var g grant
			if !r.ownerRequest(ctx, "grant", "GET", fmt.Sprintf("%s/chunks/%d", path, i), 200, func(b []byte) bool {
				return json.Unmarshal(b, &g) == nil && g.Method == "GET" && g.Size == len(chunks[i])
			}) || !r.object(ctx, "get", "GET", g.URL, nil, 200, func(b []byte) bool {
				got[i] = b
				return len(b) == len(chunks[i])
			}) {
				return
			}
			downloads = append(downloads, g)
		}
	}
	if !r.check("integrity", func(c *Check) bool {
		c.Bytes = len(s.plain)
		return received.Envelope.TransferID == env.TransferID && r.verify(received.Envelope, got, s.plain)
	}) {
		return
	}
	acked = r.ownerRequest(ctx, "ack", "POST", path+"/ack", 204, nil)
	if !acked {
		return
	}
	r.ownerRequest(ctx, "cleanup", "GET", path+"/chunks/0", 404, notFound)
	for _, g := range downloads {
		// A lost grant alone does not prove that the private snapshot was deleted.
		r.object(ctx, "snapshot_cleanup", "GET", g.URL, nil, 404, nil)
	}
}

func notFound(b []byte) bool {
	var result struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(b, &result) == nil && result.Error == "not_found"
}

func (r *trial) subscribe(ctx context.Context) *websocket.Conn {
	var ws *websocket.Conn
	route := r.mailbox + "/events?inline=1"
	r.check("subscribe", func(c *Check) bool {
		headers, err := r.ownerHeaders("GET", route)
		if err != nil {
			return false
		}
		var resp *http.Response
		ws, resp, err = websocket.Dial(ctx, r.origin+route, &websocket.DialOptions{HTTPClient: r.client, HTTPHeader: headers})
		if resp != nil {
			c.Status = resp.StatusCode
		}
		return err == nil
	})
	return ws
}

func (r *trial) ownerHeaders(method, route string) (http.Header, error) {
	s, err := relaycrypto.SignOwnerAuth(r.owner, r.origin, method, route, nil, time.Now(), "")
	if err != nil {
		return nil, err
	}
	h := make(http.Header)
	h.Set("X-Unic-Relay-Key", string(r.key))
	h.Set("X-Unic-PubKey", s.PubKey)
	h.Set("X-Unic-Timestamp", s.Timestamp)
	h.Set("X-Unic-Nonce", s.Nonce)
	h.Set("X-Unic-Sig", s.Sig)
	return h, nil
}

func (r *trial) ownerRequest(ctx context.Context, stage, method, suffix string, status int, validate func([]byte) bool) bool {
	route := r.mailbox + suffix
	h, err := r.ownerHeaders(method, route)
	if err != nil {
		return r.check(stage, func(*Check) bool { return false })
	}
	return r.http(ctx, stage, method, r.origin+route, h, nil, status, validate)
}

func (r *trial) senderRequest(ctx context.Context, stage, suffix, kind string, body []byte, status int, validate func([]byte) bool) bool {
	h := make(http.Header)
	h.Set("Authorization", "Bearer "+r.delivery)
	h.Set("X-Unic-Relay-Key", string(r.key))
	if kind != "" {
		h.Set("Content-Type", kind)
	}
	return r.http(ctx, stage, "POST", r.origin+r.mailbox+suffix, h, body, status, validate)
}

func (r *trial) object(ctx context.Context, stage, method, raw string, body []byte, status int, validate func([]byte) bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || !strings.HasSuffix(u.Hostname(), r.storageSuffix) ||
		u.Query().Get("X-Amz-Signature") == "" {
		return r.check(stage, func(*Check) bool { return false })
	}
	return r.http(ctx, stage, method, raw, nil, body, status, validate)
}

func (r *trial) http(ctx context.Context, stage, method, raw string, h http.Header, body []byte, status int, validate func([]byte) bool) bool {
	return r.check(stage, func(c *Check) bool {
		req, err := http.NewRequestWithContext(ctx, method, raw, bytes.NewReader(body))
		if err != nil {
			return false
		}
		if h != nil {
			req.Header = h
		}
		res, err := r.client.Do(req)
		if err != nil {
			return false
		}
		defer res.Body.Close()
		c.Status = res.StatusCode
		maxBytes := int64(256 << 10)
		if stage == "get" {
			maxBytes = relaycrypto.SingleChunkThreshold + relaycrypto.GCMTagSize
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
		if err != nil || int64(len(data)) > maxBytes {
			return false
		}
		if res.StatusCode == 502 {
			var e struct {
				Error string `json:"error"`
			}
			c.StorageError = json.Unmarshal(data, &e) == nil && e.Error == "storage_error"
		}
		return c.Status == status && (validate == nil || validate(data))
	})
}
