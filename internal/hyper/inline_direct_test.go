// SPDX-License-Identifier: AGPL-3.0-only

package hyper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/uniclipboard/relay/internal/relaycrypto"
	"github.com/uniclipboard/relay/internal/s3store"
)

// spyStore wraps a s3store.Store to count calls and inject failures for tests.
type spyStore struct {
	base s3store.Store

	mu              sync.Mutex
	putErr          error
	presignGetErr   error
	putHook         func(ctx context.Context, key string, body []byte)
	presignPutCalls int
	presignGetCalls int
	putCalls        int
	deleteCalls     int
	deletedKeys     []string
}

func (s *spyStore) ObjectKey(mailboxID, transferID string, index int) string {
	return s.base.ObjectKey(mailboxID, transferID, index)
}

func (s *spyStore) PresignPut(key string, ttl time.Duration, now time.Time) (s3store.PresignedURL, error) {
	s.mu.Lock()
	s.presignPutCalls++
	s.mu.Unlock()
	return s.base.PresignPut(key, ttl, now)
}

func (s *spyStore) PresignGet(key string, ttl time.Duration, now time.Time) (s3store.PresignedURL, error) {
	s.mu.Lock()
	s.presignGetCalls++
	err := s.presignGetErr
	s.mu.Unlock()
	if err != nil {
		return s3store.PresignedURL{}, err
	}
	return s.base.PresignGet(key, ttl, now)
}

func (s *spyStore) PutObject(ctx context.Context, key string, body []byte) (s3store.ObjectMeta, error) {
	s.mu.Lock()
	s.putCalls++
	err := s.putErr
	hook := s.putHook
	s.mu.Unlock()
	if hook != nil {
		hook(ctx, key, body)
	}
	if err != nil {
		return s3store.ObjectMeta{}, err
	}
	return s.base.PutObject(ctx, key, body)
}

func (s *spyStore) HeadObject(ctx context.Context, key string) (s3store.ObjectMeta, error) {
	return s.base.HeadObject(ctx, key)
}

func (s *spyStore) DeleteObject(ctx context.Context, key string) error {
	s.mu.Lock()
	s.deleteCalls++
	s.deletedKeys = append(s.deletedKeys, key)
	s.mu.Unlock()
	return s.base.DeleteObject(ctx, key)
}

func (s *spyStore) DeleteTransfer(ctx context.Context, mailboxID, transferID string, indices []int) error {
	s.mu.Lock()
	s.deleteCalls += len(indices)
	s.mu.Unlock()
	return s.base.DeleteTransfer(ctx, mailboxID, transferID, indices)
}

func (s *spyStore) counts() (presignPut, put, del int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.presignPutCalls, s.putCalls, s.deleteCalls
}

func makeSingleChunkEnvelope(base relaycrypto.Envelope, transferID string, ct []byte) relaycrypto.Envelope {
	sum := sha256.Sum256(ct)
	env := base
	env.TransferID = transferID
	env.TotalChunks = 1
	env.ChunkSize = len(ct)
	if env.ChunkSize > relaycrypto.SingleChunkThreshold {
		env.ChunkSize = relaycrypto.SingleChunkThreshold
	}
	env.TotalCiphertextBytes = int64(len(ct))
	env.ChunkHashes = []string{base64.RawURLEncoding.EncodeToString(sum[:])}
	return env
}

func registerSender(t *testing.T, client *http.Client, baseURL, origin, mailboxID string, recipient relaycrypto.Signer, now time.Time, nonce string) string {
	t.Helper()
	tok, err := relaycrypto.NewDeliveryToken()
	if err != nil {
		t.Fatalf("NewDeliveryToken: %v", err)
	}
	th := relaycrypto.TokenHash(tok)
	body := []byte(`{"max_bytes":10485760}`)
	req, _ := http.NewRequest(http.MethodPut, baseURL+"/v1/relay/mailboxes/"+mailboxID+"/senders/"+th, bytes.NewReader(body))
	applyOwnerHeaders(t, req, recipient, origin, body, now, nonce)
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("register sender failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()
	return tok
}

func dialWS(t *testing.T, ts *httptest.Server, pathAndQuery, origin string, recipient relaycrypto.Signer, now time.Time, nonce string) (*websocket.Conn, *http.Response) {
	t.Helper()
	hdrs, err := relaycrypto.SignOwnerAuth(recipient, origin, http.MethodGet, pathAndQuery, nil, now, nonce)
	if err != nil {
		t.Fatalf("SignOwnerAuth: %v", err)
	}
	httpHdr := http.Header{}
	httpHdr.Set("X-Unic-PubKey", hdrs.PubKey)
	httpHdr.Set("X-Unic-Timestamp", hdrs.Timestamp)
	httpHdr.Set("X-Unic-Nonce", hdrs.Nonce)
	httpHdr.Set("X-Unic-Sig", hdrs.Sig)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + pathAndQuery
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: ts.Client(),
		HTTPHeader: httpHdr,
	})
	if err != nil {
		t.Fatalf("websocket.Dial %s: %v", pathAndQuery, err)
	}
	return conn, resp
}

func openSSE(t *testing.T, ts *httptest.Server, pathAndQuery, origin string, recipient relaycrypto.Signer, now time.Time, nonce, lastEventID string) (*http.Response, *bufio.Reader) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+pathAndQuery, nil)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	applyOwnerHeaders(t, req, recipient, origin, nil, now, nonce)
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("open SSE %s failed: err=%v resp=%v", pathAndQuery, err, resp)
	}
	reader := bufio.NewReader(resp.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, ": connected") {
		t.Fatalf("expected : connected, got %q (err=%v)", line, err)
	}
	return resp, reader
}

func readNextSSEEvent(t *testing.T, r *bufio.Reader) SSEEvent {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE: %v", err)
		}
		if strings.HasPrefix(line, "data: ") {
			var ev SSEEvent
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err != nil {
				t.Fatalf("unmarshal SSE event: %v", err)
			}
			return ev
		}
	}
}

func readNextWSEvent(t *testing.T, conn *websocket.Conn) SSEEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var frame eventFrame
	if err := wsjson.Read(ctx, conn, &frame); err != nil {
		t.Fatalf("wsjson.Read: %v", err)
	}
	return frame.Data
}

func TestCapabilityHeaders(t *testing.T) {
	doc := loadVectorDoc(t)
	recipient := signerFromSeedHex(t, doc.Keys.Recipient.Seed)
	mailboxID := doc.Keys.Recipient.MailboxID
	origin := doc.RelayOrigin
	now := time.Unix(doc.Transfer.CreatedMs/1000+1, 0)

	s3 := newMockS3(t)
	srv, err := New(Config{
		Origin:      origin,
		ObjectStore: s3.store,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// /healthz GET & HEAD
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req, _ := http.NewRequest(method, ts.URL+"/healthz", nil)
		resp, err := ts.Client().Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("/healthz %s failed: err=%v resp=%v", method, err, resp)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.Header.Get(InlineCapHeader) != "65536" || resp.Header.Get(DirectCapHeader) != "2097168" {
			t.Fatalf("/healthz %s missing capability headers: inline=%q direct=%q",
				method, resp.Header.Get(InlineCapHeader), resp.Header.Get(DirectCapHeader))
		}
		if method == http.MethodGet && !strings.Contains(string(body), `"storage":"s3-direct"`) {
			t.Fatalf("unexpected /healthz body: %s", string(body))
		}
	}

	// /v1/relay/mailboxes/{id}/transfers
	listReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", nil)
	applyOwnerHeaders(t, listReq, recipient, origin, nil, now, "nonce-cap-list")
	listResp, err := ts.Client().Do(listReq)
	if err != nil || listResp.StatusCode != http.StatusOK {
		t.Fatalf("list transfers failed: err=%v", err)
	}
	_ = listResp.Body.Close()
	if listResp.Header.Get(InlineCapHeader) != "65536" || listResp.Header.Get(DirectCapHeader) != "2097168" {
		t.Fatalf("transfers missing capability headers: inline=%q direct=%q",
			listResp.Header.Get(InlineCapHeader), listResp.Header.Get(DirectCapHeader))
	}

	// SSE ?inline=1
	sseResp, _ := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, now, "nonce-cap-sse", "")
	defer sseResp.Body.Close()
	if sseResp.Header.Get(InlineCapHeader) != "65536" || sseResp.Header.Get(DirectCapHeader) != "2097168" {
		t.Fatalf("SSE missing capability headers")
	}
	if sseResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("SSE expected Cache-Control: no-store, got %q", sseResp.Header.Get("Cache-Control"))
	}
	if subID := sseResp.Header.Get(SubscriptionIDHeader); len(subID) != 32 {
		t.Fatalf("SSE expected 32-char hex subscription ID, got %q", subID)
	}

	// WebSocket ?inline=1
	wsConn, wsResp := dialWS(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, now, "nonce-cap-ws")
	defer wsConn.CloseNow()
	if wsResp.Header.Get(InlineCapHeader) != "65536" || wsResp.Header.Get(DirectCapHeader) != "2097168" {
		t.Fatalf("WS missing capability headers: inline=%q direct=%q",
			wsResp.Header.Get(InlineCapHeader), wsResp.Header.Get(DirectCapHeader))
	}
	if wsResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("WS expected Cache-Control: no-store, got %q", wsResp.Header.Get("Cache-Control"))
	}
	if subID := wsResp.Header.Get(SubscriptionIDHeader); len(subID) != 32 {
		t.Fatalf("WS expected 32-char hex subscription ID, got %q", subID)
	}

	// Non-inline SSE omits subscription ID header.
	legacyResp, _ := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events", origin, recipient, now, "nonce-cap-legacy", "")
	defer legacyResp.Body.Close()
	if legacyResp.Header.Get(SubscriptionIDHeader) != "" {
		t.Fatalf("expected empty subscription ID for non-inline SSE, got %q", legacyResp.Header.Get(SubscriptionIDHeader))
	}
}

func TestInlinePathWebSocketAndSSEAndReplayRedaction(t *testing.T) {
	doc := loadVectorDoc(t)
	recipient := signerFromSeedHex(t, doc.Keys.Recipient.Seed)
	mailboxID := doc.Keys.Recipient.MailboxID
	origin := doc.RelayOrigin
	var nowUnix atomic.Int64
	nowUnix.Store(doc.Transfer.CreatedMs/1000 + 1)
	nowFn := func() time.Time { return time.Unix(nowUnix.Load(), 0) }

	s3 := newMockS3(t)
	spy := &spyStore{base: s3.store}
	ct0 := bytes.Repeat([]byte("a"), 128)

	srv, err := New(Config{
		Origin:               origin,
		ObjectStore:          spy,
		MaxGlobalInlineBytes: int64(len(ct0)), // Tight global cap: exactly 1 inline transfer at a time
		KeepaliveInterval:    50 * time.Millisecond,
		Now:                  nowFn,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	tok := registerSender(t, ts.Client(), ts.URL, origin, mailboxID, recipient, nowFn(), "nonce-inline-sender")

	// Open one WS ?inline=1 and one SSE ?inline=1 subscriber.
	wsConn, _ := dialWS(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, nowFn(), "nonce-inline-ws")
	defer wsConn.CloseNow()
	sseResp, sseReader := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, nowFn(), "nonce-inline-sse", "")
	defer sseResp.Body.Close()

	// Emit a dummy first transfer (inline) to get event ID 1, then ACK it so we can test Last-Event-ID replay on event 2.
	env0 := makeSingleChunkEnvelope(doc.Transfer.Envelope, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ct0)
	frame0, _ := relaycrypto.EncodeSingleFrame(env0, ct0)
	req0, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(frame0))
	req0.Header.Set("Authorization", "Bearer "+tok)
	req0.Header.Set("Content-Type", InlineContentType)
	resp0, err := ts.Client().Do(req0)
	if err != nil || resp0.StatusCode != http.StatusOK {
		t.Fatalf("inline create 0 failed: err=%v resp=%v", err, resp0)
	}
	var created0 map[string]any
	_ = json.NewDecoder(resp0.Body).Decode(&created0)
	_ = resp0.Body.Close()
	if created0["upload_mode"] != "inline" {
		t.Fatalf("expected upload_mode=inline, got %v", created0["upload_mode"])
	}
	if _, hasURLs := created0["upload_urls"]; hasURLs {
		t.Fatalf("expected no upload_urls on inline response, got %v", created0["upload_urls"])
	}

	ev0WS := readNextWSEvent(t, wsConn)
	ev0SSE := readNextSSEEvent(t, sseReader)
	wantB64 := base64.RawURLEncoding.EncodeToString(ct0)
	for name, ev := range map[string]SSEEvent{"ws": ev0WS, "sse": ev0SSE} {
		if ev.Event != "transfer_announced" || ev.AvailableBitmap != "AQ" || ev.InlineChunkB64 != wantB64 {
			t.Fatalf("%s live inline event mismatch: %+v", name, ev)
		}
	}

	// Verify zero S3 calls occurred.
	if pp, pu, del := spy.counts(); pp != 0 || pu != 0 || del != 0 {
		t.Fatalf("expected zero S3 calls on inline commit, got presignPut=%d put=%d del=%d", pp, pu, del)
	}

	// Conflicts on inline chunk upload-url and commit -> 409 conflict.
	for _, suffix := range []string{"/upload-url", "/commit"} {
		cReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers/"+env0.TransferID+"/chunks/0"+suffix, nil)
		cReq.Header.Set("Authorization", "Bearer "+tok)
		cResp, err := ts.Client().Do(cReq)
		if err != nil || cResp.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 on %s for inline chunk, got err=%v resp=%v", suffix, err, cResp)
		}
		_ = cResp.Body.Close()
	}

	// Catch-up: GET chunks/0 without Accept: application/octet-stream -> 406 not_acceptable.
	dlBad, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers/"+env0.TransferID+"/chunks/0", nil)
	applyOwnerHeaders(t, dlBad, recipient, origin, nil, nowFn(), "nonce-inline-dl-bad")
	dlBadResp, err := ts.Client().Do(dlBad)
	if err != nil || dlBadResp.StatusCode != http.StatusNotAcceptable {
		t.Fatalf("expected 406 without Accept: application/octet-stream, got err=%v resp=%v", err, dlBadResp)
	}
	_ = dlBadResp.Body.Close()

	// Catch-up: GET chunks/0 with Accept: application/octet-stream -> 200 raw bytes, Cache-Control: no-store.
	dlOK, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers/"+env0.TransferID+"/chunks/0", nil)
	dlOK.Header.Set("Accept", "application/octet-stream")
	applyOwnerHeaders(t, dlOK, recipient, origin, nil, nowFn(), "nonce-inline-dl-ok")
	dlOKResp, err := ts.Client().Do(dlOK)
	if err != nil || dlOKResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for inline catch-up, got err=%v resp=%v", err, dlOKResp)
	}
	gotCT, _ := io.ReadAll(dlOKResp.Body)
	_ = dlOKResp.Body.Close()
	if dlOKResp.Header.Get("Content-Type") != "application/octet-stream" ||
		dlOKResp.Header.Get("Cache-Control") != "no-store" ||
		!bytes.Equal(gotCT, ct0) {
		t.Fatalf("inline catch-up mismatch: ct=%q cc=%q len=%d", dlOKResp.Header.Get("Content-Type"), dlOKResp.Header.Get("Cache-Control"), len(gotCT))
	}

	// ACK frees global inline memory budget and skips S3 DeleteObject.
	ackReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers/"+env0.TransferID+"/ack", nil)
	applyOwnerHeaders(t, ackReq, recipient, origin, nil, nowFn(), "nonce-inline-ack")
	ackResp, err := ts.Client().Do(ackReq)
	if err != nil || ackResp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack failed: err=%v resp=%v", err, ackResp)
	}
	_ = ackResp.Body.Close()
	if _, _, del := spy.counts(); del != 0 {
		t.Fatalf("expected 0 S3 deletes on inline ACK, got %d", del)
	}

	// Second inline transfer succeeds because ACK freed the tight MaxGlobalInlineBytes budget.
	env1 := makeSingleChunkEnvelope(doc.Transfer.Envelope, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", ct0)
	frame1, _ := relaycrypto.EncodeSingleFrame(env1, ct0)
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(frame1))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", InlineContentType)
	resp1, err := ts.Client().Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("inline create 1 failed: err=%v resp=%v", err, resp1)
	}
	var created1 map[string]any
	_ = json.NewDecoder(resp1.Body).Decode(&created1)
	_ = resp1.Body.Close()
	if created1["upload_mode"] != "inline" {
		t.Fatalf("expected upload_mode=inline after ACK freed memory, got %v", created1["upload_mode"])
	}
	_ = readNextWSEvent(t, wsConn)
	_ = readNextSSEEvent(t, sseReader)

	// Replay via Last-Event-ID omits inline_chunk_b64!
	replayResp, replayReader := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, nowFn(), "nonce-inline-replay", ev0SSE.ID)
	defer replayResp.Body.Close()
	replayed := readNextSSEEvent(t, replayReader)
	if replayed.TransferID != env1.TransferID || replayed.AvailableBitmap != "AQ" || replayed.InlineChunkB64 != "" {
		t.Fatalf("expected replayed inline event without inline_chunk_b64, got %+v", replayed)
	}

	// DELETE frees inline memory and skips S3 DeleteObject.
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers/"+env1.TransferID, nil)
	delReq.Header.Set("Authorization", "Bearer "+tok)
	delResp, err := ts.Client().Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete inline transfer failed: err=%v resp=%v", err, delResp)
	}
	_ = delResp.Body.Close()
	if _, _, del := spy.counts(); del != 0 {
		t.Fatalf("expected 0 S3 deletes on inline DELETE, got %d", del)
	}

	// Third inline transfer expires via TTL Sweep, freeing memory with 0 S3 deletes.
	env2 := makeSingleChunkEnvelope(doc.Transfer.Envelope, "cccccccccccccccccccccccccccccccc", ct0)
	frame2, _ := relaycrypto.EncodeSingleFrame(env2, ct0)
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(frame2))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", InlineContentType)
	resp2, err := ts.Client().Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("inline create 2 failed: err=%v resp=%v", err, resp2)
	}
	_ = resp2.Body.Close()

	nowUnix.Store(doc.Transfer.ExpiresMs/1000 + 10)
	srv.Sweep(context.Background())
	if srv.ActiveTransferCount() != 0 {
		t.Fatalf("expected 0 active transfers after sweep")
	}
	if _, _, del := spy.counts(); del != 0 {
		t.Fatalf("expected 0 S3 deletes on inline TTL sweep, got %d", del)
	}
}

func TestInlineValidationAndSameRTTDowngrade(t *testing.T) {
	doc := loadVectorDoc(t)
	recipient := signerFromSeedHex(t, doc.Keys.Recipient.Seed)
	mailboxID := doc.Keys.Recipient.MailboxID
	origin := doc.RelayOrigin
	now := time.Unix(doc.Transfer.CreatedMs/1000+1, 0)

	s3 := newMockS3(t)
	srv, err := New(Config{
		Origin:               origin,
		ObjectStore:          s3.store,
		MaxGlobalInlineBytes: 256,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	tok := registerSender(t, ts.Client(), ts.URL, origin, mailboxID, recipient, now, "nonce-val-sender")

	postInline := func(body []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", InlineContentType)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("POST inline: %v", err)
		}
		return resp
	}

	// 1. Malformed frame -> 400 invalid_inline_frame.
	r := postInline([]byte{0, 0, 0, 10, 'x'})
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "invalid_inline_frame") {
		t.Fatalf("expected 400 invalid_inline_frame, got %d %s", r.StatusCode, b)
	}

	// 2. Ciphertext > 65536 -> 413 payload_too_large.
	bigCT := bytes.Repeat([]byte("z"), MaxInlineCiphertextBytes+1)
	bigEnv := makeSingleChunkEnvelope(doc.Transfer.Envelope, "11111111111111111111111111111111", bigCT)
	bigFrame, _ := relaycrypto.EncodeSingleFrame(bigEnv, bigCT)
	r = postInline(bigFrame)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(b), "payload_too_large") {
		t.Fatalf("expected 413 payload_too_large, got %d %s", r.StatusCode, b)
	}

	// 3. total_chunks != 1 -> 400 invalid_chunk_count.
	multiFrame, _ := relaycrypto.EncodeSingleFrame(doc.Transfer.Envelope, []byte("0123456789abcdef"))
	r = postInline(multiFrame)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "invalid_chunk_count") {
		t.Fatalf("expected 400 invalid_chunk_count, got %d %s", r.StatusCode, b)
	}

	// 4. Size mismatch -> 400 size_mismatch.
	ct := bytes.Repeat([]byte("b"), 64)
	badSizeEnv := makeSingleChunkEnvelope(doc.Transfer.Envelope, "22222222222222222222222222222222", ct)
	badSizeEnv.TotalCiphertextBytes = 32
	badSizeFrame, _ := relaycrypto.EncodeSingleFrame(badSizeEnv, ct)
	r = postInline(badSizeFrame)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "size_mismatch") {
		t.Fatalf("expected 400 size_mismatch, got %d %s", r.StatusCode, b)
	}

	// 5. Hash mismatch -> 400 chunk_hash_mismatch.
	badHashEnv := makeSingleChunkEnvelope(doc.Transfer.Envelope, "33333333333333333333333333333333", ct)
	wrongCT := bytes.Repeat([]byte("c"), 64)
	badHashFrame, _ := relaycrypto.EncodeSingleFrame(badHashEnv, wrongCT)
	r = postInline(badHashFrame)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "chunk_hash_mismatch") {
		t.Fatalf("expected 400 chunk_hash_mismatch, got %d %s", r.StatusCode, b)
	}

	// 6. Same-RTT downgrade when 0 subscribers.
	envNoSub := makeSingleChunkEnvelope(doc.Transfer.Envelope, "44444444444444444444444444444444", ct)
	frameNoSub, _ := relaycrypto.EncodeSingleFrame(envNoSub, ct)
	r = postInline(frameNoSub)
	var created struct {
		UploadMode string             `json:"upload_mode"`
		UploadURLs []ChunkUploadGrant `json:"upload_urls"`
	}
	_ = json.NewDecoder(r.Body).Decode(&created)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || created.UploadMode != "presigned" || len(created.UploadURLs) != 1 {
		t.Fatalf("expected same-RTT downgrade to presigned with 0 subs, got status=%d %+v", r.StatusCode, created)
	}

	// 7. Same-RTT downgrade when mixed inline=1 and legacy subscribers.
	inlineSub, _ := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, now, "nonce-val-inline", "")
	defer inlineSub.Body.Close()
	legacySub, _ := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events", origin, recipient, now, "nonce-val-legacy", "")
	envMixed := makeSingleChunkEnvelope(doc.Transfer.Envelope, "55555555555555555555555555555555", ct)
	frameMixed, _ := relaycrypto.EncodeSingleFrame(envMixed, ct)
	r = postInline(frameMixed)
	created = struct {
		UploadMode string             `json:"upload_mode"`
		UploadURLs []ChunkUploadGrant `json:"upload_urls"`
	}{}
	_ = json.NewDecoder(r.Body).Decode(&created)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || created.UploadMode != "presigned" || len(created.UploadURLs) != 1 {
		t.Fatalf("expected same-RTT downgrade with legacy sub present, got status=%d %+v", r.StatusCode, created)
	}
	_ = legacySub.Body.Close()

	// 8. Same-RTT downgrade when global inline budget (256 bytes) is exceeded.
	// Wait briefly until legacySub unsubscribes on server side.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		ok := canDeliverInlineLocked(srv.mailboxes[mailboxID])
		srv.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	ctOverBudget := bytes.Repeat([]byte("d"), 300)
	envOver := makeSingleChunkEnvelope(doc.Transfer.Envelope, "66666666666666666666666666666666", ctOverBudget)
	frameOver, _ := relaycrypto.EncodeSingleFrame(envOver, ctOverBudget)
	r = postInline(frameOver)
	created = struct {
		UploadMode string             `json:"upload_mode"`
		UploadURLs []ChunkUploadGrant `json:"upload_urls"`
	}{}
	_ = json.NewDecoder(r.Body).Decode(&created)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || created.UploadMode != "presigned" || len(created.UploadURLs) != 1 {
		t.Fatalf("expected same-RTT downgrade when exceeding MaxGlobalInlineBytes, got status=%d %+v", r.StatusCode, created)
	}
}

func TestGracefulUnsubscribeEvents(t *testing.T) {
	doc := loadVectorDoc(t)
	recipient := signerFromSeedHex(t, doc.Keys.Recipient.Seed)
	mailboxID := doc.Keys.Recipient.MailboxID
	origin := doc.RelayOrigin
	now := time.Unix(doc.Transfer.CreatedMs/1000+1, 0)

	s3 := newMockS3(t)
	srv, err := New(Config{
		Origin:            origin,
		ObjectStore:       s3.store,
		KeepaliveInterval: 50 * time.Millisecond,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	tok := registerSender(t, ts.Client(), ts.URL, origin, mailboxID, recipient, now, "nonce-unsub-sender")

	wsConn, wsResp := dialWS(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, now, "nonce-unsub-ws")
	defer wsConn.CloseNow()
	wsSubID := wsResp.Header.Get(SubscriptionIDHeader)

	sseResp, sseReader := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, now, "nonce-unsub-sse", "")
	defer sseResp.Body.Close()

	// Unauthorized DELETE -> 401.
	unauthReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/events", strings.NewReader(`{"subscription_id":"`+wsSubID+`"}`))
	unauthResp, err := ts.Client().Do(unauthReq)
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthorized DELETE /events, got err=%v resp=%v", err, unauthResp)
	}
	_ = unauthResp.Body.Close()

	// Invalid JSON -> 400 invalid_json.
	badJSONBody := []byte(`{not-json`)
	badJSONReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/events", bytes.NewReader(badJSONBody))
	applyOwnerHeaders(t, badJSONReq, recipient, origin, badJSONBody, now, "nonce-unsub-badjson")
	badJSONResp, err := ts.Client().Do(badJSONReq)
	if err != nil || badJSONResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid JSON, got err=%v resp=%v", err, badJSONResp)
	}
	_ = badJSONResp.Body.Close()

	// Invalid subscription_id -> 400 invalid_subscription_id.
	badIDBody := []byte(`{"subscription_id":"bad id with spaces"}`)
	badIDReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/events", bytes.NewReader(badIDBody))
	applyOwnerHeaders(t, badIDReq, recipient, origin, badIDBody, now, "nonce-unsub-badid")
	badIDResp, err := ts.Client().Do(badIDReq)
	if err != nil || badIDResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid subscription_id, got err=%v resp=%v", err, badIDResp)
	}
	_ = badIDResp.Body.Close()

	// Unknown subscription_id -> 204 idempotent.
	unkBody := []byte(`{"subscription_id":"00000000000000000000000000000000"}`)
	unkReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/events", bytes.NewReader(unkBody))
	applyOwnerHeaders(t, unkReq, recipient, origin, unkBody, now, "nonce-unsub-unk")
	unkResp, err := ts.Client().Do(unkReq)
	if err != nil || unkResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on unknown subscription_id, got err=%v resp=%v", err, unkResp)
	}
	_ = unkResp.Body.Close()

	// Unsubscribe only the WS connection -> 204.
	delBody := []byte(`{"subscription_id":"` + wsSubID + `"}`)
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/events", bytes.NewReader(delBody))
	applyOwnerHeaders(t, delReq, recipient, origin, delBody, now, "nonce-unsub-ws-del")
	delResp, err := ts.Client().Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 unsubscribing WS, got err=%v resp=%v", err, delResp)
	}
	_ = delResp.Body.Close()

	// WS connection should close promptly.
	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := wsConn.Read(readCtx); err == nil {
		t.Fatalf("expected WS connection to close after DELETE /events")
	}

	// Repeating DELETE for already-closed ID -> 204 idempotent.
	delReq2, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/events", bytes.NewReader(delBody))
	applyOwnerHeaders(t, delReq2, recipient, origin, delBody, now, "nonce-unsub-ws-del2")
	delResp2, err := ts.Client().Do(delReq2)
	if err != nil || delResp2.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on repeat DELETE, got err=%v resp=%v", err, delResp2)
	}
	_ = delResp2.Body.Close()

	// The sibling SSE ?inline=1 connection remains open and still receives live inline transfers!
	ct := bytes.Repeat([]byte("m"), 64)
	env := makeSingleChunkEnvelope(doc.Transfer.Envelope, "77777777777777777777777777777777", ct)
	frame, _ := relaycrypto.EncodeSingleFrame(env, ct)
	cReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(frame))
	cReq.Header.Set("Authorization", "Bearer "+tok)
	cReq.Header.Set("Content-Type", InlineContentType)
	cResp, err := ts.Client().Do(cReq)
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("inline create after sibling unsubscribe failed: err=%v resp=%v", err, cResp)
	}
	_ = cResp.Body.Close()
	ev := readNextSSEEvent(t, sseReader)
	if ev.TransferID != env.TransferID || ev.InlineChunkB64 != base64.RawURLEncoding.EncodeToString(ct) {
		t.Fatalf("sibling SSE did not receive live inline event: %+v", ev)
	}
}

func TestDirectUploadPathAndLiveDownloadGrant(t *testing.T) {
	doc := loadVectorDoc(t)
	recipient := signerFromSeedHex(t, doc.Keys.Recipient.Seed)
	mailboxID := doc.Keys.Recipient.MailboxID
	origin := doc.RelayOrigin
	now := time.Unix(doc.Transfer.CreatedMs/1000+1, 0)

	s3 := newMockS3(t)
	spy := &spyStore{base: s3.store}
	srv, err := New(Config{
		Origin:            origin,
		ObjectStore:       spy,
		KeepaliveInterval: 50 * time.Millisecond,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	tok := registerSender(t, ts.Client(), ts.URL, origin, mailboxID, recipient, now, "nonce-direct-sender")

	wsConn, _ := dialWS(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events?inline=1", origin, recipient, now, "nonce-direct-ws")
	defer wsConn.CloseNow()
	sseResp, sseReader := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events", origin, recipient, now, "nonce-direct-sse", "")
	defer sseResp.Body.Close()

	// 1. Direct upload <= 2 MiB + 16 B.
	ct := bytes.Repeat([]byte("D"), 1024)
	env := makeSingleChunkEnvelope(doc.Transfer.Envelope, "88888888888888888888888888888888", ct)
	frame, _ := relaycrypto.EncodeSingleFrame(env, ct)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(frame))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", DirectContentType)
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("direct upload failed: err=%v resp=%v", err, resp)
	}
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()
	if created["upload_mode"] != "direct" {
		t.Fatalf("expected upload_mode=direct, got %v", created["upload_mode"])
	}
	if _, hasURLs := created["upload_urls"]; hasURLs {
		t.Fatalf("expected no upload_urls on direct response")
	}
	if s3.count() != 1 {
		t.Fatalf("expected 1 object in S3 after direct upload, got %d", s3.count())
	}

	// Both WS and SSE receive transfer_announced (AQ) and chunk_ready (AQ + live download_grant).
	annWS := readNextWSEvent(t, wsConn)
	readyWS := readNextWSEvent(t, wsConn)
	annSSE := readNextSSEEvent(t, sseReader)
	readySSE := readNextSSEEvent(t, sseReader)

	if annWS.Event != "transfer_announced" || annWS.AvailableBitmap != "AQ" ||
		annSSE.Event != "transfer_announced" || annSSE.AvailableBitmap != "AQ" {
		t.Fatalf("unexpected direct transfer_announced: ws=%+v sse=%+v", annWS, annSSE)
	}
	for name, ev := range map[string]SSEEvent{"ws": readyWS, "sse": readySSE} {
		if ev.Event != "chunk_ready" || ev.ChunkIndex == nil || *ev.ChunkIndex != 0 ||
			ev.AvailableBitmap != "AQ" || ev.DownloadGrant == nil ||
			ev.DownloadGrant.Method != http.MethodGet || ev.DownloadGrant.Size != int64(len(ct)) ||
			ev.DownloadGrant.URL == "" || ev.DownloadGrant.ExpiresAtMs <= now.UnixMilli() {
			t.Fatalf("%s live chunk_ready grant mismatch: %+v", name, ev)
		}
	}

	// Download using live download_grant directly from mock S3!
	dlResp, err := s3.srv.Client().Get(readyWS.DownloadGrant.URL)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET via live download_grant failed: err=%v resp=%v", err, dlResp)
	}
	gotCT, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if !bytes.Equal(gotCT, ct) {
		t.Fatalf("downloaded ciphertext mismatch")
	}

	// Replay via Last-Event-ID omits download_grant!
	replayResp, replayReader := openSSE(t, ts, "/v1/relay/mailboxes/"+mailboxID+"/events", origin, recipient, now, "nonce-direct-replay", annSSE.ID)
	defer replayResp.Body.Close()
	replayedReady := readNextSSEEvent(t, replayReader)
	if replayedReady.Event != "chunk_ready" || replayedReady.DownloadGrant != nil {
		t.Fatalf("expected replayed chunk_ready to omit download_grant, got %+v", replayedReady)
	}

	// 2. Standard presigned single-chunk /commit also attaches live download_grant.
	env2 := makeSingleChunkEnvelope(doc.Transfer.Envelope, "99999999999999999999999999999999", ct)
	env2JSON, _ := json.Marshal(env2)
	c2Req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(env2JSON))
	c2Req.Header.Set("Authorization", "Bearer "+tok)
	c2Resp, err := ts.Client().Do(c2Req)
	if err != nil || c2Resp.StatusCode != http.StatusOK {
		t.Fatalf("presigned create failed: err=%v", err)
	}
	var c2 struct {
		UploadURLs []ChunkUploadGrant `json:"upload_urls"`
	}
	_ = json.NewDecoder(c2Resp.Body).Decode(&c2)
	_ = c2Resp.Body.Close()

	putReq, _ := http.NewRequest(http.MethodPut, c2.UploadURLs[0].URL, bytes.NewReader(ct))
	putResp, err := s3.srv.Client().Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned S3 PUT failed: err=%v", err)
	}
	_ = putResp.Body.Close()

	commitReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers/"+env2.TransferID+"/chunks/0/commit", nil)
	commitReq.Header.Set("Authorization", "Bearer "+tok)
	commitResp, err := ts.Client().Do(commitReq)
	if err != nil || commitResp.StatusCode != http.StatusNoContent {
		t.Fatalf("commit failed: err=%v resp=%v", err, commitResp)
	}
	_ = commitResp.Body.Close()

	_ = readNextWSEvent(t, wsConn) // transfer_announced
	commitReady := readNextWSEvent(t, wsConn)
	if commitReady.Event != "chunk_ready" || commitReady.DownloadGrant == nil || commitReady.DownloadGrant.Size != int64(len(ct)) {
		t.Fatalf("expected live download_grant on standard /commit, got %+v", commitReady)
	}

	// 3. When PresignGet fails, direct upload still returns 200 and emits ordinary chunk_ready without download_grant.
	spy.mu.Lock()
	spy.presignGetErr = errors.New("presign failed")
	spy.mu.Unlock()

	env3 := makeSingleChunkEnvelope(doc.Transfer.Envelope, "abababababababababababababababab", ct)
	frame3, _ := relaycrypto.EncodeSingleFrame(env3, ct)
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(frame3))
	req3.Header.Set("Authorization", "Bearer "+tok)
	req3.Header.Set("Content-Type", DirectContentType)
	resp3, err := ts.Client().Do(req3)
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("direct upload should succeed even when PresignGet fails: err=%v resp=%v", err, resp3)
	}
	_ = resp3.Body.Close()
	_ = readNextWSEvent(t, wsConn) // transfer_announced
	readyNoGrant := readNextWSEvent(t, wsConn)
	if readyNoGrant.Event != "chunk_ready" || readyNoGrant.DownloadGrant != nil {
		t.Fatalf("expected chunk_ready without download_grant when presign fails, got %+v", readyNoGrant)
	}
}

func TestDirectUploadValidationBudgetsAndS3FailureModes(t *testing.T) {
	doc := loadVectorDoc(t)
	recipient := signerFromSeedHex(t, doc.Keys.Recipient.Seed)
	mailboxID := doc.Keys.Recipient.MailboxID
	origin := doc.RelayOrigin
	now := time.Unix(doc.Transfer.CreatedMs/1000+1, 0)

	s3 := newMockS3(t)
	spy := &spyStore{base: s3.store}
	srv, err := New(Config{
		Origin:                        origin,
		ObjectStore:                   spy,
		MaxMailboxInflightDirectBytes: MaxDirectCiphertextBytes, // Allow only 1 concurrent direct upload
		Now:                           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	tok := registerSender(t, ts.Client(), ts.URL, origin, mailboxID, recipient, now, "nonce-dfail-sender")

	postDirect := func(body []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", DirectContentType)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("POST direct: %v", err)
		}
		return resp
	}

	// 1. Validation errors.
	r := postDirect([]byte{0, 0, 0, 20, 'x'})
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "invalid_direct_frame") {
		t.Fatalf("expected 400 invalid_direct_frame, got %d %s", r.StatusCode, b)
	}

	// Oversized ciphertext > MaxDirectCiphertextBytes -> 413 payload_too_large.
	envSmall := makeSingleChunkEnvelope(doc.Transfer.Envelope, "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0", bytes.Repeat([]byte("a"), 32))
	envSmallJSON, _ := json.Marshal(envSmall)
	oversized := make([]byte, 4+len(envSmallJSON)+MaxDirectCiphertextBytes+1)
	binary.BigEndian.PutUint32(oversized[0:4], uint32(len(envSmallJSON)))
	copy(oversized[4:], envSmallJSON)
	r = postDirect(oversized)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(b), "payload_too_large") {
		t.Fatalf("expected 413 payload_too_large, got %d %s", r.StatusCode, b)
	}

	// total_chunks != 1 -> 400 invalid_chunk_count.
	multiFrame, _ := relaycrypto.EncodeSingleFrame(doc.Transfer.Envelope, bytes.Repeat([]byte("a"), 32))
	r = postDirect(multiFrame)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "invalid_chunk_count") {
		t.Fatalf("expected 400 invalid_chunk_count, got %d %s", r.StatusCode, b)
	}

	// Size mismatch -> 400 size_mismatch.
	ct := bytes.Repeat([]byte("e"), 64)
	badSizeEnv := makeSingleChunkEnvelope(doc.Transfer.Envelope, "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1", ct)
	badSizeEnv.TotalCiphertextBytes = 32
	badSizeFrame, _ := relaycrypto.EncodeSingleFrame(badSizeEnv, ct)
	r = postDirect(badSizeFrame)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "size_mismatch") {
		t.Fatalf("expected 400 size_mismatch, got %d %s", r.StatusCode, b)
	}

	// Hash mismatch -> 400 chunk_hash_mismatch.
	badHashEnv := makeSingleChunkEnvelope(doc.Transfer.Envelope, "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2", ct)
	badHashFrame, _ := relaycrypto.EncodeSingleFrame(badHashEnv, bytes.Repeat([]byte("f"), 64))
	r = postDirect(badHashFrame)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "chunk_hash_mismatch") {
		t.Fatalf("expected 400 chunk_hash_mismatch, got %d %s", r.StatusCode, b)
	}

	// 2. Transient S3 PUT failures (503, 429, 408) downgrade in the same RTT to presigned.
	for i, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusRequestTimeout} {
		spy.mu.Lock()
		spy.putErr = &s3store.StatusError{Op: "put object", StatusCode: status}
		spy.mu.Unlock()

		tid := fmt.Sprintf("d%d000000000000000000000000000000", i)
		env := makeSingleChunkEnvelope(doc.Transfer.Envelope, tid, ct)
		frame, _ := relaycrypto.EncodeSingleFrame(env, ct)
		r = postDirect(frame)
		var res struct {
			UploadMode string             `json:"upload_mode"`
			UploadURLs []ChunkUploadGrant `json:"upload_urls"`
		}
		_ = json.NewDecoder(r.Body).Decode(&res)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK || res.UploadMode != "presigned" || len(res.UploadURLs) != 1 {
			t.Fatalf("status %d: expected same-RTT downgrade to presigned, got status=%d %+v", status, r.StatusCode, res)
		}
	}

	// 3. Permanent S3 4xx rejection (403) returns 502 storage_error.
	spy.mu.Lock()
	spy.putErr = &s3store.StatusError{Op: "put object", StatusCode: http.StatusForbidden}
	spy.mu.Unlock()
	envPerm := makeSingleChunkEnvelope(doc.Transfer.Envelope, "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1", ct)
	framePerm, _ := relaycrypto.EncodeSingleFrame(envPerm, ct)
	r = postDirect(framePerm)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "storage_error") {
		t.Fatalf("expected 502 storage_error on permanent 403, got %d %s", r.StatusCode, b)
	}

	// 4. Per-mailbox in-flight budget (429 upload_busy + Retry-After: 1) & commit-under-lock failure cleanup.
	inPut := make(chan struct{})
	releasePut := make(chan struct{})
	spy.mu.Lock()
	spy.putErr = nil
	spy.putHook = func(ctx context.Context, key string, body []byte) {
		close(inPut)
		<-releasePut
	}
	spy.mu.Unlock()

	envBusy1 := makeSingleChunkEnvelope(doc.Transfer.Envelope, "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1", ct)
	frameBusy1, _ := relaycrypto.EncodeSingleFrame(envBusy1, ct)
	done1 := make(chan int, 1)
	go func() {
		resp := postDirect(frameBusy1)
		_ = resp.Body.Close()
		done1 <- resp.StatusCode
	}()

	<-inPut

	// Second concurrent direct upload exceeds MaxMailboxInflightDirectBytes -> 429 upload_busy.
	envBusy2 := makeSingleChunkEnvelope(doc.Transfer.Envelope, "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2", ct)
	frameBusy2, _ := relaycrypto.EncodeSingleFrame(envBusy2, ct)
	r = postDirect(frameBusy2)
	b, _ = io.ReadAll(r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") != "1" || !strings.Contains(string(b), "upload_busy") {
		t.Fatalf("expected 429 upload_busy with Retry-After: 1, got %d retry=%q body=%s", r.StatusCode, r.Header.Get("Retry-After"), b)
	}

	// Revoke sender while PutObject is in flight -> commit under lock fails with 403 AND deletes uploaded S3 object!
	delSenderReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/senders/"+relaycrypto.TokenHash(tok), nil)
	applyOwnerHeaders(t, delSenderReq, recipient, origin, nil, now, "nonce-dfail-revoke")
	delSenderResp, err := ts.Client().Do(delSenderReq)
	if err != nil || delSenderResp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke sender failed: err=%v resp=%v", err, delSenderResp)
	}
	_ = delSenderResp.Body.Close()

	close(releasePut)
	code1 := <-done1
	if code1 != http.StatusForbidden {
		t.Fatalf("expected 403 when sender revoked during PutObject, got %d", code1)
	}
	if s3.count() != 0 {
		t.Fatalf("expected uploaded S3 object to be deleted when commit under lock fails, got %d objects", s3.count())
	}

	// Budget is released after in-flight upload finishes: re-register sender and succeed.
	spy.mu.Lock()
	spy.putHook = nil
	spy.mu.Unlock()
	tok2 := registerSender(t, ts.Client(), ts.URL, origin, mailboxID, recipient, now, "nonce-dfail-sender2")
	reqAfter, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/relay/mailboxes/"+mailboxID+"/transfers", bytes.NewReader(frameBusy2))
	reqAfter.Header.Set("Authorization", "Bearer "+tok2)
	reqAfter.Header.Set("Content-Type", DirectContentType)
	respAfter, err := ts.Client().Do(reqAfter)
	if err != nil || respAfter.StatusCode != http.StatusOK {
		t.Fatalf("expected direct upload to succeed after budget released, got err=%v resp=%v", err, respAfter)
	}
	_ = respAfter.Body.Close()
}

// Exercise real HTTP, WS, owner authentication, duplicate ACK and TLS ingestion.
func TestTelemetryInlineEndToEnd(t *testing.T) {
	capture := make(chan []byte, 8)
	collector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/batch/" {
			t.Error("unexpected ingestion request")
		}
		body, _ := io.ReadAll(r.Body)
		capture <- body
		w.WriteHeader(429)
	}))
	defer collector.Close()
	t.Setenv("POSTHOG_HOST", collector.URL)
	t.Setenv("RELAY_NODE_ID", "relay-go-example")
	t.Setenv("RELAY_REGION", "")
	t.Setenv("POSTHOG_FLUSH_INTERVAL_SEC", "60")
	t.Setenv("POSTHOG_API_KEY", "")
	if TelemetryFromEnv("") != nil {
		t.Fatal("unexpected reporter")
	}
	t.Setenv("POSTHOG_API_KEY", "phc_fixture")
	doc := loadVectorDoc(t)
	origin := doc.RelayOrigin
	mailboxID := doc.Keys.Recipient.MailboxID
	recipient := signerFromSeedHex(t, doc.Keys.Recipient.Seed)
	now := time.Unix(doc.Transfer.CreatedMs/1000+1, 0)
	metrics := newTelemetry(origin, collector.Client().Transport)
	if metrics == nil {
		t.Fatal("missing reporter")
	}
	srv, err := New(Config{Origin: origin, Telemetry: metrics, ObjectStore: newMockS3(t).store, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	tok := registerSender(t, ts.Client(), ts.URL, origin, mailboxID, recipient, now, "nonce-telemetry-sender")
	path := "/v1/relay/mailboxes/" + mailboxID
	conn, _ := dialWS(t, ts, path+"/events?inline=1", origin, recipient, now, "nonce-telemetry-ws")
	defer conn.CloseNow()
	ct := bytes.Repeat([]byte("a"), 128)
	env := makeSingleChunkEnvelope(doc.Transfer.Envelope, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ct)
	frame, _ := relaycrypto.EncodeSingleFrame(env, ct)
	req, _ := http.NewRequest("POST", ts.URL+path+"/transfers", bytes.NewReader(frame))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", InlineContentType)
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatal("inline upload failed")
	}
	resp.Body.Close()
	_ = readNextWSEvent(t, conn)
	for _, nonce := range []string{"nonce-telemetry-ack-1", "nonce-telemetry-ack-2"} {
		req, _ = http.NewRequest("POST", ts.URL+path+"/transfers/"+env.TransferID+"/ack", nil)
		applyOwnerHeaders(t, req, recipient, origin, nil, now, nonce)
		resp, err = ts.Client().Do(req)
		if err != nil || resp.StatusCode != 204 {
			t.Fatal("ACK failed")
		}
		resp.Body.Close()
	}
	metrics.Close()
	var events []properties
	var ack, requests float64
	for len(capture) > 0 {
		raw := <-capture
		for _, s := range []string{mailboxID, tok, env.TransferID, "ciphertext", "signed_url"} {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatal("unexpected private property")
			}
		}
		var batch struct{ Batch []properties }
		if json.Unmarshal(raw, &batch) != nil {
			t.Fatal("invalid batch")
		}
		events = append(events, batch.Batch...)
	}
	for _, event := range events {
		p := event["properties"].(map[string]any)
		if p["$geoip_disable"] != true || p["$process_person_profile"] != false {
			t.Fatal("missing privacy flags")
		}
		if n, ok := p["req_total"].(float64); ok {
			requests += n
		}
		if n, ok := p["acked_count"].(float64); ok {
			ack += n
			if p["delivery_mode"] != "live_online" || p["upload_mode"] != "inline" || len(p["e2e_ms_buckets"].([]any)) != 15 {
				t.Fatal("invalid transfer metrics")
			}
		}
	}
	if ack != 1 || requests != 5 {
		t.Fatalf("ACKs %v, requests %v", ack, requests)
	}
	artifact, _ := json.MarshalIndent(events, "", "  ")
	t.Logf("captured events: %s", artifact)
	if path := os.Getenv("TELEMETRY_E2E_ARTIFACT"); path != "" {
		if err := os.WriteFile(path, artifact, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
