// SPDX-License-Identifier: AGPL-3.0-only

package hyper

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const (
	eventWriteTimeout = 5 * time.Second
	maxClientFrame    = 256
)

type eventSubscriber struct {
	id              string
	inline          bool
	ch              chan SSEEvent
	done            chan struct{}
	closeOnce       sync.Once
	closeOnOverflow bool
}

func (sub *eventSubscriber) close() {
	sub.closeOnce.Do(func() {
		close(sub.done)
	})
}

func newSubscriptionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func validSubscriptionID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if r <= 0x1f || r == 0x7f || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, mailboxID string) {
	if code, err := s.verifyOwner(r, mailboxID, nil); err != nil {
		writeErr(w, code, ownerAuthErrCode(code))
		return
	}

	upgrade := strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
	supportsInline := r.URL.Query().Get("inline") == "1"
	lastEventID := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	if lastEventID == "" {
		lastEventID = strings.TrimSpace(r.URL.Query().Get("last_event_id"))
	}

	sub, backlog, err := s.subscribeEvents(mailboxID, lastEventID, upgrade, supportsInline)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if sub == nil {
		writeErr(w, http.StatusServiceUnavailable, "closing")
		return
	}
	defer s.unsubscribeEvents(mailboxID, sub)

	w.Header().Set("Cache-Control", "no-store")
	if sub.id != "" {
		w.Header().Set(SubscriptionIDHeader, sub.id)
	}

	if upgrade {
		s.streamWebSocket(w, r, sub, backlog)
		return
	}
	s.streamSSE(w, r, sub, backlog)
}

func (s *Server) handleDeleteEvents(w http.ResponseWriter, r *http.Request, mailboxID string) {
	body, err := readLimited(r.Body, 1024)
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	if code, err := s.verifyOwner(r, mailboxID, body); err != nil {
		writeErr(w, code, ownerAuthErrCode(code))
		return
	}

	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json")
		return
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_subscription_id")
		return
	}
	subID, ok := obj["subscription_id"].(string)
	if !ok || !validSubscriptionID(subID) {
		writeErr(w, http.StatusBadRequest, "invalid_subscription_id")
		return
	}

	s.mu.Lock()
	if mb := s.mailboxes[mailboxID]; mb != nil {
		for sub := range mb.subs {
			if sub.id == subID {
				delete(mb.subs, sub)
				sub.close()
			}
		}
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) subscribeEvents(mailboxID, lastEventID string, closeOnOverflow, supportsInline bool) (*eventSubscriber, []SSEEvent, error) {
	afterID, err := strconv.ParseUint(strings.TrimSpace(lastEventID), 10, 64)
	if err != nil {
		afterID = 0
	}
	var subID string
	if supportsInline {
		subID, err = newSubscriptionID()
		if err != nil {
			return nil, nil, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, nil
	}
	mb := s.mailboxLocked(mailboxID, true)
	var backlog []SSEEvent
	if afterID > 0 {
		for _, ev := range mb.history {
			if id, err := strconv.ParseUint(ev.ID, 10, 64); err == nil && id > afterID {
				backlog = append(backlog, ev)
			}
		}
	}
	// Register while holding the history lock so a concurrently published event
	// is present in either backlog or the live channel.
	sub := &eventSubscriber{
		id:              subID,
		inline:          supportsInline,
		ch:              make(chan SSEEvent, 64),
		done:            make(chan struct{}),
		closeOnOverflow: closeOnOverflow,
	}
	mb.subs[sub] = struct{}{}
	return sub, backlog, nil
}

func (s *Server) unsubscribeEvents(mailboxID string, sub *eventSubscriber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb := s.mailboxes[mailboxID]; mb != nil {
		delete(mb.subs, sub)
	}
}

func (s *Server) streamSSE(w http.ResponseWriter, r *http.Request, sub *eventSubscriber, backlog []SSEEvent) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming_unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	clean := false
	if s.cfg.Telemetry != nil {
		closed := s.cfg.Telemetry.connection(false)
		defer func() { closed(clean) }()
	}
	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()

	writeEvent := func(ev SSEEvent) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", ev.ID, ev.Event, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for _, ev := range backlog {
		if !writeEvent(ev) {
			return
		}
	}

	ticker := time.NewTicker(s.cfg.KeepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.done:
			clean = true
			return
		case ev := <-sub.ch:
			if !writeEvent(ev) {
				return
			}
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

type eventFrame struct {
	ID    string   `json:"id"`
	Event string   `json:"event"`
	Data  SSEEvent `json:"data"`
}

func (s *Server) streamWebSocket(w http.ResponseWriter, r *http.Request, sub *eventSubscriber, backlog []SSEEvent) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxClientFrame)

	// An upgraded connection has its own lifetime after HTTP hijacking.
	ctx, cancel := context.WithCancel(context.Background())
	readerClean := false
	if s.cfg.Telemetry != nil {
		closed := s.cfg.Telemetry.connection(true)
		defer func() {
			select {
			case <-sub.done:
				closed(true)
			default:
				closed(readerClean)
			}
		}()
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer cancel()
		readerClean = readWebSocketHeartbeat(ctx, conn)
	}()
	defer func() {
		cancel()
		_ = conn.CloseNow()
		<-readerDone
	}()

	writeEvent := func(ev SSEEvent) error {
		select {
		case <-sub.done:
			_ = conn.Close(websocket.StatusNormalClosure, "unsubscribed")
			return io.EOF
		default:
		}
		writeCtx, cancelWrite := context.WithTimeout(ctx, eventWriteTimeout)
		defer cancelWrite()
		return wsjson.Write(writeCtx, conn, eventFrame{ID: ev.ID, Event: ev.Event, Data: ev})
	}
	for _, ev := range backlog {
		if err := writeEvent(ev); err != nil {
			return
		}
	}

	ticker := time.NewTicker(s.cfg.KeepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.done:
			_ = conn.Close(websocket.StatusNormalClosure, "unsubscribed")
			return
		case ev := <-sub.ch:
			if err := writeEvent(ev); err != nil {
				return
			}
		case <-ticker.C:
			pingCtx, cancelPing := context.WithTimeout(ctx, eventWriteTimeout)
			err := conn.Ping(pingCtx)
			cancelPing()
			if err != nil {
				return
			}
		}
	}
}

func readWebSocketHeartbeat(ctx context.Context, conn *websocket.Conn) bool {
	for {
		kind, data, err := conn.Read(ctx)
		if err != nil {
			return websocket.CloseStatus(err) == websocket.StatusNormalClosure || websocket.CloseStatus(err) == websocket.StatusGoingAway
		}
		if kind == websocket.MessageText && string(data) == "ping" {
			writeCtx, cancelWrite := context.WithTimeout(ctx, eventWriteTimeout)
			err := conn.Write(writeCtx, websocket.MessageText, []byte("pong"))
			cancelWrite()
			if err != nil {
				return websocket.CloseStatus(err) == websocket.StatusNormalClosure || websocket.CloseStatus(err) == websocket.StatusGoingAway
			}
		}
	}
}
