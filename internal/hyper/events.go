// SPDX-License-Identifier: AGPL-3.0-only

package hyper

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const (
	eventWriteTimeout = 5 * time.Second
	maxClientFrame    = 256
)

type eventSubscriber struct {
	ch              chan SSEEvent
	done            chan struct{}
	closeOnOverflow bool
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, mailboxID string) {
	if code, err := s.verifyOwner(r, mailboxID, nil); err != nil {
		writeErr(w, code, "unauthorized")
		return
	}

	upgrade := strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
	sub, backlog := s.subscribeEvents(mailboxID, r.Header.Get("Last-Event-ID"), upgrade)
	if sub == nil {
		writeErr(w, http.StatusServiceUnavailable, "closing")
		return
	}
	defer s.unsubscribeEvents(mailboxID, sub)

	if upgrade {
		s.streamWebSocket(w, r, sub, backlog)
		return
	}
	s.streamSSE(w, r, sub, backlog)
}

func (s *Server) subscribeEvents(mailboxID, lastEventID string, closeOnOverflow bool) (*eventSubscriber, []SSEEvent) {
	afterID, err := strconv.ParseUint(strings.TrimSpace(lastEventID), 10, 64)
	if err != nil {
		afterID = 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil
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
		ch:              make(chan SSEEvent, 64),
		done:            make(chan struct{}),
		closeOnOverflow: closeOnOverflow,
	}
	mb.subs[sub] = struct{}{}
	return sub, backlog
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
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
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
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer cancel()
		readWebSocketHeartbeat(ctx, conn)
	}()
	defer func() {
		cancel()
		_ = conn.CloseNow()
		<-readerDone
	}()

	writeEvent := func(ev SSEEvent) error {
		select {
		case <-sub.done:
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

func readWebSocketHeartbeat(ctx context.Context, conn *websocket.Conn) {
	for {
		kind, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if kind == websocket.MessageText && string(data) == "ping" {
			writeCtx, cancelWrite := context.WithTimeout(ctx, eventWriteTimeout)
			err := conn.Write(writeCtx, websocket.MessageText, []byte("pong"))
			cancelWrite()
			if err != nil {
				return
			}
		}
	}
}
