// SPDX-License-Identifier: AGPL-3.0-only

package relayprobe

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Handler implements a Prometheus multi-target probe. Each successful scrape is
// one fresh round. Never replay cached values as evidence of a fresh check.
func (t *Target) Handler(minInterval time.Duration) http.Handler {
	var mu sync.Mutex
	var next time.Time
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.RawQuery != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !mu.TryLock() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		defer mu.Unlock()
		if time.Now().Before(next) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next = time.Now().Add(minInterval)
		ctx, cancel := context.WithTimeout(req.Context(), 60*time.Second)
		defer cancel()
		report := t.Run(ctx, false)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		for _, c := range report.Checks {
			labels := fmt.Sprintf(`{flow=%q,stage=%q}`, c.Flow, c.Stage)
			fmt.Fprintf(w, "relay_probe_success%s %d\n", labels, bit(c.OK))
			fmt.Fprintf(w, "relay_probe_duration_seconds%s %.3f\n", labels, float64(c.DurationMS)/1000)
			fmt.Fprintf(w, "relay_probe_http_502%s %d\n", labels, bit(c.Status == 502))
			fmt.Fprintf(w, "relay_probe_storage_error%s %d\n", labels, bit(c.StorageError))
		}
		fmt.Fprintln(w, "relay_probe_completed 1")
	})
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}
