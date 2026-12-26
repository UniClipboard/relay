// SPDX-License-Identifier: AGPL-3.0-only
package hyper

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/uniclipboard/relay/internal/s3store"
)

// Telemetry is optional. Only the executable reads process configuration.
type Telemetry struct {
	mu            sync.Mutex
	transport     http.RoundTripper
	key, endpoint string
	identity      properties
	width         int64
	windows       map[int64]map[string]properties
	stop, done    chan struct{}
}

type properties map[string]any

func TelemetryFromEnv(origin string) *Telemetry {
	return newTelemetry(origin, nil)
}

func newTelemetry(origin string, transport http.RoundTripper) *Telemetry {
	key := strings.TrimSpace(os.Getenv("POSTHOG_API_KEY"))
	if key == "" {
		return nil
	}
	id, region := os.Getenv("RELAY_NODE_ID"), os.Getenv("RELAY_REGION")
	if !regexp.MustCompile(`^phc_[a-zA-Z0-9_-]+$`).MatchString(key) || !regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,63}$`).MatchString(id) || !regexp.MustCompile(`^(global|[a-z]{2})?$`).MatchString(region) {
		return nil
	}
	host := os.Getenv("POSTHOG_HOST")
	if host == "" {
		host = "https://us.i.posthog.com"
	}
	endpoint := httpsOrigin(host)
	if endpoint == "" {
		return nil
	}
	width := 60
	if raw := os.Getenv("POSTHOG_FLUSH_INTERVAL_SEC"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 60 || n > 300 {
			return nil
		}
		width = n
	}
	p := properties{"node_id": id, "node_origin": nil, "node_runtime": "go", "schema_version": 1, "window_sec": width, "$process_person_profile": false, "$geoip_disable": true}
	if region != "" {
		p["node_region"] = region
	}
	if origin != "" {
		public := httpsOrigin(origin)
		u, err := url.Parse(public)
		if err != nil || !regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z][a-z0-9-]*$`).MatchString(u.Hostname()) || net.ParseIP(u.Hostname()) != nil {
			return nil
		}
		p["node_origin"] = public
	}
	t := &Telemetry{transport: transport, identity: p, endpoint: endpoint + "/batch/", key: key, width: int64(width), windows: make(map[int64]map[string]properties), stop: make(chan struct{}), done: make(chan struct{})}
	go t.run()
	return t
}

func httpsOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || strings.ContainsAny(raw, "?#") {
		return ""
	}
	return "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443")
}

func (t *Telemetry) window() int64 { now := time.Now().Unix(); return now - now%t.width }

// Fixed dimensions bound the number of slices. Never hold the lock during I/O.
func (t *Telemetry) observe(slice string, record func(properties)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	start := t.window()
	if t.windows[start] == nil {
		if len(t.windows) >= 3 {
			return
		}
		t.windows[start] = make(map[string]properties)
	}
	p := t.windows[start][slice]
	if p == nil {
		p = maps.Clone(t.identity)
		t.windows[start][slice] = p
	}
	record(p)
}

func (p properties) add(k string, n int64) { v, _ := p[k].(int64); p[k] = v + n }

type histogram struct {
	bins       [15]int64
	sum, count int64
}

func (h *histogram) sample(d time.Duration) {
	if d < 0 {
		return
	}
	ms := d.Round(time.Millisecond).Milliseconds()
	bin := 0
	for _, bound := range [...]int64{25, 50, 100, 200, 350, 500, 750, 1000, 1500, 2500, 5000, 10000, 30000, 60000} {
		if ms <= bound {
			break
		}
		bin++
	}
	h.bins[bin]++
	h.count++
	h.sum += ms
}
func (p properties) merge(name string, h histogram) {
	if h.count == 0 {
		return
	}
	bins, _ := p[name+"_buckets"].([15]int64)
	for i, v := range h.bins {
		bins[i] += v
	}
	p[name+"_buckets"] = bins
	p.add(name+"_sum", h.sum)
	p.add(name+"_count", h.count)
}
func (p properties) duration(name string, d time.Duration) {
	var h histogram
	h.sample(d)
	p.merge(name, h)
}

func (t *Telemetry) run() {
	defer close(t.done)
	for {
		start := t.window()
		timer := time.NewTimer(time.Until(time.Unix(start+t.width, 0)))
		select {
		case <-timer.C:
			t.flush(start, false)
		case <-t.stop:
			timer.Stop()
			t.flush(t.window(), true)
			return
		}
	}
}

func (t *Telemetry) flush(until int64, shutdown bool) {
	t.mu.Lock()
	detached := make(map[int64]map[string]properties)
	for ts, slices := range t.windows {
		if ts <= until {
			detached[ts] = slices
			delete(t.windows, ts)
		}
	}
	t.mu.Unlock()
	if detached[until] == nil && !shutdown {
		detached[until] = map[string]properties{"": t.identity}
	}
	var batch []properties
	for ts, slices := range detached {
		for slice, p := range slices {
			event := "relay_node_window"
			if slice != "" {
				event = "relay_transfer_window"
			}
			batch = append(batch, properties{"event": event, "distinct_id": p["node_id"], "timestamp": time.Unix(ts, 0).UTC().Format(time.RFC3339), "properties": p})
		}
	}
	if len(batch) == 0 {
		return
	}
	body, err := json.Marshal(properties{"api_key": t.key, "batch": batch})
	if err != nil || len(body) > 1<<20 {
		return
	}
	client := http.Client{Transport: t.transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(t.endpoint, "application/json", bytes.NewReader(body))
	if err == nil {
		resp.Body.Close()
	}
}

func (t *Telemetry) Close() {
	if t == nil {
		return
	}
	close(t.stop)
	select {
	case <-t.done:
	case <-time.After(3 * time.Second):
	}
}

type measuredResponse struct {
	http.ResponseWriter
	telemetry *Telemetry
	start     time.Time
	reason    string
	sent      bool
}

func (w *measuredResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *measuredResponse) Flush()                      { _ = http.NewResponseController(w.ResponseWriter).Flush() }
func (w *measuredResponse) record(status int) {
	if w.sent {
		return
	}
	w.sent = true
	w.telemetry.observe("", func(p properties) {
		p.add("req_total", 1)
		switch {
		case status == 101 || status/100 == 2:
			p.add("req_2xx", 1)
		case status/100 == 4:
			p.add("req_4xx", 1)
			if status == 429 {
				switch w.reason {
				case "upload_busy":
					p.add("req_429_busy", 1)
				case "rate_limited":
					p.add("req_429_rate_limit", 1)
				case "monthly_quota_exceeded":
					p.add("req_429_quota", 1)
				}
			}
		case status/100 == 5:
			p.add("req_5xx_error", 1)
		}
	})
}
func (w *measuredResponse) WriteHeader(status int) {
	w.record(status)
	w.ResponseWriter.WriteHeader(status)
}
func (w *measuredResponse) Write(b []byte) (int, error) {
	w.record(200)
	return w.ResponseWriter.Write(b)
}

type transferTiming struct {
	start, created, ready time.Time
	mode, reason          string
	live, grant           bool
	commits               histogram
}

func timing(w http.ResponseWriter, mode string) *transferTiming {
	if m, ok := w.(*measuredResponse); ok {
		return &transferTiming{start: m.start, created: time.Now(), mode: mode, reason: m.reason}
	}
	return nil
}
func (t *transferTiming) available(live, grant bool) {
	if t == nil {
		return
	}
	if t.ready.IsZero() {
		t.ready = time.Now()
		t.live = live
	}
	t.grant = t.grant || live && grant
}

func (t *Telemetry) terminal(tr *storedTransfer, outcome string) {
	m := tr.timing
	if t == nil || m == nil {
		return
	}
	now := time.Now()
	size := "gt_16m"
	n := tr.envelope.TotalCiphertextBytes
	switch {
	case n <= 65536:
		size = "le_64k"
	case n <= 1<<20:
		size = "le_1m"
	case n <= 16<<20:
		size = "le_16m"
	}
	delivery := "none"
	if outcome == "acked_count" {
		delivery = "offline_catchup"
		if m.live {
			delivery = "live_online"
		}
	}
	if outcome == "expiry" {
		outcome = "expired_incomplete_count"
		if len(tr.chunkSizes) == tr.envelope.TotalChunks {
			outcome = "expired_unconsumed_count"
		}
	}
	t.observe(m.mode+":"+delivery+":"+size, func(p properties) {
		p["upload_mode"] = m.mode
		p["delivery_mode"] = delivery
		p["size_class"] = size
		p["storage_profile"] = "self_hosted"
		p.add(outcome, 1)
		p.add("total_count", 1)
		p.add("total_bytes", n)
		if m.reason == "direct" {
			p.add("direct_downgrade_count", 1)
		} else if m.reason != "" {
			reasons, _ := p["inline_fallback_counts"].(properties)
			if reasons == nil {
				reasons = properties{}
				p["inline_fallback_counts"] = reasons
			}
			reasons.add(m.reason, 1)
		}
		if m.grant {
			p.add("live_grant_hit_count", 1)
		}
		p.duration("create_server_ms", m.created.Sub(m.start))
		p.merge("commit_server_ms", m.commits)
		if !m.ready.IsZero() {
			p.duration("send_ms", m.ready.Sub(m.start))
		}
		if outcome == "acked_count" {
			p.duration("e2e_ms", now.Sub(m.start))
			if !m.ready.IsZero() {
				p.duration("receive_ms", now.Sub(m.ready))
			}
		}
	})
}

func (t *Telemetry) storage(name string, start time.Time, err error) {
	t.observe("", func(p properties) {
		p.duration(name, time.Since(start))
		if err != nil {
			if s3store.IsPermanentError(err) || errors.Is(err, s3store.ErrObjectNotFound) {
				p.add("storage_err_permanent", 1)
			} else {
				p.add("storage_err_transient", 1)
			}
		}
	})
}
func (t *Telemetry) cleanup(err error) {
	if err != nil && !errors.Is(err, s3store.ErrObjectNotFound) {
		t.observe("", func(p properties) { p.add("orphan_cleanup_failed", 1) })
	}
}
func (t *Telemetry) connection(ws bool) func(bool) {
	start := time.Now()
	t.observe("", func(p properties) { p.add("conn_opened", 1) })
	return func(clean bool) {
		t.observe("", func(p properties) {
			suffix := "error"
			if clean {
				suffix = "clean"
			}
			p.add("conn_closed_"+suffix, 1)
			if ws {
				p.add("ws_closed_"+suffix, 1)
			}
			p.duration("conn_duration_ms", time.Since(start))
		})
	}
}

func (t *Telemetry) verify(hit, failed bool, elapsed time.Duration) {
	t.observe("", func(p properties) {
		if hit {
			p.add("cloud_verify_cache_hit", 1)
			return
		}
		p.add("cloud_verify_cache_miss", 1)
		if failed {
			p.add("cloud_verify_err", 1)
		}
		p.duration("cloud_verify_ms", elapsed)
	})
}
