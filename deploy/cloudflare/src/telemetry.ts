// SPDX-License-Identifier: AGPL-3.0-only

type Counters = Record<string, number | number[] | Record<string, number>>;
type Context = Pick<ExecutionContext, "waitUntil">;
export type Identity = { node_id: string | null; origin: string | null };
type Fragment = {
  event: string;
  distinct_id: string;
  timestamp: string;
  properties: Record<string, unknown>;
};
type Window = { end: number; fragments: Map<string, Fragment> };

// Share only plain data across requests. Never retain a request context or
// an in-flight fetch in isolate state. Each detached delta is attempted once.
const windows = new Map<string, Window>();
const limits = [25, 50, 100, 200, 350, 500, 750, 1000, 1500, 2500, 5000, 10000, 30000, 60000, Infinity];

function inc(p: Counters, key: string, value = 1) {
  p[key] = Number(p[key] ?? 0) + value;
}

function sample(p: Counters, key: string, ms: number) {
  if (!Number.isFinite(ms) || ms < 0) return;
  const elapsed = Math.round(ms);
  const bins = (p[key + "_buckets"] ??= limits.map(() => 0)) as number[];
  bins[limits.findIndex((n) => elapsed <= n)]++;
  inc(p, key + "_sum", elapsed);
  inc(p, key + "_count");
}

async function send(url: string, key: string, batch: Fragment[]) {
  try {
    const response = await fetch(url, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(3000),
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ api_key: key, batch }),
    });
    await response.body?.cancel();
  } catch {
    /* Never retry an ambiguous delivery. */
  }
}

export function telemetry(env: Env, ctx?: Context, node?: Partial<Identity> | null) {
  const key = env.POSTHOG_API_KEY?.trim();
  if (!ctx || !key || !/^phc_[a-zA-Z0-9_-]+$/.test(key)) return;
  try {
    const host = new URL(env.POSTHOG_HOST || "https://us.i.posthog.com");
    if (host.protocol !== "https:" || host.href !== host.origin + "/") return;
    const seconds = Number(env.POSTHOG_FLUSH_INTERVAL_SEC || 60);
    if (!Number.isInteger(seconds) || seconds < 60 || seconds > 300) return;
    const region = env.RELAY_REGION || undefined;
    if (region && !/^(global|[a-z]{2})$/.test(region)) return;
    const id = node?.node_id || env.RELAY_NODE_ID || null;
    if (id && !/^[a-z0-9][a-z0-9_-]{2,63}$/.test(id)) return;
    const raw = node?.origin || env.RELAY_ORIGIN;
    const url = raw ? new URL(raw) : null;
    if (
      url &&
      (url.protocol !== "https:" ||
        url.href !== url.origin + "/" ||
        !/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(url.hostname))
    )
      return;
    const origin = url?.origin ?? null;
    const distinct = id || origin;
    if (!distinct || distinct.length > 200) return;
    const runtime = env.RELAY_RUNTIME === "workerd" ? "workerd" : "cloudflare";
    const identity = { node_id: id, origin };
    const scope = JSON.stringify([host.origin, key, seconds, id, origin, runtime, region]);
    function record(update: (p: Counters) => void, dimensions?: Record<string, string>) {
      try {
        const now = Date.now();
        const start = Math.floor(now / (seconds * 1000)) * seconds * 1000;
        let bucket = windows.get(scope);
        if (bucket && (bucket.end <= now || bucket.fragments.size >= 64)) {
          windows.delete(scope);
          ctx!.waitUntil(send(host.origin + "/batch/", key!, [...bucket.fragments.values()]));
          bucket = undefined;
        }
        if (!bucket) {
          if (windows.size >= 16) windows.delete(windows.keys().next().value!);
          bucket = { end: start + seconds * 1000, fragments: new Map() };
          windows.set(scope, bucket);
        }
        const slice = JSON.stringify(dimensions ?? {});
        let fragment = bucket.fragments.get(slice);
        if (!fragment) {
          fragment = {
            event: dimensions ? "relay_transfer_window" : "relay_node_window",
            distinct_id: distinct!,
            timestamp: new Date(start).toISOString(),
            properties: {
              schema_version: 1,
              $process_person_profile: false,
              $geoip_disable: true,
              node_id: id,
              node_origin: origin,
              node_runtime: runtime,
              node_region: region,
              window_sec: seconds,
              ...dimensions,
            },
          };
          bucket.fragments.set(slice, fragment);
        }
        update(fragment.properties as Counters);
      } catch {
        /* Reporting is independent of Relay state. */
      }
    }
    return {
      identity,
      record,
      count(name: string) {
        record((p) => inc(p, name));
      },
      duration(name: string, ms: number) {
        record((p) => sample(p, name, ms));
      },
      response(status: number, reason?: string) {
        record((p) => {
          inc(p, "req_total");
          if (status === 101 || (status >= 200 && status < 300)) inc(p, "req_2xx");
          if (status >= 400 && status < 500) inc(p, "req_4xx");
          if (status >= 500)
            inc(p, status === 503 && reason === "relay_draining" ? "req_503_draining" : "req_5xx_error");
          if (status === 429) {
            if (reason === "upload_busy") inc(p, "req_429_busy");
            if (reason === "monthly_quota_exceeded") inc(p, "req_429_quota");
            if (reason === "rate_limited") inc(p, "req_429_rate_limit");
          }
        });
      },
    };
  } catch {
    return;
  }
}
export type Reporter = ReturnType<typeof telemetry>;

type Timing = {
  identity: Identity;
  mode: string;
  start: number;
  created: number;
  ready?: number;
  reason?: string;
  downgrade?: boolean;
  commits?: Counters;
  profile: string;
};
// A corrupt or older optional payload must never prevent commit or cleanup.
function readTiming(raw: string): Timing | undefined {
  try {
    const m: Timing = JSON.parse(raw);
    if (m?.identity && Number.isSafeInteger(m.start) && Number.isSafeInteger(m.created)) return m;
  } catch {
    /* Ignore unparseable timing metadata. */
  }
}
type Delivery = { live?: boolean; grant?: boolean; reoffers?: number; ack?: number };

// Volatile push observations must not cause additional SQL writes.
export class MailboxMetrics {
  private deliveries = new Map<string, Delivery>();
  constructor(
    private env: Env,
    private ctx: Context,
  ) {}
  reporter?: Reporter;

  begin(headers: Headers) {
    this.reporter = telemetry(this.env, this.ctx, {
      node_id: headers.get("X-Internal-Node-ID"),
      origin: headers.get("X-Internal-Node-Origin"),
    });
  }

  create(mode: string, profile: string, request?: Request, reason?: string, ready = false) {
    if (!this.reporter) return null;
    const created = Date.now();
    const start = Number(request?.headers.get("X-Internal-Started")) || created;
    return JSON.stringify({
      identity: this.reporter.identity,
      mode,
      profile,
      start,
      created,
      ready: ready ? created : undefined,
      reason,
      downgrade: request?.headers.has("X-Internal-Downgraded"),
    });
  }

  update(
    raw: string | null | undefined,
    type: "direct" | "presigned" | "commit" | "retry",
    start?: number,
    reason?: string,
  ) {
    if (!raw || !this.env.POSTHOG_API_KEY) return null;
    const m = readTiming(raw);
    if (!m) return null;
    const now = Date.now();
    if (type === "commit") {
      m.ready ??= now;
      if (start) sample((m.commits ??= {}), "commit_server_ms", now - start);
    } else {
      m.mode = type === "retry" ? "presigned" : type;
      m.created = now;
      m.reason ??= reason;
      if (type === "direct") m.ready = now;
      else if (type === "presigned") m.downgrade = true;
    }
    return JSON.stringify(m);
  }

  observe(id: string, kind: "live" | "offline" | "reoffer" | "ack", grant = false) {
    if (!this.env.POSTHOG_API_KEY) return;
    if (this.deliveries.size >= 4096 && !this.deliveries.has(id)) return;
    const d = this.deliveries.get(id) ?? {};
    if (kind === "ack") d.ack ??= Date.now();
    else if (kind === "reoffer") d.reoffers = (d.reoffers ?? 0) + 1;
    else d.live ??= kind === "live";
    if (grant) d.grant = true;
    this.deliveries.set(id, d);
  }

  finish(id: string, raw: string | null | undefined, bytes: number, outcome: string, fallback = false) {
    const d = this.deliveries.get(id);
    this.deliveries.delete(id);
    if (!raw || !this.env.POSTHOG_API_KEY) return;
    const m = readTiming(raw);
    if (!m) return;
    const acked = outcome === "acked_count";
    const now = Date.now();
    telemetry(this.env, this.ctx, m.identity)?.record(
      (p) => {
        inc(p, "total_count");
        inc(p, outcome);
        inc(p, "total_bytes", bytes);
        if (m.downgrade) inc(p, "direct_downgrade_count");
        if (fallback) inc(p, "upload_fallback_count");
        if (m.reason) inc((p.inline_fallback_counts ??= {}) as Record<string, number>, m.reason);
        if (d?.grant) inc(p, "live_grant_hit_count");
        if (d?.reoffers) inc(p, "notif_reoffer_count", d.reoffers);
        if (d?.ack) inc(p, d.reoffers ? "notif_retried_ack_count" : "notif_first_try_ack_count");
        sample(p, "create_server_ms", m.created - m.start);
        if (acked) sample(p, "e2e_ms", now - m.start);
        if (m.ready !== undefined) {
          sample(p, "send_ms", m.ready - m.start);
          if (acked) sample(p, "receive_ms", now - m.ready);
          if (d?.ack) sample(p, "notif_ack_ms", d.ack - m.ready);
        }
        for (const key of ["commit_server_ms_count", "commit_server_ms_sum", "commit_server_ms_buckets"]) {
          const value = m.commits?.[key];
          if (typeof value === "number") inc(p, key, value);
          if (Array.isArray(value)) {
            const bins = (p[key] ??= limits.map(() => 0)) as number[];
            value.forEach((n, i) => (bins[i] += n));
          }
        }
      },
      {
        upload_mode: m.mode,
        storage_profile: m.profile,
        delivery_mode: acked ? (d?.live ? "live_online" : "offline_catchup") : "none",
        size_class:
          bytes <= 65536 ? "le_64k" : bytes <= 1048576 ? "le_1m" : bytes <= 16777216 ? "le_16m" : "gt_16m",
      },
    );
  }
}
