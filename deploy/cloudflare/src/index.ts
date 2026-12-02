// SPDX-License-Identifier: AGPL-3.0-only

import {
  ACCESS_KEY_HEADER,
  type AuthEnv,
  clearCloudVerifyCache,
  extractBearerToken,
  isAuthorityManaged,
  OWNER_VERIFIED_HEADER,
  RESERVATION_CANCEL_HEADER,
  verifyCloudAccessKey,
  verifyLocalAccessKey,
  verifyOwnerAuthRequest,
  verifyProjectionAuth,
} from "./auth";
import { MAX_CHUNKS, validHex64, validMailboxId, validTransferId } from "./crypto";
import {
  type AccountProjectionEvent,
  type AuthorityStateSnapshot,
  type DrainAccountResult,
  parseProjectionBatch,
  type PrepareAuthorityRequest,
  type ProjectionApplyResult,
  type ReservationProjectionEvent,
} from "./quota-do";
import { configuredStorageProfiles, hasS3Profile, resolveStorageProfile, type StorageProfile } from "./s3";

export { MailboxDurableObject } from "./mailbox-do";
export {
  AccountDurableObject,
  CredentialDurableObject,
  QuotaAuthorityDurableObject,
} from "./quota-do";

type RelayEnv = Env & AuthEnv;

const MAX_PROJECTION_BODY_BYTES = 1024 * 1024;
const DEFAULT_AUTHORITY_CACHE_TTL_SEC = 60;
const HOT_PATH_AUTHORITY_CACHE_TTL_MS = 10_000;
const DRAIN_CONCURRENCY = 20;
const FIXED_INLINE_MAX_BYTES = 64 * 1024;

let authorityCache: { state: AuthorityStateSnapshot; fetchedAtMs: number } | null = null;

export function clearAuthorityCache(): void {
  authorityCache = null;
}

function authorityStableCacheTtlMs(env: RelayEnv): number {
  const raw = env.AUTHORITY_CACHE_TTL_SEC?.trim();
  if (!raw) return DEFAULT_AUTHORITY_CACHE_TTL_SEC * 1000;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed * 1000 : DEFAULT_AUTHORITY_CACHE_TTL_SEC * 1000;
}

interface AuthorityLookupOptions {
  hotPath: boolean;
  requireRelayMode?: boolean;
  requireLocalAuth?: boolean;
}

async function getAuthorityState(
  env: RelayEnv,
  options: AuthorityLookupOptions
): Promise<AuthorityStateSnapshot> {
  const nowMs = Date.now();
  const stableTtlMs = authorityStableCacheTtlMs(env);
  const ttlMs = options.hotPath ? Math.min(stableTtlMs, HOT_PATH_AUTHORITY_CACHE_TTL_MS) : stableTtlMs;

  if (
    authorityCache &&
    authorityCache.state.mode !== "paused" &&
    nowMs - authorityCache.fetchedAtMs < ttlMs &&
    (!options.requireRelayMode || authorityCache.state.mode === "relay") &&
    (!options.requireLocalAuth || authorityCache.state.auth_source === "local")
  ) {
    return authorityCache.state;
  }

  const stub = env.AUTHORITY_DO!.get(env.AUTHORITY_DO!.idFromName("global"));
  const state = await stub.getState();
  // Never cache transitional paused (draining) state so cutover/rollback 503 & activation take effect immediately.
  authorityCache = state.mode === "paused" ? null : { state, fetchedAtMs: nowMs };
  return state;
}

async function readLimitedBytes(
  body: ReadableStream<Uint8Array> | null,
  limit: number
): Promise<Uint8Array | null> {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function parseEdgeChunkIndex(raw: string): number | null {
  if (!/^\d+$/.test(raw)) return null;
  const idx = Number.parseInt(raw, 10);
  if (idx < 0 || idx >= MAX_CHUNKS) return null;
  return idx;
}

type EdgeOwnerAuthOutcome =
  | { error: Response }
  | { verified: boolean; bufferedBody?: Uint8Array };

async function verifyEdgeOwnerAuth(
  request: Request,
  rawParts: string[],
  env: RelayEnv,
  reservationCancel: string | null
): Promise<EdgeOwnerAuthOutcome> {
  const mailboxId = rawParts[0];
  const method = request.method;

  let bodyLimit: number | null = null;
  let emptyBodyErr = false;
  let needsOwnerAuth = false;

  if (rawParts.length === 3 && rawParts[1] === "senders") {
    if (method === "PUT" || method === "DELETE") {
      if (!validHex64(rawParts[2])) {
        return { error: Response.json({ error: "invalid_token_hash" }, { status: 400 }) };
      }
      needsOwnerAuth = true;
      bodyLimit = method === "PUT" ? 4096 : 1024;
    }
  } else if (rawParts.length === 2 && rawParts[1] === "events") {
    if (method === "GET") {
      needsOwnerAuth = true;
    } else if (method === "DELETE") {
      needsOwnerAuth = true;
      bodyLimit = 1024;
    }
  } else if (rawParts.length === 4 && rawParts[1] === "notifications" && rawParts[3] === "ack") {
    if (method === "POST") {
      if (!/^[0-9a-f]{32}$/.test(rawParts[2])) {
        return { error: Response.json({ error: "invalid_notification_id" }, { status: 400 }) };
      }
      needsOwnerAuth = true;
      bodyLimit = 0;
      emptyBodyErr = true;
    }
  } else if (rawParts.length === 2 && rawParts[1] === "transfers") {
    if (method === "GET") {
      needsOwnerAuth = true;
    }
  } else if (rawParts.length === 5 && rawParts[1] === "transfers" && rawParts[3] === "chunks") {
    if (method === "GET") {
      if (!validTransferId(rawParts[2])) {
        return { error: Response.json({ error: "invalid_transfer_id" }, { status: 400 }) };
      }
      if (parseEdgeChunkIndex(rawParts[4]) === null) {
        return { error: Response.json({ error: "invalid_chunk_index" }, { status: 400 }) };
      }
      needsOwnerAuth = true;
    }
  } else if (rawParts.length === 4 && rawParts[1] === "transfers" && rawParts[3] === "ack") {
    if (method === "POST") {
      if (!validTransferId(rawParts[2])) {
        return { error: Response.json({ error: "invalid_transfer_id" }, { status: 400 }) };
      }
      needsOwnerAuth = true;
      bodyLimit = 1024;
    }
  } else if (rawParts.length === 3 && rawParts[1] === "transfers") {
    if (method === "DELETE") {
      if (!validTransferId(rawParts[2])) {
        return { error: Response.json({ error: "invalid_transfer_id" }, { status: 400 }) };
      }
      if (!extractBearerToken(request)) {
        if (reservationCancel === "1") {
          return { error: Response.json({ error: "unauthorized" }, { status: 401 }) };
        }
        needsOwnerAuth = true;
      }
    }
  }

  if (!needsOwnerAuth) {
    return { verified: false };
  }

  let bodyBytes: Uint8Array;
  let bufferedBody: Uint8Array | undefined;
  if (bodyLimit !== null) {
    const read = await readLimitedBytes(request.body, bodyLimit);
    if (read === null) {
      return {
        error: emptyBodyErr
          ? Response.json({ error: "expected_empty_body" }, { status: 400 })
          : Response.json({ error: "body_too_large" }, { status: 413 }),
      };
    }
    bodyBytes = read;
    bufferedBody = read;
  } else {
    bodyBytes = new Uint8Array(0);
  }

  const authErr = await verifyOwnerAuthRequest(request, mailboxId, bodyBytes, env);
  if (authErr) {
    return { error: authErr };
  }

  return { verified: true, bufferedBody };
}

async function readJsonBody(request: Request, maxBytes: number): Promise<unknown | Response> {
  let rawText: string;
  try {
    const buf = await request.arrayBuffer();
    if (buf.byteLength > maxBytes) {
      return Response.json({ error: "body_too_large" }, { status: 413 });
    }
    rawText = new TextDecoder().decode(buf);
  } catch {
    return Response.json({ error: "invalid_body" }, { status: 400 });
  }
  try {
    return JSON.parse(rawText);
  } catch {
    return Response.json({ error: "invalid_json" }, { status: 400 });
  }
}

async function handleInternalProjection(request: Request, env: RelayEnv): Promise<Response> {
  if (request.method !== "POST") {
    return Response.json({ error: "method_not_allowed" }, { status: 405 });
  }
  const authErr = await verifyProjectionAuth(request, env);
  if (authErr) return authErr;

  if (!env.ACCOUNT_DO || !env.CREDENTIAL_DO) {
    return Response.json({ error: "projection_unavailable" }, { status: 503 });
  }

  const parsedJson = await readJsonBody(request, MAX_PROJECTION_BODY_BYTES);
  if (parsedJson instanceof Response) return parsedJson;

  const batch = parseProjectionBatch(parsedJson);
  if (!batch) {
    return Response.json({ error: "invalid_projection" }, { status: 400 });
  }

  const accountEvents = batch.events.filter((ev): ev is AccountProjectionEvent => ev.kind === "account");
  const credentialEvents = batch.events.filter((ev) => ev.kind === "credential");
  const reservationEvents = batch.events.filter((ev): ev is ReservationProjectionEvent => ev.kind === "reservation");

  let handoffEpoch = batch.batchHandoffEpoch;
  let handoffMonthStartMs: number | undefined;
  let initAuthorityEpoch: number | undefined;

  for (const ev of batch.events) {
    if (ev.handoff_epoch !== undefined) {
      if (handoffEpoch !== undefined && handoffEpoch !== ev.handoff_epoch) {
        return Response.json({ error: "invalid_projection" }, { status: 400 });
      }
      handoffEpoch = ev.handoff_epoch;
    }
    if (ev.kind === "account") {
      if (ev.handoff_epoch !== undefined && ev.month_start_ms !== undefined) {
        if (handoffMonthStartMs !== undefined && handoffMonthStartMs !== ev.month_start_ms) {
          return Response.json({ error: "invalid_projection" }, { status: 400 });
        }
        handoffMonthStartMs = ev.month_start_ms;
      }
      if (ev.init_authority_epoch !== undefined) {
        if (initAuthorityEpoch !== undefined && initAuthorityEpoch !== ev.init_authority_epoch) {
          return Response.json({ error: "invalid_projection" }, { status: 400 });
        }
        initAuthorityEpoch = ev.init_authority_epoch;
      }
    }
  }

  if (reservationEvents.length > 0 && handoffEpoch === undefined) {
    return Response.json({ error: "invalid_projection" }, { status: 400 });
  }

  const accountSubjects = Array.from(
    new Set([...accountEvents.map((ev) => ev.subject), ...reservationEvents.map((ev) => ev.subject)])
  );
  const authorityStub = env.AUTHORITY_DO ? env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global")) : null;

  if (authorityStub) {
    const check = await authorityStub.beginProjectionBatch({
      subjects: accountSubjects,
      ...(handoffEpoch !== undefined ? { handoff_epoch: handoffEpoch } : {}),
      ...(handoffMonthStartMs !== undefined ? { handoff_month_start_ms: handoffMonthStartMs } : {}),
      ...(initAuthorityEpoch !== undefined ? { init_authority_epoch: initAuthorityEpoch } : {}),
    });
    if (!check.ok) {
      return Response.json({ error: check.error ?? "stale_epoch" }, { status: check.status ?? 409 });
    }
  } else if (handoffEpoch !== undefined || initAuthorityEpoch !== undefined) {
    return Response.json({ error: "projection_unavailable" }, { status: 503 });
  }

  // Apply account projections before credentials and reservations so write-through batches initialize account state first.
  const results: ProjectionApplyResult[] = [];
  const stagedSubjects: string[] = [];
  const stagedKeyHashes: string[] = [];
  const stagedReservationIds: string[] = [];

  for (const ev of accountEvents) {
    const stub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(ev.subject));
    if (ev.handoff_epoch !== undefined) {
      const res = await stub.applyHandoffSnapshot(ev);
      if (!res.applied && res.reason !== "duplicate_epoch") {
        return Response.json({ error: res.reason ?? "stale_epoch" }, { status: 409 });
      }
      stagedSubjects.push(ev.subject);
      results.push(res);
    } else {
      results.push(await stub.applyProjection(ev));
    }
  }

  for (const ev of credentialEvents) {
    const stub = env.CREDENTIAL_DO.get(env.CREDENTIAL_DO.idFromName(ev.key_hash));
    const res = await stub.applyProjection(ev);
    if (handoffEpoch !== undefined) {
      stagedKeyHashes.push(ev.key_hash);
    }
    results.push(res);
  }

  for (const ev of reservationEvents) {
    const stub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(ev.subject));
    const res = await stub.applyHandoffReservation(ev, handoffEpoch!);
    if (!res.applied) {
      return Response.json({ error: res.reason ?? "stale_epoch" }, { status: 409 });
    }
    stagedReservationIds.push(ev.reservation_id);
    results.push(res);
  }

  if (
    authorityStub &&
    handoffEpoch !== undefined &&
    (stagedSubjects.length > 0 || stagedKeyHashes.length > 0 || stagedReservationIds.length > 0)
  ) {
    await authorityStub.recordStagedBatch({
      staged_epoch: handoffEpoch,
      subjects: stagedSubjects,
      key_hashes: stagedKeyHashes,
      reservation_ids: stagedReservationIds,
    });
  }

  return Response.json({ ok: true, results });
}

async function handleGetAuthority(request: Request, env: RelayEnv): Promise<Response> {
  if (request.method !== "GET") {
    return Response.json({ error: "method_not_allowed" }, { status: 405 });
  }
  const authErr = await verifyProjectionAuth(request, env);
  if (authErr) return authErr;
  if (!env.AUTHORITY_DO) {
    return Response.json({ error: "authority_unavailable" }, { status: 503 });
  }
  const state = await env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global")).getState();
  return Response.json(state);
}

async function handleAuthorityPrepare(request: Request, env: RelayEnv): Promise<Response> {
  if (request.method !== "POST") {
    return Response.json({ error: "method_not_allowed" }, { status: 405 });
  }
  const authErr = await verifyProjectionAuth(request, env);
  if (authErr) return authErr;
  if (!env.AUTHORITY_DO) {
    return Response.json({ error: "authority_unavailable" }, { status: 503 });
  }

  const body = await readJsonBody(request, 16 * 1024);
  if (body instanceof Response) return body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  const obj = body as Record<string, unknown>;
  if (obj.target_mode !== "relay" && obj.target_mode !== "cloud") {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  if (typeof obj.authority_epoch !== "number" || !Number.isSafeInteger(obj.authority_epoch) || obj.authority_epoch < 0) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  const req: PrepareAuthorityRequest = {
    target_mode: obj.target_mode,
    authority_epoch: obj.authority_epoch,
  };
  for (const field of [
    "month_start_ms",
    "expected_accounts",
    "expected_credentials",
    "expected_reservations",
  ] as const) {
    const val = obj[field];
    if (val !== undefined && val !== null) {
      if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 0) {
        return Response.json({ error: "invalid_request" }, { status: 400 });
      }
      req[field] = val;
    }
  }

  const stub = env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global"));
  const res = await stub.prepare(req);
  clearAuthorityCache();
  clearCloudVerifyCache();
  if (res.status !== 200) {
    return Response.json({ error: res.error ?? "stale_epoch" }, { status: res.status });
  }
  return Response.json(res.state);
}

async function handleAuthorityDrain(request: Request, env: RelayEnv): Promise<Response> {
  if (request.method !== "POST") {
    return Response.json({ error: "method_not_allowed" }, { status: 405 });
  }
  const authErr = await verifyProjectionAuth(request, env);
  if (authErr) return authErr;
  if (!env.AUTHORITY_DO || !env.ACCOUNT_DO) {
    return Response.json({ error: "authority_unavailable" }, { status: 503 });
  }

  const body = await readJsonBody(request, MAX_PROJECTION_BODY_BYTES);
  if (body instanceof Response) return body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  const obj = body as Record<string, unknown>;
  if (typeof obj.authority_epoch !== "number" || !Number.isSafeInteger(obj.authority_epoch) || obj.authority_epoch < 0) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  const extraSubjects: string[] = [];
  if (obj.extra_subjects !== undefined && obj.extra_subjects !== null) {
    if (!Array.isArray(obj.extra_subjects) || obj.extra_subjects.length > 4096) {
      return Response.json({ error: "invalid_request" }, { status: 400 });
    }
    for (const s of obj.extra_subjects) {
      if (typeof s !== "string" || !s.trim() || s.length > 256) {
        return Response.json({ error: "invalid_request" }, { status: 400 });
      }
      extraSubjects.push(s.trim());
    }
  }

  const authorityStub = env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global"));
  const begin = await authorityStub.beginDrain(obj.authority_epoch, extraSubjects);
  clearAuthorityCache();
  if (begin.status !== 200) {
    return Response.json({ error: begin.error ?? "invalid_authority_state" }, { status: begin.status });
  }
  if (begin.already_completed) {
    return Response.json({
      authority_epoch: obj.authority_epoch,
      accounts_checked: 0,
      pending_total: 0,
      conflict_total: 0,
    });
  }

  const subjects = begin.subjects ?? [];
  let pendingTotal = 0;
  let conflictTotal = 0;
  for (let i = 0; i < subjects.length; i += DRAIN_CONCURRENCY) {
    const chunk = subjects.slice(i, i + DRAIN_CONCURRENCY);
    const chunkResults: DrainAccountResult[] = await Promise.all(
      chunk.map((subject) => env.ACCOUNT_DO!.get(env.ACCOUNT_DO!.idFromName(subject)).pauseAndDrain(obj.authority_epoch as number))
    );
    for (const r of chunkResults) {
      if (r.stale) {
        return Response.json({ error: "stale_epoch" }, { status: 409 });
      }
      pendingTotal += r.pending_count;
      conflictTotal += r.conflict_count;
    }
  }

  if (pendingTotal > 0 || conflictTotal > 0) {
    return Response.json(
      {
        error: "drain_incomplete",
        authority_epoch: obj.authority_epoch,
        accounts_checked: subjects.length,
        pending_total: pendingTotal,
        conflict_total: conflictTotal,
      },
      { status: 409 }
    );
  }

  const done = await authorityStub.completeDrain(obj.authority_epoch);
  if (done.status !== 200) {
    return Response.json({ error: done.error ?? "stale_epoch" }, { status: done.status });
  }
  return Response.json({
    authority_epoch: obj.authority_epoch,
    accounts_checked: subjects.length,
    pending_total: 0,
    conflict_total: 0,
  });
}

async function handleAuthorityActivate(request: Request, env: RelayEnv): Promise<Response> {
  if (request.method !== "POST") {
    return Response.json({ error: "method_not_allowed" }, { status: 405 });
  }
  const authErr = await verifyProjectionAuth(request, env);
  if (authErr) return authErr;
  if (!env.AUTHORITY_DO) {
    return Response.json({ error: "authority_unavailable" }, { status: 503 });
  }

  const body = await readJsonBody(request, 16 * 1024);
  if (body instanceof Response) return body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  const obj = body as Record<string, unknown>;
  if (obj.target_mode !== "relay" && obj.target_mode !== "cloud") {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  if (typeof obj.authority_epoch !== "number" || !Number.isSafeInteger(obj.authority_epoch) || obj.authority_epoch < 0) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }

  const stub = env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global"));
  const res = await stub.activate(obj.target_mode, obj.authority_epoch);
  clearAuthorityCache();
  clearCloudVerifyCache();
  if (res.status !== 200) {
    return Response.json({ error: res.error ?? "invalid_authority_state" }, { status: res.status });
  }
  return Response.json(res.state);
}

export default {
  async fetch(request: Request, env: RelayEnv): Promise<Response> {
    try {
      const url = new URL(request.url);

      if (url.pathname === "/healthz") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return Response.json({ error: "method_not_allowed" }, { status: 405 });
        }
        if (request.method === "HEAD") {
          return new Response(null, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return Response.json(
          {
            status: "ok",
            service: "hyper-relay",
            runtime: "cloudflare-workers",
            storage: "s3-direct",
            storage_profiles: configuredStorageProfiles(env),
          },
          {
            headers: {
              "X-Unic-Relay-Inline-Max-Bytes": String(FIXED_INLINE_MAX_BYTES),
            },
          }
        );
      }

      if (url.pathname === "/_internal/projection") {
        return handleInternalProjection(request, env);
      }
      if (url.pathname === "/_internal/authority") {
        return handleGetAuthority(request, env);
      }
      if (url.pathname === "/_internal/authority/prepare") {
        return handleAuthorityPrepare(request, env);
      }
      if (url.pathname === "/_internal/authority/drain") {
        return handleAuthorityDrain(request, env);
      }
      if (url.pathname === "/_internal/authority/activate") {
        return handleAuthorityActivate(request, env);
      }

      const prefix = "/v1/relay/mailboxes/";
      const rawParts = url.pathname.startsWith(prefix) ? url.pathname.slice(prefix.length).split("/") : [];
      const isReservedCreate = request.method === "POST" && rawParts.length === 2 && rawParts[1] === "reserved-transfers";
      const reservationCancel = request.method === "DELETE" && rawParts.length === 3 && rawParts[1] === "transfers"
        ? request.headers.get(RESERVATION_CANCEL_HEADER)
        : null;
      const isCreateTransfer = request.method === "POST" && rawParts.length === 2 &&
        (rawParts[1] === "transfers" || isReservedCreate);
      const isEventsStream = request.method === "GET" && rawParts.length === 2 && rawParts[1] === "events";

      if (isEventsStream && request.headers.get("Upgrade")?.trim().toLowerCase() !== "websocket") {
        return Response.json(
          { error: "upgrade_required", message: "SSE is disabled; upgrade to WebSocket" },
          { status: 426, headers: { Upgrade: "websocket" } }
        );
      }

      const authorityManaged = isAuthorityManaged(env);
      const authority = authorityManaged
        ? await getAuthorityState(env, {
            hotPath: isCreateTransfer || reservationCancel !== null,
            requireRelayMode: isReservedCreate,
            requireLocalAuth: reservationCancel !== null,
          })
        : null;

      if (reservationCancel !== null) {
        if (reservationCancel !== "1") {
          return Response.json({ error: "invalid_reservation_cancel" }, { status: 400 });
        }
        if (authority?.auth_source !== "local") {
          return Response.json({ error: "reserved_transfers_unavailable" }, { status: 404 });
        }
      }
      if (isReservedCreate) {
        if (!validMailboxId(rawParts[0])) {
          return Response.json({ error: "invalid_path" }, { status: 400 });
        }
        if (authority?.mode === "paused") {
          return Response.json(
            { error: "quota_handoff_in_progress" },
            { status: 503, headers: { "Retry-After": "5" } }
          );
        }
        if (authority?.mode !== "relay" || authority.auth_source !== "local") {
          return Response.json({ error: "reserved_transfers_unavailable" }, { status: 404 });
        }
      }

      const presentedKey = request.headers.get(ACCESS_KEY_HEADER);
      const authResult =
        authority && authority.auth_source === "local"
          ? await verifyLocalAccessKey(presentedKey, env)
          : await verifyCloudAccessKey(presentedKey, env);
      if (!authResult.allowed) {
        return Response.json(
          { error: authResult.error ?? "unauthorized" },
          { status: authResult.status || 401 }
        );
      }
      if ((isReservedCreate || reservationCancel !== null) && (!authResult.subject || !authResult.cloudKeyHash)) {
        return Response.json({ error: "forbidden" }, { status: 403 });
      }

      if (env.RATE_LIMITER && url.pathname.startsWith("/v1/relay/")) {
        const rateLimitKey =
          authResult.subject || request.headers.get("CF-Connecting-IP")?.trim() || "anon";
        const outcome = await env.RATE_LIMITER.limit({ key: rateLimitKey });
        if (!outcome.success) {
          return Response.json(
            { error: "rate_limited" },
            { status: 429, headers: { "Retry-After": "60" } }
          );
        }
      }

      if (!url.pathname.startsWith(prefix)) {
        return Response.json({ error: "not_found" }, { status: 404 });
      }
      if (rawParts.length < 2 || !validMailboxId(rawParts[0])) {
        return Response.json({ error: "invalid_path" }, { status: 400 });
      }

      // Stateless edge Owner Auth verification: reject invalid/expired/mismatched requests with 0 DO calls.
      const edgeOwnerAuth = await verifyEdgeOwnerAuth(request, rawParts, env, reservationCancel);
      if ("error" in edgeOwnerAuth) {
        return edgeOwnerAuth.error;
      }

      // Strip any client-supplied X-Internal-* headers before attaching trusted routing metadata.
      const forwardedHeaders = new Headers(request.headers);
      for (const headerName of Array.from(forwardedHeaders.keys())) {
        if (headerName.toLowerCase().startsWith("x-internal-")) {
          forwardedHeaders.delete(headerName);
        }
      }
      if (edgeOwnerAuth.verified) {
        forwardedHeaders.set(OWNER_VERIFIED_HEADER, "1");
      }

      const cfCountry = (request as Request & { cf?: { country?: string } }).cf?.country?.toUpperCase();
      const preferredProfile: StorageProfile = cfCountry === "CN" && hasS3Profile(env, "cn") ? "cn" : "global";
      const storageProfile = resolveStorageProfile(env, preferredProfile);
      forwardedHeaders.set("X-Internal-Storage-Profile", storageProfile);

      if (authResult.maxTransferBytes && authResult.maxTransferBytes > 0) {
        forwardedHeaders.set("X-Internal-Max-Transfer-Bytes", String(authResult.maxTransferBytes));
      }

      if (isCreateTransfer) {
        if (authResult.subject) {
          forwardedHeaders.set("X-Internal-Cloud-Subject", authResult.subject);
        }
        if (authResult.cloudKeyHash) {
          forwardedHeaders.set("X-Internal-Cloud-Key-Hash", authResult.cloudKeyHash);
        }
        if (authority) {
          if (authResult.subject || authResult.cloudKeyHash) {
            if (authority.mode === "paused") {
              return Response.json(
                { error: "quota_handoff_in_progress" },
                { status: 503, headers: { "Retry-After": "5" } }
              );
            }
            if (authority.mode === "relay") {
              if (!authResult.subject) {
                return Response.json(
                  { error: "quota_handoff_in_progress" },
                  { status: 503, headers: { "Retry-After": "5" } }
                );
              }
              forwardedHeaders.set("X-Internal-Authority-Epoch", String(authority.authority_epoch));
            }
          }
        }
      }

      const mailboxId = rawParts[0];
      const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));
      const forwardedRequest =
        edgeOwnerAuth.bufferedBody !== undefined
          ? new Request(request.url, {
              method: request.method,
              headers: forwardedHeaders,
              body: edgeOwnerAuth.bufferedBody.byteLength > 0 ? edgeOwnerAuth.bufferedBody : undefined,
            })
          : new Request(request, { headers: forwardedHeaders });
      const resp = await stub.fetch(forwardedRequest);
      if (resp.status === 503 && authorityManaged) {
        clearAuthorityCache();
      }
      return resp;
    } catch (err) {
      const message = err instanceof Error ? err.message : "unknown_error";
      console.error(JSON.stringify({ message: "unhandled worker error", error: message }));
      return Response.json({ error: "internal_error" }, { status: 500 });
    }
  },
} satisfies ExportedHandler<RelayEnv>;
