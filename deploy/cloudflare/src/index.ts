// SPDX-License-Identifier: AGPL-3.0-only

import { telemetry, type Reporter } from "./telemetry";
import {
  ACCESS_KEY_HEADER,
  RESERVATION_CANCEL_HEADER,
  type AuthEnv,
  clearCloudVerifyCache,
  isAuthorityManaged,
  verifyCloudAccessKey,
  verifyLocalAccessKey,
  verifyProjectionAuth,
} from "./auth";
import {
  base64UrlDecode,
  bytesToHex,
  type Envelope,
  GCM_TAG_SIZE,
  MAX_ENVELOPE_JSON_BYTES,
  SINGLE_CHUNK_THRESHOLD,
  timingSafeEqualBytes,
  validMailboxId,
  validTransferId,
  VERSION,
} from "./crypto";
import { getNodeRegistry, handleNodeRegistration } from "./node-registration";
import {
  type AccountProjectionEvent,
  type AuthorityStateSnapshot,
  type DrainAccountResult,
  parseProjectionBatch,
  type PrepareAuthorityRequest,
  type ProjectionApplyResult,
  type ReservationProjectionEvent,
} from "./quota-do";
import {
  configuredStorageProfiles,
  hasS3Profile,
  loadS3ConfigForProfile,
  resolveStorageProfile,
  S3Client,
  S3Error,
  type StorageProfile,
} from "./s3";

import { sharedObjectScope, SHARED_VERSION_HEADER } from "./shared-transfer";

export { MailboxDurableObject } from "./mailbox-do";
export {
  AccountDurableObject,
  CredentialDurableObject,
  QuotaAuthorityDurableObject,
} from "./quota-do";

export { LeaseAccountDurableObject } from "./lease-do";
export { NodeRegistrationDurableObject } from "./node-registration";

type RelayEnv = Env & AuthEnv;

const MAX_PROJECTION_BODY_BYTES = 1024 * 1024;
const AUTHORITY_CACHE_TTL_MS = 5_000;
const DRAIN_CONCURRENCY = 20;
const FIXED_INLINE_MAX_BYTES = 64 * 1024;
const FIXED_DIRECT_MAX_BYTES = SINGLE_CHUNK_THRESHOLD + GCM_TAG_SIZE;
const DIRECT_CONTENT_TYPE = "application/vnd.unic.relay-direct-v1";
const DEFAULT_MAX_TRANSFER_BYTES = 25 * 1024 * 1024;
const DIRECT_TIMING_LOG_MS = 250;

function capabilityHeaders(): Record<string, string> {
  return {
    "X-Unic-Relay-Inline-Max-Bytes": String(FIXED_INLINE_MAX_BYTES),
    "X-Unic-Relay-Direct-Max-Bytes": String(FIXED_DIRECT_MAX_BYTES),
  };
}

function directErr(status: number, code: string): Response {
  return Response.json({ error: code }, { status, headers: capabilityHeaders() });
}

function hasValidBearerSyntax(request: Request): boolean {
  const auth = (request.headers.get("Authorization") ?? "").trim();
  if (!auth.startsWith("Bearer ")) return false;
  const tok = auth.slice("Bearer ".length).trim();
  return tok.length >= 16 && tok.length <= 256;
}

function configuredMaxTransferBytes(env: RelayEnv): number {
  const raw = env.HYPER_MAX_TRANSFER_BYTES;
  if (!raw) return DEFAULT_MAX_TRANSFER_BYTES;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_MAX_TRANSFER_BYTES;
}

function appendBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.byteLength === 0) return b;
  if (b.byteLength === 0) return a;
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

async function readDirectFrameHeader(
  reader: ReadableStreamDefaultReader<Uint8Array>
): Promise<{ envelope: Envelope; leftover: Uint8Array } | Response> {
  let buf: Uint8Array = new Uint8Array(0);
  let envLen: number | null = null;
  while (true) {
    if (envLen === null && buf.byteLength >= 4) {
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      envLen = view.getUint32(0, false);
      if (envLen === 0 || envLen > MAX_ENVELOPE_JSON_BYTES) {
        await reader.cancel().catch(() => undefined);
        return directErr(400, "invalid_direct_frame");
      }
    }
    if (envLen !== null && buf.byteLength >= 4 + envLen) {
      const envSlice = buf.subarray(4, 4 + envLen);
      const leftover = buf.subarray(4 + envLen);
      try {
        const envelope = JSON.parse(new TextDecoder().decode(envSlice)) as Envelope;
        return { envelope, leftover };
      } catch {
        await reader.cancel().catch(() => undefined);
        return directErr(400, "invalid_direct_frame");
      }
    }
    const { done, value } = await reader.read();
    if (done) {
      return directErr(400, "invalid_direct_frame");
    }
    if (!value || value.byteLength === 0) continue;
    buf = appendBytes(buf, value);
    // Guard against unbounded buffering if a single chunk is huge before envLen is parsed.
    const maxNeeded = envLen !== null ? 4 + envLen + FIXED_DIRECT_MAX_BYTES : 4 + MAX_ENVELOPE_JSON_BYTES + FIXED_DIRECT_MAX_BYTES;
    if (buf.byteLength > maxNeeded) {
      await reader.cancel().catch(() => undefined);
      return directErr(413, "payload_too_large");
    }
  }
}

async function handleEdgeDirectUpload(
  request: Request,
  env: RelayEnv,
  ctx: ExecutionContext | undefined,
  mailboxId: string,
  storageProfile: StorageProfile,
  forwardedHeaders: Headers,
  authMaxTransferBytes: number | undefined,
  stub: DurableObjectStub<import("./mailbox-do").MailboxDurableObject>,
  metrics?: Reporter
): Promise<Response> {
  if (!hasValidBearerSyntax(request)) {
    return directErr(401, "unauthorized");
  }
  const s3Cfg = loadS3ConfigForProfile(env, storageProfile);
  if (!s3Cfg) {
    return directErr(503, "s3_not_configured");
  }
  if (!request.body) {
    return directErr(400, "invalid_direct_frame");
  }

  const r2 = storageProfile === "global" && hasS3Profile(env, "global") ? env.R2_BUCKET : undefined;
  const s3 = new S3Client(s3Cfg, r2, metrics);
  const startMs = performance.now();

  const reader = request.body.getReader();
  const headerRes = await readDirectFrameHeader(reader);
  if (headerRes instanceof Response) {
    reader.releaseLock();
    return headerRes;
  }
  const headerDoneMs = performance.now();
  const { envelope, leftover } = headerRes;

  const cancelReader = async () => {
    try {
      await reader.cancel();
    } catch {
      // Already closed.
    } finally {
      reader.releaseLock();
    }
  };

  if (!envelope || envelope.v !== VERSION || !validTransferId(envelope.transfer_id)) {
    await cancelReader();
    return directErr(400, "invalid_envelope");
  }
  if (
    !Number.isInteger(envelope.total_chunks) ||
    envelope.total_chunks !== 1 ||
    !Array.isArray(envelope.chunk_hashes) ||
    envelope.chunk_hashes.length !== 1
  ) {
    await cancelReader();
    return directErr(400, "invalid_chunk_count");
  }
  let maxTransferBytes = configuredMaxTransferBytes(env);
  if (authMaxTransferBytes && authMaxTransferBytes > 0 && authMaxTransferBytes < maxTransferBytes) {
    maxTransferBytes = authMaxTransferBytes;
  }
  if (
    !Number.isInteger(envelope.total_ciphertext_bytes) ||
    envelope.total_ciphertext_bytes <= 0 ||
    envelope.total_ciphertext_bytes > Math.min(maxTransferBytes, FIXED_DIRECT_MAX_BYTES)
  ) {
    await cancelReader();
    return directErr(413, "payload_too_large");
  }
  if (
    !Number.isInteger(envelope.chunk_size) ||
    envelope.chunk_size <= 0 ||
    envelope.chunk_size > SINGLE_CHUNK_THRESHOLD
  ) {
    await cancelReader();
    return directErr(400, "invalid_chunk_size");
  }
  if (
    envelope.total_ciphertext_bytes < GCM_TAG_SIZE ||
    envelope.total_ciphertext_bytes > envelope.chunk_size + GCM_TAG_SIZE
  ) {
    await cancelReader();
    return directErr(400, "size_mismatch");
  }
  const expectedHash = typeof envelope.chunk_hashes[0] === "string" ? base64UrlDecode(envelope.chunk_hashes[0]) : null;
  if (!expectedHash || expectedHash.length !== 32) {
    await cancelReader();
    return directErr(400, "invalid_chunk_hash");
  }
  if (envelope.expires_ms > 0 && Date.now() >= envelope.expires_ms) {
    await cancelReader();
    return directErr(400, "expired");
  }

  const expectedLength = envelope.total_ciphertext_bytes;
  const expectedHashHex = bytesToHex(expectedHash);
  const directKey = `${s3.objectKey(mailboxId, envelope.transfer_id, 0)}/direct/${crypto.randomUUID()}`;
  const fixed = new FixedLengthStream(expectedLength);
  const writer = fixed.writable.getWriter();

  // Stream ciphertext directly from the Edge POP into R2/S3 while the client is still uploading.
  let storageStreamClosed = false;
  let putRejected = false;
  const putPromise = s3.putObjectStream(directKey, fixed.readable, expectedLength, expectedHashHex);
  const putSettled = putPromise.then(
    () => undefined,
    (err) => {
      putRejected = true;
      if (!storageStreamClosed) {
        storageStreamClosed = true;
        void writer.abort(err).catch(() => undefined);
      }
    }
  );

  const digestStream = new crypto.DigestStream("SHA-256");
  const digestWriter = digestStream.getWriter();
  void digestStream.digest.catch(() => undefined);
  let bytesRead = 0;

  const scheduleCleanup = async () => {
    const cleanup = s3.deleteObject(directKey).catch(() => undefined);
    if (ctx) {
      ctx.waitUntil(cleanup);
    } else {
      await cleanup;
    }
  };

  const abortUploadStream = async () => {
    if (!storageStreamClosed) {
      storageStreamClosed = true;
      await writer.abort(new Error("direct_upload_aborted")).catch(() => undefined);
    }
    await digestWriter.abort(new Error("direct_upload_aborted")).catch(() => undefined);
  };

  try {
    const feedChunk = async (chunk: Uint8Array): Promise<Response | null> => {
      if (chunk.byteLength === 0) return null;
      bytesRead += chunk.byteLength;
      if (bytesRead > expectedLength) {
        await abortUploadStream();
        return directErr(400, "size_mismatch");
      }
      const digestWrite = digestWriter.write(chunk);
      if (!storageStreamClosed && !putRejected) {
        try {
          await Promise.race([writer.write(chunk), putSettled]);
        } catch {
          storageStreamClosed = true;
        }
      }
      await digestWrite;
      return null;
    };

    const leftoverErr = await feedChunk(leftover);
    if (leftoverErr) {
      await reader.cancel().catch(() => undefined);
      return leftoverErr;
    }

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const err = await feedChunk(value);
      if (err) {
        await reader.cancel().catch(() => undefined);
        return err;
      }
    }

    if (bytesRead !== expectedLength) {
      await abortUploadStream();
      return directErr(400, "size_mismatch");
    }

    await digestWriter.close();
    const actualHash = new Uint8Array(await digestStream.digest);
    if (!timingSafeEqualBytes(actualHash, expectedHash)) {
      await abortUploadStream();
      return directErr(400, "chunk_hash_mismatch");
    }

    if (!storageStreamClosed && !putRejected) {
      await Promise.race([writer.close().catch(() => undefined), putSettled]);
      storageStreamClosed = true;
    }
  } finally {
    reader.releaseLock();
  }

  let etag: string;
  try {
    etag = await putPromise;
  } catch (error) {
    if (error instanceof S3Error && error.status < 500 && error.status !== 408 && error.status !== 429) {
      // Permanent storage configuration/auth rejection: fail cleanly without presigned downgrade or quota charge.
      return directErr(502, "storage_error");
    }
    await scheduleCleanup();
    // Graceful same-RTT downgrade to presigned so quota is never wasted on transient storage failures.
    const downgradeHeaders = new Headers(forwardedHeaders);
    if (env.POSTHOG_API_KEY) downgradeHeaders.set("X-Internal-Downgraded","1");
    downgradeHeaders.set("Content-Type", "application/json");
    downgradeHeaders.delete("Content-Length");
    return stub.fetch(
      new Request(request.url, {
        method: "POST",
        headers: downgradeHeaders,
        body: JSON.stringify(envelope),
      })
    );
  }
  const putDoneMs = performance.now();

  // Single metadata-only RPC to MAILBOX_DO (zero ciphertext bytes sent to DO).
  const finalizeHeaders = new Headers(forwardedHeaders);
  finalizeHeaders.set("Content-Type", "application/json");
  finalizeHeaders.set("X-Internal-Direct-Uploaded", "1");
  finalizeHeaders.delete("Content-Length");
  const resp = await stub.fetch(
    new Request(request.url, {
      method: "POST",
      headers: finalizeHeaders,
      body: JSON.stringify({
        envelope,
        direct_key: directKey,
        size: expectedLength,
        etag: etag || expectedHashHex,
      }),
    })
  );
  const doneMs = performance.now();

  if (resp.status !== 200) {
    await scheduleCleanup();
  }

  const totalMs = Math.round(doneMs - startMs);
  if (totalMs >= DIRECT_TIMING_LOG_MS) {
    console.info({
      relay_step: "direct_upload_timing",
      storage_profile: storageProfile,
      used_r2_binding: s3.hasR2Binding,
      header_read_ms: Math.round(headerDoneMs - startMs),
      stream_put_ms: Math.round(putDoneMs - headerDoneMs),
      do_finalize_ms: Math.round(doneMs - putDoneMs),
      total_ms: totalMs,
      status: resp.status,
    });
  }

  return resp;
}

let authorityCache: { state: AuthorityStateSnapshot; expiresAtMs: number } | null = null;

export function clearAuthorityCache(): void {
  authorityCache = null;
}

async function getAuthorityState(env: RelayEnv, bypassCache: boolean): Promise<AuthorityStateSnapshot> {
  const stub = env.AUTHORITY_DO!.get(env.AUTHORITY_DO!.idFromName("global"));
  const nowMs = Date.now();
  if (!bypassCache && authorityCache && nowMs < authorityCache.expiresAtMs) {
    return authorityCache.state;
  }
  const state = await stub.getState();
  authorityCache = { state, expiresAtMs: nowMs + AUTHORITY_CACHE_TTL_MS };
  return state;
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
  async fetch(request: Request, env: RelayEnv, ctx?: ExecutionContext): Promise<Response> {
    const start = env.POSTHOG_API_KEY && new URL(request.url).pathname.startsWith("/v1/relay/") ? Date.now() : 0;
    let metrics: Reporter;
    const response = await route();
    const reporter = metrics ?? (start ? telemetry(env, ctx) : undefined);
    if (reporter) {
      if (response.status === 429 || response.status === 503) {
        try {
          ctx?.waitUntil(response.clone().json<{error?:string}>()
            .then(body => reporter.response(response.status,body?.error))
            .catch(() => reporter.response(response.status)));
        } catch { reporter.response(response.status); }
      } else reporter.response(response.status);
    }
    return response;

    async function route(): Promise<Response> {
      try {
        const url = new URL(request.url);

        if (url.pathname === "/healthz") {
          if (request.method !== "GET" && request.method !== "HEAD") {
            return Response.json({ error: "method_not_allowed" }, { status: 405 });
          }
          const healthHeaders = {
            "X-Unic-Relay-Inline-Max-Bytes": String(FIXED_INLINE_MAX_BYTES),
            "X-Unic-Relay-Direct-Max-Bytes": String(FIXED_DIRECT_MAX_BYTES),
            [SHARED_VERSION_HEADER]: "1",
          };
          if (request.method === "HEAD") {
            return new Response(null, {
              status: 200,
              headers: {
                "Content-Type": "application/json",
                ...healthHeaders,
              },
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
            { headers: healthHeaders }
          );
        }

        if (url.pathname === "/_internal/registration" || url.pathname === "/_internal/registration/state") {
          return await handleNodeRegistration(request, env, url.pathname.endsWith("/state"));
        }
        const prefix = "/v1/relay/mailboxes/";
        const rawParts = url.pathname.startsWith(prefix) ? url.pathname.slice(prefix.length).split("/") : [];
        const isMailboxRead = request.method === "GET" && rawParts.length === 2 &&
          (rawParts[1] === "events" || rawParts[1] === "transfers");
        if (isMailboxRead && rawParts[1] === "events" && request.headers.get("Upgrade")?.trim().toLowerCase() !== "websocket") {
          return Response.json(
            { error: "upgrade_required", message: "SSE is disabled; upgrade to WebSocket" },
            { status: 426, headers: { Upgrade: "websocket" } }
          );
        }

        const managed = Boolean(env.RELAY_MANAGEMENT_KEY?.trim());
        const canBootstrap = managed && env.RELAY_ALLOW_LEGACY_BOOTSTRAP === "true" &&
          url.origin === env.RELAY_ORIGIN &&
          Boolean(env.CLOUD_VERIFY_URL?.trim() && env.CLOUD_VERIFY_SECRET?.trim());
        const presentedKey = request.headers.get(ACCESS_KEY_HEADER);
        if (isMailboxRead && canBootstrap && !presentedKey) {
          return Response.json({ error: "unauthorized" }, { status: 401 });
        }
        const registration = managed ? await getNodeRegistry(env).getAdmissionState() : null;
        if (start) metrics = telemetry(env, ctx, registration?.node);
        const legacyBootstrap = registration?.awaitingFirstState === true && canBootstrap;
        const useOfficialNode = registration !== null && !legacyBootstrap;
        if (useOfficialNode && url.pathname.startsWith("/_internal/")) {
          return Response.json({ error: "not_found" }, { status: 404 });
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

        const isSharedTransfer = rawParts[1] === "shared-transfers";
        const isSharedCreate = isSharedTransfer && request.method === "POST" && rawParts.length === 2;
        const isReservedCreate = request.method === "POST" && rawParts.length === 2 && rawParts[1] === "reserved-transfers";
        const reservationCancel = request.method === "DELETE" && rawParts.length === 3 && rawParts[1] === "transfers"
          ? request.headers.get(RESERVATION_CANCEL_HEADER)
          : null;
        const isCreateTransfer = request.method === "POST" && rawParts.length === 2 &&
          (rawParts[1] === "transfers" || isReservedCreate || isSharedCreate);

        const node = useOfficialNode ? registration.node : null;
        if (useOfficialNode && (!node || (!node.enabled && !node.draining) || node.origin !== url.origin)) {
          return Response.json({ error: "relay_unavailable" }, { status: 503, headers: { "Retry-After": "5" } });
        }
        const authorityManaged = !node && isAuthorityManaged(env);
        const authority = authorityManaged
          ? await getAuthorityState(env, isCreateTransfer || reservationCancel !== null)
          : null;

        if (reservationCancel !== null) {
          if (reservationCancel !== "1") {
            return Response.json({ error: "invalid_reservation_cancel" }, { status: 400 });
          }
          if (!node && authority?.auth_source !== "local") {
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
          if (!node && (authority?.mode !== "relay" || authority.auth_source !== "local")) {
            return Response.json({ error: "reserved_transfers_unavailable" }, { status: 404 });
          }
        }

        const authResult =
          authority && authority.auth_source === "local"
            ? await verifyLocalAccessKey(presentedKey, env)
            : await verifyCloudAccessKey(presentedKey, env, { node: node ?? undefined, metrics });
        if (!authResult.allowed) {
          return Response.json(
            { error: authResult.error ?? "unauthorized" },
            { status: authResult.status || 401 }
          );
        }
        if ((node?.draining || authResult.nodeDraining) &&
            (isCreateTransfer || (request.method === "PUT" && rawParts.length === 3 && rawParts[1] === "senders"))) {
          return Response.json({ error: "relay_draining" }, { status: 503, headers: { "Retry-After": "5" } });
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

        // Strip any client-supplied X-Internal-* headers before attaching trusted routing metadata.
        const forwardedHeaders = new Headers(request.headers);
        for (const headerName of Array.from(forwardedHeaders.keys())) {
          if (headerName.toLowerCase().startsWith("x-internal-")) {
            forwardedHeaders.delete(headerName);
          }
        }

        if (metrics) {
          forwardedHeaders.set("X-Internal-Started", String(start));
          if (metrics.identity.node_id) forwardedHeaders.set("X-Internal-Node-ID",metrics.identity.node_id);
          if (metrics.identity.origin) forwardedHeaders.set("X-Internal-Node-Origin",metrics.identity.origin);
        }
        if (node) forwardedHeaders.set("X-Internal-Official-Node", "1");

        const cfCountry = (request as Request & { cf?: { country?: string } }).cf?.country?.toUpperCase();
        const preferredProfile: StorageProfile = cfCountry === "CN" && hasS3Profile(env, "cn") ? "cn" : "global";
        const storageProfile = resolveStorageProfile(env, preferredProfile);
        forwardedHeaders.set("X-Internal-Storage-Profile", storageProfile);

        if (authResult.maxTransferBytes && authResult.maxTransferBytes > 0) {
          forwardedHeaders.set("X-Internal-Max-Transfer-Bytes", String(authResult.maxTransferBytes));
        }

        if (isCreateTransfer || isSharedTransfer) {
          if (authResult.subject) {
            forwardedHeaders.set("X-Internal-Cloud-Subject", authResult.subject);
          }
          if (authResult.cloudKeyHash) {
            forwardedHeaders.set("X-Internal-Cloud-Key-Hash", authResult.cloudKeyHash);
          }
          if (isCreateTransfer && authority) {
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
        const scope = isSharedTransfer ? sharedObjectScope(mailboxId) : mailboxId;
        const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(scope));
        const rawContentType = (request.headers.get("Content-Type") ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
        const resp =
          isCreateTransfer && !isReservedCreate && !isSharedTransfer && rawContentType === DIRECT_CONTENT_TYPE
            ? await handleEdgeDirectUpload(
                request,
                env,
                ctx,
                mailboxId,
                storageProfile,
                forwardedHeaders,
                authResult.maxTransferBytes,
                stub,
                metrics
              )
            : await stub.fetch(new Request(request, { headers: forwardedHeaders }));
        if (resp.status === 503 && authorityManaged) {
          clearAuthorityCache();
        }
        return resp;
      } catch {
        console.error({ message: "unhandled worker error" });
        return Response.json({ error: "internal_error" }, { status: 500 });
      }
    }
  },
} satisfies ExportedHandler<RelayEnv>;
