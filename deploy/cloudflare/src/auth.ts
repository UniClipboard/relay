// SPDX-License-Identifier: AGPL-3.0-only

import type { Reporter } from "./telemetry";
/**
 * Shared credential & admission helpers for Cloudflare Workers.
 * Mirrors the Go `internal/auth` policy semantics:
 * - Constant-time SHA-256 digest comparison for static X-Unic-Relay-Key
 * - Official uc-cloud SHA-256 key_hash verification with bounded short-TTL cache
 * - Ed25519 device public key allowlist (RELAY_ALLOWED_PUBKEYS)
 * - Zero logging, transmission, or persistence of raw secrets
 */

import { base64UrlDecode, base64UrlEncode, bytesToHex, sha256, timingSafeEqualBytes, utf8Bytes } from "./crypto";
import { timeRelayStep } from "./latency";
import type { OfficialRelayNode } from "./node-registration";

export const ACCESS_KEY_HEADER = "X-Unic-Relay-Key";
export const RESERVATION_CANCEL_HEADER = "X-Unic-Relay-Reservation-Cancel";

const DEFAULT_CLOUD_VERIFY_CACHE_TTL_SEC = 60;
const NEGATIVE_CLOUD_VERIFY_CACHE_TTL_SEC = 10;
const CLOUD_VERIFY_TIMEOUT_MS = 5_000;
const MAX_CACHE_ENTRIES = 4096;

export interface AuthEnv {
  RELAY_ACCESS_KEY?: string;
  RELAY_ALLOWED_PUBKEYS?: string;
  CLOUD_VERIFY_URL?: string;
  CLOUD_VERIFY_SECRET?: string;
  CLOUD_VERIFY_CACHE_TTL_SEC?: string;
  CLOUD_VERIFY_SERVICE?: Fetcher;
  CLOUD_PROJECTION_SECRET?: string;
  CLOUD_SETTLE_URL?: string;
  CREDENTIAL_DO?: DurableObjectNamespace<import("./quota-do").CredentialDurableObject>;
  AUTHORITY_DO?: DurableObjectNamespace<import("./quota-do").QuotaAuthorityDurableObject>;
}

export function isAuthorityManaged(env: AuthEnv): boolean {
  return Boolean(
    (env.CLOUD_VERIFY_URL ?? "").trim() &&
      (env.CLOUD_PROJECTION_SECRET ?? "").trim() &&
      env.AUTHORITY_DO
  );
}

export function resolveCloudSettleUrl(env: Pick<AuthEnv, "CLOUD_SETTLE_URL" | "CLOUD_VERIFY_URL">): string | null {
  const explicit = (env.CLOUD_SETTLE_URL ?? "").trim();
  if (explicit) return explicit;
  const verifyUrl = (env.CLOUD_VERIFY_URL ?? "").trim();
  if (!verifyUrl) return null;
  try {
    return new URL("/api/relay/v2/quota/settle", verifyUrl).toString();
  } catch {
    return null;
  }
}

export async function verifyProjectionAuth(request: Request, env: AuthEnv): Promise<Response | null> {
  const secret = (env.CLOUD_PROJECTION_SECRET ?? "").trim();
  if (!secret) {
    return Response.json({ error: "not_found" }, { status: 404 });
  }
  const auth = (request.headers.get("Authorization") ?? "").trim();
  if (!auth.startsWith("Bearer ")) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  const presented = auth.slice("Bearer ".length).trim();
  if (!presented || !(await verifyAccessKey(presented, secret))) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  return null;
}

export interface AccessKeyResult {
  allowed: boolean;
  status: number;
  error?: string;
  subject?: string;
  keyId?: string;
  maxTransferBytes?: number;
  cloudKeyHash?: string;
  nodeDraining?: boolean;
}

interface CloudVerifyCacheEntry {
  result: AccessKeyResult;
  expiresAtMs: number;
}

const cloudVerifyCache = new Map<string, CloudVerifyCacheEntry>();

export function clearCloudVerifyCache(): void {
  cloudVerifyCache.clear();
}

export async function verifyAccessKey(presented: string | null, expected: string | undefined): Promise<boolean> {
  if (!expected) {
    return true;
  }
  if (!presented) {
    return false;
  }
  const [gotDigest, wantDigest] = await Promise.all([
    sha256(utf8Bytes(presented)),
    sha256(utf8Bytes(expected)),
  ]);
  return timingSafeEqualBytes(gotDigest, wantDigest);
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function getCachedCloudDecision(cacheKey: string, nowMs: number): AccessKeyResult | null {
  const entry = cloudVerifyCache.get(cacheKey);
  if (!entry) return null;
  if (nowMs >= entry.expiresAtMs) {
    cloudVerifyCache.delete(cacheKey);
    return null;
  }
  return entry.result;
}

function setCachedCloudDecision(cacheKey: string, result: AccessKeyResult, expiresAtMs: number, nowMs: number): void {
  if (cloudVerifyCache.size >= MAX_CACHE_ENTRIES) {
    for (const [k, v] of cloudVerifyCache) {
      if (nowMs >= v.expiresAtMs) {
        cloudVerifyCache.delete(k);
      }
    }
    if (cloudVerifyCache.size >= MAX_CACHE_ENTRIES) {
      const oldestKey = cloudVerifyCache.keys().next().value;
      if (oldestKey !== undefined) {
        cloudVerifyCache.delete(oldestKey);
      }
    }
  }
  cloudVerifyCache.set(cacheKey, { result, expiresAtMs });
}

export async function verifyLocalAccessKey(
  presented: string | null,
  env: AuthEnv,
  options?: { nowMs?: number }
): Promise<AccessKeyResult> {
  if (!presented) {
    return { allowed: false, status: 401, error: "unauthorized" };
  }
  if (env.RELAY_ACCESS_KEY && (await verifyAccessKey(presented, env.RELAY_ACCESS_KEY))) {
    return { allowed: true, status: 200 };
  }
  if (!env.CREDENTIAL_DO) {
    return { allowed: false, status: 503, error: "auth_unavailable" };
  }
  const keyHash = bytesToHex(await sha256(utf8Bytes(presented)));
  const stub = env.CREDENTIAL_DO.get(env.CREDENTIAL_DO.idFromName(keyHash));
  return stub.verifyCredential(options?.nowMs ?? Date.now());
}

export async function verifyCloudAccessKey(
  presented: string | null,
  env: AuthEnv,
  options?: {
    nowMs?: number;
    fetchFn?: typeof fetch;
    node?: OfficialRelayNode;
    metrics?: Reporter;
  }
): Promise<AccessKeyResult> {
  const node = options?.node;
  const verifyUrl = node
    ? new URL("/api/relay/v2/keys/verify", node.cloud_url).href
    : (env.CLOUD_VERIFY_URL ?? "").trim();
  if (!verifyUrl) {
    const ok = await verifyAccessKey(presented, env.RELAY_ACCESS_KEY);
    return ok ? { allowed: true, status: 200 } : { allowed: false, status: 401, error: "unauthorized" };
  }

  // Fail closed whenever CLOUD_VERIFY_URL is configured without its Bearer secret.
  const verifySecret = node?.node_credential ?? (env.CLOUD_VERIFY_SECRET ?? "").trim();
  if (!verifySecret) {
    return { allowed: false, status: 503, error: "auth_unavailable" };
  }

  if (!presented) {
    return { allowed: false, status: 401, error: "unauthorized" };
  }

  // Optional static RELAY_ACCESS_KEY fast-path in constant time.
  if (!node && env.RELAY_ACCESS_KEY && (await verifyAccessKey(presented, env.RELAY_ACCESS_KEY))) {
    return { allowed: true, status: 200 };
  }

  const keyHash = bytesToHex(await sha256(utf8Bytes(presented)));
  const cacheKey = `${verifyUrl}\0${node?.node_id ?? ""}\0${node?.revision ?? ""}\0${keyHash}`;
  const nowMs = options?.nowMs ?? Date.now();

  const cached = getCachedCloudDecision(cacheKey, nowMs);
  if (cached) {
    options?.metrics?.count("cloud_verify_cache_hit");
    return cached;
  }

  options?.metrics?.count("cloud_verify_cache_miss");
  const configuredTtl = parsePositiveInt(env.CLOUD_VERIFY_CACHE_TTL_SEC, DEFAULT_CLOUD_VERIFY_CACHE_TTL_SEC);
  const cacheTtlSec = node ? Math.min(configuredTtl, 300) : configuredTtl;
  const fetchFn = options?.fetchFn ?? cloudFetcher(env);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CLOUD_VERIFY_TIMEOUT_MS);

  const started = options?.metrics ? performance.now() : 0;
  let resp: Response;
  try {
    resp = await timeRelayStep("cloud_verify", () => fetchFn(verifyUrl, {
      method: "POST",
      headers: cloudRelayHeaders(verifySecret, node?.node_id),
      ...(node && { redirect: "manual" as const }),
      body: JSON.stringify({ key_hash: keyHash }),
      signal: controller.signal,
    }));
  } catch {
    options?.metrics?.count("cloud_verify_err");
    return { allowed: false, status: 503, error: "auth_unavailable" };
  } finally {
    clearTimeout(timer);
    options?.metrics?.duration("cloud_verify_ms",performance.now()-started);
  }

  if (resp.status !== 200) {
    options?.metrics?.count("cloud_verify_err");
    return { allowed: false, status: 503, error: "auth_unavailable" };
  }

  let parsed: {
    allowed?: unknown;
    subject?: unknown;
    key_id?: unknown;
    max_transfer_bytes?: unknown;
    reason?: unknown;
    expires_at_ms?: unknown;
    node_draining?: unknown;
  };
  try {
    parsed = (await resp.json()) as typeof parsed;
  } catch {
    options?.metrics?.count("cloud_verify_err");
    return { allowed: false, status: 503, error: "auth_unavailable" };
  }

  if (typeof parsed?.allowed !== "boolean") {
    options?.metrics?.count("cloud_verify_err");
    return { allowed: false, status: 503, error: "auth_unavailable" };
  }

  if (!parsed.allowed) {
    const denied: AccessKeyResult = { allowed: false, status: 401, error: "unauthorized" };
    setCachedCloudDecision(cacheKey, denied, nowMs + NEGATIVE_CLOUD_VERIFY_CACHE_TTL_SEC * 1000, nowMs);
    return denied;
  }

  const subject = typeof parsed.subject === "string" && parsed.subject.trim() ? parsed.subject.trim() : undefined;
  const keyId = typeof parsed.key_id === "string" && parsed.key_id.trim() ? parsed.key_id.trim() : undefined;
  const maxTransferBytes =
    typeof parsed.max_transfer_bytes === "number" &&
    Number.isFinite(parsed.max_transfer_bytes) &&
    parsed.max_transfer_bytes > 0
      ? Math.floor(parsed.max_transfer_bytes)
      : undefined;

  if (node && !subject) return { allowed: false, status: 503, error: "auth_unavailable" };
  const validUntil = typeof parsed.expires_at_ms === "number" && Number.isSafeInteger(parsed.expires_at_ms)
    ? parsed.expires_at_ms
    : Infinity;
  if (node && validUntil <= nowMs) return { allowed: false, status: 401, error: "unauthorized" };

  const allowed: AccessKeyResult = {
    allowed: true,
    status: 200,
    subject,
    keyId,
    maxTransferBytes,
    cloudKeyHash: keyHash,
    ...(node && { nodeDraining: parsed.node_draining === true }),
  };
  setCachedCloudDecision(cacheKey, allowed, Math.min(nowMs + cacheTtlSec * 1000, validUntil), nowMs);
  return allowed;
}

export function cloudFetcher(env: AuthEnv): typeof fetch {
  const service = env.CLOUD_VERIFY_SERVICE;
  if (!service) return fetch;
  return (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set("Host", url.host);
    return service.fetch(input, { ...init, headers });
  };
}

function cloudRelayHeaders(secret: string, nodeId?: string): Record<string, string> {
  return {
    Authorization: `Bearer ${secret}`,
    "Content-Type": "application/json",
    Accept: "application/json",
    ...(nodeId && { "X-Relay-Node-Id": nodeId }),
  };
}

export function callOfficialCloud(
  env: AuthEnv, node: OfficialRelayNode, path: string, body: object
): Promise<Response> {
  return cloudFetcher(env)(new URL(`/api/relay/v2/${path}`, node.cloud_url), {
    method: "POST",
    headers: cloudRelayHeaders(node.node_credential, node.node_id),
    body: JSON.stringify(body),
    redirect: "manual",
    signal: AbortSignal.timeout(CLOUD_VERIFY_TIMEOUT_MS),
  });
}

export type CloudReserveOutcome =
  | { ok: true; monthStartMs: number | null }
  | { ok: false; clearIntent: boolean; response: Response };

export async function reserveCloudTransfer(
  env: AuthEnv,
  keyHash: string,
  bytes: number,
  reservationId: string = crypto.randomUUID(),
): Promise<CloudReserveOutcome> {
  const unavailable = () => Response.json({ error: "quota_unavailable" }, { status: 503 });
  const verifyUrl = env.CLOUD_VERIFY_URL?.trim();
  const verifySecret = env.CLOUD_VERIFY_SECRET?.trim();
  if (!verifyUrl || !verifySecret) {
    return { ok: false, clearIntent: false, response: unavailable() };
  }

  try {
    const send = cloudFetcher(env);
    const response = await timeRelayStep("cloud_quota", () => send(verifyUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${verifySecret}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        key_hash: keyHash,
        reservation: { id: reservationId, bytes },
      }),
      signal: AbortSignal.timeout(CLOUD_VERIFY_TIMEOUT_MS),
    }));
    const result = await response.json().catch(() => ({})) as {
      reserved?: unknown;
      month_start_ms?: unknown;
      error?: unknown;
    };
    if (response.ok && result?.reserved === true) {
      const monthStartMs =
        typeof result.month_start_ms === "number" &&
        Number.isSafeInteger(result.month_start_ms) &&
        result.month_start_ms >= 0
          ? result.month_start_ms
          : null;
      return { ok: true, monthStartMs };
    }
    if (response.status === 429 && result?.error === "monthly_quota_exceeded") {
      const headers = new Headers();
      const retryAfter = response.headers.get("Retry-After");
      if (retryAfter) headers.set("Retry-After", retryAfter);
      return {
        ok: false,
        clearIntent: true,
        response: Response.json({ error: result.error }, { status: 429, headers }),
      };
    }
    if (response.status === 401 && result?.error === "invalid_or_revoked") {
      // Cloud validates key state before checking existing reservation UUIDs, so preserve intent for same-account retries.
      return {
        ok: false,
        clearIntent: false,
        response: Response.json({ error: "unauthorized" }, { status: 401 }),
      };
    }
    if (response.status === 413 && result?.error === "transfer_too_large") {
      return {
        ok: false,
        clearIntent: true,
        response: Response.json({ error: "payload_too_large" }, { status: 413 }),
      };
    }
    if (response.status === 409) {
      const errCode = typeof result?.error === "string" && result.error.length > 0 ? result.error : "conflict";
      // Preserve intent so conflicts never wipe the durable reservation_id mapping.
      return {
        ok: false,
        clearIntent: false,
        response: Response.json({ error: errCode }, { status: 409 }),
      };
    }
    if (response.status === 503 && result?.error === "quota_handoff_in_progress") {
      const headers = new Headers();
      const retryAfter = response.headers.get("Retry-After");
      if (retryAfter) headers.set("Retry-After", retryAfter);
      return {
        ok: false,
        clearIntent: false,
        response: Response.json({ error: "quota_handoff_in_progress" }, { status: 503, headers }),
      };
    }
  } catch {
    return { ok: false, clearIntent: false, response: unavailable() };
  }
  return { ok: false, clearIntent: false, response: unavailable() };
}

export function parseAllowedPubKeys(csv: string | undefined): Set<string> | null {
  if (!csv || !csv.trim()) {
    return null;
  }
  const out = new Set<string>();
  for (const part of csv.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const raw = base64UrlDecode(trimmed);
    if (raw && raw.length === 32) {
      out.add(base64UrlEncode(raw));
    }
  }
  return out.size > 0 ? out : null;
}

export function isPubKeyAllowed(pubKey: string, allowed: Set<string> | null): boolean {
  if (!allowed || allowed.size === 0) {
    return true;
  }
  return allowed.has(pubKey);
}
