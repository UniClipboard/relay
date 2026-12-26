// SPDX-License-Identifier: AGPL-3.0-only

import { env, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import vector from "../../../vectors/hybrid-relay-v1.json";
import { clearCloudVerifyCache } from "../src/auth";
import {
  base64UrlEncode,
  bytesToHex,
  concatBytes,
  deriveMailboxId,
  encodeSingleFrame,
  type Envelope,
  GCM_TAG_SIZE,
  ownerAuthPayload,
  sha256,
  SINGLE_CHUNK_THRESHOLD,
  tokenHashHex,
  utf8Bytes,
} from "../src/crypto";
import worker, { clearAuthorityCache } from "../src/index";
import { S3Client, S3Error } from "../src/s3";
import { acceptTestWebSocket } from "./ws-helper";

const ORIGIN = "http://example.com";
const OFFICIAL_ORIGIN = "https://relay.uniclipboard.app";
const MOCK_S3_ORIGIN = "https://mock-s3.example";
const MOCK_CN_S3_ORIGIN = "https://unic-cn-bucket.mock-cos-cn.example";
const DIRECT_CONTENT_TYPE = "application/vnd.unic.relay-direct-v1";
const DIRECT_CAP_HEADER = "X-Unic-Relay-Direct-Max-Bytes";
const MAX_DIRECT_BYTES = SINGLE_CHUNK_THRESHOLD + GCM_TAG_SIZE;

async function generateOwner(origin = ORIGIN) {
  const keyPair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = new Uint8Array((await crypto.subtle.exportKey("raw", keyPair.publicKey)) as ArrayBuffer);
  const mailboxId = (await deriveMailboxId(origin, pub))!;
  return { priv: keyPair.privateKey, pub, mailboxId };
}

async function signOwnerHeaders(
  owner: { priv: CryptoKey; pub: Uint8Array },
  method: string,
  pathAndQuery: string,
  body: Uint8Array = new Uint8Array(0),
  nonce = crypto.randomUUID(),
  origin = ORIGIN
): Promise<Record<string, string>> {
  const ts = String(Math.floor(Date.now() / 1000));
  const bodyDigest = await sha256(body);
  const payload = ownerAuthPayload(origin, method, pathAndQuery, ts, nonce, bodyDigest)!;
  const full = concatBytes(utf8Bytes("unic/relay-auth/v1\0"), payload);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", owner.priv, full));
  return {
    "X-Unic-PubKey": base64UrlEncode(owner.pub),
    "X-Unic-Timestamp": ts,
    "X-Unic-Nonce": nonce,
    "X-Unic-Sig": base64UrlEncode(sig),
  };
}

async function makeDirectEnvelope(ciphertext: Uint8Array, overrides: Partial<Envelope> = {}): Promise<Envelope> {
  const now = Date.now();
  const digest = base64UrlEncode(await sha256(ciphertext));
  return {
    ...vector.transfer.envelope,
    transfer_id: crypto.randomUUID().replaceAll("-", ""),
    created_ms: now,
    expires_ms: now + 60_000,
    total_chunks: 1,
    chunk_size: Math.min(Math.max(ciphertext.byteLength, 1), SINGLE_CHUNK_THRESHOLD),
    total_ciphertext_bytes: ciphertext.byteLength,
    chunk_hashes: [digest],
    ...overrides,
  };
}

describe("Cloudflare Worker Single-RTT Direct Upload & Commit Optimizations", () => {
  const globalObjects = new Map<string, Uint8Array>();
  const globalETags = new Map<string, string>();
  const cnObjects = new Map<string, Uint8Array>();
  let s3Counts = { put: 0, copy: 0, head: 0, get: 0, del: 0 };
  let lastCopyIfMatch: string | null = null;
  let nextGlobalPutETag: string | null = null;
  let failNextS3Put: ((req: Request) => Promise<Response | void>) | null = null;
  let cloudHandler: ((req: Request) => Promise<Response>) | null = null;

  async function objectETag(obj: Uint8Array): Promise<string> {
    return `"${bytesToHex(await sha256(obj))}"`;
  }

  async function handleMockS3(req: Request, url: URL): Promise<Response> {
    const store = url.origin === MOCK_CN_S3_ORIGIN ? cnObjects : globalObjects;
    const etagFor = async (path: string, obj: Uint8Array) =>
      url.origin === MOCK_S3_ORIGIN && globalETags.has(path) ? `"${globalETags.get(path)!}"` : objectETag(obj);
    if (req.method === "PUT") {
      const copySource = req.headers.get("x-amz-copy-source");
      if (copySource) {
        s3Counts.copy++;
        lastCopyIfMatch = req.headers.get("x-amz-copy-source-if-match");
        const bucketPrefix = "/unic-cn-bucket";
        const sourcePath =
          url.origin === MOCK_CN_S3_ORIGIN && copySource.startsWith(`${bucketPrefix}/`)
            ? copySource.slice(bucketPrefix.length)
            : copySource;
        const src = store.get(sourcePath);
        if (!src) return new Response(null, { status: 404 });
        if (lastCopyIfMatch !== (await etagFor(sourcePath, src))) {
          return new Response(null, { status: 412 });
        }
        store.set(url.pathname, src.slice());
        if (url.origin === MOCK_S3_ORIGIN && globalETags.has(sourcePath)) {
          globalETags.set(url.pathname, globalETags.get(sourcePath)!);
        }
        return new Response(`<CopyObjectResult><ETag>${await etagFor(sourcePath, src)}</ETag></CopyObjectResult>`);
      }
      s3Counts.put++;
      const failure = await failNextS3Put?.(req);
      if (failure) return failure;
      const obj = new Uint8Array(await req.arrayBuffer());
      store.set(url.pathname, obj);
      if (url.origin === MOCK_S3_ORIGIN && nextGlobalPutETag) {
        globalETags.set(url.pathname, nextGlobalPutETag);
      } else if (url.origin === MOCK_S3_ORIGIN) {
        globalETags.delete(url.pathname);
      }
      return new Response(null, { status: 200, headers: { ETag: await etagFor(url.pathname, obj) } });
    }
    if (req.method === "HEAD") {
      s3Counts.head++;
      const obj = store.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(null, {
        status: 200,
        headers: { "Content-Length": String(obj.byteLength), ETag: await etagFor(url.pathname, obj) },
      });
    }
    if (req.method === "GET") {
      s3Counts.get++;
      const obj = store.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(obj, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
    }
    if (req.method === "DELETE") {
      s3Counts.del++;
      store.delete(url.pathname);
      if (url.origin === MOCK_S3_ORIGIN) globalETags.delete(url.pathname);
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  }

  beforeEach(async () => {
    globalObjects.clear();
    globalETags.clear();
    cnObjects.clear();
    s3Counts = { put: 0, copy: 0, head: 0, get: 0, del: 0 };
    lastCopyIfMatch = null;
    nextGlobalPutETag = null;
    failNextS3Put = null;
    cloudHandler = null;
    clearCloudVerifyCache();
    clearAuthorityCache();

    const origFetch = globalThis.fetch.bind(globalThis);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (url.origin === MOCK_S3_ORIGIN || url.origin === MOCK_CN_S3_ORIGIN) {
        return handleMockS3(req, url);
      }
      if (url.origin === "https://mock-cloud.example" && cloudHandler) {
        return cloudHandler(req);
      }
      return origFetch(input, init);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function setupMailbox(workerEnv: Env = env, origin = ORIGIN, relayKey?: string) {
    const owner = await generateOwner(origin);
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const deliveryToken = `dt_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(deliveryToken);

    const call = (path: string, init: RequestInit, country = "US") => {
      const headers = new Headers(init.headers);
      if (relayKey && !headers.has("X-Unic-Relay-Key")) {
        headers.set("X-Unic-Relay-Key", relayKey);
      }
      const req = new Request(`${origin}${path}`, { ...init, headers });
      Object.defineProperty(req, "cf", { value: { country }, configurable: true });
      return worker.fetch(req, workerEnv);
    };
    const ownerCall = async (method: string, path: string, extraHeaders: Record<string, string> = {}) =>
      call(path, {
        method,
        headers: {
          ...(await signOwnerHeaders(owner, method, path, new Uint8Array(0), crypto.randomUUID(), origin)),
          ...extraHeaders,
        },
      });

    const reg = await ownerCall("PUT", `${mbPath}/senders/${tokHash}`);
    expect(reg.status).toBe(204);
    expect(reg.headers.get(DIRECT_CAP_HEADER)).toBe(String(MAX_DIRECT_BYTES));

    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    return { owner, mbPath, deliveryToken, call, ownerCall, stub };
  }

  it("advertises the effective lifetime only on self-hosted Worker responses", async () => {
    const ttl = "X-Unic-Relay-TTL";
    const configured = Object.assign({}, env, {
      HYPER_DEFAULT_TTL_SEC: "3456000",
      HYPER_MAX_TTL_SEC: "2592000",
      RELAY_ACCESS_KEY: "instance-test",
    });
    for (const method of ["GET", "HEAD"]) {
      const health = await worker.fetch(new Request(`${ORIGIN}/healthz`, { method }), configured);
      expect(health.headers.get(ttl)).toBe("2592000");
    }
    const fx = await setupMailbox(configured, ORIGIN, configured.RELAY_ACCESS_KEY);
    const list = await fx.ownerCall("GET", `${fx.mbPath}/transfers`);
    expect(list.status).toBe(200);
    expect(list.headers.get(ttl)).toBe("2592000");
    const events = await fx.ownerCall("GET", `${fx.mbPath}/events`, { Upgrade: "websocket" });
    const ws = acceptTestWebSocket(events);
    try {
      expect(events.headers.get(ttl)).toBe("2592000");
    } finally {
      ws.close();
    }
    const official = await setupMailbox(env, OFFICIAL_ORIGIN);
    const officialList = await official.ownerCall("GET", `${official.mbPath}/transfers`);
    expect(officialList.status).toBe(200);
    expect(officialList.headers.has(ttl)).toBe(false);
    for (const health of [
      await worker.fetch(new Request(`${OFFICIAL_ORIGIN}/healthz`), env),
      await worker.fetch(new Request(`${ORIGIN}/healthz`), { ...env, RELAY_MANAGEMENT_KEY: "managed" }),
      await worker.fetch(new Request(`${ORIGIN}/healthz`), { ...env, CLOUD_VERIFY_URL: "https://cloud.example/verify" }),
    ]) {
      expect(health.status).toBe(200);
      expect(health.headers.has(ttl)).toBe(false);
    }
  });

  it("uploads and commits a 1 MiB transfer in 1 RTT with 1 PUT, 0 HEAD, 0 COPY, and pushes a live download grant", async () => {
    const health = await worker.fetch(new Request(`${ORIGIN}/healthz`), env);
    expect(health.status).toBe(200);
    expect(health.headers.get("X-Unic-Relay-TTL")).toBe("600");
    expect(health.headers.get(DIRECT_CAP_HEADER)).toBe(String(MAX_DIRECT_BYTES));

    const headHealth = await worker.fetch(new Request(`${ORIGIN}/healthz`, { method: "HEAD" }), env);
    expect(headHealth.status).toBe(200);
    expect(headHealth.headers.get(DIRECT_CAP_HEADER)).toBe(String(MAX_DIRECT_BYTES));
    expect(await headHealth.text()).toBe("");

    const fx = await setupMailbox();
    const wsResp = await fx.ownerCall("GET", `${fx.mbPath}/events?notification_ack=1`, { Upgrade: "websocket" });
    expect(wsResp.status).toBe(101);
    expect(wsResp.headers.get(DIRECT_CAP_HEADER)).toBe(String(MAX_DIRECT_BYTES));
    const ws = acceptTestWebSocket(wsResp);

    try {
      const payload = new Uint8Array(1024 * 1024);
      for (let i = 0; i < payload.length; i += 4096) payload[i] = (i >>> 12) & 0xff;
      const envelope = await makeDirectEnvelope(payload);
      failNextS3Put = async (request) => {
        const signedHeaders = /SignedHeaders=([^,]+)/.exec(request.headers.get("Authorization") ?? "")?.[1];
        expect(signedHeaders).toBe("content-length;host;x-amz-content-sha256;x-amz-date");
      };

      const createRes = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${fx.deliveryToken}`,
          "Content-Type": DIRECT_CONTENT_TYPE,
        },
        body: encodeSingleFrame(envelope, payload),
      });
      expect(createRes.status).toBe(200);
      expect(createRes.headers.get("X-Unic-Relay-TTL")).toBe("600");
      const created = await createRes.json<{
        transfer_id: string;
        upload_mode: string;
        upload_urls?: unknown[];
      }>();
      expect(created.transfer_id).toBe(envelope.transfer_id);
      expect(created.upload_mode).toBe("direct");
      expect(created.upload_urls).toBeUndefined();

      // Single PUT, zero HEAD, zero COPY!
      expect(s3Counts).toEqual({ put: 1, copy: 0, head: 0, get: 0, del: 0 });
      expect(globalObjects.size).toBe(1);

      // Receiver gets transfer_announced (available_bitmap: "AQ") and chunk_ready with download_grant.
      const announced = await ws.nextEvent();
      expect(announced.event).toBe("transfer_announced");
      expect(announced.data.transfer_id).toBe(envelope.transfer_id);
      expect(announced.data.available_bitmap).toBe("AQ");

      const ready = await ws.nextEvent<{
        transfer_id: string;
        chunk_index: number;
        available_bitmap: string;
        notification_id?: string;
        download_grant?: { method: string; url: string; size: number };
      }>();
      expect(ready.event).toBe("chunk_ready");
      expect(ready.data.transfer_id).toBe(envelope.transfer_id);
      expect(ready.data.chunk_index).toBe(0);
      expect(ready.data.available_bitmap).toBe("AQ");
      expect(ready.data.notification_id).toMatch(/^[0-9a-f]{32}$/);
      expect(ready.data.download_grant?.method).toBe("GET");
      expect(ready.data.download_grant?.size).toBe(payload.byteLength);

      // Download via live grant works and matches byte-for-byte.
      const dl = await fetch(ready.data.download_grant!.url);
      expect(dl.status).toBe(200);
      expect(new Uint8Array(await dl.arrayBuffer())).toEqual(payload);

      // Offline catch-up GET /transfers + GET /chunks/0 also works.
      const listRes = await fx.ownerCall("GET", `${fx.mbPath}/transfers`);
      expect(listRes.status).toBe(200);
      const listJson = await listRes.json<{ transfers: Array<{ transfer_id: string; available_bitmap: string }> }>();
      expect(listJson.transfers).toEqual([
        expect.objectContaining({ transfer_id: envelope.transfer_id, available_bitmap: "AQ" }),
      ]);
      const grantRes = await fx.ownerCall("GET", `${fx.mbPath}/transfers/${envelope.transfer_id}/chunks/0`);
      expect(grantRes.status).toBe(200);
      const grant = await grantRes.json<{ method: string; url: string; size: number }>();
      expect(grant.size).toBe(payload.byteLength);

      // ACK cleans up object storage.
      expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envelope.transfer_id}/ack`)).status).toBe(204);
      expect(globalObjects.size).toBe(0);
    } finally {
      await ws.close();
    }
  });

  it("downgrades gracefully to presigned in the same RTT when direct storage PUT fails transiently", async () => {
    const fx = await setupMailbox(env, OFFICIAL_ORIGIN);
    const payload = utf8Bytes("direct-upload-transient-storage-failure-payload");
    const envelope = await makeDirectEnvelope(payload);

    failNextS3Put = async () => new Response(null, { status: 503 });

    const createRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${fx.deliveryToken}`,
        "Content-Type": DIRECT_CONTENT_TYPE,
      },
      body: encodeSingleFrame(envelope, payload),
    });
    expect(createRes.status).toBe(200);
    const created = await createRes.json<{
      transfer_id: string;
      upload_mode: string;
      upload_urls: Array<{ index: number; url: string }>;
      relay_upload_fallback?: boolean;
    }>();
    expect(created.upload_mode).toBe("presigned");
    expect(created.upload_urls).toHaveLength(1);
    expect(created.relay_upload_fallback).toBe(true);

    // Sender completes using the returned presigned URL + commit.
    failNextS3Put = null;
    expect((await fetch(created.upload_urls[0].url, { method: "PUT", body: payload })).status).toBe(200);
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers/${envelope.transfer_id}/chunks/0/commit`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}` },
        })
      ).status
    ).toBe(204);
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envelope.transfer_id}/ack`)).status).toBe(204);
    expect(globalObjects.size).toBe(0);
  });

  it("rejects invalid, corrupted, multi-chunk, and oversized direct frames before quota deduction", async () => {
    const PROJECTION_SECRET = "test-direct-projection-secret";
    const subject = `usr_direct_quota_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_direct_quota_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const localEnv: Env = {
      ...env,
      CLOUD_VERIFY_URL: "https://mock-cloud.example/api/relay/v2/keys/verify",
      CLOUD_PROJECTION_SECRET: PROJECTION_SECRET,
      CLOUD_VERIFY_SECRET: "unused",
    };
    const nowDate = new Date();
    const curMonthStartMs = Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), 1, 0, 0, 0, 0);

    await runInDurableObject(env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global")), (_inst, state) => {
      state.storage.sql.exec("DELETE FROM staged_accounts");
      state.storage.sql.exec("DELETE FROM staged_credentials");
      state.storage.sql.exec("DELETE FROM staged_reservations");
      state.storage.sql.exec("DELETE FROM known_subjects");
      state.storage.sql.exec(
        `INSERT OR REPLACE INTO authority_state (
          id, mode, auth_source, authority_epoch, staged_epoch, staged_month_start_ms,
          staged_expected_accounts, staged_expected_credentials, staged_expected_reservations,
          drained_epoch, updated_at_ms
        ) VALUES (1, 'cloud', 'cloud', 0, NULL, NULL, NULL, NULL, NULL, NULL, 0)`
      );
    });

    const internal = (path: string, method: string, body: unknown) =>
      worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}${path}`, {
          method,
          headers: { Authorization: `Bearer ${PROJECTION_SECRET}`, "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }),
        localEnv
      );

    expect(
      (
        await internal("/_internal/authority/prepare", "POST", {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: curMonthStartMs,
          expected_accounts: 1,
          expected_credentials: 1,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await internal("/_internal/projection", "POST", {
          handoff_epoch: 1,
          events: [
            { kind: "account", subject, quota_bytes: 10 * 1024 * 1024, used_bytes: 0, month_start_ms: curMonthStartMs, revision: 1, handoff_epoch: 1 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: Date.now() + 3600_000, max_transfer_bytes: 10 * 1024 * 1024, revoked: false, revision: 1, handoff_epoch: 1 },
          ],
        })
      ).status
    ).toBe(200);
    expect((await internal("/_internal/authority/activate", "POST", { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    const fx = await setupMailbox(localEnv, OFFICIAL_ORIGIN, rawKey);
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const readUsedBytes = async () =>
      runInDurableObject(acctStub, (_inst, state) =>
        state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").toArray()[0]?.used_bytes ?? 0
      );

    const ct = utf8Bytes("direct-validation-bytes");
    const validEnv = await makeDirectEnvelope(ct);

    // 1. Malformed frame -> 400.
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
          body: new Uint8Array([0, 0, 0, 99, 1, 2]),
        })
      ).status
    ).toBe(400);

    // 2. Hash mismatch -> 400.
    const badCt = ct.slice();
    badCt[0] ^= 0xff;
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
          body: encodeSingleFrame(validEnv, badCt),
        })
      ).status
    ).toBe(400);

    // 3. Multi-chunk -> 400.
    const multiEnv = await makeDirectEnvelope(ct, {
      total_chunks: 2,
      chunk_size: 256 * 1024,
      chunk_hashes: [validEnv.chunk_hashes[0], validEnv.chunk_hashes[0]],
    });
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
          body: encodeSingleFrame(multiEnv, ct),
        })
      ).status
    ).toBe(400);

    // 4. Oversized (> 2 MiB + 16 B) -> 413.
    const tooBig = new Uint8Array(MAX_DIRECT_BYTES + 1);
    const tooBigEnv = await makeDirectEnvelope(tooBig, { chunk_size: SINGLE_CHUNK_THRESHOLD });
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
          body: encodeSingleFrame(tooBigEnv, tooBig),
        })
      ).status
    ).toBe(413);

    // 4b. Undersized (< GCM_TAG_SIZE) -> 400 size_mismatch before quota deduction.
    const tooSmall = new Uint8Array(GCM_TAG_SIZE - 1);
    const tooSmallEnv = await makeDirectEnvelope(tooSmall);
    const tooSmallRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(tooSmallEnv, tooSmall),
    });
    expect(tooSmallRes.status).toBe(400);
    expect((await tooSmallRes.json<{ error: string }>()).error).toBe("size_mismatch");

    expect(await readUsedBytes()).toBe(0);

    // 5. Valid direct create charges once; duplicate returns 409 without double-charging.
    const okRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(validEnv, ct),
    });
    expect(okRes.status).toBe(200);
    expect((await okRes.json<{ upload_mode: string }>()).upload_mode).toBe("direct");
    expect(await readUsedBytes()).toBe(ct.byteLength);

    const dupRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(validEnv, ct),
    });
    expect(dupRes.status).toBe(409);
    expect(await readUsedBytes()).toBe(ct.byteLength);

    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${validEnv.transfer_id}/ack`)).status).toBe(204);
  });

  it("cuts presigned commit to 1 HEAD + 1 COPY (0 post-copy HEAD) and fallback commit to 0 HEAD + 0 COPY", async () => {
    const fx = await setupMailbox(env, OFFICIAL_ORIGIN);
    const payload = utf8Bytes("commit-rtt-reduction-payload");

    // 1. Presigned commit: 1 HEAD + 1 COPY, no second HEAD.
    const envPresigned = await makeDirectEnvelope(payload);
    const createP = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": "application/json" },
      body: JSON.stringify(envPresigned),
    });
    const { upload_urls } = await createP.json<{ upload_urls: Array<{ url: string }> }>();
    expect((await fetch(upload_urls[0].url, { method: "PUT", body: payload })).status).toBe(200);
    s3Counts = { put: 0, copy: 0, head: 0, get: 0, del: 0 };

    expect(
      (
        await fx.call(`${fx.mbPath}/transfers/${envPresigned.transfer_id}/chunks/0/commit`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}` },
        })
      ).status
    ).toBe(204);
    expect(s3Counts).toEqual({ put: 0, copy: 1, head: 1, get: 0, del: 0 });
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envPresigned.transfer_id}/ack`)).status).toBe(204);

    // 2. Fallback commit: 0 HEAD + 0 COPY (etag captured at fallback PUT).
    const envFallback = await makeDirectEnvelope(payload);
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": "application/json" },
          body: JSON.stringify(envFallback),
        })
      ).status
    ).toBe(200);
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers/${envFallback.transfer_id}/chunks/0/upload`, {
          method: "PUT",
          headers: { Authorization: `Bearer ${fx.deliveryToken}` },
          body: payload,
        })
      ).status
    ).toBe(204);
    s3Counts = { put: 0, copy: 0, head: 0, get: 0, del: 0 };

    expect(
      (
        await fx.call(`${fx.mbPath}/transfers/${envFallback.transfer_id}/chunks/0/commit`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}` },
        })
      ).status
    ).toBe(204);
    expect(s3Counts).toEqual({ put: 0, copy: 0, head: 0, get: 0, del: 0 });
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envFallback.transfer_id}/ack`)).status).toBe(204);
  });

  it("cleans up edge-uploaded direct object when MAILBOX_DO rejects finalize (revoked sender or duplicate transfer)", async () => {
    const fx = await setupMailbox();
    const payload = utf8Bytes("direct-finalize-rejected-cleanup-payload");
    const envelope = await makeDirectEnvelope(payload);

    // 1. First upload succeeds.
    const okRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(envelope, payload),
    });
    expect(okRes.status).toBe(200);
    expect(globalObjects.size).toBe(1);

    // 2. Duplicate transfer_id fails at DO finalize (409) and Edge Worker deletes its newly uploaded object.
    const dupRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(envelope, payload),
    });
    expect(dupRes.status).toBe(409);
    expect(globalObjects.size).toBe(1); // Only the original transfer's object remains.

    // 3. Revoke sender and attempt another direct upload -> 403 and zero leaked objects.
    const tokHash = await tokenHashHex(fx.deliveryToken);
    expect((await fx.ownerCall("DELETE", `${fx.mbPath}/senders/${tokHash}`)).status).toBe(204);
    const envRevoked = await makeDirectEnvelope(payload);
    const revokedRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(envRevoked, payload),
    });
    expect(revokedRes.status).toBe(403);
    expect(globalObjects.size).toBe(1);

    // ACK original transfer -> 0 objects left.
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envelope.transfer_id}/ack`)).status).toBe(204);
    expect(globalObjects.size).toBe(0);
  });

  it("streams direct ciphertext straight to R2_BUCKET at the Edge Worker without sending ciphertext bytes to MAILBOX_DO", async () => {
    const r2Store = new Map<string, { body: Uint8Array; etag: string }>();
    let r2PutCalls = 0;
    const mockR2 = {
      async put(key: string, value: ReadableStream<Uint8Array> | Uint8Array, opts?: { sha256?: string }) {
        r2PutCalls++;
        const buf =
          value instanceof Uint8Array
            ? value.slice()
            : new Uint8Array(await new Response(value).arrayBuffer());
        const digestHex = bytesToHex(await sha256(buf));
        expect(opts?.sha256).toBe(digestHex);
        r2Store.set(key, { body: buf, etag: digestHex });
        return { key, size: buf.byteLength, etag: `"${digestHex}"` };
      },
      async head(key: string) {
        const entry = r2Store.get(key);
        if (!entry) return null;
        return { key, size: entry.body.byteLength, etag: `"${entry.etag}"` };
      },
      async delete(key: string) {
        r2Store.delete(key);
      },
    } as unknown as R2Bucket;

    const doRequestSizes: number[] = [];
    const proxiedMailboxDo = {
      idFromName: (name: string) => env.MAILBOX_DO.idFromName(name),
      get: (id: DurableObjectId) => {
        const stub = env.MAILBOX_DO.get(id);
        return {
          fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = input instanceof Request ? input : new Request(input, init);
            if (req.headers.get("X-Internal-Direct-Uploaded") === "1") {
              const cloned = req.clone();
              const bodyBytes = await cloned.arrayBuffer();
              doRequestSizes.push(bodyBytes.byteLength);
            }
            return stub.fetch(req);
          },
        };
      },
    } as unknown as Env["MAILBOX_DO"];

    const edgeEnv: Env = { ...env, R2_BUCKET: mockR2, MAILBOX_DO: proxiedMailboxDo };
    const fx = await setupMailbox(edgeEnv);
    const payload = new Uint8Array(512 * 1024);
    for (let i = 0; i < payload.length; i += 1024) payload[i] = (i >>> 10) & 0xff;
    const envelope = await makeDirectEnvelope(payload);

    const res = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(envelope, payload),
    });
    expect(res.status).toBe(200);
    expect((await res.json<{ upload_mode: string }>()).upload_mode).toBe("direct");

    // Edge Worker streamed straight to R2_BUCKET with 0 S3 HTTP PUTs and sent only tiny metadata JSON to MAILBOX_DO.
    expect(r2PutCalls).toBe(1);
    expect(s3Counts).toEqual({ put: 0, copy: 0, head: 0, get: 0, del: 0 });
    expect(doRequestSizes).toHaveLength(1);
    expect(doRequestSizes[0]).toBeLessThan(4096);
    expect(r2Store.size).toBe(1);
  });

  it("uses native R2Bucket binding for put/head/delete when bound on global profile with zero S3 HTTP calls", async () => {
    const r2Store = new Map<string, { body: Uint8Array; etag: string }>();
    const r2Calls = { put: 0, head: 0, del: 0 };
    const mockR2 = {
      async put(key: string, value: Uint8Array, opts?: { sha256?: string }) {
        r2Calls.put++;
        const digestHex = bytesToHex(await sha256(value));
        expect(opts?.sha256).toBe(digestHex);
        r2Store.set(key, { body: value.slice(), etag: digestHex });
        return { key, size: value.byteLength, etag: `"${digestHex}"` };
      },
      async head(key: string) {
        r2Calls.head++;
        const entry = r2Store.get(key);
        if (!entry) return null;
        return { key, size: entry.body.byteLength, etag: `"${entry.etag}"` };
      },
      async delete(key: string) {
        r2Calls.del++;
        r2Store.delete(key);
      },
    } as unknown as R2Bucket;

    const client = new S3Client(
      {
        endpoint: MOCK_S3_ORIGIN,
        region: "auto",
        bucket: "unic-global-bucket",
        accessKeyId: "AK",
        secretAccessKey: "SK",
        forcePathStyle: true,
        keyPrefix: "mailboxes",
        presignTtlSec: 300,
      },
      mockR2
    );

    const body = utf8Bytes("native-r2-binding-fast-path");
    const digest = await sha256(body);
    const key = client.objectKey("a".repeat(32), "0".repeat(32), 0);

    const etag = await client.putObject(key, body, digest);
    expect(etag).toBe(bytesToHex(digest));
    const head = await client.headObject(key);
    expect(head).toEqual({ size: body.byteLength, etag: bytesToHex(digest) });
    await client.deleteObject(key);
    expect(await client.headObject(key)).toBeNull();

    expect(r2Calls).toEqual({ put: 1, head: 2, del: 1 });
    expect(s3Counts).toEqual({ put: 0, copy: 0, head: 0, get: 0, del: 0 });
  });

  it("rejects permanent 403 direct storage errors without presigned downgrade and recovers pending direct uploads on matching retry without double-charging", async () => {
    const PROJECTION_SECRET = "test-direct-recovery-secret";
    const subject = `usr_direct_rec_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_direct_rec_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const localEnv: Env = {
      ...env,
      CLOUD_VERIFY_URL: "https://mock-cloud.example/api/relay/v2/keys/verify",
      CLOUD_PROJECTION_SECRET: PROJECTION_SECRET,
      CLOUD_VERIFY_SECRET: "unused",
    };
    const nowDate = new Date();
    const curMonthStartMs = Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), 1, 0, 0, 0, 0);

    await runInDurableObject(env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global")), (_inst, state) => {
      state.storage.sql.exec("DELETE FROM staged_accounts");
      state.storage.sql.exec("DELETE FROM staged_credentials");
      state.storage.sql.exec("DELETE FROM staged_reservations");
      state.storage.sql.exec("DELETE FROM known_subjects");
      state.storage.sql.exec(
        `INSERT OR REPLACE INTO authority_state (
          id, mode, auth_source, authority_epoch, staged_epoch, staged_month_start_ms,
          staged_expected_accounts, staged_expected_credentials, staged_expected_reservations,
          drained_epoch, updated_at_ms
        ) VALUES (1, 'cloud', 'cloud', 0, NULL, NULL, NULL, NULL, NULL, NULL, 0)`
      );
    });

    const internal = (path: string, method: string, body: unknown) =>
      worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}${path}`, {
          method,
          headers: { Authorization: `Bearer ${PROJECTION_SECRET}`, "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }),
        localEnv
      );

    expect(
      (
        await internal("/_internal/authority/prepare", "POST", {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: curMonthStartMs,
          expected_accounts: 1,
          expected_credentials: 1,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await internal("/_internal/projection", "POST", {
          handoff_epoch: 1,
          events: [
            { kind: "account", subject, quota_bytes: 10 * 1024 * 1024, used_bytes: 0, month_start_ms: curMonthStartMs, revision: 1, handoff_epoch: 1 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: Date.now() + 3600_000, max_transfer_bytes: 10 * 1024 * 1024, revoked: false, revision: 1, handoff_epoch: 1 },
          ],
        })
      ).status
    ).toBe(200);
    expect((await internal("/_internal/authority/activate", "POST", { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    const fx = await setupMailbox(localEnv, OFFICIAL_ORIGIN, rawKey);
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const readUsedBytes = async () =>
      runInDurableObject(acctStub, (_inst, state) =>
        state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").toArray()[0]?.used_bytes ?? 0
      );

    // Case A: Permanent 403 fails at Edge BEFORE quota deduction -> 502 storage_error, 0 quota charged -> retry succeeds and charges once.
    const payloadA = utf8Bytes("direct-permanent-403-recovery-payload-A");
    const envA = await makeDirectEnvelope(payloadA);
    failNextS3Put = async () => new Response(null, { status: 403 });

    const failRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(envA, payloadA),
    });
    expect(failRes.status).toBe(502);
    expect((await failRes.json<{ error: string }>()).error).toBe("storage_error");
    expect(await readUsedBytes()).toBe(0);

    // Retry after storage recovers succeeds and charges quota exactly once.
    failNextS3Put = null;
    const resumeRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
      body: encodeSingleFrame(envA, payloadA),
    });
    expect(resumeRes.status).toBe(200);
    expect((await resumeRes.json<{ upload_mode: string }>()).upload_mode).toBe("direct");
    expect(await readUsedBytes()).toBe(payloadA.byteLength);

    // Completed duplicate is rejected with 409 without double-charging.
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
          body: encodeSingleFrame(envA, payloadA),
        })
      ).status
    ).toBe(409);
    expect(await readUsedBytes()).toBe(payloadA.byteLength);

    // Case B: Permanent 403 followed by JSON presigned retry charges quota once.
    const payloadB = utf8Bytes("direct-permanent-403-presigned-recovery-B");
    const envB = await makeDirectEnvelope(payloadB);
    failNextS3Put = async () => new Response(null, { status: 403 });
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": DIRECT_CONTENT_TYPE },
          body: encodeSingleFrame(envB, payloadB),
        })
      ).status
    ).toBe(502);
    expect(await readUsedBytes()).toBe(payloadA.byteLength);

    failNextS3Put = null;
    const presignRetry = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": "application/json" },
      body: JSON.stringify(envB),
    });
    expect(presignRetry.status).toBe(200);
    const presignBody = await presignRetry.json<{ upload_mode: string; upload_urls: Array<{ url: string }> }>();
    expect(presignBody.upload_mode).toBe("presigned");
    expect(presignBody.upload_urls).toHaveLength(1);
    expect(await readUsedBytes()).toBe(payloadA.byteLength + payloadB.byteLength);

    // Subsequent duplicate after transitioning to presigned returns 409.
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": "application/json" },
          body: JSON.stringify(envB),
        })
      ).status
    ).toBe(409);

    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envA.transfer_id}/ack`)).status).toBe(204);
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envB.transfer_id}/ack`)).status).toBe(204);
  });

  it("bounds native R2 putObject with a deadline and returns 408 so fallback cleanup can remove late writes", async () => {
    let resolveLatePut!: (obj: R2Object) => void;
    const mockR2 = {
      put: () => new Promise<R2Object>((resolve) => { resolveLatePut = resolve; }),
      head: async () => null,
      delete: async () => undefined,
    } as unknown as R2Bucket;

    const client = new S3Client(
      {
        endpoint: MOCK_S3_ORIGIN,
        region: "auto",
        bucket: "unic-global-bucket",
        accessKeyId: "AK",
        secretAccessKey: "SK",
        forcePathStyle: true,
        keyPrefix: "mailboxes",
        presignTtlSec: 300,
      },
      mockR2
    );

    const body = utf8Bytes("stalled-r2-put-payload");
    const digest = await sha256(body);
    const key = client.objectKey("b".repeat(32), "1".repeat(32), 0);

    await expect(client.putObject(key, body, digest, Date.now(), 25)).rejects.toMatchObject({
      name: "Error",
      status: 408,
    } satisfies Partial<S3Error>);

    // Resolving the underlying R2 put after timeout does not throw or leak unhandled rejections.
    resolveLatePut({ key, size: body.byteLength, etag: `"late-etag"` } as unknown as R2Object);
  });

  it("uses the R2 binding for global profile HEAD and ACK DELETE while passing opaque ETag to HTTP COPY", async () => {
    const fx = await setupMailbox(env, OFFICIAL_ORIGIN);
    const r2Calls = { put: 0, head: 0, del: 0 };
    const opaqueETag = "opaque-r2-etag-not-sha256-digest";
    nextGlobalPutETag = opaqueETag;

    const mockR2 = {
      async put(key: string, value: Uint8Array) {
        r2Calls.put++;
        globalObjects.set(`/unic-global-bucket/${key}`, value.slice());
        globalETags.set(`/unic-global-bucket/${key}`, opaqueETag);
        return { key, size: value.byteLength, etag: `"${opaqueETag}"` };
      },
      async head(key: string) {
        r2Calls.head++;
        const path = `/unic-global-bucket/${key}`;
        const body = globalObjects.get(path);
        if (!body) return null;
        const etag = globalETags.get(path) ?? bytesToHex(await sha256(body));
        return { key, size: body.byteLength, etag: `"${etag}"` };
      },
      async delete(key: string) {
        r2Calls.del++;
        const path = `/unic-global-bucket/${key}`;
        globalObjects.delete(path);
        globalETags.delete(path);
      },
    } as unknown as R2Bucket;

    await runInDurableObject(fx.stub, (inst) => {
      Object.defineProperty(inst, "env", {
        value: { ...(inst as unknown as { env: Env }).env, R2_BUCKET: mockR2 },
        configurable: true,
      });
    });

    const payload = utf8Bytes("worker-level-global-r2-binding-presigned-payload");
    const envelope = await makeDirectEnvelope(payload);

    const createRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    });
    expect(createRes.status).toBe(200);
    const { upload_urls } = await createRes.json<{ upload_urls: Array<{ url: string }> }>();

    // Presigned PUT populates the fixture store with the opaque ETag.
    const putRes = await fetch(upload_urls[0].url, { method: "PUT", body: payload });
    expect(putRes.status).toBe(200);
    expect(putRes.headers.get("ETag")).toBe(`"${opaqueETag}"`);

    s3Counts = { put: 0, copy: 0, head: 0, get: 0, del: 0 };
    lastCopyIfMatch = null;

    // Commit uses R2 binding HEAD (0 HTTP HEAD) and passes the opaque ETag to HTTP COPY.
    expect(
      (
        await fx.call(`${fx.mbPath}/transfers/${envelope.transfer_id}/chunks/0/commit`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fx.deliveryToken}` },
        })
      ).status
    ).toBe(204);
    expect(r2Calls.head).toBe(1);
    expect(s3Counts).toEqual({ put: 0, copy: 1, head: 0, get: 0, del: 0 });
    expect(lastCopyIfMatch).toBe(`"${opaqueETag}"`);
    expect(globalObjects.size).toBe(2);

    // ACK deletes both upload and committed keys through the R2 binding (0 HTTP DELETE).
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envelope.transfer_id}/ack`)).status).toBe(204);
    expect(r2Calls.del).toBe(2);
    expect(s3Counts.del).toBe(0);
    expect(globalObjects.size).toBe(0);
  });
});
