// SPDX-License-Identifier: AGPL-3.0-only

import { env, evictDurableObject, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import vector from "../../../vectors/hybrid-relay-v1.json";
import {
  base64UrlEncode,
  bytesToHex,
  concatBytes,
  deriveMailboxId,
  encodeSingleFrame,
  type Envelope,
  hexToBytes,
  NONCE_REPLAY_WINDOW_MS,
  ownerAuthPayload,
  sha256,
  tokenHashHex,
  utf8Bytes,
} from "../src/crypto";
import worker from "../src/index";
import { acceptTestWebSocket } from "./ws-helper";

const ORIGIN = "http://example.com";
const MOCK_S3_ORIGIN = "https://mock-s3.example";
const INLINE_CONTENT_TYPE = "application/vnd.unic.relay-inline-v1";
const INLINE_CAP_HEADER = "X-Unic-Relay-Inline-Max-Bytes";
const INLINE_SUB_HEADER = "X-Unic-Relay-Subscription-ID";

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

async function makeSingleEnvelope(ciphertext: Uint8Array): Promise<Envelope> {
  const now = Date.now();
  return {
    ...vector.transfer.envelope,
    transfer_id: crypto.randomUUID().replaceAll("-", ""),
    created_ms: now,
    expires_ms: now + 60_000,
    total_chunks: 1,
    chunk_size: Math.max(ciphertext.byteLength, 1),
    total_ciphertext_bytes: ciphertext.byteLength,
    chunk_hashes: [base64UrlEncode(await sha256(ciphertext))],
  };
}

describe("WebSocket Hibernation Events API", () => {
  const s3Objects = new Map<string, Uint8Array>();

  beforeEach(() => {
    s3Objects.clear();
    const origFetch = globalThis.fetch.bind(globalThis);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (url.origin === MOCK_S3_ORIGIN) {
        if (req.method === "PUT") {
          const copySource = req.headers.get("x-amz-copy-source");
          if (copySource) {
            const src = s3Objects.get(copySource);
            if (!src) return new Response(null, { status: 404 });
            s3Objects.set(url.pathname, src.slice());
            return new Response(`<CopyObjectResult><ETag>${bytesToHex(await sha256(src))}</ETag></CopyObjectResult>`);
          }
          const obj = new Uint8Array(await req.arrayBuffer());
          s3Objects.set(url.pathname, obj);
          return new Response(null, { status: 200, headers: { ETag: `"${bytesToHex(await sha256(obj))}"` } });
        }
        if (req.method === "HEAD") {
          const obj = s3Objects.get(url.pathname);
          if (!obj) return new Response(null, { status: 404 });
          return new Response(null, {
            status: 200,
            headers: { "Content-Length": String(obj.byteLength), ETag: `"${bytesToHex(await sha256(obj))}"` },
          });
        }
        if (req.method === "GET") {
          const obj = s3Objects.get(url.pathname);
          if (!obj) return new Response(null, { status: 404 });
          return new Response(obj, { status: 200 });
        }
        if (req.method === "DELETE") {
          s3Objects.delete(url.pathname);
          return new Response(null, { status: 204 });
        }
      }
      return origFetch(input, init);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("rejects non-WebSocket GET /events with 426 before any official node lookup", async () => {
    const owner = await generateOwner();
    const eventsPath = `/v1/relay/mailboxes/${owner.mailboxId}/events`;
    const gatedEnv: Env = { ...env, RELAY_MANAGEMENT_KEY: "test-management-key-for-official-relay" };
    const registry = vi.spyOn(gatedEnv.NODE_REGISTRATION_DO, "get");
    const getSpy = vi.spyOn(gatedEnv.MAILBOX_DO, "get");

    // 1. Plain SSE request without auth headers or relay key -> 426 (never 401) and zero DO calls.
    const plain = await worker.fetch(new Request(`${ORIGIN}${eventsPath}`, { method: "GET" }), gatedEnv);
    expect(plain.status).toBe(426);
    expect(plain.headers.get("Upgrade")).toBe("websocket");
    expect(await plain.json()).toEqual({
      error: "upgrade_required",
      message: "SSE is disabled; upgrade to WebSocket",
    });

    // 2. Request with ?inline=1 and non-websocket Upgrade header -> 426.
    const wrongUpgrade = await worker.fetch(
      new Request(`${ORIGIN}${eventsPath}?inline=1`, {
        method: "GET",
        headers: { Upgrade: "h2c", "X-Unic-Relay-Key": "test-relay-key" },
      }),
      gatedEnv
    );
    expect(wrongUpgrade.status).toBe(426);
    expect(wrongUpgrade.headers.get("Upgrade")).toBe("websocket");
    const selfHosted = await worker.fetch(new Request(ORIGIN + eventsPath), {
      ...env, RELAY_ACCESS_KEY: "test-relay-key",
    });
    expect(selfHosted.status).toBe(426);
    const alternate = await worker.fetch(new Request("https://other.example" + eventsPath), {
      ...gatedEnv, RELAY_ORIGIN: ORIGIN, RELAY_ALLOW_LEGACY_BOOTSTRAP: "true",
      CLOUD_VERIFY_URL: "https://cloud.example/verify", CLOUD_VERIFY_SECRET: "test-secret",
    });
    expect(alternate.status).toBe(426);
    expect(getSpy).not.toHaveBeenCalled();
    expect(registry).not.toHaveBeenCalled();
  });

  it("rejects keyless official mailbox reads before storage and accepts a corrected request immediately", async () => {
    const origin = "https://relay.example";
    const owner = await generateOwner(origin);
    const path = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const verify = vi.fn(async () => Response.json({ allowed: true, subject: "test-account" }));
    const bindings: Env = {
      ...env,
      RELAY_ORIGIN: origin,
      RELAY_MANAGEMENT_KEY: "test-management-key-for-official-relay",
      RELAY_ALLOW_LEGACY_BOOTSTRAP: "true",
      CLOUD_VERIFY_URL: "https://cloud.example/verify",
      CLOUD_VERIFY_SECRET: "test-secret",
      CLOUD_VERIFY_SERVICE: { fetch: verify } as unknown as Fetcher,
    };
    const registry = vi.spyOn(env.NODE_REGISTRATION_DO, "get");
    const authority = vi.spyOn(env.AUTHORITY_DO, "get");
    const mailbox = vi.spyOn(env.MAILBOX_DO, "get");
    const leases = vi.spyOn(env.LEASE_ACCOUNT_DO, "get");
    const list = `${path}/transfers`;
    const headers = await signOwnerHeaders(owner, "GET", list, undefined, undefined, origin);
    const events = `${path}/events?inline=1`;
    const upgrade = await signOwnerHeaders(owner, "GET", events, undefined, undefined, origin);
    for (const request of [
      new Request(origin + list, { headers }),
      new Request(origin + events, { headers: { ...upgrade, Upgrade: "WebSocket" } }),
    ]) {
      const response = await worker.fetch(request, bindings);
      expect(response.status).toBe(401);
      expect(await response.json()).toEqual({ error: "unauthorized" });
    }
    expect(registry).not.toHaveBeenCalled();
    expect(authority).not.toHaveBeenCalled();
    expect(mailbox).not.toHaveBeenCalled();
    expect(leases).not.toHaveBeenCalled();
    expect(verify).not.toHaveBeenCalled();

    const corrected = await worker.fetch(new Request(origin + list, {
      headers: { ...headers, "X-Unic-Relay-Key": "test-corrected-key" },
    }), bindings);
    expect(corrected.status).toBe(200);
    expect(registry).toHaveBeenCalledTimes(1);
    expect(verify).toHaveBeenCalledTimes(1);
    expect(mailbox).toHaveBeenCalledTimes(1);
    expect((await worker.fetch(new Request(`https://other.example${list}`), bindings)).status).toBe(503);
    expect((await worker.fetch(new Request(origin + list), { ...bindings, CLOUD_VERIFY_SECRET: "" })).status).toBe(503);
    expect((await worker.fetch(new Request(origin + list, { method: "POST" }), {
      ...bindings, RELAY_ALLOW_LEGACY_BOOTSTRAP: "false",
    })).status).toBe(503);
  });

  it("avoids rewriting unchanged mailbox and sender rows across polls and restarts", async () => {
    const owner = await generateOwner();
    const path = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const sender = `${path}/senders/${await tokenHashHex(crypto.randomUUID())}`;
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    await runInDurableObject(stub, (_instance, state) => {
      const sql = state.storage.sql;
      sql.exec("CREATE TABLE writes (target TEXT NOT NULL)");
      for (const table of ["meta", "senders"]) {
        for (const operation of ["INSERT", "UPDATE"]) {
          sql.exec(`CREATE TRIGGER count_${table}_${operation} AFTER ${operation} ON ${table}
            BEGIN INSERT INTO writes VALUES ('${table}'); END`);
        }
      }
    });
    const register = async (limit: number) => {
      const body = utf8Bytes(JSON.stringify({ max_bytes: limit }));
      const headers = await signOwnerHeaders(owner, "PUT", sender, body);
      const response = await worker.fetch(new Request(ORIGIN + sender, { method: "PUT", headers, body }), env);
      expect(response.status).toBe(204);
    };
    for (let round = 0; round < 10; round++) {
      const headers = await signOwnerHeaders(owner, "GET", `${path}/transfers`);
      const response = await worker.fetch(new Request(`${ORIGIN}${path}/transfers`, { headers }), env);
      expect(response.status).toBe(200);
      await response.arrayBuffer();
      await register(2048);
      if (round === 0) await evictDurableObject(stub);
    }
    await register(1024);
    await runInDurableObject(stub, (_instance, state) => {
      const sql = state.storage.sql;
      expect(sql.exec("SELECT v = ? AS matches FROM meta WHERE k = 'mailbox_id'", owner.mailboxId).one().matches).toBe(1);
      expect(sql.exec("SELECT max_bytes FROM senders").one().max_bytes).toBe(1024);
      expect(sql.exec("SELECT COUNT(*) AS count FROM nonces").one().count).toBe(21);
      expect(sql.exec("SELECT target, COUNT(*) AS count FROM writes GROUP BY target ORDER BY target").toArray())
        .toEqual([{ target: "meta", count: 1 }, { target: "senders", count: 2 }]);
    });
  });

  it("reuses the idle cleanup alarm across frequent polls and eviction", async () => {
    const owner = await generateOwner();
    const path = `/v1/relay/mailboxes/${owner.mailboxId}/transfers`;
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    let now = Date.now();
    vi.spyOn(Date, "now").mockImplementation(() => now);
    let writes = 0;
    const countWrites = () => runInDurableObject(stub, (_instance, state) => {
      const schedule = state.storage.setAlarm.bind(state.storage);
      vi.spyOn(state.storage, "setAlarm").mockImplementation((deadline, options) => {
        writes++;
        return schedule(deadline, options);
      });
    });
    const poll = async () => {
      const headers = await signOwnerHeaders(owner, "GET", path);
      const response = await worker.fetch(new Request(ORIGIN + path, { headers }), env);
      expect(response.status).toBe(200);
      await response.arrayBuffer();
    };
    const alarm = () => runInDurableObject(stub, (_instance, state) => state.storage.getAlarm());
    await countWrites();
    for (let round = 0; round < 36; round++) {
      if (round === 18) {
        await evictDurableObject(stub);
        await countWrites();
      }
      await poll();
      const due = await alarm();
      expect(due).toBeGreaterThanOrEqual(now + NONCE_REPLAY_WINDOW_MS);
      expect(due).toBeLessThanOrEqual(now + NONCE_REPLAY_WINDOW_MS + 60_000);
      now += 5000;
    }
    expect(writes).toBe(3);
    const earlier = now + 30_000;
    await runInDurableObject(stub, (_instance, state) => {
      expect(state.storage.sql.exec("SELECT COUNT(*) AS count FROM nonces").one().count).toBe(24);
      state.storage.sql.exec("INSERT INTO reserved_cancellations VALUES ('sender', 'transfer', ?)", earlier);
    });
    await poll();
    await poll();
    expect(await alarm()).toBe(earlier);
    expect(writes).toBe(4);
    now = earlier;
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    now = (await alarm())!;
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await alarm()).toBeNull();
    await runInDurableObject(stub, (_instance, state) => {
      expect(state.storage.sql.exec("SELECT COUNT(*) AS count FROM nonces").one().count).toBe(0);
    });
  });

  it("batches nonce cleanup across polls without delaying other deadlines or accepting replays", async () => {
    const owner = await generateOwner();
    const path = `/v1/relay/mailboxes/${owner.mailboxId}/transfers`;
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    const poll = async (headers: Record<string, string>) => {
      const response = await worker.fetch(new Request(ORIGIN + path, { headers }), env);
      await response.arrayBuffer();
      return response.status;
    };
    const first = await signOwnerHeaders(owner, "GET", path);
    expect(await poll(first)).toBe(200);
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("UPDATE nonces SET expires_at_ms = ?", Date.now() + 60_000);
    });
    const second = await signOwnerHeaders(owner, "GET", path);
    const before = Date.now();
    expect(await poll(second)).toBe(200);
    await evictDurableObject(stub);
    const alarm = () => runInDurableObject(stub, (_instance, state) => state.storage.getAlarm());
    expect(await alarm()).toBeGreaterThanOrEqual(before + NONCE_REPLAY_WINDOW_MS);
    expect(await poll(first)).toBe(401);
    expect(await poll(second)).toBe(401);

    const deadline = Date.now() + 30_000;
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("INSERT INTO reserved_cancellations VALUES ('sender', 'transfer', ?)", deadline);
      state.storage.sql.exec("UPDATE nonces SET expires_at_ms = 0 WHERE expires_at_ms < ?", before + NONCE_REPLAY_WINDOW_MS);
    });
    expect(await poll(await signOwnerHeaders(owner, "GET", path))).toBe(200);
    expect(await alarm()).toBe(deadline);
    await runInDurableObject(stub, (_instance, state) => {
      expect(state.storage.sql.exec("SELECT COUNT(*) AS count FROM nonces").one().count).toBe(2);
      state.storage.sql.exec("UPDATE reserved_cancellations SET expires_at_ms = 0");
      state.storage.sql.exec("UPDATE nonces SET expires_at_ms = 0");
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await alarm()).toBeNull();
  });

  it("enforces X-Unic-Relay-Key and Owner Auth on WebSocket upgrade and returns 101 with inline headers", async () => {
    const owner = await generateOwner();
    const other = await generateOwner();
    const eventsPath = `/v1/relay/mailboxes/${owner.mailboxId}/events`;
    const inlinePath = `${eventsPath}?inline=1`;
    const relayKey = "ws-relay-access-key";
    const gatedEnv: Env = { ...env, RELAY_ACCESS_KEY: relayKey };

    // Missing relay key -> 401.
    const noKey = await worker.fetch(
      new Request(`${ORIGIN}${inlinePath}`, {
        headers: {
          Upgrade: "websocket",
          ...(await signOwnerHeaders(owner, "GET", inlinePath)),
        },
      }),
      gatedEnv
    );
    expect(noKey.status).toBe(401);

    // Wrong Owner Auth signature (non-owner) -> 401.
    const wrongOwner = await worker.fetch(
      new Request(`${ORIGIN}${inlinePath}`, {
        headers: {
          Upgrade: "WebSocket",
          "X-Unic-Relay-Key": relayKey,
          ...(await signOwnerHeaders(other, "GET", inlinePath)),
        },
      }),
      gatedEnv
    );
    expect(wrongOwner.status).toBe(401);

    // Signature path mismatch (signed without ?inline=1) -> 401.
    const wrongPathSig = await worker.fetch(
      new Request(`${ORIGIN}${inlinePath}`, {
        headers: {
          Upgrade: "websocket",
          "X-Unic-Relay-Key": relayKey,
          ...(await signOwnerHeaders(owner, "GET", eventsPath)),
        },
      }),
      gatedEnv
    );
    expect(wrongPathSig.status).toBe(401);

    // Valid upgrade with mixed-case Upgrade header -> 101 + inline headers.
    const okResp = await worker.fetch(
      new Request(`${ORIGIN}${inlinePath}`, {
        headers: {
          Upgrade: "WebSocket",
          "X-Unic-Relay-Key": relayKey,
          ...(await signOwnerHeaders(owner, "GET", inlinePath)),
        },
      }),
      gatedEnv
    );
    expect(okResp.status).toBe(101);
    expect(okResp.headers.get(INLINE_CAP_HEADER)).toBe("65536");
    expect(okResp.headers.get(INLINE_SUB_HEADER)).toMatch(/^[0-9a-f]{32}$/);
    const ws = acceptTestWebSocket(okResp);
    try {
      // Auto-response: "ping" -> "pong" without waking DO.
      ws.send("ping");
      expect(await ws.nextRaw()).toBe("pong");
    } finally {
      await ws.close();
    }
  });

  it("pushes transfer_announced, chunk_ready with download_grant, inline_chunk_b64, replays via Last-Event-ID header and query, and cleans up on disconnect", async () => {
    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const deliveryToken = `dt_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(deliveryToken);
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));

    const putSender = await worker.fetch(
      new Request(`${ORIGIN}${mbPath}/senders/${tokHash}`, {
        method: "PUT",
        headers: await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`),
      }),
      env
    );
    expect(putSender.status).toBe(204);

    // Connect inline=1 WebSocket.
    const inlineResp = await worker.fetch(
      new Request(`${ORIGIN}${mbPath}/events?inline=1`, {
        headers: {
          Upgrade: "websocket",
          ...(await signOwnerHeaders(owner, "GET", `${mbPath}/events?inline=1`)),
        },
      }),
      env
    );
    expect(inlineResp.status).toBe(101);
    const subId = inlineResp.headers.get(INLINE_SUB_HEADER)!;
    expect(subId).toMatch(/^[0-9a-f]{32}$/);
    const ws = acceptTestWebSocket(inlineResp);

    try {
      // Verify DO Hibernation API state: accepted socket + persisted attachment + auto-response pair.
      const doState = await runInDurableObject(stub, (_inst, state) => ({
        wsCount: state.getWebSockets().length,
        taggedCount: state.getWebSockets(subId).length,
        attachment: state.getWebSockets()[0]?.deserializeAttachment(),
        autoResp: state.getWebSocketAutoResponse(),
      }));
      expect(doState.wsCount).toBe(1);
      expect(doState.taggedCount).toBe(1);
      expect(doState.attachment).toEqual({ subId, inline: true, notifications: false });
      expect(doState.autoResp?.request).toBe("ping");
      expect(doState.autoResp?.response).toBe("pong");

      // 1. Inline transfer pushes transfer_announced with inline_chunk_b64.
      const inlineCt = utf8Bytes("ws-inline-ciphertext");
      const inlineEnv = await makeSingleEnvelope(inlineCt);
      const inlineCreate = await worker.fetch(
        new Request(`${ORIGIN}${mbPath}/transfers`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${deliveryToken}`,
            "Content-Type": INLINE_CONTENT_TYPE,
          },
          body: encodeSingleFrame(inlineEnv, inlineCt),
        }),
        env
      );
      expect(inlineCreate.status).toBe(200);
      expect((await inlineCreate.json<{ upload_mode: string }>()).upload_mode).toBe("inline");

      const inlineEvt = await ws.nextEvent<{
        id: string;
        event: string;
        transfer_id: string;
        inline_chunk_b64?: string;
        available_bitmap: string;
      }>();
      expect(inlineEvt.id).toBe(inlineEvt.data.id);
      expect(inlineEvt.event).toBe("transfer_announced");
      expect(inlineEvt.data.transfer_id).toBe(inlineEnv.transfer_id);
      expect(inlineEvt.data.inline_chunk_b64).toBe(base64UrlEncode(inlineCt));

      // 2. Presigned single-chunk transfer pushes transfer_announced then chunk_ready with download_grant.
      const presignedCt = hexToBytes(vector.transfer.ciphertexts_hex[0]);
      const presignedEnv = await makeSingleEnvelope(presignedCt);
      const presignedCreate = await worker.fetch(
        new Request(`${ORIGIN}${mbPath}/transfers`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${deliveryToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(presignedEnv),
        }),
        env
      );
      expect(presignedCreate.status).toBe(200);
      const { upload_urls: [upload] } = await presignedCreate.json<{ upload_urls: Array<{ url: string }> }>();

      const annEvt = await ws.nextEvent<{ transfer_id: string }>();
      expect(annEvt.event).toBe("transfer_announced");
      expect(annEvt.data.transfer_id).toBe(presignedEnv.transfer_id);

      expect((await fetch(upload.url, { method: "PUT", body: presignedCt })).status).toBe(200);
      expect(
        (
          await worker.fetch(
            new Request(`${ORIGIN}${mbPath}/transfers/${presignedEnv.transfer_id}/chunks/0/commit`, {
              method: "POST",
              headers: { Authorization: `Bearer ${deliveryToken}` },
            }),
            env
          )
        ).status
      ).toBe(204);

      const readyEvt = await ws.nextEvent<{
        id: string;
        transfer_id: string;
        chunk_index: number;
        download_grant?: { method: string; url: string; size: number };
      }>();
      expect(readyEvt.event).toBe("chunk_ready");
      expect(readyEvt.id).toBe(readyEvt.data.id);
      expect(readyEvt.data.transfer_id).toBe(presignedEnv.transfer_id);
      expect(readyEvt.data.chunk_index).toBe(0);
      expect(readyEvt.data.download_grant?.size).toBe(presignedCt.byteLength);

      // 3. Replay via Last-Event-ID header omits transient inline_chunk_b64 and download_grant.
      const replayHeaderResp = await worker.fetch(
        new Request(`${ORIGIN}${mbPath}/events?inline=1`, {
          headers: {
            Upgrade: "websocket",
            "Last-Event-ID": inlineEvt.id!,
            ...(await signOwnerHeaders(owner, "GET", `${mbPath}/events?inline=1`)),
          },
        }),
        env
      );
      expect(replayHeaderResp.status).toBe(101);
      const replayHeaderWs = acceptTestWebSocket(replayHeaderResp);
      try {
        const r1 = await replayHeaderWs.nextEvent<{ transfer_id: string; inline_chunk_b64?: string }>();
        expect(r1.event).toBe("transfer_announced");
        expect(r1.data.transfer_id).toBe(presignedEnv.transfer_id);
        expect(r1.data.inline_chunk_b64).toBeUndefined();
        const r2 = await replayHeaderWs.nextEvent<{ transfer_id: string; download_grant?: unknown }>();
        expect(r2.event).toBe("chunk_ready");
        expect(r2.data.transfer_id).toBe(presignedEnv.transfer_id);
        expect(r2.data.download_grant).toBeUndefined();
      } finally {
        await replayHeaderWs.close();
      }

      // 4. Replay via ?last_event_id query parameter also works.
      const replayQueryPath = `${mbPath}/events?inline=1&last_event_id=${annEvt.id}`;
      const replayQueryResp = await worker.fetch(
        new Request(`${ORIGIN}${replayQueryPath}`, {
          headers: {
            Upgrade: "websocket",
            ...(await signOwnerHeaders(owner, "GET", replayQueryPath)),
          },
        }),
        env
      );
      expect(replayQueryResp.status).toBe(101);
      const replayQueryWs = acceptTestWebSocket(replayQueryResp);
      try {
        const r = await replayQueryWs.nextEvent<{ transfer_id: string; download_grant?: unknown }>();
        expect(r.event).toBe("chunk_ready");
        expect(r.id).toBe(readyEvt.id);
        expect(r.data.transfer_id).toBe(presignedEnv.transfer_id);
        expect(r.data.download_grant).toBeUndefined();
      } finally {
        await replayQueryWs.close();
      }

      // 5. ACK both transfers, expire nonces, run alarm -> ZERO alarms remain while WS is still open!
      expect(
        (
          await worker.fetch(
            new Request(`${ORIGIN}${mbPath}/transfers/${inlineEnv.transfer_id}/ack`, {
              method: "POST",
              headers: await signOwnerHeaders(owner, "POST", `${mbPath}/transfers/${inlineEnv.transfer_id}/ack`),
            }),
            env
          )
        ).status
      ).toBe(204);
      expect(
        (
          await worker.fetch(
            new Request(`${ORIGIN}${mbPath}/transfers/${presignedEnv.transfer_id}/ack`, {
              method: "POST",
              headers: await signOwnerHeaders(owner, "POST", `${mbPath}/transfers/${presignedEnv.transfer_id}/ack`),
            }),
            env
          )
        ).status
      ).toBe(204);

      await runInDurableObject(stub, (_inst, state) => {
        state.storage.sql.exec("UPDATE nonces SET expires_at_ms = 0");
        state.storage.sql.exec("UPDATE transfer_reservations SET expires_at_ms = 1");
      });
      await runDurableObjectAlarm(stub);
      const alarmAfterIdle = await runInDurableObject(stub, (_inst, state) => state.storage.getAlarm());
      expect(alarmAfterIdle).toBeNull();
    } finally {
      await ws.close();
    }

    // 6. After disconnect, DO has zero active WebSockets.
    const remainingSockets = await runInDurableObject(stub, (_inst, state) => state.getWebSockets().length);
    expect(remainingSockets).toBe(0);
  });
});
