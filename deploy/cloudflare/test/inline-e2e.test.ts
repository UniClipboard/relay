// SPDX-License-Identifier: AGPL-3.0-only

import { createExecutionContext, waitOnExecutionContext, env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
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
  hexToBytes,
  ownerAuthPayload,
  sha256,
  tokenHashHex,
  utf8Bytes,
} from "../src/crypto";
import worker, { clearAuthorityCache } from "../src/index";
import { acceptTestWebSocket } from "./ws-helper";

const ORIGIN = "http://example.com";
const OFFICIAL_ORIGIN = "https://relay.uniclipboard.app";
const MOCK_S3_ORIGIN = "https://mock-s3.example";
const MOCK_CN_S3_ORIGIN = "https://unic-cn-bucket.mock-cos-cn.example";
const PROJECTION_SECRET = "test-inline-projection-secret";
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

async function makeSingleInlineEnvelope(
  ciphertext: Uint8Array,
  overrides: Partial<Envelope> = {}
): Promise<Envelope> {
  const now = Date.now();
  const digest = base64UrlEncode(await sha256(ciphertext));
  return {
    ...vector.transfer.envelope,
    transfer_id: crypto.randomUUID().replaceAll("-", ""),
    created_ms: now,
    expires_ms: now + 60_000,
    total_chunks: 1,
    chunk_size: Math.max(ciphertext.byteLength, 1),
    total_ciphertext_bytes: ciphertext.byteLength,
    chunk_hashes: [digest],
    ...overrides,
  };
}

describe("Cloudflare Worker Online Short-Text E2EE Inline E2E", () => {
  const s3Objects = new Map<string, Uint8Array>();
  let s3Counts = { put: 0, head: 0, get: 0, del: 0 };

  let cloudHandler: ((req: Request) => Promise<Response>) | null = null;

  async function objectETag(obj: Uint8Array): Promise<string> {
    return `"${bytesToHex(await sha256(obj))}"`;
  }

  async function handleMockS3(req: Request, url: URL): Promise<Response> {
    if (req.method === "PUT") {
      s3Counts.put++;
      const copySource = req.headers.get("x-amz-copy-source");
      if (copySource) {
        const src = s3Objects.get(copySource);
        if (!src) return new Response(null, { status: 404 });
        s3Objects.set(url.pathname, src.slice());
        return new Response(`<CopyObjectResult><ETag>${await objectETag(src)}</ETag></CopyObjectResult>`);
      }
      const obj = new Uint8Array(await req.arrayBuffer());
      s3Objects.set(url.pathname, obj);
      return new Response(null, { status: 200, headers: { ETag: await objectETag(obj) } });
    }
    if (req.method === "HEAD") {
      s3Counts.head++;
      const obj = s3Objects.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(null, {
        status: 200,
        headers: { "Content-Length": String(obj.byteLength), ETag: await objectETag(obj) },
      });
    }
    if (req.method === "GET") {
      s3Counts.get++;
      const obj = s3Objects.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(obj, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
    }
    if (req.method === "DELETE") {
      s3Counts.del++;
      s3Objects.delete(url.pathname);
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  }

  beforeEach(async () => {
    s3Objects.clear();
    s3Counts = { put: 0, head: 0, get: 0, del: 0 };
    cloudHandler = null;
    clearCloudVerifyCache();
    clearAuthorityCache();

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

  async function setupMailbox(workerEnv: Env = env, origin = ORIGIN, relayKey?: string, ctx?: ExecutionContext) {
    const owner = await generateOwner(origin);
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const deliveryToken = `dt_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(deliveryToken);

    const call = (path: string, init: RequestInit, country?: string) => {
      const headers = new Headers(init.headers);
      if (relayKey && !headers.has("X-Unic-Relay-Key")) {
        headers.set("X-Unic-Relay-Key", relayKey);
      }
      const request = new Request(`${origin}${path}`, { ...init, headers });
      if (country) Object.defineProperty(request, "cf", { value: { country } });
      return worker.fetch(request, workerEnv,ctx);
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
    expect(reg.headers.get(INLINE_CAP_HEADER)).toBe("65536");

    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    return { owner, mbPath, deliveryToken, call, ownerCall, stub };
  }

  it.each(["cloudflare", "workerd"])("captures %s aggregate windows after duplicate ACK without leaking payloads", async runtime => {
    const ctx = createExecutionContext();
    const config = {
      POSTHOG_API_KEY: "phc_fixture",
      POSTHOG_HOST: "https://mock-cloud.example",
      RELAY_RUNTIME: runtime,
      RELAY_NODE_ID: "relay-" + runtime,
    };
    const events: {event:string; properties:Record<string,unknown>}[] = [];
    cloudHandler = async req => {
      if (new URL(req.url).pathname === "/batch/") {
        const body = await req.json<{api_key:string;batch:typeof events}>();
        if (body.api_key === config.POSTHOG_API_KEY) events.push(...body.batch);
      }
      return new Response(null,{status:429});
    };
    let now = Math.floor(Date.now()/60000)*60000 + 1000;
    vi.spyOn(Date,"now").mockImplementation(() => now);
    const fx = await setupMailbox({...env,...config},ORIGIN,undefined,ctx);
    const saved = await runInDurableObject(fx.stub, instance => {
      const bindings = (instance as unknown as {env:Env}).env;
      const original = Object.fromEntries(Object.keys(config).map(k => [k, bindings[k as keyof Env]]));
      Object.assign(bindings,config);
      return original;
    });
    const ws = acceptTestWebSocket(await fx.ownerCall("GET",fx.mbPath+"/events?inline=1&notification_ack=1",{Upgrade:"websocket"}));
    try {
      const ct = utf8Bytes("fixture-private-ciphertext");
      const envelope = await makeSingleInlineEnvelope(ct);
      const result=await fx.call(fx.mbPath+"/transfers",{
        method:"POST", headers:{Authorization:"Bearer "+fx.deliveryToken,"Content-Type":INLINE_CONTENT_TYPE,
          "X-Internal-Started":"1","X-Internal-Node-ID":"forged"},
        body:encodeSingleFrame(envelope,ct),
      });
      expect(result.status).toBe(200);
      const msg=await ws.nextEvent();
      now+=25;
      expect((await fx.ownerCall("POST",fx.mbPath+"/notifications/"+msg.data.notification_id+"/ack")).status).toBe(204);
      now+=75;
      for(let i=0;i<2;i++) expect((await fx.ownerCall("POST",fx.mbPath+"/transfers/"+envelope.transfer_id+"/ack")).status).toBe(204);
      expect(events).toHaveLength(0);
      now+=60000;
      expect((await fx.ownerCall("GET",fx.mbPath+"/transfers")).status).toBe(200);
      await waitOnExecutionContext(ctx);
      const transfers=events.filter(e=>e.event==="relay_transfer_window");
      expect(transfers).toHaveLength(1);
      expect(transfers[0].properties).toMatchObject({
        node_runtime:runtime,node_id:config.RELAY_NODE_ID,upload_mode:"inline",delivery_mode:"live_online",
        total_count:1,acked_count:1,notif_first_try_ack_count:1,notif_ack_ms_sum:25,e2e_ms_sum:100,
        e2e_ms_buckets:[0,0,1,0,0,0,0,0,0,0,0,0,0,0,0],
        $geoip_disable:true,$process_person_profile:false,
      });
      expect(events.find(e=>e.event==="relay_node_window")?.properties).toMatchObject({req_total:6,req_2xx:6});
      for(const secret of [fx.deliveryToken,envelope.transfer_id,fx.owner.mailboxId,base64UrlEncode(ct),"forged"]) {
        expect(JSON.stringify(events)).not.toContain(secret);
      }
      console.info("telemetry-fixture",JSON.stringify(events));
    } finally {
      await ws.close();
      await runInDurableObject(fx.stub, instance => {
        Object.assign((instance as unknown as {env:Env}).env,saved);
      });
    }
  });

  it("delivers online short text inline with zero S3 PUT/GET/DELETE calls, metadata-only events, and cleans inline_chunks on ACK", async () => {
    const health = await worker.fetch(new Request(`${ORIGIN}/healthz`), env);
    expect(health.status).toBe(200);
    expect(health.headers.get(INLINE_CAP_HEADER)).toBe("65536");
    expect(await health.json()).toMatchObject({ status: "ok" });

    const fx = await setupMailbox();
    const wsResp = await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" });
    expect(wsResp.status).toBe(101);
    expect(wsResp.headers.get(INLINE_CAP_HEADER)).toBe("65536");
    const ws = acceptTestWebSocket(wsResp);

    try {
      // Send an initial transfer so the next transfer gets event id >= 2 for Last-Event-ID replay (afterId > 0).
      const warmupCt = utf8Bytes("warmup-inline-event-id");
      const warmupEnv = await makeSingleInlineEnvelope(warmupCt);
      const warmupRes = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(warmupEnv, warmupCt),
      });
      expect(warmupRes.status).toBe(200);
      await ws.nextEvent();
      expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${warmupEnv.transfer_id}/ack`)).status).toBe(204);

      const ct0 = utf8Bytes("encrypted-short-text-ciphertext-v1");
      const envelope = await makeSingleInlineEnvelope(ct0);
      const frame = encodeSingleFrame(envelope, ct0);

      const createRes = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${fx.deliveryToken}`,
          "Content-Type": INLINE_CONTENT_TYPE,
        },
        body: frame,
      });
      expect(createRes.status).toBe(200);
      expect(createRes.headers.get(INLINE_CAP_HEADER)).toBe("65536");
      const created = await createRes.json<{
        transfer_id: string;
        upload_mode: string;
        upload_urls?: unknown[];
      }>();
      expect(created.transfer_id).toBe(envelope.transfer_id);
      expect(created.upload_mode).toBe("inline");
      expect(created.upload_urls).toBeUndefined();

      // Live WebSocket receives transient inline_chunk_b64.
      const wsMsg = await ws.nextEvent();
      const ev = wsMsg.data;
      expect(wsMsg.event).toBe("transfer_announced");
      expect(ev.event).toBe("transfer_announced");
      expect(ev.transfer_id).toBe(envelope.transfer_id);
      expect(ev.available_bitmap).toBe("AQ");
      expect(ev.inline_chunk_b64).toBe(base64UrlEncode(ct0));
      const eventId = String(ev.id);

      // Persistent events table must contain ZERO ciphertext.
      const storedEvents = await runInDurableObject(fx.stub, (_inst, state) =>
        state.storage.sql.exec<{ payload_json: string }>("SELECT payload_json FROM events").toArray()
      );
      expect(storedEvents.length).toBeGreaterThan(0);
      for (const row of storedEvents) {
        expect(row.payload_json).not.toContain("inline_chunk_b64");
        expect(row.payload_json).not.toContain(base64UrlEncode(ct0));
      }

      // Last-Event-ID replay must also omit ciphertext.
      const replayResp = await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, {
        Upgrade: "websocket",
        "Last-Event-ID": String(Number(eventId) - 1),
      });
      const replayWs = acceptTestWebSocket(replayResp);
      try {
        const replayEv = (await replayWs.nextEvent()).data;
        expect(replayEv.transfer_id).toBe(envelope.transfer_id);
        expect(replayEv.available_bitmap).toBe("AQ");
        expect(replayEv.inline_chunk_b64).toBeUndefined();
      } finally {
        await replayWs.close();
      }

      // Inline transfers reject S3 upload-url / commit / fallback-upload with 409.
      expect(
        (
          await fx.call(`${fx.mbPath}/transfers/${envelope.transfer_id}/chunks/0/upload-url`, {
            method: "POST",
            headers: { Authorization: `Bearer ${fx.deliveryToken}` },
          })
        ).status
      ).toBe(409);
      expect(
        (
          await fx.call(`${fx.mbPath}/transfers/${envelope.transfer_id}/chunks/0/commit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${fx.deliveryToken}` },
          })
        ).status
      ).toBe(409);

      // ACK cleans up transfers_v2 and inline_chunks with ZERO S3 calls.
      const ackRes = await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envelope.transfer_id}/ack`);
      expect(ackRes.status).toBe(204);

      const remaining = await runInDurableObject(fx.stub, (_inst, state) => ({
        transfers: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM transfers_v2").one().c,
        inline: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM inline_chunks").one().c,
      }));
      expect(remaining).toEqual({ transfers: 0, inline: 0 });
      expect(s3Counts).toEqual({ put: 0, head: 0, get: 0, del: 0 });
    } finally {
      await ws.close();
    }
  });

  it.each(["before", "after"])("recovers ciphertext with zero S3 calls when the receiver closes %s creation", async (when) => {
    const fx = await setupMailbox();
    const ws = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));

    if (when === "before") await ws.close();
    const ct0 = utf8Bytes("catch-up-inline-ciphertext-payload");
    const envelope = await makeSingleInlineEnvelope(ct0);
    const createRes = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${fx.deliveryToken}`,
        "Content-Type": INLINE_CONTENT_TYPE,
      },
      body: encodeSingleFrame(envelope, ct0),
    });
    expect(createRes.status).toBe(200);
    expect((await createRes.json<{ upload_mode: string }>()).upload_mode).toBe("inline");

    // Simulate receiver disconnecting right after commit (missed WS frame or disconnected before processing).
    if (when === "after") await ws.close();

    // Catch-up list returns metadata + available_bitmap: "AQ" without inlining ciphertext.
    const listRes = await fx.ownerCall("GET", `${fx.mbPath}/transfers`);
    expect(listRes.status).toBe(200);
    const listText = await listRes.text();
    expect(listText).not.toContain("inline_chunk_b64");
    expect(listText).not.toContain(base64UrlEncode(ct0));
    const listJson = JSON.parse(listText) as {
      transfers: Array<{ transfer_id: string; available_bitmap: string }>;
    };
    expect(listJson.transfers).toHaveLength(1);
    expect(listJson.transfers[0]).toMatchObject({
      transfer_id: envelope.transfer_id,
      available_bitmap: "AQ",
    });

    // Without explicit Accept: application/octet-stream, return 406 (no lazy S3 write!).
    const badAccept = await fx.ownerCall("GET", `${fx.mbPath}/transfers/${envelope.transfer_id}/chunks/0`, {
      Accept: "application/json",
    });
    expect(badAccept.status).toBe(406);
    expect(s3Counts).toEqual({ put: 0, head: 0, get: 0, del: 0 });

    // With explicit Accept: application/octet-stream, return raw ciphertext directly.
    const rawChunk = await fx.ownerCall("GET", `${fx.mbPath}/transfers/${envelope.transfer_id}/chunks/0`, {
      Accept: "application/octet-stream, application/json",
    });
    expect(rawChunk.status).toBe(200);
    expect(rawChunk.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(rawChunk.headers.get("Cache-Control")).toBe("no-store");
    expect(new Uint8Array(await rawChunk.arrayBuffer())).toEqual(ct0);

    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envelope.transfer_id}/ack`)).status).toBe(204);
    expect(s3Counts).toEqual({ put: 0, head: 0, get: 0, del: 0 });
  });

  it("preserves unknown and legacy subscriptions and negotiates storage at the 1 MiB limit", async () => {
    const fx = await setupMailbox();
    const ct0 = utf8Bytes("downgrade-ciphertext-sample");

    // 1. Unknown receiver capability -> presigned.
    const envOffline = await makeSingleInlineEnvelope(ct0);
    const rOffline = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: encodeSingleFrame(envOffline, ct0),
    });
    expect(rOffline.status).toBe(200);
    expect((await rOffline.json<{ upload_mode: string; upload_urls: unknown[] }>())).toMatchObject({
      upload_mode: "presigned",
    });
    expect((await fx.ownerCall("DELETE", `${fx.mbPath}/transfers/${envOffline.transfer_id}`)).status).toBe(204);

    // 2. Mixed subscribers (one inline=1 + one legacy without inline=1) -> presigned.
    const inlineWs = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));
    const legacyWs = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events`, { Upgrade: "websocket" }));

    const envMixed = await makeSingleInlineEnvelope(ct0);
    const rMixed = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: encodeSingleFrame(envMixed, ct0),
    });
    expect(rMixed.status).toBe(200);
    expect((await rMixed.json<{ upload_mode: string }>()).upload_mode).toBe("presigned");
    expect((await fx.ownerCall("DELETE", `${fx.mbPath}/transfers/${envMixed.transfer_id}`)).status).toBe(204);

    // 3. Disconnect legacy subscriber -> now ONLY inline=1 is live, so inline succeeds; reconnect to refresh the last authenticated capability.
    await legacyWs.close();
    // Drain the queued announcement from inlineWs.
    await inlineWs.nextEvent();
    const envOnline = await makeSingleInlineEnvelope(ct0);
    const rOnline = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: encodeSingleFrame(envOnline, ct0),
    });
    expect(rOnline.status).toBe(200);
    expect((await rOnline.json<{ upload_mode: string }>()).upload_mode).toBe("inline");
    await inlineWs.nextEvent();
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${envOnline.transfer_id}/ack`)).status).toBe(204);

    await inlineWs.close();
    const refreshed = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));
    await refreshed.close();
    const envAfterDisconnect = await makeSingleInlineEnvelope(ct0);
    const rAfterDisconnect = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: encodeSingleFrame(envAfterDisconnect, ct0),
    });
    expect(rAfterDisconnect.status).toBe(200);
    expect((await rAfterDisconnect.json<{ upload_mode: string }>()).upload_mode).toBe("inline");
    expect((await fx.ownerCall("DELETE", `${fx.mbPath}/transfers/${envAfterDisconnect.transfer_id}`)).status).toBe(204);

    // 3b. Client close with 1001 going_away cleans up WebSocket hibernation state and retains the last capability.
    const goingAwayWs = acceptTestWebSocket(
      await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" })
    );
    await goingAwayWs.close(1001, "going_away");
    const envAfterClose = await makeSingleInlineEnvelope(ct0);
    const rAfterClose = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: encodeSingleFrame(envAfterClose, ct0),
    });
    expect(rAfterClose.status).toBe(200);
    expect((await rAfterClose.json<{ upload_mode: string }>()).upload_mode).toBe("inline");
    expect((await fx.ownerCall("DELETE", `${fx.mbPath}/transfers/${envAfterClose.transfer_id}`)).status).toBe(204);

    // 4. Per-mailbox 1 MiB inline budget -> 17th 64 KiB transfer downgrades to presigned!
    const fxBudget = await setupMailbox();
    const wsBudget = acceptTestWebSocket(
      await fxBudget.ownerCall("GET", `${fxBudget.mbPath}/events?inline=1`, { Upgrade: "websocket" })
    );
    try {
      const chunk64k = new Uint8Array(64 * 1024).fill(0x5a);
      for (let i = 0; i < 16; i++) {
        const envI = await makeSingleInlineEnvelope(chunk64k);
        const resI = await fxBudget.call(`${fxBudget.mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${fxBudget.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
          body: encodeSingleFrame(envI, chunk64k),
        });
        expect(resI.status).toBe(200);
        expect((await resI.json<{ upload_mode: string }>()).upload_mode).toBe("inline");
        await wsBudget.nextEvent();
      }
      const env17 = await makeSingleInlineEnvelope(chunk64k);
      const res17 = await fxBudget.call(`${fxBudget.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fxBudget.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(env17, chunk64k),
      });
      expect(res17.status).toBe(200);
      expect((await res17.json<{ upload_mode: string }>()).upload_mode).toBe("presigned");

      const logs = vi.spyOn(console, "info");
      const overflow = await makeSingleInlineEnvelope(chunk64k);
      const stored = await fxBudget.call(`${fxBudget.mbPath}/transfers`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${fxBudget.deliveryToken}`,
          "Content-Type": INLINE_CONTENT_TYPE,
          "X-Unic-Relay-Accept-Direct": "1",
        },
        body: encodeSingleFrame(overflow, chunk64k),
      }, "CN");
      expect(stored.status).toBe(200);
      expect(await stored.json()).toMatchObject({ upload_mode: "direct", transfer_id: overflow.transfer_id });
      expect(s3Counts).toMatchObject({ put: 1, head: 0, get: 0 });
      const path = `${fxBudget.mbPath}/transfers/${overflow.transfer_id}`;
      const grant = await fxBudget.ownerCall("GET", `${path}/chunks/0`, { Accept: "application/json" });
      const { url } = await grant.json<{ url: string }>();
      expect(new URL(url).origin).toBe(MOCK_CN_S3_ORIGIN);
      const download = await fetch(url);
      expect(new Uint8Array(await download.arrayBuffer())).toEqual(chunk64k);
      expect((await fxBudget.ownerCall("POST", `${path}/ack`)).status).toBe(204);
      expect(logs).toHaveBeenCalledWith(expect.objectContaining({
        relay_step: "notification_publish", inline_fallback: "mailbox_full",
      }));
    } finally {
      await wsBudget.close();
    }
  });

  it("clears offline capability on a legacy subscription and stores one copy for a new sender", async () => {
    const fx = await setupMailbox();
    const ws = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));
    await ws.close();
    const legacy = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events`, { Upgrade: "websocket" }));
    await legacy.close();
    const logs = vi.spyOn(console, "info");
    const ct = utf8Bytes("offline-legacy-receiver");
    const envelope = await makeSingleInlineEnvelope(ct);
    const response = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE,
        "X-Unic-Relay-Accept-Direct": "1" },
      body: encodeSingleFrame(envelope, ct),
    });
    expect(await response.json()).toMatchObject({ upload_mode: "direct" });
    expect(s3Counts).toMatchObject({ put: 1, head: 0 });
    expect(logs).toHaveBeenCalledWith(expect.objectContaining({
      relay_step: "notification_publish", inline_fallback: "receiver_unknown",
    }));
  });

  it("rejects corrupted/wrong-length/oversized/multi-chunk inline frames before quota deduction and prevents double-charge on duplicate retry", async () => {
    const subject = `usr_inline_quota_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_inline_quota_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const localEnv: Env = {
      ...env,
      CLOUD_VERIFY_URL: "https://mock-cloud.example/api/relay/v2/keys/verify",
      CLOUD_PROJECTION_SECRET: PROJECTION_SECRET,
      CLOUD_VERIFY_SECRET: "unused",
    };
    const nowDate = new Date();
    const curMonthStartMs = Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), 1, 0, 0, 0, 0);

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
            { kind: "account", subject, quota_bytes: 1024 * 1024, used_bytes: 0, month_start_ms: curMonthStartMs, revision: 1, handoff_epoch: 1 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: Date.now() + 3600_000, max_transfer_bytes: 1024 * 1024, revoked: false, revision: 1, handoff_epoch: 1 },
          ],
        })
      ).status
    ).toBe(200);
    expect((await internal("/_internal/authority/activate", "POST", { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    const fx = await setupMailbox(localEnv, OFFICIAL_ORIGIN, rawKey);
    const ws = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));

    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const readUsedBytes = async () =>
      runInDurableObject(acctStub, (_inst, state) =>
        state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").toArray()[0]?.used_bytes ?? 0
      );

    try {
      const ct0 = utf8Bytes("valid-inline-payload-bytes");
      const validEnv = await makeSingleInlineEnvelope(ct0);

      // 1. Tampered ciphertext (hash mismatch) -> 400 BEFORE quota deduction.
      const tampered = ct0.slice();
      tampered[0] ^= 0xff;
      const badHash = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(validEnv, tampered),
      });
      expect(badHash.status).toBe(400);
      expect(await readUsedBytes()).toBe(0);

      // 2. Wrong length vs signed envelope -> 400 BEFORE quota deduction.
      const wrongLenEnv = await makeSingleInlineEnvelope(ct0, { total_ciphertext_bytes: ct0.byteLength + 1 });
      const badLen = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(wrongLenEnv, ct0),
      });
      expect(badLen.status).toBe(400);
      expect(await readUsedBytes()).toBe(0);

      // 3. Multi-chunk inline attempt -> 400 BEFORE quota deduction.
      const multiEnv = await makeSingleInlineEnvelope(ct0, {
        total_chunks: 2,
        chunk_size: 256 * 1024,
        chunk_hashes: [validEnv.chunk_hashes[0], validEnv.chunk_hashes[0]],
      });
      const badMulti = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(multiEnv, ct0),
      });
      expect(badMulti.status).toBe(400);
      expect(await readUsedBytes()).toBe(0);

      // 4. Over 64 KiB cap -> 413 BEFORE quota deduction.
      const tooBig = new Uint8Array(64 * 1024 + 1).fill(0x22);
      const bigEnv = await makeSingleInlineEnvelope(tooBig);
      const badBig = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(bigEnv, tooBig),
      });
      expect(badBig.status).toBe(413);
      expect(await readUsedBytes()).toBe(0);

      // 5. Valid inline create charges once; duplicate same-ID (inline or JSON) returns 409 without double-charging.
      const okRes = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(validEnv, ct0),
      });
      expect(okRes.status).toBe(200);
      expect((await okRes.json<{ upload_mode: string }>()).upload_mode).toBe("inline");
      expect(await readUsedBytes()).toBe(ct0.byteLength);

      const dupInline = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(validEnv, ct0),
      });
      expect(dupInline.status).toBe(409);
      expect(await readUsedBytes()).toBe(ct0.byteLength);

      const dupPresigned = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": "application/json" },
        body: JSON.stringify(validEnv),
      });
      expect(dupPresigned.status).toBe(409);
      expect(await readUsedBytes()).toBe(ct0.byteLength);

      // Even after ACK, replay returns 409 and never double-charges.
      expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${validEnv.transfer_id}/ack`)).status).toBe(204);
      const postAckDup = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(validEnv, ct0),
      });
      expect(postAckDup.status).toBe(409);
      expect(await readUsedBytes()).toBe(ct0.byteLength);
      expect(s3Counts).toEqual({ put: 0, head: 0, get: 0, del: 0 });
    } finally {
      await ws.close();
    }
  });

  it("retains offline inline capability when WS disconnects during creation", async () => {
    const fx = await setupMailbox();
    const ws = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));

    const ct0 = utf8Bytes("ws-dropped-before-commit");
    const envelope = await makeSingleInlineEnvelope(ct0);
    const frame = encodeSingleFrame(envelope, ct0);
    const split = Math.floor(frame.byteLength / 2);

    let sendSecondHalf!: () => void;
    let markFirstHalfSent!: () => void;
    const firstHalfSent = new Promise<void>((r) => { markFirstHalfSent = r; });
    const bodyStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(frame.subarray(0, split));
        markFirstHalfSent();
        sendSecondHalf = () => {
          controller.enqueue(frame.subarray(split));
          controller.close();
        };
      },
    });

    const pendingCreate = fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: bodyStream,
    });

    await firstHalfSent;
    await ws.close();
    sendSecondHalf();

    const createRes = await pendingCreate;
    expect(createRes.status).toBe(200);
    const created = await createRes.json<{ upload_mode: string; upload_urls?: unknown[] }>();
    expect(created.upload_mode).toBe("inline");
    expect(created.upload_urls).toBeUndefined();
    expect((await fx.ownerCall("DELETE", `${fx.mbPath}/transfers/${envelope.transfer_id}`)).status).toBe(204);
  });

  it("deletes inline_chunks on sender DELETE and TTL Alarm expiration with zero S3 delete calls", async () => {
    const fx = await setupMailbox();
    const ws = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));

    try {
      const ct1 = utf8Bytes("cancel-me-inline");
      const env1 = await makeSingleInlineEnvelope(ct1);
      const r1 = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(env1, ct1),
      });
      expect(r1.status).toBe(200);
      await ws.nextEvent();

      expect(
        (await fx.call(`${fx.mbPath}/transfers/${env1.transfer_id}`, {
          method: "DELETE",
          headers: { Authorization: `Bearer ${fx.deliveryToken}` },
        })).status
      ).toBe(204);

      const ct2 = utf8Bytes("expire-me-inline");
      const env2 = await makeSingleInlineEnvelope(ct2, { expires_ms: Date.now() + 2_000 });
      const r2 = await fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: encodeSingleFrame(env2, ct2),
      });
      expect(r2.status).toBe(200);
      await ws.nextEvent();

      await runInDurableObject(fx.stub, (_inst, state) => {
        state.storage.sql.exec("UPDATE transfers_v2 SET expires_at_ms = ? WHERE transfer_id = ?", Date.now() - 1, env2.transfer_id);
      });
      expect(await runDurableObjectAlarm(fx.stub)).toBe(true);

      const counts = await runInDurableObject(fx.stub, (_inst, state) => ({
        transfers: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM transfers_v2").one().c,
        inline: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM inline_chunks").one().c,
      }));
      expect(counts).toEqual({ transfers: 0, inline: 0 });
      expect(s3Counts).toEqual({ put: 0, head: 0, get: 0, del: 0 });
    } finally {
      await ws.close();
    }
  });

  it("supports graceful Owner-Auth DELETE .../events unsubscribe with exact connection isolation, auth/body validation, and 204 idempotency", async () => {
    const fx = await setupMailbox();
    const otherOwner = await generateOwner();
    const eventsPath = `${fx.mbPath}/events`;

    // Legacy WS without ?inline=1 does not advertise a subscription ID.
    const legacyResp = await fx.ownerCall("GET", eventsPath, { Upgrade: "websocket" });
    expect(legacyResp.status).toBe(101);
    expect(legacyResp.headers.get(INLINE_SUB_HEADER)).toBeNull();
    const legacyWs = acceptTestWebSocket(legacyResp);
    await legacyWs.close();

    // Two concurrent inline=1 WS subscriptions on the same mailbox receive distinct 128-bit IDs.
    const subRespA = await fx.ownerCall("GET", `${eventsPath}?inline=1`, { Upgrade: "websocket" });
    const subRespB = await fx.ownerCall("GET", `${eventsPath}?inline=1`, { Upgrade: "websocket" });
    expect(subRespA.status).toBe(101);
    expect(subRespB.status).toBe(101);
    const subIdA = subRespA.headers.get(INLINE_SUB_HEADER) ?? "";
    const subIdB = subRespB.headers.get(INLINE_SUB_HEADER) ?? "";
    expect(subIdA).toMatch(/^[0-9a-f]{32}$/);
    expect(subIdB).toMatch(/^[0-9a-f]{32}$/);
    expect(subIdA).not.toBe(subIdB);

    const wsA = acceptTestWebSocket(subRespA);
    const wsB = acceptTestWebSocket(subRespB);

    const delWithOwner = async (signer: { priv: CryptoKey; pub: Uint8Array }, bodyBytes: Uint8Array) =>
      fx.call(eventsPath, {
        method: "DELETE",
        headers: {
          "Content-Type": "application/json",
          ...(await signOwnerHeaders(signer, "DELETE", eventsPath, bodyBytes)),
        },
        body: bodyBytes,
      });

    // Unauthenticated DELETE is rejected without closing either stream.
    expect(
      (await fx.call(eventsPath, {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: utf8Bytes(JSON.stringify({ subscription_id: subIdA })),
      })).status
    ).toBe(401);

    // Non-owner signature is rejected.
    expect((await delWithOwner(otherOwner, utf8Bytes(JSON.stringify({ subscription_id: subIdA })))).status).toBe(401);

    // Invalid JSON / missing or empty subscription_id / wrong type returns 400.
    for (const badBody of ["{bad-json", "{}", `{"subscription_id":""}`, `{"subscription_id":123}`]) {
      expect((await delWithOwner(fx.owner, utf8Bytes(badBody))).status).toBe(400);
    }

    // Exact DELETE for subIdA returns 204, terminates wsA, and keeps subIdB alive for inline commits.
    expect((await delWithOwner(fx.owner, utf8Bytes(JSON.stringify({ subscription_id: subIdA })))).status).toBe(204);
    expect((await wsA.waitClosed()).code).toBe(1000);

    const ct1 = utf8Bytes("subB-still-inline");
    const env1 = await makeSingleInlineEnvelope(ct1);
    const r1 = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: encodeSingleFrame(env1, ct1),
    });
    expect(r1.status).toBe(200);
    expect((await r1.json<{ upload_mode: string }>()).upload_mode).toBe("inline");
    expect((await wsB.nextEvent()).data.transfer_id).toBe(env1.transfer_id);
    expect((await fx.ownerCall("POST", `${fx.mbPath}/transfers/${env1.transfer_id}/ack`)).status).toBe(204);

    // Idempotent 204 for already-closed subIdA and unknown well-formed subscription_id.
    expect((await delWithOwner(fx.owner, utf8Bytes(JSON.stringify({ subscription_id: subIdA })))).status).toBe(204);
    expect(
      (await delWithOwner(fx.owner, utf8Bytes(JSON.stringify({ subscription_id: "0123456789abcdef0123456789abcdef" })))).status
    ).toBe(204);

    // Exact DELETE for subIdB closes wsB; offline catch-up remains available.
    expect((await delWithOwner(fx.owner, utf8Bytes(JSON.stringify({ subscription_id: subIdB })))).status).toBe(204);
    expect((await wsB.waitClosed()).code).toBe(1000);

    const env2 = await makeSingleInlineEnvelope(ct1);
    const r2 = await fx.call(`${fx.mbPath}/transfers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
      body: encodeSingleFrame(env2, ct1),
    });
    expect(r2.status).toBe(200);
    expect((await r2.json<{ upload_mode: string }>()).upload_mode).toBe("inline");
    expect((await fx.ownerCall("DELETE", `${fx.mbPath}/transfers/${env2.transfer_id}`)).status).toBe(204);
  });

  it("rejects suspended-body transfer creation after DELETE/PUT /senders with zero quota, DB, presign, or SSE side effects", async () => {
    const rawKey = `unic_rk_${"c".repeat(32)}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const subject = "usr-inline-suspended-revoke";
    const localEnv: Env = {
      ...env,
      CLOUD_VERIFY_URL: "https://mock-cloud.example/api/relay/v2/keys/verify",
      CLOUD_PROJECTION_SECRET: PROJECTION_SECRET,
      CLOUD_VERIFY_SECRET: "unused",
    };
    const nowDate = new Date();
    const curMonthStartMs = Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), 1, 0, 0, 0, 0);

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
            { kind: "account", subject, quota_bytes: 1024 * 1024, used_bytes: 0, month_start_ms: curMonthStartMs, revision: 1, handoff_epoch: 1 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: Date.now() + 3600_000, max_transfer_bytes: 1024 * 1024, revoked: false, revision: 1, handoff_epoch: 1 },
          ],
        })
      ).status
    ).toBe(200);
    expect((await internal("/_internal/authority/activate", "POST", { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    const fx = await setupMailbox(localEnv, OFFICIAL_ORIGIN, rawKey);
    const ws = acceptTestWebSocket(await fx.ownerCall("GET", `${fx.mbPath}/events?inline=1`, { Upgrade: "websocket" }));

    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const readUsedBytes = async () =>
      runInDurableObject(acctStub, (_inst, state) =>
        state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").toArray()[0]?.used_bytes ?? 0
      );

    try {
      // 1. Suspend inline POST /transfers request body AFTER authorizeSender; Owner DELETE /senders returns 204; then release body -> 403!
      const ct1 = utf8Bytes("suspended-body-must-not-commit-after-revoke");
      const env1 = await makeSingleInlineEnvelope(ct1);
      const frame1 = encodeSingleFrame(env1, ct1);
      let bodyCtrl1!: ReadableStreamDefaultController<Uint8Array>;
      const stream1 = new ReadableStream<Uint8Array>({
        start(c) {
          bodyCtrl1 = c;
          c.enqueue(frame1.slice(0, 8));
        },
      });
      const pendingCreate1 = fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: stream1,
        duplex: "half",
      } as RequestInit);

      // Yield enough turns for authorizeSender to succeed and park inside readLimited(request.body).
      await new Promise((r) => setTimeout(r, 25));
      const tokHash = await tokenHashHex(fx.deliveryToken);
      const delRes = await fx.ownerCall("DELETE", `${fx.mbPath}/senders/${tokHash}`);
      expect(delRes.status).toBe(204);

      bodyCtrl1.enqueue(frame1.slice(8));
      bodyCtrl1.close();
      const createRes1 = await pendingCreate1;
      expect(createRes1.status).toBe(403);
      expect(await readUsedBytes()).toBe(0);
      expect(s3Counts).toEqual({ put: 0, head: 0, get: 0, del: 0 });

      const state1 = await runInDurableObject(fx.stub, (_inst, state) => ({
        transfers: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM transfers_v2").one().c,
        inline: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM inline_chunks").one().c,
        events: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM events").one().c,
        resv: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM transfer_reservations").one().c,
      }));
      expect(state1).toEqual({ transfers: 0, inline: 0, events: 0, resv: 0 });

      // 2. Re-register sender, suspend another inline POST /transfers body AFTER authorizeSender, lower max_bytes via PUT /senders -> 413!
      const tokHash2 = await tokenHashHex(fx.deliveryToken);
      const putHighHeaders = {
        ...(await signOwnerHeaders(fx.owner, "PUT", `${fx.mbPath}/senders/${tokHash2}`, utf8Bytes(`{"max_bytes":1048576}`), crypto.randomUUID(), OFFICIAL_ORIGIN)),
        "Content-Type": "application/json",
      };
      expect(
        (await fx.call(`${fx.mbPath}/senders/${tokHash2}`, { method: "PUT", headers: putHighHeaders, body: utf8Bytes(`{"max_bytes":1048576}`) })).status
      ).toBe(204);

      const ct2 = new Uint8Array(512).fill(0x33);
      const env2 = await makeSingleInlineEnvelope(ct2);
      const frame2 = encodeSingleFrame(env2, ct2);
      let bodyCtrl2!: ReadableStreamDefaultController<Uint8Array>;
      const stream2 = new ReadableStream<Uint8Array>({
        start(c) {
          bodyCtrl2 = c;
          c.enqueue(frame2.slice(0, 8));
        },
      });
      const pendingCreate2 = fx.call(`${fx.mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${fx.deliveryToken}`, "Content-Type": INLINE_CONTENT_TYPE },
        body: stream2,
        duplex: "half",
      } as RequestInit);

      await new Promise((r) => setTimeout(r, 25));
      const lowBody = utf8Bytes(`{"max_bytes":128}`);
      const putLowHeaders = {
        ...(await signOwnerHeaders(fx.owner, "PUT", `${fx.mbPath}/senders/${tokHash2}`, lowBody, crypto.randomUUID(), OFFICIAL_ORIGIN)),
        "Content-Type": "application/json",
      };
      expect(
        (await fx.call(`${fx.mbPath}/senders/${tokHash2}`, { method: "PUT", headers: putLowHeaders, body: lowBody })).status
      ).toBe(204);

      bodyCtrl2.enqueue(frame2.slice(8));
      bodyCtrl2.close();
      const createRes2 = await pendingCreate2;
      expect(createRes2.status).toBe(413);
      expect(await readUsedBytes()).toBe(0);
      expect(s3Counts).toEqual({ put: 0, head: 0, get: 0, del: 0 });
    } finally {
      await ws.close();
    }
  });
});
