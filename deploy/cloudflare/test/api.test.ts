// SPDX-License-Identifier: AGPL-3.0-only

import { env, runDurableObjectAlarm, runInDurableObject, SELF } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import vector from "../../../vectors/hybrid-relay-v1.json";
import {
  clearCloudVerifyCache,
  isPubKeyAllowed,
  parseAllowedPubKeys,
  verifyAccessKey,
  verifyCloudAccessKey,
} from "../src/auth";
import {
  base64UrlEncode,
  bytesToHex,
  concatBytes,
  deriveDeviceId,
  deriveMailboxId,
  hexToBytes,
  ownerAuthPayload,
  sha256,
  tokenHashHex,
  utf8Bytes,
} from "../src/crypto";
import worker, { MailboxDurableObject } from "../src/index";
import { configuredStorageProfiles, loadS3ConfigForProfile, S3Client } from "../src/s3";
import { acceptTestWebSocket } from "./ws-helper";

const ORIGIN = "http://example.com";
const OFFICIAL_ORIGIN = "https://relay.uniclipboard.app";
const MOCK_S3_ORIGIN = "https://mock-s3.example";
const MOCK_CN_S3_ENDPOINT = "https://mock-cos-cn.example";
const MOCK_CN_S3_ORIGIN = "https://unic-cn-bucket.mock-cos-cn.example";
const MOCK_CLOUD_VERIFY_URL = "https://mock-cloud.example/api/relay/v2/keys/verify";

function ed25519SeedToPkcs8(seed: Uint8Array): Uint8Array {
  const prefix = hexToBytes("302e020100300506032b657004220420");
  return concatBytes(prefix, seed);
}

async function importSeedKey(seedHex: string): Promise<{ priv: CryptoKey; pub: Uint8Array }> {
  const seed = hexToBytes(seedHex);
  const priv = await crypto.subtle.importKey("pkcs8", ed25519SeedToPkcs8(seed), { name: "Ed25519" }, false, ["sign"]);
  if (seedHex === vector.keys.recipient.seed) {
    return { priv, pub: hexToBytes(vector.keys.recipient.public) };
  }
  if (seedHex === vector.keys.sender.seed) {
    return { priv, pub: hexToBytes(vector.keys.sender.public) };
  }
  throw new Error("unknown test seed");
}

async function signOwnerHeaders(
  owner: { priv: CryptoKey; pub: Uint8Array },
  method: string,
  pathAndQuery: string,
  body: Uint8Array,
  nonce: string,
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

function withCfCountry(req: Request, country: string): Request {
  Object.defineProperty(req, "cf", {
    value: { country },
    configurable: true,
  });
  return req;
}

type AvailabilityFrame = {
  id?: string;
  event: string;
  transfer_id: string;
  notification_id?: string;
  envelope?: { transfer_id: string };
  available_bitmap: string;
  chunk_index?: number;
  download_grant?: { url: string; size: number };
};

describe("Cloudflare Worker + Durable Object Direct-to-S3 Relay API", () => {
  const mockGlobalObjects = new Map<string, Uint8Array>();
  const mockCnObjects = new Map<string, Uint8Array>();
  let cloudHandler: ((req: Request) => Promise<Response>) | null = null;
  let onStorageDelete: ((path: string) => Promise<void>) | null = null;
  let fallbackPut: ((req: Request) => Promise<Response | void>) | null = null;
  let restoreQuotaBindings: (() => Promise<void>) | undefined;

  async function objectETag(obj: Uint8Array): Promise<string> {
    return `"${bytesToHex(await sha256(obj))}"`;
  }

  async function handleMockS3(store: Map<string, Uint8Array>, req: Request, url: URL): Promise<Response> {
    if (req.method === "PUT") {
      const copySource = req.headers.get("x-amz-copy-source");
      if (copySource) {
        if (!(req.headers.get("Authorization") ?? "").startsWith("AWS4-HMAC-SHA256 ")) {
          return new Response(null, { status: 403 });
        }
        const bucketPrefix = "/unic-cn-bucket";
        const sourcePath = url.origin === MOCK_CN_S3_ORIGIN && copySource.startsWith(`${bucketPrefix}/`)
          ? copySource.slice(bucketPrefix.length)
          : copySource;
        const source = store.get(sourcePath);
        if (!source) return new Response(null, { status: 404 });
        if (req.headers.get("x-amz-copy-source-if-match") !== await objectETag(source)) {
          return new Response(null, { status: 412 });
        }
        store.set(url.pathname, source.slice());
        return new Response("<CopyObjectResult></CopyObjectResult>");
      }
      const obj = new Uint8Array(await req.arrayBuffer());
      if (!url.searchParams.get("X-Amz-Signature")) {
        if (!(req.headers.get("Authorization") ?? "").startsWith("AWS4-HMAC-SHA256 ")) {
          return new Response(null, { status: 403 });
        }
        expect(req.headers.get("x-amz-content-sha256")).toBe(bytesToHex(await sha256(obj)));
        expect(req.headers.has("X-Unic-Relay-Key")).toBe(false);
        expect(req.redirect).toBe("manual");
        const failure = await fallbackPut?.(req);
        if (failure) return failure;
      }
      store.set(url.pathname, obj);
      return new Response(null, { status: 200, headers: { ETag: await objectETag(obj) } });
    }
    if (req.method === "HEAD") {
      if (!(req.headers.get("Authorization") ?? "").startsWith("AWS4-HMAC-SHA256 ")) {
        return new Response(null, { status: 403 });
      }
      const obj = store.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(null, {
        status: 200,
        headers: { "Content-Length": String(obj.byteLength), ETag: await objectETag(obj) },
      });
    }
    if (req.method === "GET") {
      if (!url.searchParams.get("X-Amz-Signature")) {
        return new Response("forbidden", { status: 403 });
      }
      const obj = store.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(obj, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
    }
    if (req.method === "DELETE") {
      if (!(req.headers.get("Authorization") ?? "").startsWith("AWS4-HMAC-SHA256 ")) {
        return new Response(null, { status: 403 });
      }
      await onStorageDelete?.(url.pathname);
      store.delete(url.pathname);
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  }

  beforeEach(() => {
    mockGlobalObjects.clear();
    mockCnObjects.clear();
    cloudHandler = null;
    onStorageDelete = null;
    fallbackPut = null;
    clearCloudVerifyCache();

    const origFetch = globalThis.fetch.bind(globalThis);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (url.origin === MOCK_S3_ORIGIN) {
        return handleMockS3(mockGlobalObjects, req, url);
      }
      if (url.origin === MOCK_CN_S3_ORIGIN) {
        return handleMockS3(mockCnObjects, req, url);
      }
      if (req.url === MOCK_CLOUD_VERIFY_URL && cloudHandler) {
        return cloudHandler(req);
      }
      return origFetch(input, init);
    });
  });

  afterEach(async () => {
    await restoreQuotaBindings?.();
    restoreQuotaBindings = undefined;
    vi.restoreAllMocks();
  });

  async function fallbackFixture(authEnv: Env = env, envelopeOverrides: Partial<typeof vector.transfer.envelope> = {}) {
    const keyPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as CryptoKeyPair;
    const owner = {
      priv: keyPair.privateKey,
      pub: new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey) as ArrayBuffer),
    };
    const mailboxId = (await deriveMailboxId(OFFICIAL_ORIGIN, owner.pub))!;
    const mailbox = `/v1/relay/mailboxes/${mailboxId}`;
    const token = "test-fallback-delivery-token";
    const otherToken = "test-other-delivery-token";
    const relayKey = authEnv.CLOUD_VERIFY_URL ? "uc_live_test_fallback_key" : null;
    const relay = (path: string, init: RequestInit, country = "US", origin = OFFICIAL_ORIGIN) => {
      const headers = new Headers(init.headers);
      if (relayKey && !headers.has("X-Unic-Relay-Key")) headers.set("X-Unic-Relay-Key", relayKey);
      return worker.fetch(withCfCountry(new Request(`${origin}${path}`, { ...init, headers }), country), authEnv);
    };
    const ownerRequest = async (method: string, path: string, extraHeaders: Record<string, string> = {}) =>
      relay(path, {
        method,
        headers: {
          ...(await signOwnerHeaders(owner, method, path, new Uint8Array(0), crypto.randomUUID(), OFFICIAL_ORIGIN)),
          ...extraHeaders,
        },
      });
    for (const registered of [token, otherToken]) {
      const senderPath = `${mailbox}/senders/${await tokenHashHex(registered)}`;
      expect((await ownerRequest("PUT", senderPath)).status).toBe(204);
    }
    const auth = { Authorization: `Bearer ${token}` };
    const envelope = {
      ...vector.transfer.envelope,
      created_ms: Date.now(),
      expires_ms: Date.now() + 60_000,
      ...envelopeOverrides,
    };
    const transfer = `${mailbox}/transfers/${envelope.transfer_id}`;
    const chunk = `${transfer}/chunks/0`;
    const ciphertext = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const upload = (body: Uint8Array = ciphertext, headers: HeadersInit = auth) =>
      relay(`${chunk}/upload`, { method: "PUT", headers, body });
    const create = (country = "US", origin = OFFICIAL_ORIGIN) =>
      relay(
        `${mailbox}/transfers`,
        { method: "POST", headers: auth, body: JSON.stringify(envelope) },
        country,
        origin
      );
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));
    return { relay, ownerRequest, auth, envelope, mailbox, transfer, chunk, ciphertext, upload, create, otherToken, stub };
  }


  it.each([
    "all", "partial", "expiry", "notifications", "revoked anchor",
    "create recovery", "storage unavailable", "publish recovery", "release recovery",
  ])("shares one charged object across mailboxes (%s)", async (scenario) => {
    const excludeTargets = scenario === "partial";
    const recoverPublish = scenario === "publish recovery";
    const cloudEnv = { ...env, CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL, CLOUD_VERIFY_SECRET: "test-cloud-secret" };
    const ciphertext = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const reservations: number[] = [];
    const quotaAttempts: string[] = [];
    const charged = new Set<string>();
    let quotaMode = "allowed";
    cloudHandler = async (req) => {
      const body = await req.json<{ reservation?: { id: string; bytes: number } }>();
      if (!body.reservation) return Response.json({ allowed: true, max_transfer_bytes: ciphertext.length });
      const { id, bytes } = body.reservation;
      quotaAttempts.push(id);
      if (quotaMode === "denied") return Response.json({ error: "monthly_quota_exceeded" }, { status: 429 });
      if (!charged.has(id)) {
        charged.add(id);
        reservations.push(bytes);
      }
      if (quotaMode === "lost") throw new Error("fixture lost the result after charging");
      return Response.json({ reserved: true });
    };
    const accessKey = "uc_live_test_shared_key";
    const call = (path: string, method: string, headers = {}, body?: string) => worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${path}`, {
        method, headers: { ...headers, "X-Unic-Relay-Key": accessKey }, body,
      }), cloudEnv
    );
    const targets = await Promise.all(Array.from({ length: 4 }, async () => {
      const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as CryptoKeyPair;
      const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey) as ArrayBuffer);
      const owner = { pub, priv: pair.privateKey };
      const mailboxId = (await deriveMailboxId(OFFICIAL_ORIGIN, pub))!;
      const recipientId = await deriveDeviceId(pub);
      const mailboxPath = `/v1/relay/mailboxes/${mailboxId}`;
      const token = crypto.randomUUID();
      const ownerCall = async (method: string, suffix: string, extraHeaders = {}) => {
        const path = `${mailboxPath}${suffix}`;
        return call(path, method, {
          ...await signOwnerHeaders(owner, method, path, new Uint8Array(), crypto.randomUUID(), OFFICIAL_ORIGIN),
          ...extraHeaders,
        });
      };
      const senderPath = `/senders/${await tokenHashHex(token)}`;
      expect((await ownerCall("PUT", senderPath)).status).toBe(204);
      return { mailboxId, mailboxPath, recipientId, token, senderPath, ownerCall };
    }));
    const [anchor, second, third, fourth] = targets;
    const scope = `shared:${anchor.mailboxId}`;
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(scope));
    restoreQuotaBindings = () => runInDurableObject(stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      delete bindings.CLOUD_VERIFY_URL;
      delete bindings.CLOUD_VERIFY_SECRET;
    });
    await runInDurableObject(stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      bindings.CLOUD_VERIFY_URL = cloudEnv.CLOUD_VERIFY_URL;
      bindings.CLOUD_VERIFY_SECRET = cloudEnv.CLOUD_VERIFY_SECRET;
    });

    expect((await call("/healthz", "GET")).headers.get("X-Unic-Relay-Shared-Version")).toBe("1");
    const id = crypto.randomUUID().replaceAll("-", "");
    const now = Date.now();
    const deliveries = targets.map((target) => ({
      mailbox_id: target.mailboxId,
      delivery_token: target.token,
      envelope: {
        ...vector.transfer.envelope,
        v: 2, transfer_id: id, recipient_id: target.recipientId,
        created_ms: now, expires_ms: now + 60_000,
        chunk_size: ciphertext.length - 16, total_chunks: 1, total_ciphertext_bytes: ciphertext.length,
        chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
      },
    }));
    const base = `${anchor.mailboxPath}/shared-transfers`;
    const auth = { Authorization: `Bearer ${anchor.token}`, "Content-Type": "application/json" };
    const create = (items = deliveries) => call(base, "POST", auth, JSON.stringify({ deliveries: items }));
    const publish = (exclude: string[] = []) => call(`${base}/${id}/publish`, "POST", auth, JSON.stringify({ exclude }));

    const invalid = structuredClone(deliveries);
    invalid[1].envelope.chunk_hashes = [base64UrlEncode(new Uint8Array(32))];
    expect((await create(invalid)).status).toBe(400);
    if (scenario === "revoked anchor") {
      expect((await anchor.ownerCall("DELETE", anchor.senderPath)).status).toBe(204);
      const unauthorized = structuredClone(deliveries);
      for (const target of unauthorized.slice(1)) target.delivery_token = crypto.randomUUID();
      expect((await create(unauthorized)).status).toBe(403);
    }
    expect(reservations).toEqual([]);
    const creationState = () => runInDurableObject(stub, (_, state) => ({
      manifests: state.storage.sql.exec("SELECT transfer_id FROM shared_batches WHERE transfer_id = ?", id).toArray(),
      reservation: state.storage.sql.exec("SELECT reservation_id FROM transfer_reservations WHERE transfer_id = ?", id)
        .toArray()[0]?.reservation_id,
    }));
    if (scenario === "storage unavailable") {
      const keys = await runInDurableObject(stub, (instance) => {
        const bindings = Reflect.get(instance, "env") as Env;
        const saved = [bindings.S3_SECRET_ACCESS_KEY, bindings.S3_CN_SECRET_ACCESS_KEY];
        delete bindings.S3_SECRET_ACCESS_KEY;
        delete bindings.S3_CN_SECRET_ACCESS_KEY;
        return saved;
      });
      try {
        const result = await create();
        expect(result.status).toBe(503);
        expect(await result.json()).toEqual({ error: "s3_not_configured" });
        expect(await creationState()).toEqual({ manifests: [], reservation: undefined });
        expect(quotaAttempts).toEqual([]);
      } finally {
        await runInDurableObject(stub, (instance) => {
          const bindings = Reflect.get(instance, "env") as Env;
          [bindings.S3_SECRET_ACCESS_KEY, bindings.S3_CN_SECRET_ACCESS_KEY] = keys;
        });
      }
    }
    if (scenario === "create recovery") {
      quotaMode = "denied";
      expect((await create()).status).toBe(429);
      expect(await creationState()).toEqual({ manifests: [], reservation: undefined });
      expect(reservations).toEqual([]);

      quotaMode = "lost";
      expect((await create()).status).toBe(503);
      const uncertain = await creationState();
      expect(uncertain).toEqual({ manifests: [{ transfer_id: id }], reservation: quotaAttempts[1] });
      const conflict = structuredClone(deliveries);
      conflict[1].envelope.sig = base64UrlEncode(new Uint8Array(64));
      expect((await create(conflict)).status).toBe(409);
      quotaMode = "denied";
      expect((await create()).status).toBe(429);
      expect(await creationState()).toEqual(uncertain);
      quotaMode = "allowed";
    }
    const created = await create();
    expect(created.status).toBe(200);
    if (scenario === "create recovery") {
      expect(quotaAttempts).toHaveLength(4);
      expect(new Set(quotaAttempts.slice(1)).size).toBe(1);
      expect(quotaAttempts[0]).not.toBe(quotaAttempts[1]);
    }
    const grant = await created.json<{ upload_urls: { url: string }[] }>();
    expect(grant.upload_urls).toHaveLength(1);
    expect((await create()).status).toBe(200);
    expect(reservations).toEqual([ciphertext.length]);
    expect((await publish()).status).toBe(409);
    expect((await fetch(grant.upload_urls[0].url, { method: "PUT", body: ciphertext })).status).toBe(200);
    const commit = () => call(`${base}/${id}/chunks/0/commit`, "POST", auth);
    expect((await commit()).status).toBe(204);
    expect((await commit()).status).toBe(204);
    await expect.poll(() => mockGlobalObjects.size).toBe(1);
    for (const target of targets) {
      const listed = await target.ownerCall("GET", "/transfers");
      expect(await listed.json()).toEqual({ transfers: [] });
    }

    const exclusion = excludeTargets ? [third.recipientId] : [];
    const pending = excludeTargets || recoverPublish ? [anchor, second] :
      scenario === "revoked anchor" ? targets.slice(1) : targets;
    const rejected: Record<string, string> = {};
    if (excludeTargets || recoverPublish) {
      expect((await fourth.ownerCall("DELETE", fourth.senderPath)).status).toBe(204);
      rejected[third.recipientId] = "excluded";
      rejected[fourth.recipientId] = "forbidden";
    }
    if (scenario === "revoked anchor") rejected[anchor.recipientId] = "forbidden";
    const expected = pending.map((target) => target.recipientId).sort();
    const publishAndCheck = async () => {
      const published = await publish(exclusion);
      expect(published.status).toBe(200);
      const result = await published.json<{ delivered: string[]; rejected: Record<string, string> }>();
      expect(result.delivered.sort()).toEqual(expected);
      expect(result.rejected).toEqual(rejected);
    };
    const transferPath = `/transfers/${id}`;
    if (recoverPublish) {
      const secondStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(second.mailboxId));
      const original = MailboxDurableObject.prototype.publishSharedReceipt;
      const failed = new Set<string>();
      vi.spyOn(MailboxDurableObject.prototype, "publishSharedReceipt").mockImplementation(async function (
        this: MailboxDurableObject, ...args
      ) {
        const mailboxId = args[0];
        if (mailboxId === second.mailboxId && !failed.has(mailboxId)) {
          failed.add(mailboxId);
          expect(args.at(-1)).toBe(ciphertext.length);
          expect(await original.apply(this, args)).toBe("accepted");
          const state = Reflect.get(this, "ctx") as DurableObjectState;
          await state.storage.deleteAlarm();
          throw new Error("fixture lost the reply after publishing the receipt");
        }
        if (mailboxId === third.mailboxId && !failed.has(mailboxId)) {
          failed.add(mailboxId);
          throw new Error("fixture target temporarily unavailable before receipt");
        }
        return original.apply(this, args);
      });
      const interrupted = await publish(exclusion);
      expect(interrupted.status).toBe(503);
      expect(await interrupted.json()).toEqual({
        delivered: [anchor.recipientId],
        rejected: { [fourth.recipientId]: "forbidden" },
        error: "shared_publish_pending",
      });
      expect(await runInDurableObject(stub, (_, state) => state.storage.getAlarm())).not.toBeNull();
      expect(await runInDurableObject(secondStub, (_, state) => state.storage.getAlarm())).toBeNull();
      const targetPath = third.mailboxPath + transferPath;
      const auth = { Authorization: `Bearer ${third.token}` };
      const cancelHeader = "X-Unic-Relay-Shared-Cancel";
      const thirdStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(third.mailboxId));
      const senderHash = await tokenHashHex(third.token);
      await runInDurableObject(thirdStub, (_, state) => {
        for (let index = 0; index < 128; index++) {
          state.storage.sql.exec(
            "INSERT INTO shared_cancellations VALUES (?, ?, ?)",
            senderHash, index.toString(16).padStart(16, "0"), Date.now() + 30_000
          );
        }
      });
      const legacy = await call(targetPath, "DELETE", auth);
      expect(legacy.status).toBe(204);
      expect(legacy.headers.get(cancelHeader)).toBeNull();
      const withdraw = () => call(targetPath, "DELETE", { ...auth, [cancelHeader]: "1" });
      const saturated = await withdraw();
      expect(saturated.status).toBe(503);
      expect(await saturated.json()).toEqual({ error: "shared_cancel_limit" });
      await runInDurableObject(thirdStub, (_, state) => state.storage.sql.exec("DELETE FROM shared_cancellations"));
      const withdrawal = await withdraw();
      expect(withdrawal.status).toBe(204);
      expect(withdrawal.headers.get(cancelHeader)).toBe("1");
      await runInDurableObject(stub, (_, state) => {
        state.storage.sql.exec("UPDATE shared_publish_jobs SET next_attempt_ms = ? WHERE transfer_id = ?", Date.now(), id);
      });
      expect(await runDurableObjectAlarm(stub)).toBe(true);
      expect(await runInDurableObject(secondStub, (_, state) => state.storage.getAlarm())).not.toBeNull();
      expect(await runInDurableObject(secondStub, (_, state) =>
        state.storage.sql.exec("SELECT transfer_id FROM shared_receipts").toArray()
      )).toEqual([{ transfer_id: id }]);
    }
    if (scenario === "notifications") {
      const wsOptions = { Upgrade: "websocket" };
      const subscriber = acceptTestWebSocket(await anchor.ownerCall("GET", "/events?notification_ack=1", wsOptions));
      const ordinary = acceptTestWebSocket(await anchor.ownerCall("GET", "/events", wsOptions));
      try {
        await publishAndCheck();
        const live = await subscriber.nextEvent<AvailabilityFrame>();
        expect(live.event).toBe("transfer_announced");
        expect(live.data.envelope?.transfer_id).toBe(id);
        const notification = live.data.notification_id;
        expect(notification).toMatch(/^[0-9a-f]{32}$/);
        const ordinaryFrame = await ordinary.nextEvent<AvailabilityFrame>();
        expect(ordinaryFrame.event).toBe("transfer_announced");
        expect(ordinaryFrame.data.envelope?.transfer_id).toBe(id);
        expect(ordinaryFrame.data.notification_id).toBeUndefined();

        const mailbox = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(anchor.mailboxId));
        await runInDurableObject(mailbox, (_, state) => {
          state.storage.sql.exec("UPDATE notifications SET next_attempt_ms = ? WHERE transfer_id = ?", Date.now(), id);
        });
        expect(await runDurableObjectAlarm(mailbox)).toBe(true);
        const retry = await subscriber.nextEvent<AvailabilityFrame>();
        expect(retry.event).toBe("chunk_ready");
        expect(retry.data.notification_id).toBe(notification);
        expect(retry.data.envelope?.transfer_id).toBe(id);
        expect(retry.data.available_bitmap).toBe(live.data.available_bitmap);
        expect((await anchor.ownerCall("POST", `/notifications/${notification}/ack`)).status).toBe(204);
        await publishAndCheck();
        const stored = await runInDurableObject(mailbox, (_, state) =>
          state.storage.sql.exec("SELECT notification_id, next_attempt_ms FROM notifications WHERE transfer_id = ?", id)
            .toArray()
        );
        expect(stored).toEqual([{ notification_id: notification, next_attempt_ms: null }]);
        await ordinary.expectNoMessage(50);
      } finally {
        await Promise.all([subscriber.close(), ordinary.close()]);
      }
    } else {
      await publishAndCheck();
    }
    expect((await publish([anchor.recipientId])).status).toBe(409);

    let snapshotPath = "";
    for (const target of targets) {
      const listed = await target.ownerCall("GET", "/transfers");
      const list = await listed.json<{ transfers: { envelope: { recipient_id: string } }[] }>();
      const download = await target.ownerCall("GET", `${transferPath}/chunks/0`);
      if (!pending.includes(target)) {
        expect(list.transfers).toEqual([]);
        expect(download.status).toBe(404);
        continue;
      }
      expect(list.transfers.map((row) => row.envelope.recipient_id)).toEqual([target.recipientId]);
      expect(download.status).toBe(200);
      const signed = await download.json<{ url: string }>();
      snapshotPath ||= new URL(signed.url).pathname;
      expect(new URL(signed.url).pathname).toBe(snapshotPath);
      const downloaded = await fetch(signed.url);
      expect(new Uint8Array(await downloaded.arrayBuffer())).toEqual(ciphertext);
    }

    const releaseAttempts = new Map<string, number>();
    const interruptedReleases = targets.slice(0, 3);
    if (scenario === "release recovery") {
      const original = MailboxDurableObject.prototype.releaseSharedReceipt;
      vi.spyOn(MailboxDurableObject.prototype, "releaseSharedReceipt").mockImplementation(async function (
        this: MailboxDurableObject, ...args
      ) {
        const mailboxId = args[1];
        const attempts = (releaseAttempts.get(mailboxId) ?? 0) + 1;
        releaseAttempts.set(mailboxId, attempts);
        if (attempts === 1 && interruptedReleases.some((target) => target.mailboxId === mailboxId)) {
          throw new Error("fixture reference release RPC failed");
        }
        return original.apply(this, args);
      });
    }
    expect((await pending[0].ownerCall("POST", `${transferPath}/ack`)).status).toBe(204);
    expect((await pending[1].ownerCall("GET", `${transferPath}/chunks/0`)).status).toBe(200);
    expect(mockGlobalObjects.size).toBe(1);
    const discard = scenario === "expiry" ? pending.slice(1, -1) : pending.slice(1);
    for (const target of discard) {
      const path = scenario === "release recovery" && target === third ? third.senderPath : transferPath;
      expect((await target.ownerCall("DELETE", path)).status).toBe(204);
    }
    if (scenario === "release recovery") {
      for (const target of interruptedReleases) {
        const mailbox = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(target.mailboxId));
        await expect.poll(() => releaseAttempts.get(target.mailboxId)).toBe(1);
        const job = await runInDurableObject(mailbox, (_, state) =>
          state.storage.sql.exec("SELECT next_attempt_ms FROM shared_release_jobs WHERE transfer_id = ?", id).one()
        );
        expect(job.next_attempt_ms).not.toBeNull();
        // Authorization is already terminal, even while the outbound reference release retries.
        expect((await target.ownerCall("GET", `${transferPath}/chunks/0`)).status).toBe(404);
        expect(mockGlobalObjects.size).toBe(1);
        await runInDurableObject(mailbox, (_, state) => {
          state.storage.sql.exec("UPDATE shared_release_jobs SET next_attempt_ms = ? WHERE transfer_id = ?", Date.now(), id);
        });
        expect(await runDurableObjectAlarm(mailbox)).toBe(true);
        await expect.poll(() => releaseAttempts.get(target.mailboxId)).toBe(2);
      }
    }
    if (scenario === "expiry") {
      const last = pending.at(-1)!;
      const lastStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(last.mailboxId));
      for (const [instance, table] of [[stub, "shared_batches"], [lastStub, "shared_receipts"]] as const) {
        await runInDurableObject(instance, (_, state) => {
          const expired = Date.now() - 1;
          state.storage.sql.exec("UPDATE transfers_v2 SET expires_at_ms = ? WHERE transfer_id = ?", expired, id);
          state.storage.sql.exec(`UPDATE ${table} SET expires_at_ms = ? WHERE transfer_id = ?`, expired, id);
        });
        expect(await runDurableObjectAlarm(instance)).toBe(true);
      }
      expect((await last.ownerCall("GET", `${transferPath}/chunks/0`)).status).toBe(404);
      await expect.poll(() => mockGlobalObjects.size).toBe(0);
      expect(reservations).toEqual([ciphertext.length]);
      return;
    }

    await expect.poll(() => mockGlobalObjects.size).toBe(0);
    const replay = await publish(exclusion);
    expect((await replay.json<{ delivered: string[] }>()).delivered.sort()).toEqual(expected);
    expect((await create()).status).toBe(200);
    expect(reservations).toEqual([ciphertext.length]);
    expect(await (await anchor.ownerCall("GET", "/transfers")).json()).toEqual({ transfers: [] });
  });

  it.each([false, true])("uses the Cloud service for auth and quota on direct COS transfers (quota denied: %s)", async (denied) => {
    const { TEST_CLOUD_VERIFY } = env as Env & { TEST_CLOUD_VERIFY: Fetcher };
    const cloudEnv = {
      ...env,
      CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL,
      CLOUD_VERIFY_SECRET: "test-cloud-secret",
      CLOUD_VERIFY_SERVICE: TEST_CLOUD_VERIFY,
    };
    const publicVerify = vi.fn(async () => new Response(null, { status: 503 }));
    cloudHandler = publicVerify;
    const fixture = await fallbackFixture(cloudEnv, denied ? { total_ciphertext_bytes: 1024 } : undefined);
    restoreQuotaBindings = () => runInDurableObject(fixture.stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      delete bindings.CLOUD_VERIFY_URL;
      delete bindings.CLOUD_VERIFY_SECRET;
      delete bindings.CLOUD_VERIFY_SERVICE;
    });
    await runInDurableObject(fixture.stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      bindings.CLOUD_VERIFY_URL = cloudEnv.CLOUD_VERIFY_URL;
      bindings.CLOUD_VERIFY_SECRET = cloudEnv.CLOUD_VERIFY_SECRET;
      bindings.CLOUD_VERIFY_SERVICE = cloudEnv.CLOUD_VERIFY_SERVICE;
    });

    const created = await fixture.create("CN");
    if (denied) {
      expect(created.status).toBe(429);
      expect(created.headers.get("Retry-After")).toBe("600");
      expect(await created.json()).toEqual({ error: "monthly_quota_exceeded" });
    } else {
      expect(created.status).toBe(200);
      const grant = await created.json<{ upload_urls: Array<{ url: string }> }>();
      expect(new URL(grant.upload_urls[0].url).origin).toBe(MOCK_CN_S3_ORIGIN);
      expect((await fetch(grant.upload_urls[0].url, { method: "PUT", body: fixture.ciphertext })).status).toBe(200);
      expect((await fixture.relay(`${fixture.chunk}/commit`, { method: "POST", headers: fixture.auth })).status).toBe(204);
      const download = await fixture.ownerRequest("GET", fixture.chunk);
      expect(download.status).toBe(200);
      const { url } = await download.json<{ url: string }>();
      const received = await fetch(url);
      expect(new Uint8Array(await received.arrayBuffer())).toEqual(fixture.ciphertext);
      expect((await fixture.ownerRequest("POST", `${fixture.transfer}/ack`)).status).toBe(204);
    }
    expect(publicVerify).not.toHaveBeenCalled();
  });

  it.each(["US", "CN"])("stages and commits relay fallback through the persisted %s profile", async (country) => {
    const cloudEnv = { ...env, CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL, CLOUD_VERIFY_SECRET: "test-cloud-secret" };
    const reservations: number[] = [];
    cloudHandler = async (req) => {
      const body = await req.json<{ reservation?: { bytes: number } }>();
      if (body.reservation) {
        reservations.push(body.reservation.bytes);
        return Response.json({ reserved: true });
      }
      return Response.json({ allowed: true });
    };
    const fixture = await fallbackFixture(cloudEnv);
    restoreQuotaBindings = () => runInDurableObject(fixture.stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      delete bindings.CLOUD_VERIFY_URL;
      delete bindings.CLOUD_VERIFY_SECRET;
    });
    await runInDurableObject(fixture.stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      bindings.CLOUD_VERIFY_URL = cloudEnv.CLOUD_VERIFY_URL;
      bindings.CLOUD_VERIFY_SECRET = cloudEnv.CLOUD_VERIFY_SECRET;
    });
    const created = await fixture.create(country);
    expect(created.status).toBe(200);
    const grant = await created.json<{
      upload_mode: string;
      relay_upload_fallback: boolean;
      upload_urls: Array<{ url: string }>;
    }>();
    expect(grant.upload_mode).toBe("presigned");
    expect(grant.relay_upload_fallback).toBe(true);

    const staged = country === "CN" ? mockCnObjects : mockGlobalObjects;
    const otherStore = country === "CN" ? mockGlobalObjects : mockCnObjects;
    const commitPath = `${fixture.chunk}/commit`;
    const commit = () => fixture.relay(commitPath, { method: "POST", headers: fixture.auth });
    // Model a pre-dial failure by withholding the first storage PUT.
    expect((await commit()).status).toBe(404);
    expect(staged.size).toBe(0);
    expect((await fixture.upload(fixture.ciphertext, {})).status).toBe(401);
    expect((await fixture.upload(fixture.ciphertext, { Authorization: `Bearer ${fixture.otherToken}` })).status).toBe(403);
    expect((await fixture.upload(fixture.ciphertext, { ...fixture.auth, "X-Unic-Relay-Key": "" })).status).toBe(401);
    expect((await fixture.upload(new Uint8Array(fixture.envelope.total_ciphertext_bytes + 1))).status).toBe(413);
    expect((await fixture.upload(new Uint8Array(fixture.ciphertext.length))).status).toBe(400);
    expect(staged.size).toBe(0);

    fallbackPut = async () => new Response(null, { status: 503 });
    const failedUpload = await fixture.upload();
    expect(failedUpload.status).toBe(502);
    expect(await failedUpload.json()).toEqual({ error: "storage_error" });
    fallbackPut = async () => new Response(null, { status: 307, headers: { Location: MOCK_CN_S3_ORIGIN } });
    expect((await fixture.upload()).status).toBe(502);
    expect(staged.size).toBe(0);
    let fallbackWrites = 0;
    fallbackPut = async () => { fallbackWrites++; };
    expect((await fixture.upload()).status).toBe(204);
    expect((await fixture.upload()).status).toBe(204);
    expect(staged.size).toBe(1);
    expect(otherStore.size).toBe(0);
    expect((await fixture.ownerRequest("GET", fixture.chunk)).status).toBe(404);

    const overwrite = await fetch(grant.upload_urls[0].url, {
      method: "PUT",
      body: new Uint8Array(fixture.ciphertext.length),
    });
    expect(overwrite.status).toBe(200);
    expect((await commit()).status).toBe(204);
    expect((await commit()).status).toBe(204);
    expect((await fixture.upload()).status).toBe(204);
    expect(fallbackWrites).toBe(1);
    const download = await fixture.ownerRequest("GET", fixture.chunk);
    expect(download.status).toBe(200);
    const downloadGrant = await download.json<{ url: string }>();
    const bytes = new Uint8Array(await (await fetch(downloadGrant.url)).arrayBuffer());
    expect(bytes).toEqual(fixture.ciphertext);

    const direct = await fetch(grant.upload_urls[1].url, {
      method: "PUT",
      body: hexToBytes(vector.transfer.ciphertexts_hex[1]),
    });
    expect(direct.status).toBe(200);
    expect((await fixture.relay(`${fixture.transfer}/chunks/1/commit`, { method: "POST", headers: fixture.auth })).status)
      .toBe(204);
    const events = await runInDurableObject(fixture.stub, (_instance, state) =>
      state.storage.sql.exec<{ event: string }>("SELECT event FROM events ORDER BY id").toArray().map((row) => row.event)
    );
    expect(events).toEqual(["transfer_announced", "chunk_ready", "chunk_ready"]);
    expect(reservations).toEqual([fixture.envelope.total_ciphertext_bytes]);
    expect((await fixture.ownerRequest("POST", `${fixture.transfer}/ack`)).status).toBe(204);
    expect(staged.size).toBe(0);
  });

  it("keeps relay upload fallback disabled on other origins", async () => {
    const fixture = await fallbackFixture();
    const created = await fixture.create("US", ORIGIN);
    expect(created.status).toBe(200);
    const response = await created.json<{ relay_upload_fallback?: boolean }>();
    expect(response.relay_upload_fallback).toBeUndefined();
    const denied = await fixture.relay(`${fixture.chunk}/upload`, {
      method: "PUT",
      headers: { ...fixture.auth, "X-Forwarded-Host": new URL(OFFICIAL_ORIGIN).host },
      body: fixture.ciphertext,
    }, "US", ORIGIN);
    expect(denied.status).toBe(404);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("enforces the original budget before committing fallback chunks", async () => {
    const fixture = await fallbackFixture(env, { total_ciphertext_bytes: 60 });
    expect((await fixture.create()).status).toBe(200);
    expect((await fixture.upload()).status).toBe(204);
    const overflow = await fixture.relay(`${fixture.transfer}/chunks/1/upload`, {
      method: "PUT",
      headers: fixture.auth,
      body: hexToBytes(vector.transfer.ciphertexts_hex[1]),
    });
    expect(overflow.status).toBe(413);
    expect(await overflow.json()).toEqual({ error: "payload_too_large" });
    expect(mockGlobalObjects.size).toBe(1);
    expect((await fixture.relay(fixture.transfer, { method: "DELETE", headers: fixture.auth })).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("publishes a live download grant after single-chunk fallback commits", async () => {
    const ciphertextSize = vector.transfer.ciphertexts_hex[0].length / 2;
    const fixture = await fallbackFixture(env, {
      chunk_size: ciphertextSize - 16,
      total_chunks: 1,
      total_ciphertext_bytes: ciphertextSize,
      chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
    });
    const stream = await fixture.ownerRequest("GET", `${fixture.mailbox}/events`, { Upgrade: "websocket" });
    expect(stream.status).toBe(101);
    const ws = acceptTestWebSocket(stream);
    try {
      expect((await fixture.create()).status).toBe(200);
      expect((await ws.nextEvent()).event).toBe("transfer_announced");
      expect((await fixture.upload(fixture.ciphertext.subarray(0, ciphertextSize - 1))).status).toBe(400);
      expect((await fixture.upload()).status).toBe(204);
      expect((await fixture.relay(`${fixture.chunk}/commit`, { method: "POST", headers: fixture.auth })).status).toBe(204);

      const frame = await ws.nextEvent<{
        event: string;
        download_grant?: { method: string; url: string; size: number };
      }>();
      const event = frame.data;
      expect(frame.event).toBe("chunk_ready");
      expect(event.event).toBe("chunk_ready");
      expect(event.download_grant?.method).toBe("GET");
      expect(event.download_grant?.size).toBe(ciphertextSize);
      const download = await fetch(event.download_grant!.url);
      expect(download.status).toBe(200);
      expect(new Uint8Array(await download.arrayBuffer())).toEqual(fixture.ciphertext);
    } finally {
      await ws.close();
    }
    expect((await fixture.ownerRequest("POST", `${fixture.transfer}/ack`)).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("reoffers availability only after a staged fallback chunk commits", async () => {
    const fixture = await fallbackFixture();
    const eventsPath = `${fixture.mailbox}/events?notification_ack=1`;
    const commit = (chunk: string) =>
      fixture.relay(`${chunk}/commit`, { method: "POST", headers: fixture.auth });
    const firstStream = await fixture.ownerRequest("GET", eventsPath, { Upgrade: "websocket" });
    expect(firstStream.status).toBe(101);
    const firstWs = acceptTestWebSocket(firstStream);
    let notificationId: string | undefined;
    try {
      const created = await fixture.create();
      expect(created.status).toBe(200);
      const { upload_urls: uploads } = await created.json<{ upload_urls: Array<{ url: string }> }>();
      expect((await firstWs.nextEvent()).event).toBe("transfer_announced");

      expect((await fixture.upload()).status).toBe(204);
      const directChunk = `${fixture.transfer}/chunks/1`;
      const directPut = await fetch(uploads[1].url, {
        method: "PUT",
        body: hexToBytes(vector.transfer.ciphertexts_hex[1]),
      });
      expect(directPut.status).toBe(200);
      expect((await commit(directChunk)).status).toBe(204);
      const ready = (await firstWs.nextEvent<AvailabilityFrame>()).data;
      expect(ready.available_bitmap).toBe("Ag");
      expect(ready.notification_id).toMatch(/^[0-9a-f]{32}$/);
      notificationId = ready.notification_id;

      const emptyPut = await fetch(uploads[1].url, { method: "PUT", body: new Uint8Array(0) });
      expect(emptyPut.status).toBe(200);
      expect((await commit(directChunk)).status).toBe(400);
    } finally {
      await firstWs.close();
    }

    const reconnect = await fixture.ownerRequest("GET", eventsPath, { Upgrade: "websocket" });
    expect(reconnect.status).toBe(101);
    const ws = acceptTestWebSocket(reconnect);
    try {
      await ws.expectNoMessage(250);
      expect((await commit(fixture.chunk)).status).toBe(204);
      const ready = (await ws.nextEvent<AvailabilityFrame>()).data;
      expect(ready.available_bitmap).toBe("AQ");
      expect(ready.notification_id === notificationId).toBe(true);
      const ack = await fixture.ownerRequest("POST", `${fixture.mailbox}/notifications/${notificationId}/ack`);
      expect(ack.status).toBe(204);
    } finally {
      await ws.close();
    }
    expect((await fixture.ownerRequest("POST", `${fixture.transfer}/ack`)).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it.each(["cancel", "expire"])("cleans up a fallback storage PUT that finishes after %s", async (action) => {
    const fixture = await fallbackFixture();
    expect((await fixture.create()).status).toBe(200);
    let started = false;
    let released = false;
    fallbackPut = async () => {
      started = true;
      while (!released) await scheduler.wait(5);
    };
    const uploading = fixture.upload();
    try {
      await vi.waitFor(() => expect(started).toBe(true));
      expect((await fixture.upload()).status).toBe(409);
      if (action === "expire") {
        await runInDurableObject(fixture.stub, (_instance, state) => {
          state.storage.sql.exec("UPDATE transfers_v2 SET expires_at_ms = ?", Date.now() - 1);
        });
      }
      const cleaning = action === "expire"
        ? runDurableObjectAlarm(fixture.stub)
        : fixture.relay(fixture.transfer, { method: "DELETE", headers: fixture.auth });
      await vi.waitFor(async () => {
        const count = await runInDurableObject(fixture.stub, (_instance, state) =>
          state.storage.sql.exec<{ count: number }>("SELECT COUNT(*) AS count FROM transfers_v2").one().count
        );
        expect(count).toBe(0);
      });
      const listed = await fixture.ownerRequest("GET", `${fixture.mailbox}/transfers`);
      expect(listed.status).toBe(200);
      expect((await listed.json<{ transfers: unknown[] }>()).transfers).toHaveLength(0);
      expect((await fixture.create()).status).toBe(409);
      released = true;
      expect((await uploading).status).toBe(410);
      const result = await cleaning;
      expect(result instanceof Response ? result.status : result).toBe(action === "expire" ? true : 204);
      expect(mockGlobalObjects.size).toBe(0);
    } finally {
      released = true;
      await uploading;
    }
  });

  it("serves live requests while expiry cleanup waits for a fallback PUT", async () => {
    const fixture = await fallbackFixture();
    expect((await fixture.create()).status).toBe(200);
    let started = false;
    let released = false;
    fallbackPut = async () => {
      started = true;
      while (!released) await scheduler.wait(5);
    };
    const uploading = fixture.upload();
    try {
      await vi.waitFor(() => expect(started).toBe(true));
      await runInDurableObject(fixture.stub, (_instance, state) => {
        state.storage.sql.exec("UPDATE transfers_v2 SET expires_at_ms = ?", Date.now() - 1);
      });
      await vi.waitFor(async () => {
        const listed = await fixture.ownerRequest("GET", `${fixture.mailbox}/transfers`);
        expect(listed.status).toBe(200);
        expect((await listed.json<{ transfers: unknown[] }>()).transfers).toHaveLength(0);
      });
      expect((await fixture.create()).status).toBe(409);
    } finally {
      released = true;
      expect((await uploading).status).toBe(410);
    }
    await vi.waitFor(() => expect(mockGlobalObjects.size).toBe(0));
  });

  it("rejects transfer creation that expires during grant signing", async () => {
    const fixture = await fallbackFixture();
    fixture.envelope.expires_ms = Date.now() + 1_000;
    const presignPut = S3Client.prototype.presignPut;
    vi.spyOn(S3Client.prototype, "presignPut").mockImplementationOnce(async function (this: S3Client, ...args) {
      while (Date.now() < fixture.envelope.expires_ms) await scheduler.wait(5);
      return presignPut.apply(this, args);
    });
    const create = await fixture.create();
    expect(create.status).toBe(400);
    expect(await create.json()).toEqual({ error: "expired" });
    const list = await fixture.ownerRequest("GET", `${fixture.mailbox}/transfers`);
    expect((await list.json<{ transfers: unknown[] }>()).transfers).toHaveLength(0);
  });

  it("reserves the mailbox fallback byte budget until storage writes settle", async () => {
    const fixture = await fallbackFixture(env, {
      chunk_size: 4 * 1024 * 1024,
      total_chunks: 5,
      total_ciphertext_bytes: 21 * 1024 * 1024,
      chunk_hashes: Array(5).fill(vector.transfer.envelope.chunk_hashes[0]),
    });
    expect((await fixture.create()).status).toBe(200);
    let started = 0;
    let released = false;
    fallbackPut = async () => {
      started++;
      while (!released) await scheduler.wait(5);
    };
    const upload = (index: number) => fixture.relay(`${fixture.transfer}/chunks/${index}/upload`, {
      method: "PUT",
      headers: fixture.auth,
      body: fixture.ciphertext,
    });
    const pending = Array.from({ length: 4 }, (_, index) => upload(index));
    try {
      await vi.waitFor(() => expect(started).toBe(4));
      const busy = await upload(4);
      expect(busy.status).toBe(429);
      expect(busy.headers.get("Retry-After")).toBe("1");
      expect(await busy.json()).toEqual({ error: "upload_busy" });
    } finally {
      released = true;
      expect((await Promise.all(pending)).map((response) => response.status)).toEqual([204, 204, 204, 204]);
    }
    expect((await upload(4)).status).toBe(204);
    expect((await fixture.relay(fixture.transfer, { method: "DELETE", headers: fixture.auth })).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("cleans a late storage PUT after cancellation and same-ID recreation", async () => {
    const fixture = await fallbackFixture();
    expect((await fixture.create()).status).toBe(200);
    let latePath = "";
    fallbackPut = async (request) => {
      latePath = new URL(request.url).pathname;
      throw new DOMException("Storage request timed out", "TimeoutError");
    };
    expect((await fixture.upload()).status).toBe(502);
    expect((await fixture.relay(fixture.transfer, { method: "DELETE", headers: fixture.auth })).status).toBe(204);

    const dueCleanup = async () => {
      const count = await runInDurableObject(fixture.stub, (_instance, state) => {
        state.storage.sql.exec("UPDATE fallback_cleanup SET next_attempt_ms = ?", Date.now());
        return state.storage.sql.exec<{ count: number }>("SELECT COUNT(*) AS count FROM fallback_cleanup").one().count;
      });
      expect(count).toBe(1);
      expect(await runDurableObjectAlarm(fixture.stub)).toBe(true);
    };
    await dueCleanup();
    expect(mockGlobalObjects.size).toBe(0);

    fallbackPut = null;
    expect((await fixture.create()).status).toBe(200);
    expect((await fixture.upload()).status).toBe(204);
    expect(mockGlobalObjects.has(latePath)).toBe(false);
    mockGlobalObjects.set(latePath, fixture.ciphertext);
    await dueCleanup();
    expect(mockGlobalObjects.has(latePath)).toBe(false);
    expect(mockGlobalObjects.size).toBe(1);
    const remaining = await runInDurableObject(fixture.stub, (_instance, state) =>
      state.storage.sql.exec<{ count: number }>("SELECT COUNT(*) AS count FROM fallback_cleanup").one().count
    );
    expect(remaining).toBe(0);
    expect((await fixture.relay(fixture.transfer, { method: "DELETE", headers: fixture.auth })).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
  });

  async function notificationFixture() {
    const owner = await importSeedKey(vector.keys.recipient.seed);
    const other = await importSeedKey(vector.keys.sender.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;
    const otherMailboxId = (await deriveMailboxId(ORIGIN, other.pub))!;
    const mailboxPath = `/v1/relay/mailboxes/${mailboxId}`;
    const token = "delivery-token-notification-fixture";
    const senderHeaders = { Authorization: `Bearer ${token}` };
    const ownerFetch = async (
      path: string,
      method = "GET",
      lastEventID?: string,
      signer = owner,
      extraHeaders: Record<string, string> = {}
    ) =>
      SELF.fetch(`${ORIGIN}${path}`, {
        method,
        headers: {
          ...await signOwnerHeaders(signer, method, path, new Uint8Array(0), crypto.randomUUID()),
          ...(lastEventID ? { "Last-Event-ID": lastEventID } : {}),
          ...extraHeaders,
        },
      });
    expect((await ownerFetch(`${mailboxPath}/senders/${await tokenHashHex(token)}`, "PUT")).status).toBe(204);

    async function subscribe(supportsNotifications = true, lastEventID?: string) {
      const path = `${mailboxPath}/events${supportsNotifications ? "?notification_ack=1" : ""}`;
      const response = await ownerFetch(path, "GET", lastEventID, owner, { Upgrade: "websocket" });
      expect(response.status).toBe(101);
      return acceptTestWebSocket(response);
    }

    async function create(totalChunks = 1, ttlMs = 60_000) {
      const ciphertexts = vector.transfer.ciphertexts_hex.slice(0, totalChunks).map(hexToBytes);
      const now = Date.now();
      const envelope = {
        ...vector.transfer.envelope,
        transfer_id: crypto.randomUUID().replaceAll("-", ""),
        created_ms: now,
        expires_ms: now + ttlMs,
        total_chunks: totalChunks,
        chunk_size: totalChunks === 1 ? ciphertexts[0].length : vector.transfer.envelope.chunk_size,
        total_ciphertext_bytes: ciphertexts.reduce((sum, value) => sum + value.length, 0),
        chunk_hashes: vector.transfer.envelope.chunk_hashes.slice(0, totalChunks),
      };
      const path = `${mailboxPath}/transfers/${envelope.transfer_id}`;
      const response = await SELF.fetch(`${ORIGIN}${mailboxPath}/transfers`, {
        method: "POST",
        headers: senderHeaders,
        body: JSON.stringify(envelope),
      });
      expect(response.status).toBe(200);
      const { upload_urls: urls } = await response.json<{ upload_urls: { url: string }[] }>();
      async function commit(index: number) {
        expect((await fetch(urls[index].url, { method: "PUT", body: ciphertexts[index] })).status).toBe(200);
        const result = await SELF.fetch(`${ORIGIN}${path}/chunks/${index}/commit`, {
          method: "POST",
          headers: senderHeaders,
        });
        expect(result.status).toBe(204);
      }
      return { path, envelope, ciphertexts, commit };
    }

    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));
    return { stub, mailboxPath, otherMailboxId, other, senderHeaders, ownerFetch, subscribe, create };
  }

  it("offers notification acknowledgment with live retry, owner authentication, and independent cleanup", async () => {
    const fixture = await notificationFixture();
    const { mailboxPath, ownerFetch } = fixture;
    const receiver = await fixture.subscribe();
    const legacy = await fixture.subscribe(false);
    try {
      const transfer = await fixture.create();
      // The receiver drops the announcement and the first availability frame.
      await receiver.nextEvent();
      await legacy.nextEvent();
      const commitStarted = Date.now();
      await transfer.commit(0);
      const first = (await receiver.nextEvent<AvailabilityFrame>()).data;
      const firstSeen = Date.now();
      expect(first.notification_id).toMatch(/^[0-9a-f]{32}$/);
      expect(first.envelope?.transfer_id).toBe(transfer.envelope.transfer_id);
      expect(first.download_grant?.size).toBe(transfer.ciphertexts[0].length);
      const legacyFrame = (await legacy.nextEvent<AvailabilityFrame>()).data;
      expect(legacyFrame.notification_id).toBeUndefined();
      expect(legacyFrame.download_grant?.size).toBe(transfer.ciphertexts[0].length);

      const ackPath = `${mailboxPath}/notifications/${first.notification_id}/ack`;
      expect((await SELF.fetch(`${ORIGIN}${ackPath}`, { method: "POST", headers: fixture.senderHeaders })).status).toBe(401);
      expect((await ownerFetch(ackPath, "POST", undefined, fixture.other)).status).toBe(401);
      const otherPath = `/v1/relay/mailboxes/${fixture.otherMailboxId}/notifications/${first.notification_id}/ack`;
      expect((await ownerFetch(otherPath, "POST", undefined, fixture.other)).status).toBe(204);

      const retryMsg = await receiver.nextEvent<AvailabilityFrame>();
      const retrySeen = Date.now();
      const retry = retryMsg.data;
      expect(retry.notification_id).toBe(first.notification_id);
      expect(retry.envelope?.transfer_id).toBe(first.transfer_id);
      expect(retry.available_bitmap).toBe(first.available_bitmap);
      expect(retryMsg.event).toBe("chunk_ready");
      expect(retryMsg.id).toBeUndefined();
      expect(retry.id).toBeUndefined();
      expect(retry.chunk_index).toBeUndefined();
      expect(retry.download_grant).toBeUndefined();
      expect(retrySeen - firstSeen).toBeGreaterThanOrEqual(750);
      expect(retrySeen - firstSeen).toBeLessThan(3_000);
      await legacy.expectNoMessage(250);

      // Drop the first acknowledgment before it reaches the Worker.
      const duplicate = (await receiver.nextEvent<AvailabilityFrame>()).data;
      expect(duplicate.notification_id).toBe(first.notification_id);
      expect((await ownerFetch(ackPath, "POST")).status).toBe(204);
      expect((await ownerFetch(ackPath, "POST")).status).toBe(204);
      const grantResponse = await ownerFetch(`${transfer.path}/chunks/0`);
      expect(grantResponse.status).toBe(200);
      const grant = await grantResponse.json<{ url: string }>();
      const object = await fetch(grant.url);
      expect(new Uint8Array(await object.arrayBuffer())).toEqual(transfer.ciphertexts[0]);

      // Observe the live stream past the next scheduled retry.
      await receiver.expectNoMessage(4_250);
      const receipt = await ownerFetch(`${transfer.path}/ack`, "POST");
      expect(receipt.status).toBe(204);
      expect(mockGlobalObjects.size).toBe(0);
      console.info("notification_e2e", JSON.stringify({
        scenario: "live_retry",
        commit_to_first_observed_ms: firstSeen - commitStarted,
        first_to_retry_observed_ms: retrySeen - firstSeen,
        retry_count: 2,
        notification_ack_count: 2,
        download_grant_get_count: 1,
        object_get_count: 1,
        transfer_receipt_count: 1,
      }));
    } finally {
      await Promise.all([receiver.close(), legacy.close()]);
    }
  }, 15_000);

  it("offers notification acknowledgment with the live single-chunk download grant", async () => {
    const fixture = await notificationFixture();
    const receiver = await fixture.subscribe();
    try {
      const transfer = await fixture.create();
      await receiver.nextEvent();
      await transfer.commit(0);
      const ready = (await receiver.nextEvent<AvailabilityFrame>()).data;
      expect(ready.notification_id).toMatch(/^[0-9a-f]{32}$/);
      expect(ready.download_grant?.size).toBe(transfer.ciphertexts[0].length);
      const download = await fetch(ready.download_grant!.url);
      expect(download.status).toBe(200);
      expect(new Uint8Array(await download.arrayBuffer())).toEqual(transfer.ciphertexts[0]);
      expect((await fixture.ownerFetch(`${transfer.path}/ack`, "POST")).status).toBe(204);
      console.info("notification_e2e", JSON.stringify({
        scenario: "live_grant",
        download_grant_get_count: 0,
        object_get_count: 1,
        transfer_receipt_count: 1,
      }));
    } finally {
      await receiver.close();
    }
  });

  it.each(["receipt", "cancellation", "expiry"] as const)(
    "recovers notification acknowledgment after a replay gap and stops after %s", async (end) => {
      const fixture = await notificationFixture();
      const firstStream = await fixture.subscribe();
      const transfer = await fixture.create(2, end === "expiry" ? 4_000 : undefined);
      let early: AvailabilityFrame;
      try {
        await firstStream.nextEvent();
        await transfer.commit(1);
        early = (await firstStream.nextEvent<AvailabilityFrame>()).data;
        expect(early.notification_id).toMatch(/^[0-9a-f]{32}$/);
        expect(early.download_grant).toBeUndefined();
      } finally {
        await firstStream.close();
      }
      await transfer.commit(0);
      const disconnectedAt = Date.now();
      // Simulate loss of the replay buffer and restart the Durable Object.
      await runInDurableObject(fixture.stub, (_instance, state) => {
        state.storage.sql.exec("DELETE FROM events");
      });
      await expect(runInDurableObject(fixture.stub, (_instance, state) => {
        state.abort("notification_e2e_reset");
      })).rejects.toThrow();

      const receiver = await fixture.subscribe(true, early.id);
      try {
        const recovered = (await receiver.nextEvent<AvailabilityFrame>()).data;
        const recoveredAt = Date.now();
        expect(recovered.notification_id).toBe(early.notification_id);
        expect(recovered.envelope?.transfer_id).toBe(transfer.envelope.transfer_id);
        expect(recovered.available_bitmap).not.toBe(early.available_bitmap);
        expect(recovered.id).toBeUndefined();
        expect(recovered.download_grant).toBeUndefined();

        if (end === "receipt") {
          expect((await fixture.ownerFetch(`${transfer.path}/ack`, "POST")).status).toBe(204);
        } else if (end === "cancellation") {
          expect((await SELF.fetch(`${ORIGIN}${transfer.path}`, {
            method: "DELETE", headers: fixture.senderHeaders,
          })).status).toBe(204);
        } else {
          await vi.waitFor(() => expect(mockGlobalObjects.size).toBe(0), { timeout: 6_000 });
        }
        const activeNotifications = await runInDurableObject(
          env.MAILBOX_DO.get(fixture.stub.id),
          (_instance, state) => state.storage.sql.exec("SELECT notification_id FROM notifications").toArray().length
        );
        expect(activeNotifications).toBe(0);
        const next = await fixture.subscribe(true, early.id);
        try {
          await next.expectNoMessage(250);
        } finally {
          await next.close();
        }
        expect(mockGlobalObjects.size).toBe(0);
        console.info("notification_e2e", JSON.stringify({
          scenario: `replay_gap_${end}`,
          recovery_ms: recoveredAt - disconnectedAt,
        }));
      } finally {
        await receiver.close();
      }
    }, 10_000
  );

  it("serves /healthz with storage=s3-direct and storage_profiles without authentication", async () => {
    const resp = await SELF.fetch(`${ORIGIN}/healthz`);
    expect(resp.status).toBe(200);
    expect(await resp.json()).toEqual({
      status: "ok",
      service: "hyper-relay",
      runtime: "cloudflare-workers",
      storage: "s3-direct",
      storage_profiles: ["global", "cn"],
    });

    const globalOnlyEnv: Env = {
      ...env,
      S3_CN_ENDPOINT: undefined,
      S3_CN_BUCKET: undefined,
      S3_CN_ACCESS_KEY_ID: undefined,
      S3_CN_SECRET_ACCESS_KEY: undefined,
    };
    const respGlobal = await worker.fetch(new Request(`${ORIGIN}/healthz`), globalOnlyEnv);
    expect(respGlobal.status).toBe(200);
    expect(await respGlobal.json()).toEqual({
      status: "ok",
      service: "hyper-relay",
      runtime: "cloudflare-workers",
      storage: "s3-direct",
      storage_profiles: ["global"],
    });
  });

  it("loads dual S3 storage profiles with clean fallback behavior", () => {
    const globalOnly: Env = {
      ...env,
      S3_CN_ENDPOINT: undefined,
      S3_CN_BUCKET: undefined,
      S3_CN_ACCESS_KEY_ID: undefined,
      S3_CN_SECRET_ACCESS_KEY: undefined,
    };
    expect(configuredStorageProfiles(globalOnly)).toEqual(["global"]);
    expect(loadS3ConfigForProfile(globalOnly, "cn")?.endpoint).toBe(MOCK_S3_ORIGIN);

    const cnOnly: Env = {
      ...env,
      S3_ENDPOINT: undefined,
      S3_BUCKET: undefined,
      S3_ACCESS_KEY_ID: undefined,
      S3_SECRET_ACCESS_KEY: undefined,
    };
    expect(configuredStorageProfiles(cnOnly)).toEqual(["cn"]);
    expect(loadS3ConfigForProfile(cnOnly, "global")?.endpoint).toBe(MOCK_CN_S3_ENDPOINT);
  });

  it("generates valid SigV4 presigned URLs for Tencent COS virtual-host addressing", async () => {
    const nowMs = Date.UTC(2026, 10, 26, 8, 0, 0);
    const cos = new S3Client({
      endpoint: "https://cos.ap-guangzhou.myqcloud.com",
      region: "ap-guangzhou",
      bucket: "unic-relay-1250000000",
      accessKeyId: "AKIDTEST",
      secretAccessKey: "SECRETTEST",
      forcePathStyle: false,
      keyPrefix: "mailboxes",
      presignTtlSec: 300,
    });
    const key = cos.objectKey(vector.keys.recipient.mailbox_id, vector.transfer.transfer_id, 0);
    const putGrant = await cos.presignPut(key, 300, nowMs);
    const u = new URL(putGrant.url);
    expect(u.host).toBe("unic-relay-1250000000.cos.ap-guangzhou.myqcloud.com");
    expect(u.pathname).toBe(
      `/mailboxes/${vector.keys.recipient.mailbox_id}/transfers/${vector.transfer.transfer_id}/chunks/0`
    );
    expect(u.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(u.searchParams.get("X-Amz-Credential")).toBe("AKIDTEST/20261126/ap-guangzhou/s3/aws4_request");
    expect(u.searchParams.get("X-Amz-Date")).toBe("20261126T080000Z");
    expect(u.searchParams.get("X-Amz-Expires")).toBe("300");
    expect(u.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(u.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("handles full direct-to-S3 upload, commit, SSE + Last-Event-ID, direct download, ACK S3 delete, and nonce replay rejection", async () => {
    const owner = await importSeedKey(vector.keys.recipient.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;

    const deliveryToken = "delivery-token-0123456789abcdef0123456789";
    const tokHash = await tokenHashHex(deliveryToken);

    // 1. Register sender token hash via Owner Auth.
    const senderPath = `/v1/relay/mailboxes/${mailboxId}/senders/${tokHash}`;
    const senderBody = utf8Bytes(JSON.stringify({ max_bytes: 10 * 1024 * 1024 }));
    const putHeaders = await signOwnerHeaders(owner, "PUT", senderPath, senderBody, "cf-nonce-sender-1");
    const putResp = await SELF.fetch(`${ORIGIN}${senderPath}`, {
      method: "PUT",
      headers: { ...putHeaders, "Content-Type": "application/json" },
      body: senderBody,
    });
    expect(putResp.status).toBe(204);

    // Nonce replay must fail with 401.
    const replayResp = await SELF.fetch(`${ORIGIN}${senderPath}`, {
      method: "PUT",
      headers: { ...putHeaders, "Content-Type": "application/json" },
      body: senderBody,
    });
    expect(replayResp.status).toBe(401);

    // 2. Create transfer -> receives inline presigned PUT URLs (default global profile).
    const nowMs = Date.now();
    const liveEnv = {
      ...vector.transfer.envelope,
      created_ms: nowMs,
      expires_ms: nowMs + 60_000,
    };
    const createResp = await SELF.fetch(`${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${deliveryToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(liveEnv),
    });
    expect(createResp.status).toBe(200);
    const created = (await createResp.json()) as {
      transfer_id: string;
      upload_mode: string;
      upload_urls: Array<{ index: number; method: string; url: string }>;
    };
    expect(created.upload_mode).toBe("presigned");
    expect(created.upload_urls).toHaveLength(2);
    expect(new URL(created.upload_urls[0].url).origin).toBe(MOCK_S3_ORIGIN);

    // 3. Direct PUT both chunks, then verify live commits carry no download grants.
    const eventsPath = `/v1/relay/mailboxes/${mailboxId}/events`;
    const live = await SELF.fetch(`${ORIGIN}${eventsPath}`, {
      headers: {
        Upgrade: "websocket",
        ...(await signOwnerHeaders(owner, "GET", eventsPath, new Uint8Array(0), "cf-nonce-ws-live")),
      },
    });
    expect(live.status).toBe(101);
    const liveWs = acceptTestWebSocket(live);
    try {
      for (let i = 0; i < vector.transfer.ciphertexts_hex.length; i++) {
        const ct = hexToBytes(vector.transfer.ciphertexts_hex[i]);
        const directPut = await fetch(created.upload_urls[i].url, { method: "PUT", body: ct });
        expect(directPut.status).toBe(200);

        const commitResp = await SELF.fetch(
          `${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers/${liveEnv.transfer_id}/chunks/${i}/commit`,
          {
            method: "POST",
            headers: { Authorization: `Bearer ${deliveryToken}` },
          }
        );
        expect(commitResp.status).toBe(204);
        const raw = await liveWs.nextRaw();
        expect(raw.includes('"event":"chunk_ready"')).toBe(true);
        expect(raw.includes(`"chunk_index":${i}`)).toBe(true);
        expect(raw.includes("download_grant")).toBe(false);
      }
    } finally {
      await liveWs.close();
    }
    expect(mockGlobalObjects.size).toBe(4);
    expect(mockCnObjects.size).toBe(0);

    // 4. Verify WebSocket Last-Event-ID replays chunk_ready events.
    const wsHeaders = await signOwnerHeaders(owner, "GET", eventsPath, new Uint8Array(0), "cf-nonce-ws-replay");
    const wsResp = await SELF.fetch(`${ORIGIN}${eventsPath}`, {
      method: "GET",
      headers: { ...wsHeaders, Upgrade: "websocket", "Last-Event-ID": "1" },
    });
    expect(wsResp.status).toBe(101);
    const replayWs = acceptTestWebSocket(wsResp);
    try {
      const replayed: Array<{ event: string; data: { transfer_id?: string; chunk_index?: number } }> = [];
      for (;;) {
        const msg = await replayWs.nextEvent<{ transfer_id?: string; chunk_index?: number }>();
        replayed.push(msg);
        if (msg.event === "chunk_ready" && msg.data.transfer_id === liveEnv.transfer_id && msg.data.chunk_index === 1) {
          break;
        }
      }
      expect(
        replayed.some((m) => m.event === "chunk_ready" && m.data.transfer_id === liveEnv.transfer_id && m.data.chunk_index === 0)
      ).toBe(true);
      expect(
        replayed.some((m) => m.event === "chunk_ready" && m.data.transfer_id === liveEnv.transfer_id && m.data.chunk_index === 1)
      ).toBe(true);
    } finally {
      await replayWs.close();
    }

    // 5. Simulate an older transfer that recorded only the size for its first chunk.
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));
    const previousKey = await runInDurableObject(stub, (_instance, state) => {
      const { chunk_sizes_json } = state.storage.sql.exec<{ chunk_sizes_json: string }>(
        "SELECT chunk_sizes_json FROM transfers_v2 WHERE transfer_id = ?", liveEnv.transfer_id
      ).one();
      const sizes = JSON.parse(chunk_sizes_json) as Record<string, number | { size: number; key: string }>;
      const first = sizes[0];
      if (typeof first === "number") throw new Error("Expected a committed object");
      sizes[0] = first.size;
      state.storage.sql.exec(
        "UPDATE transfers_v2 SET chunk_sizes_json = ? WHERE transfer_id = ?", JSON.stringify(sizes), liveEnv.transfer_id
      );
      return first.key;
    });
    mockGlobalObjects.delete(`/unic-global-bucket/${previousKey}`);

    // The receiver obtains a presigned GET for a copy of the legacy chunk.
    const dlPath = `/v1/relay/mailboxes/${mailboxId}/transfers/${liveEnv.transfer_id}/chunks/0`;
    const dlResp = await SELF.fetch(`${ORIGIN}${dlPath}`, {
      method: "GET",
      headers: await signOwnerHeaders(owner, "GET", dlPath, new Uint8Array(0), "cf-nonce-dl-0"),
    });
    expect(dlResp.status).toBe(200);
    const dlGrant = (await dlResp.json()) as { method: string; url: string; size: number };
    expect(dlGrant.method).toBe("GET");
    expect(new URL(dlGrant.url).pathname).not.toBe(new URL(created.upload_urls[0].url).pathname);
    const directGet = await fetch(dlGrant.url);
    expect(directGet.status).toBe(200);
    expect(new Uint8Array(await directGet.arrayBuffer())).toEqual(hexToBytes(vector.transfer.ciphertexts_hex[0]));

    // 6. ACK deletes both objects in S3.
    const ackPath = `/v1/relay/mailboxes/${mailboxId}/transfers/${liveEnv.transfer_id}/ack`;
    const ackResp = await SELF.fetch(`${ORIGIN}${ackPath}`, {
      method: "POST",
      headers: await signOwnerHeaders(owner, "POST", ackPath, new Uint8Array(0), "cf-nonce-ack-1"),
    });
    expect(ackResp.status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it.each([
    { name: "global profile", country: "US", origin: MOCK_S3_ORIGIN, ttlMs: 600_000, failPresign: false },
    { name: "CN profile", country: "CN", origin: MOCK_CN_S3_ORIGIN, ttlMs: 60_000, failPresign: false },
    { name: "presign failure", country: "US", origin: MOCK_S3_ORIGIN, ttlMs: 60_000, failPresign: true },
  ])("delivers a live single-chunk commit to the owner ($name)", async ({ country, origin, ttlMs, failPresign }) => {
    const owner = await importSeedKey(vector.keys.recipient.seed);
    const other = await importSeedKey(vector.keys.sender.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;
    const mailboxPath = `/v1/relay/mailboxes/${mailboxId}`;
    const ssePath = `${mailboxPath}/events`;
    const token = "delivery-token-inline-download-fixture";
    const senderHeaders = { Authorization: `Bearer ${token}` };
    const senderPath = `${mailboxPath}/senders/${await tokenHashHex(token)}`;
    const ownerFetch = async (path: string, method = "GET", headers: Record<string, string> = {}) =>
      SELF.fetch(`${ORIGIN}${path}`, {
        method,
        headers: { ...await signOwnerHeaders(owner, method, path, new Uint8Array(0), crypto.randomUUID()), ...headers },
      });
    expect((await ownerFetch(senderPath, "PUT")).status).toBe(204);
    expect((await SELF.fetch(`${ORIGIN}${ssePath}`, { headers: senderHeaders })).status).toBe(426);
    expect((await SELF.fetch(`${ORIGIN}${ssePath}`, { headers: { ...senderHeaders, Upgrade: "websocket" } })).status).toBe(401);
    expect((await SELF.fetch(`${ORIGIN}${ssePath}`, {
      headers: {
        Upgrade: "websocket",
        ...(await signOwnerHeaders(other, "GET", ssePath, new Uint8Array(0), crypto.randomUUID())),
      },
    })).status).toBe(401);

    const live = await ownerFetch(ssePath, "GET", { Upgrade: "websocket" });
    expect(live.status).toBe(101);
    const ws = acceptTestWebSocket(live);
    try {
      const ciphertext = hexToBytes(vector.transfer.ciphertexts_hex[0]);
      const now = Date.now();
      const envelope = {
        ...vector.transfer.envelope,
        transfer_id: crypto.randomUUID().replaceAll("-", ""),
        created_ms: now,
        expires_ms: now + ttlMs,
        total_chunks: 1,
        chunk_size: ciphertext.length,
        total_ciphertext_bytes: ciphertext.length,
        chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
      };
      const transfersPath = `${mailboxPath}/transfers`;
      const transferPath = `${transfersPath}/${envelope.transfer_id}`;
      const chunkPath = `${transferPath}/chunks/0`;
      const create = await worker.fetch(withCfCountry(new Request(`${ORIGIN}${transfersPath}`, {
        method: "POST",
        headers: senderHeaders,
        body: JSON.stringify(envelope),
      }), country), env);
      expect(create.status).toBe(200);
      const { upload_urls: [upload] } = await create.json<{ upload_urls: { url: string }[] }>();
      const announced = await ws.nextRaw();
      expect(announced.includes('"event":"transfer_announced"')).toBe(true);
      expect(announced.includes("download_grant")).toBe(false);
      expect((await fetch(upload.url, { method: "PUT", body: ciphertext })).status).toBe(200);

      const presign = failPresign
        ? vi.spyOn(S3Client.prototype, "presignGet").mockRejectedValueOnce(new Error("Test signing failure"))
        : undefined;
      const commitStarted = Date.now();
      const commit = await worker.fetch(withCfCountry(new Request(`${ORIGIN}${chunkPath}/commit`, {
        method: "POST",
        headers: senderHeaders,
      }), "US"), env);
      expect(commit.status).toBe(204);
      expect(await commit.text()).toBe("");
      if (presign) {
        expect(presign).toHaveBeenCalledTimes(1);
        presign.mockRestore();
      }

      type Grant = { method: string; url: string; size: number; expires_at_ms: number };
      const frame = await ws.nextEvent<{
        id: string; event: string; transfer_id: string; chunk_index: number; download_grant?: Grant;
      }>();
      expect(frame.event).toBe("chunk_ready");
      const { download_grant: inline, ...ready } = frame.data;
      expect(ready).toMatchObject({ event: "chunk_ready", transfer_id: envelope.transfer_id, chunk_index: 0 });
      expect(Boolean(inline)).toBe(!failPresign);

      // A previously issued PUT still writes to staging after the commit.
      expect((await fetch(upload.url, { method: "PUT", body: new Uint8Array(ciphertext.length) })).status).toBe(200);
      const expectDownload = async (grant: Grant) => {
        expect(grant.method).toBe("GET");
        expect(grant.size).toBe(ciphertext.length);
        expect(grant.expires_at_ms).toBeGreaterThan(commitStarted);
        expect(grant.expires_at_ms).toBeLessThanOrEqual(envelope.expires_ms);
        const url = new URL(grant.url);
        expect(url.origin).toBe(origin);
        expect(url.pathname.startsWith(`${new URL(upload.url).pathname}/committed/`)).toBe(true);
        expect(Number(url.searchParams.get("X-Amz-Expires"))).toBeLessThanOrEqual(300);
        const downloaded = await fetch(grant.url, { method: grant.method });
        expect(downloaded.status).toBe(200);
        expect(new Uint8Array(await downloaded.arrayBuffer())).toEqual(ciphertext);
        return url.pathname;
      };
      const inlinePath = inline && await expectDownload(inline);

      const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));
      const stored = await runInDurableObject(stub, (_instance, state) => state.storage.sql
        .exec<{ payload_json: string }>("SELECT payload_json FROM events WHERE id = ?", Number(ready.id))
        .one().payload_json);
      const { id, ...baseEvent } = ready;
      expect(stored === JSON.stringify(baseEvent)).toBe(true);
      const replay = await ownerFetch(ssePath, "GET", { Upgrade: "websocket", "Last-Event-ID": String(Number(id) - 1) });
      expect(replay.status).toBe(101);
      const replayWs = acceptTestWebSocket(replay);
      try {
        const replayedFrame = await replayWs.nextRaw();
        expect(replayedFrame).toBe(JSON.stringify({ id, event: "chunk_ready", data: ready }));
      } finally {
        await replayWs.close();
      }

      expect((await SELF.fetch(`${ORIGIN}${chunkPath}`, { headers: senderHeaders })).status).toBe(401);
      const legacy = await ownerFetch(chunkPath);
      expect(legacy.status).toBe(200);
      const legacyPath = await expectDownload(await legacy.json<Grant>());
      if (inlinePath) expect(legacyPath).toBe(inlinePath);
      expect((await ownerFetch(`${transferPath}/ack`, "POST")).status).toBe(204);
    } finally {
      await ws.close();
    }
  });

  it.each([
    { code: "payload_too_large", status: 413, size: 1024 * 1024 + 1 },
    { code: "chunk_too_large", status: 413, size: 1024 * 1024 + 17 },
    { code: "size_mismatch", status: 400, size: 0 },
  ])("isolates downloads and clears only the rejected chunk ($code)", async ({ code, status, size }) => {
    const owner = await importSeedKey(vector.keys.recipient.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;
    const token = "delivery-token-chunk-commit-check";
    const mib = 1024 * 1024;
    const transfersPath = `/v1/relay/mailboxes/${mailboxId}/transfers`;
    const senderPath = `/v1/relay/mailboxes/${mailboxId}/senders/${await tokenHashHex(token)}`;
    const ownerFetch = async (path: string, method = "GET") => SELF.fetch(`${ORIGIN}${path}`, {
      method,
      headers: await signOwnerHeaders(owner, method, path, new Uint8Array(0), crypto.randomUUID()),
    });
    expect((await ownerFetch(senderPath, "PUT")).status).toBe(204);

    const envelope = {
      ...vector.transfer.envelope,
      transfer_id: crypto.randomUUID().replaceAll("-", ""),
      expires_ms: Date.now() + 60_000,
      chunk_size: mib,
      total_ciphertext_bytes: 2 * mib,
    };
    const senderHeaders = { Authorization: `Bearer ${token}` };
    const create = await SELF.fetch(`${ORIGIN}${transfersPath}`, {
      method: "POST",
      headers: senderHeaders,
      body: JSON.stringify(envelope),
    });
    expect(create.status).toBe(200);
    const { upload_urls: uploads } = await create.json<{ upload_urls: { url: string }[] }>();
    const transferPath = `${transfersPath}/${envelope.transfer_id}`;
    const chunkPath = (index: number) => `${transferPath}/chunks/${index}`;
    const upload = async (index: number, count: number, value: number) => {
      expect((await fetch(uploads[index].url, { method: "PUT", body: new Uint8Array(count).fill(value) })).status)
        .toBe(200);
    };
    const commit = (index: number) => SELF.fetch(`${ORIGIN}${chunkPath(index)}/commit`, {
      method: "POST",
      headers: senderHeaders,
    });
    const getGrant = async (index: number) => {
      const response = await ownerFetch(chunkPath(index));
      expect(response.status).toBe(200);
      return response.json<{ url: string; size: number }>();
    };
    const expectDownload = async (grant: { url: string; size: number }, count: number, value: number) => {
      expect(grant.size).toBe(count);
      const download = await fetch(grant.url);
      expect(download.status).toBe(200);
      const bytes = new Uint8Array(await download.arrayBuffer());
      expect(bytes.byteLength).toBe(count);
      expect(bytes.every((byte) => byte === value)).toBe(true);
    };

    await upload(0, mib, 10);
    await upload(1, mib, 20);
    expect((await commit(0)).status).toBe(204);
    expect((await commit(1)).status).toBe(204);
    const firstGrant = await getGrant(0);
    expect((await commit(0)).status).toBe(204);
    await expectDownload(firstGrant, mib, 10);
    await expectDownload(await getGrant(1), mib, 20);

    // The sender may reuse its PUT grant. Existing and new GET grants still return the committed bytes.
    await upload(0, size, 30);
    await expectDownload(firstGrant, mib, 10);
    await expectDownload(await getGrant(0), mib, 10);

    // Commit a replacement for the other index while deletion of the rejected upload is in flight.
    const rejectedPath = new URL(uploads[0].url).pathname;
    await upload(1, mib - 1, 40);
    onStorageDelete = async (path) => {
      if (path === rejectedPath) expect((await commit(1)).status).toBe(204);
    };
    const rejected = await commit(0);
    onStorageDelete = null;
    expect(rejected.status).toBe(status);
    expect(await rejected.json()).toEqual({ error: code });
    expect((await ownerFetch(chunkPath(0))).status).toBe(404);
    expect((await fetch(firstGrant.url)).status).toBe(404);
    await expectDownload(await getGrant(1), mib - 1, 40);
    const listed = await ownerFetch(transfersPath);
    const { transfers } = await listed.json<{ transfers: { transfer_id: string; available_bitmap: string }[] }>();
    expect(transfers.find((tr) => tr.transfer_id === envelope.transfer_id)?.available_bitmap).toBe("Ag");

    // The rejected size no longer reserves bytes when the surviving chunk is recommitted.
    await upload(1, mib + 1, 50);
    expect((await commit(1)).status).toBe(204);
    await upload(0, mib - 1, 60);
    expect((await commit(0)).status).toBe(204);
    await expectDownload(await getGrant(0), mib - 1, 60);
    await expectDownload(await getGrant(1), mib + 1, 50);
    expect((await ownerFetch(`${transferPath}/ack`, "POST")).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("routes CN senders to COS bucket, supports cross-region overseas download, and cleans up exact bucket on ACK and Alarm", async () => {
    const owner = await importSeedKey(vector.keys.recipient.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;

    const deliveryToken = "cn-geo-token-0123456789abcdef0123456789";
    const tokHash = await tokenHashHex(deliveryToken);
    const senderPath = `/v1/relay/mailboxes/${mailboxId}/senders/${tokHash}`;
    const putResp = await worker.fetch(
      withCfCountry(
        new Request(`${ORIGIN}${senderPath}`, {
          method: "PUT",
          headers: await signOwnerHeaders(owner, "PUT", senderPath, new Uint8Array(0), "cf-nonce-cn-sender"),
        }),
        "US"
      ),
      env
    );
    expect(putResp.status).toBe(204);

    // 1. CN sender creates transfer (and tries to spoof X-Internal-Storage-Profile: global -> must be ignored!).
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const nowMs = Date.now();
    const cnEnvPayload = {
      ...vector.transfer.envelope,
      transfer_id: "11112222333344445555666677778888",
      created_ms: nowMs,
      expires_ms: nowMs + 60_000,
      total_chunks: 1,
      chunk_size: ct0.length,
      total_ciphertext_bytes: ct0.length,
      chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
    };
    const cnCreateResp = await worker.fetch(
      withCfCountry(
        new Request(`${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${deliveryToken}`,
            "Content-Type": "application/json",
            "X-Internal-Storage-Profile": "global",
          },
          body: JSON.stringify(cnEnvPayload),
        }),
        "CN"
      ),
      env
    );
    expect(cnCreateResp.status).toBe(200);
    const cnCreated = (await cnCreateResp.json()) as { upload_urls: Array<{ url: string }> };
    expect(new URL(cnCreated.upload_urls[0].url).origin).toBe(MOCK_CN_S3_ORIGIN);

    // Upload chunk to COS and commit (even if commit arrives from non-CN edge, it uses transfer's stored 'cn' profile!).
    const putCn = await fetch(cnCreated.upload_urls[0].url, { method: "PUT", body: ct0 });
    expect(putCn.status).toBe(200);
    expect(mockCnObjects.size).toBe(1);
    expect(mockGlobalObjects.size).toBe(0);

    const commitCn = await worker.fetch(
      withCfCountry(
        new Request(`${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers/${cnEnvPayload.transfer_id}/chunks/0/commit`, {
          method: "POST",
          headers: { Authorization: `Bearer ${deliveryToken}` },
        }),
        "US"
      ),
      env
    );
    expect(commitCn.status).toBe(204);

    // 2. Overseas (US) receiver downloads cross-region -> presigned GET MUST point to COS!
    const dlPath = `/v1/relay/mailboxes/${mailboxId}/transfers/${cnEnvPayload.transfer_id}/chunks/0`;
    const dlResp = await worker.fetch(
      withCfCountry(
        new Request(`${ORIGIN}${dlPath}`, {
          method: "GET",
          headers: await signOwnerHeaders(owner, "GET", dlPath, new Uint8Array(0), "cf-nonce-cn-dl"),
        }),
        "US"
      ),
      env
    );
    expect(dlResp.status).toBe(200);
    const dlGrant = (await dlResp.json()) as { url: string };
    expect(new URL(dlGrant.url).origin).toBe(MOCK_CN_S3_ORIGIN);
    const gotBytes = new Uint8Array(await (await fetch(dlGrant.url)).arrayBuffer());
    expect(gotBytes).toEqual(ct0);

    // 3. Overseas ACK deletes object from COS bucket.
    const ackPath = `/v1/relay/mailboxes/${mailboxId}/transfers/${cnEnvPayload.transfer_id}/ack`;
    const ackResp = await worker.fetch(
      withCfCountry(
        new Request(`${ORIGIN}${ackPath}`, {
          method: "POST",
          headers: await signOwnerHeaders(owner, "POST", ackPath, new Uint8Array(0), "cf-nonce-cn-ack"),
        }),
        "US"
      ),
      env
    );
    expect(ackResp.status).toBe(204);
    expect(mockCnObjects.size).toBe(0);

    // 4. Create BOTH a CN transfer and a Global transfer with short TTL, then trigger DO Alarm -> both buckets cleaned!
    const expNow = Date.now();
    const expCnEnv = {
      ...cnEnvPayload,
      transfer_id: "aaaa1111bbbb2222cccc3333dddd4444",
      created_ms: expNow,
      expires_ms: expNow + 50,
    };
    const expGlobalEnv = {
      ...cnEnvPayload,
      transfer_id: "eeee5555ffff66660000777711118888",
      created_ms: expNow,
      expires_ms: expNow + 50,
    };

    const r1 = await worker.fetch(
      withCfCountry(
        new Request(`${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${deliveryToken}`, "Content-Type": "application/json" },
          body: JSON.stringify(expCnEnv),
        }),
        "CN"
      ),
      env
    );
    expect(r1.status).toBe(200);
    const c1 = (await r1.json()) as { upload_urls: Array<{ url: string }> };
    expect(new URL(c1.upload_urls[0].url).origin).toBe(MOCK_CN_S3_ORIGIN);
    await fetch(c1.upload_urls[0].url, { method: "PUT", body: ct0 });

    const r2 = await worker.fetch(
      withCfCountry(
        new Request(`${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${deliveryToken}`, "Content-Type": "application/json" },
          body: JSON.stringify(expGlobalEnv),
        }),
        "SG"
      ),
      env
    );
    expect(r2.status).toBe(200);
    const c2 = (await r2.json()) as { upload_urls: Array<{ url: string }> };
    expect(new URL(c2.upload_urls[0].url).origin).toBe(MOCK_S3_ORIGIN);
    await fetch(c2.upload_urls[0].url, { method: "PUT", body: ct0 });

    expect(mockCnObjects.size).toBe(1);
    expect(mockGlobalObjects.size).toBe(1);

    await new Promise((r) => setTimeout(r, 80));
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(mockCnObjects.size).toBe(0);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("purges expired transfer objects from S3 via Durable Object Alarm", async () => {
    const owner = await importSeedKey(vector.keys.sender.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;

    const deliveryToken = "alarm-token-0123456789abcdef0123456789";
    const tokHash = await tokenHashHex(deliveryToken);
    const senderPath = `/v1/relay/mailboxes/${mailboxId}/senders/${tokHash}`;
    const putResp = await SELF.fetch(`${ORIGIN}${senderPath}`, {
      method: "PUT",
      headers: await signOwnerHeaders(owner, "PUT", senderPath, new Uint8Array(0), "cf-nonce-alarm-sender"),
    });
    expect(putResp.status).toBe(204);

    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const nowMs = Date.now();
    const shortEnv = {
      ...vector.transfer.envelope,
      transfer_id: "abcdef0123456789abcdef0123456789",
      created_ms: nowMs,
      expires_ms: nowMs + 50,
      total_chunks: 1,
      chunk_size: ct0.length,
      total_ciphertext_bytes: ct0.length,
      chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
    };
    const createResp = await SELF.fetch(`${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${deliveryToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(shortEnv),
    });
    expect(createResp.status).toBe(200);
    const created = (await createResp.json()) as { upload_urls: Array<{ url: string }> };
    await fetch(created.upload_urls[0].url, { method: "PUT", body: ct0 });
    expect(mockGlobalObjects.size).toBe(1);

    await new Promise((r) => setTimeout(r, 80));
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("enforces Cloud API key verification: allow, deny, cache, 503 fail-closed, max_transfer_bytes cap, and no raw key leakage", async () => {
    const rawAllowKey = "uc_live_cf_allowed_key_secret_abc";
    const rawDenyKey = "uc_live_cf_denied_key_secret_xyz";
    const allowHash = bytesToHex(await sha256(utf8Bytes(rawAllowKey)));
    const denyHash = bytesToHex(await sha256(utf8Bytes(rawDenyKey)));

    let cloudCalls = 0;
    let forceCloudStatus = 200;
    const seenBodies: string[] = [];

    cloudHandler = async (req: Request) => {
      cloudCalls++;
      expect(req.headers.get("Authorization")).toBe("Bearer cf-cloud-secret");
      const rawBody = await req.text();
      seenBodies.push(rawBody);
      if (forceCloudStatus !== 200) {
        return new Response("upstream error", { status: forceCloudStatus });
      }
      const parsed = JSON.parse(rawBody) as { key_hash: string };
      if (parsed.key_hash === allowHash) {
        return Response.json({
          allowed: true,
          subject: "usr_cloud_1",
          key_id: "key_cloud_1",
          max_transfer_bytes: 12,
        });
      }
      if (parsed.key_hash === denyHash) {
        return Response.json({ allowed: false, reason: "revoked" });
      }
      return Response.json({ allowed: false, reason: "unknown" });
    };

    const cloudEnv: Env = {
      ...env,
      CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL,
      CLOUD_VERIFY_SECRET: "cf-cloud-secret",
      CLOUD_VERIFY_CACHE_TTL_SEC: "60",
      RELAY_ACCESS_KEY: "static-override-key",
    };

    // 1. Missing CLOUD_VERIFY_SECRET fails closed with 503.
    const brokenEnv: Env = { ...env, CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL, CLOUD_VERIFY_SECRET: undefined };
    const brokenRes = await verifyCloudAccessKey(rawAllowKey, brokenEnv);
    expect(brokenRes).toEqual({ allowed: false, status: 503, error: "auth_unavailable" });

    // 2. Missing X-Unic-Relay-Key -> 401 without calling Cloud.
    const missingRes = await verifyCloudAccessKey(null, cloudEnv);
    expect(missingRes).toEqual({ allowed: false, status: 401, error: "unauthorized" });
    expect(cloudCalls).toBe(0);

    // 3. Static RELAY_ACCESS_KEY matches immediately without calling Cloud.
    const staticRes = await verifyCloudAccessKey("static-override-key", cloudEnv);
    expect(staticRes.allowed).toBe(true);
    expect(cloudCalls).toBe(0);

    // 4. Allowed Cloud key -> cached for 60s.
    const t0 = 1_700_000_000_000;
    const allow1 = await verifyCloudAccessKey(rawAllowKey, cloudEnv, { nowMs: t0 });
    expect(allow1).toEqual({
      allowed: true,
      status: 200,
      subject: "usr_cloud_1",
      keyId: "key_cloud_1",
      maxTransferBytes: 12,
      cloudKeyHash: allowHash,
    });
    expect(cloudCalls).toBe(1);

    const allowCached = await verifyCloudAccessKey(rawAllowKey, cloudEnv, { nowMs: t0 + 30_000 });
    expect(allowCached.allowed).toBe(true);
    expect(cloudCalls).toBe(1);

    const allowRefreshed = await verifyCloudAccessKey(rawAllowKey, cloudEnv, { nowMs: t0 + 61_000 });
    expect(allowRefreshed.allowed).toBe(true);
    expect(cloudCalls).toBe(2);

    // 5. Denied Cloud key -> 401 and negative-cached for 10s.
    const deny1 = await verifyCloudAccessKey(rawDenyKey, cloudEnv, { nowMs: t0 });
    expect(deny1).toEqual({ allowed: false, status: 401, error: "unauthorized" });
    expect(cloudCalls).toBe(3);

    const denyCached = await verifyCloudAccessKey(rawDenyKey, cloudEnv, { nowMs: t0 + 5_000 });
    expect(denyCached.allowed).toBe(false);
    expect(cloudCalls).toBe(3);

    const denyExpired = await verifyCloudAccessKey(rawDenyKey, cloudEnv, { nowMs: t0 + 11_000 });
    expect(denyExpired.allowed).toBe(false);
    expect(cloudCalls).toBe(4);

    // 6. Cloud 5xx -> fail closed 503 and NOT cached.
    forceCloudStatus = 502;
    const err1 = await verifyCloudAccessKey("uc_live_outage_key", cloudEnv, { nowMs: t0 });
    expect(err1).toEqual({ allowed: false, status: 503, error: "auth_unavailable" });
    const err2 = await verifyCloudAccessKey("uc_live_outage_key", cloudEnv, { nowMs: t0 + 1_000 });
    expect(err2).toEqual({ allowed: false, status: 503, error: "auth_unavailable" });
    expect(cloudCalls).toBe(6);
    forceCloudStatus = 200;

    // 7. Verify NO raw API key was ever sent to Cloud.
    for (const body of seenBodies) {
      expect(body).not.toContain(rawAllowKey);
      expect(body).not.toContain(rawDenyKey);
      expect(body).not.toContain("uc_live_");
    }

    // 8. End-to-end Worker -> DO enforcement of per-key max_transfer_bytes (12 bytes) & X-Internal-* stripping.
    const owner = await importSeedKey(vector.keys.recipient.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;
    const deliveryToken = "cloud-cap-token-0123456789abcdef012345";
    const tokHash = await tokenHashHex(deliveryToken);
    const senderPath = `/v1/relay/mailboxes/${mailboxId}/senders/${tokHash}`;
    const putResp = await worker.fetch(
      new Request(`${ORIGIN}${senderPath}`, {
        method: "PUT",
        headers: {
          ...(await signOwnerHeaders(owner, "PUT", senderPath, new Uint8Array(0), "cf-nonce-cloud-cap")),
          "X-Unic-Relay-Key": rawAllowKey,
        },
      }),
      cloudEnv
    );
    expect(putResp.status).toBe(204);

    const nowMs = Date.now();
    const overCapEnv = {
      ...vector.transfer.envelope,
      transfer_id: "99998888777766665555444433332222",
      created_ms: nowMs,
      expires_ms: nowMs + 60_000,
    };
    const cappedResp = await worker.fetch(
      new Request(`${ORIGIN}/v1/relay/mailboxes/${mailboxId}/transfers`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${deliveryToken}`,
          "Content-Type": "application/json",
          "X-Unic-Relay-Key": rawAllowKey,
          // Client attempts to spoof a huge internal cap -> must be stripped & overwritten!
          "X-Internal-Max-Transfer-Bytes": "999999999",
        },
        body: JSON.stringify(overCapEnv),
      }),
      cloudEnv
    );
    expect(cappedResp.status).toBe(413);
    expect(await cappedResp.json()).toEqual({ error: "payload_too_large" });
  });

  it("enforces optional RATE_LIMITER binding with 429 and Retry-After: 60 keyed by Cloud subject or CF-Connecting-IP", async () => {
    const seenKeys: string[] = [];
    let allowLimit = true;
    const rateLimitedEnv: Env = {
      ...env,
      RATE_LIMITER: {
        async limit({ key }) {
          seenKeys.push(key);
          return { success: allowLimit };
        },
      },
    };

    const mb = vector.keys.recipient.mailbox_id;
    // Allowed request keyed by CF-Connecting-IP.
    const r1 = await worker.fetch(
      new Request(`${ORIGIN}/v1/relay/mailboxes/${mb}/transfers`, {
        headers: { "CF-Connecting-IP": "203.0.113.9" },
      }),
      rateLimitedEnv
    );
    expect(r1.status).toBe(401); // Passed rate limit, failed owner auth.
    expect(seenKeys).toEqual(["203.0.113.9"]);

    // Rate-limited request returns 429 JSON + Retry-After: 60.
    allowLimit = false;
    const r2 = await worker.fetch(
      new Request(`${ORIGIN}/v1/relay/mailboxes/${mb}/transfers`, {
        headers: { "CF-Connecting-IP": "203.0.113.9" },
      }),
      rateLimitedEnv
    );
    expect(r2.status).toBe(429);
    expect(r2.headers.get("Retry-After")).toBe("60");
    expect(await r2.json()).toEqual({ error: "rate_limited" });

    // Cloud-verified request uses Cloud subject as rate-limit key.
    cloudHandler = async () =>
      Response.json({ allowed: true, subject: "user-rl-subject", key_id: "k1" });
    const cloudRateLimitedEnv: Env = {
      ...rateLimitedEnv,
      CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL,
      CLOUD_VERIFY_SECRET: "rl-secret",
    };
    const r3 = await worker.fetch(
      new Request(`${ORIGIN}/v1/relay/mailboxes/${mb}/transfers`, {
        headers: {
          "X-Unic-Relay-Key": "uc_live_rl_key",
          "CF-Connecting-IP": "203.0.113.9",
        },
      }),
      cloudRateLimitedEnv
    );
    expect(r3.status).toBe(429);
    expect(seenKeys[seenKeys.length - 1]).toBe("user-rl-subject");
  });

  it("safely migrates existing Durable Object transfers_v2 table lacking storage_profile column", async () => {
    const owner = await importSeedKey(vector.keys.sender.seed);
    const mailboxId = (await deriveMailboxId(ORIGIN, owner.pub))!;
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(mailboxId));

    const migratedProfile = await runInDurableObject(stub, async (instance, state) => {
      // Simulate a pre-migration DO SQLite database without storage_profile column.
      state.storage.sql.exec("DROP TABLE IF EXISTS transfers_v2");
      state.storage.sql.exec(`
        CREATE TABLE transfers_v2 (
          transfer_id TEXT PRIMARY KEY,
          sender_hash TEXT NOT NULL,
          envelope_json TEXT NOT NULL,
          chunk_sizes_json TEXT NOT NULL,
          available_b64 TEXT NOT NULL,
          total_chunks INTEGER NOT NULL,
          chunk_size INTEGER NOT NULL,
          total_ciphertext_bytes INTEGER NOT NULL,
          expires_at_ms INTEGER NOT NULL
        );
      `);
      state.storage.sql.exec(
        `INSERT INTO transfers_v2 (
          transfer_id, sender_hash, envelope_json, chunk_sizes_json,
          available_b64, total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        "0123456789abcdef0123456789abcdef",
        "0".repeat(64),
        JSON.stringify(vector.transfer.envelope),
        "{}",
        "AA",
        1,
        1024,
        1024,
        Date.now() + 60_000
      );

      // Run idempotent constructor schema migration.
      (instance as unknown as { ensureSchema(): void }).ensureSchema();

      const cols = state.storage.sql.exec<{ name: string }>("PRAGMA table_info(transfers_v2)").toArray();
      expect(cols.some((c) => c.name === "storage_profile")).toBe(true);

      const rows = state.storage.sql
        .exec<{ storage_profile: string }>(
          "SELECT storage_profile FROM transfers_v2 WHERE transfer_id = ?",
          "0123456789abcdef0123456789abcdef"
        )
        .toArray();
      return rows[0]?.storage_profile;
    });

    expect(migratedProfile).toBe("global");
  });

  it("enforces shared X-Unic-Relay-Key and RELAY_ALLOWED_PUBKEYS admission policies", async () => {
    expect(await verifyAccessKey("secret-key-v2", "secret-key-v2")).toBe(true);
    expect(await verifyAccessKey("wrong-key", "secret-key-v2")).toBe(false);
    expect(await verifyAccessKey(null, "secret-key-v2")).toBe(false);
    expect(await verifyAccessKey(null, undefined)).toBe(true);

    const allowed = parseAllowedPubKeys(vector.owner_auth.headers.PubKey);
    expect(isPubKeyAllowed(vector.owner_auth.headers.PubKey, allowed)).toBe(true);
    expect(isPubKeyAllowed(base64UrlEncode(hexToBytes(vector.keys.sender.public)), allowed)).toBe(false);

    const gatedEnv = { ...env, RELAY_ACCESS_KEY: "shared-instance-key" };
    const healthResp = await worker.fetch(new Request(`${ORIGIN}/healthz`), gatedEnv);
    expect(healthResp.status).toBe(200);

    const unauthResp = await worker.fetch(
      new Request(`${ORIGIN}/v1/relay/mailboxes/${vector.keys.recipient.mailbox_id}/transfers`),
      gatedEnv
    );
    expect(unauthResp.status).toBe(401);
  });
});
