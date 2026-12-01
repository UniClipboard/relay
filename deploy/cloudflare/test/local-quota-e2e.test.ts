// SPDX-License-Identifier: AGPL-3.0-only

import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import vector from "../../../vectors/hybrid-relay-v1.json";
import { clearCloudVerifyCache } from "../src/auth";
import {
  base64UrlEncode,
  bytesToHex,
  concatBytes,
  deriveMailboxId,
  hexToBytes,
  ownerAuthPayload,
  sha256,
  tokenHashHex,
  utf8Bytes,
} from "../src/crypto";
import worker, { clearAuthorityCache } from "../src/index";

const OFFICIAL_ORIGIN = "https://relay.uniclipboard.app";
const MOCK_S3_ORIGIN = "https://mock-s3.example";
const MOCK_CN_S3_ORIGIN = "https://unic-cn-bucket.mock-cos-cn.example";
const MOCK_CLOUD_VERIFY_URL = "https://mock-cloud.example/api/relay/v2/keys/verify";
const PROJECTION_SECRET = "test-projection-secret-0123456789";
const CLOUD_VERIFY_SECRET = "test-cloud-verify-secret-0123456789";
const PRE_CANCEL = { "X-Unic-Relay-Reservation-Cancel": "1" };

function utcMonthStartMs(nowMs: number): number {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1, 0, 0, 0, 0);
}

function prevUtcMonthStartMs(monthStartMs: number): number {
  const d = new Date(monthStartMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 1, 1, 0, 0, 0, 0);
}

async function generateOwner() {
  const keyPair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = new Uint8Array((await crypto.subtle.exportKey("raw", keyPair.publicKey)) as ArrayBuffer);
  const mailboxId = (await deriveMailboxId(OFFICIAL_ORIGIN, pub))!;
  return { priv: keyPair.privateKey, pub, mailboxId };
}

async function signOwnerHeaders(
  owner: { priv: CryptoKey; pub: Uint8Array },
  method: string,
  pathAndQuery: string,
  body: Uint8Array = new Uint8Array(0),
  nonce = crypto.randomUUID(),
  origin = OFFICIAL_ORIGIN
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
  Object.defineProperty(req, "cf", { value: { country }, configurable: true });
  return req;
}

async function readSSEFrame(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<string> {
  for (;;) {
    const { value, done } = await reader.read();
    if (done) throw new Error("Expected an SSE frame");
    const frame = new TextDecoder().decode(value);
    if (frame !== ": keepalive\n\n") return frame;
  }
}

describe("Official Relay Local Projection, Authority Handoff & Atomic Quota E2E", () => {
  const mockGlobalObjects = new Map<string, Uint8Array>();
  const mockCnObjects = new Map<string, Uint8Array>();
  const cleanups: Array<() => Promise<void>> = [];
  let cloudVerifyCalls = 0;
  let cloudSettleCalls = 0;
  let cloudVerifyHandler: ((req: Request) => Promise<Response>) | null = null;
  let cloudSettleHandler: ((req: Request) => Promise<Response>) | null = null;

  async function objectETag(obj: Uint8Array): Promise<string> {
    return `"${bytesToHex(await sha256(obj))}"`;
  }

  async function handleMockS3(store: Map<string, Uint8Array>, req: Request, url: URL): Promise<Response> {
    if (req.method === "PUT") {
      const copySource = req.headers.get("x-amz-copy-source");
      if (copySource) {
        const bucketPrefix = "/unic-cn-bucket";
        const sourcePath =
          url.origin === MOCK_CN_S3_ORIGIN && copySource.startsWith(`${bucketPrefix}/`)
            ? copySource.slice(bucketPrefix.length)
            : copySource;
        const source = store.get(sourcePath);
        if (!source) return new Response(null, { status: 404 });
        if (req.headers.get("x-amz-copy-source-if-match") !== (await objectETag(source))) {
          return new Response(null, { status: 412 });
        }
        store.set(url.pathname, source.slice());
        return new Response("<CopyObjectResult></CopyObjectResult>");
      }
      const obj = new Uint8Array(await req.arrayBuffer());
      store.set(url.pathname, obj);
      return new Response(null, { status: 200, headers: { ETag: await objectETag(obj) } });
    }
    if (req.method === "HEAD") {
      const obj = store.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(null, {
        status: 200,
        headers: { "Content-Length": String(obj.byteLength), ETag: await objectETag(obj) },
      });
    }
    if (req.method === "GET") {
      if (!url.searchParams.get("X-Amz-Signature")) return new Response("forbidden", { status: 403 });
      const obj = store.get(url.pathname);
      if (!obj) return new Response(null, { status: 404 });
      return new Response(obj, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
    }
    if (req.method === "DELETE") {
      store.delete(url.pathname);
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  }

  function makeLocalEnv(overrides: Partial<Env> = {}): Env {
    const cloudService: Fetcher = {
      fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        const pathname = new URL(req.url).pathname;
        if (pathname === "/api/relay/v2/keys/verify") {
          cloudVerifyCalls++;
          if (!cloudVerifyHandler) throw new Error("uc-cloud unreachable");
          return cloudVerifyHandler(req);
        }
        if (pathname === "/api/relay/v2/quota/settle") {
          cloudSettleCalls++;
          if (!cloudSettleHandler) throw new Error("uc-cloud unreachable");
          return cloudSettleHandler(req);
        }
        return new Response(null, { status: 404 });
      },
    } as Fetcher;

    return {
      ...env,
      CLOUD_PROJECTION_SECRET: PROJECTION_SECRET,
      CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL,
      CLOUD_VERIFY_SECRET,
      CLOUD_VERIFY_SERVICE: cloudService,
      ...overrides,
    };
  }

  async function internalCall(
    workerEnv: Env,
    path: string,
    method: string,
    payload?: unknown,
    secret = PROJECTION_SECRET
  ): Promise<Response> {
    return worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${secret}`,
          ...(payload !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        ...(payload !== undefined ? { body: JSON.stringify(payload) } : {}),
      }),
      workerEnv
    );
  }

  function project(workerEnv: Env, payload: unknown, secret = PROJECTION_SECRET): Promise<Response> {
    return internalCall(workerEnv, "/_internal/projection", "POST", payload, secret);
  }

  function authorityGet(workerEnv: Env, secret = PROJECTION_SECRET): Promise<Response> {
    return internalCall(workerEnv, "/_internal/authority", "GET", undefined, secret);
  }

  function authorityPrepare(workerEnv: Env, payload: unknown, secret = PROJECTION_SECRET): Promise<Response> {
    return internalCall(workerEnv, "/_internal/authority/prepare", "POST", payload, secret);
  }

  function authorityDrain(workerEnv: Env, payload: unknown, secret = PROJECTION_SECRET): Promise<Response> {
    return internalCall(workerEnv, "/_internal/authority/drain", "POST", payload, secret);
  }

  function authorityActivate(workerEnv: Env, payload: unknown, secret = PROJECTION_SECRET): Promise<Response> {
    return internalCall(workerEnv, "/_internal/authority/activate", "POST", payload, secret);
  }

  async function handoffToRelay(
    workerEnv: Env,
    epoch: number,
    accounts: Array<{
      subject: string;
      quota_bytes: number;
      used_bytes: number;
      revision: number;
      month_start_ms?: number;
    }>,
    credentials: Array<{
      key_hash: string;
      subject: string;
      scope: string | null;
      expires_at_ms: number | null;
      max_transfer_bytes: number | null;
      revoked: boolean;
      revision: number;
    }>,
    monthStart = utcMonthStartMs(Date.now())
  ): Promise<void> {
    const prep = await authorityPrepare(workerEnv, {
      target_mode: "relay",
      authority_epoch: epoch,
      month_start_ms: monthStart,
      expected_accounts: accounts.length,
      expected_credentials: credentials.length,
    });
    expect(prep.status).toBe(200);

    const proj = await project(workerEnv, {
      handoff_epoch: epoch,
      events: [
        ...accounts.map((a) => ({
          kind: "account" as const,
          subject: a.subject,
          quota_bytes: a.quota_bytes,
          used_bytes: a.used_bytes,
          month_start_ms: a.month_start_ms ?? monthStart,
          revision: a.revision,
          handoff_epoch: epoch,
        })),
        ...credentials.map((c) => ({
          kind: "credential" as const,
          ...c,
          handoff_epoch: epoch,
        })),
      ],
    });
    expect(proj.status).toBe(200);

    const act = await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: epoch });
    expect(act.status).toBe(200);
  }

  async function configureAccountDoEnv(subject: string, workerEnv: Env): Promise<DurableObjectStub> {
    const ns = (env as Env & { ACCOUNT_DO: DurableObjectNamespace }).ACCOUNT_DO;
    const stub = ns.get(ns.idFromName(subject));
    await runInDurableObject(stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      const prevUrl = bindings.CLOUD_VERIFY_URL;
      const prevSecret = bindings.CLOUD_VERIFY_SECRET;
      const prevService = bindings.CLOUD_VERIFY_SERVICE;
      bindings.CLOUD_VERIFY_URL = workerEnv.CLOUD_VERIFY_URL;
      bindings.CLOUD_VERIFY_SECRET = workerEnv.CLOUD_VERIFY_SECRET;
      bindings.CLOUD_VERIFY_SERVICE = workerEnv.CLOUD_VERIFY_SERVICE;
      cleanups.push(async () => {
        await runInDurableObject(env.ACCOUNT_DO.get(stub.id), (inst) => {
          const b = (inst as unknown as { env: Env }).env;
          b.CLOUD_VERIFY_URL = prevUrl;
          b.CLOUD_VERIFY_SECRET = prevSecret;
          b.CLOUD_VERIFY_SERVICE = prevService;
        });
      });
    });
    return stub;
  }

  async function configureMailboxDoEnv(mailboxId: string, workerEnv: Env): Promise<DurableObjectStub> {
    const ns = env.MAILBOX_DO;
    const stub = ns.get(ns.idFromName(mailboxId));
    await runInDurableObject(stub, (instance) => {
      const bindings = (instance as unknown as { env: Env }).env;
      const prevUrl = bindings.CLOUD_VERIFY_URL;
      const prevSecret = bindings.CLOUD_VERIFY_SECRET;
      const prevService = bindings.CLOUD_VERIFY_SERVICE;
      bindings.CLOUD_VERIFY_URL = workerEnv.CLOUD_VERIFY_URL;
      bindings.CLOUD_VERIFY_SECRET = workerEnv.CLOUD_VERIFY_SECRET;
      bindings.CLOUD_VERIFY_SERVICE = workerEnv.CLOUD_VERIFY_SERVICE;
      cleanups.push(async () => {
        await runInDurableObject(env.MAILBOX_DO.get(stub.id), (inst) => {
          const b = (inst as unknown as { env: Env }).env;
          b.CLOUD_VERIFY_URL = prevUrl;
          b.CLOUD_VERIFY_SECRET = prevSecret;
          b.CLOUD_VERIFY_SERVICE = prevService;
        });
      });
    });
    return stub;
  }

  function makeEnvelope(overrides: Partial<typeof vector.transfer.envelope> = {}) {
    const now = Date.now();
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    return {
      ...vector.transfer.envelope,
      transfer_id: crypto.randomUUID().replaceAll("-", ""),
      created_ms: now,
      expires_ms: now + 60_000,
      total_chunks: 1,
      chunk_size: ct0.length,
      total_ciphertext_bytes: ct0.length,
      chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
      ...overrides,
    };
  }

  beforeEach(async () => {
    mockGlobalObjects.clear();
    mockCnObjects.clear();
    cloudVerifyCalls = 0;
    cloudSettleCalls = 0;
    cloudVerifyHandler = null;
    cloudSettleHandler = null;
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
      if (url.origin === MOCK_S3_ORIGIN) return handleMockS3(mockGlobalObjects, req, url);
      if (url.origin === MOCK_CN_S3_ORIGIN) return handleMockS3(mockCnObjects, req, url);
      if (url.origin === "https://mock-cloud.example") {
        if (url.pathname === "/api/relay/v2/keys/verify") {
          cloudVerifyCalls++;
          if (!cloudVerifyHandler) throw new Error("uc-cloud unreachable");
          return cloudVerifyHandler(req);
        }
        if (url.pathname === "/api/relay/v2/quota/settle") {
          cloudSettleCalls++;
          if (!cloudSettleHandler) throw new Error("uc-cloud unreachable");
          return cloudSettleHandler(req);
        }
      }
      return origFetch(input, init);
    });
  });

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
    vi.restoreAllMocks();
  });

  async function reservedQuotaFixture(quotaUnits: number) {
    const ct = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const bytes = ct.byteLength;
    const subject = `usr_reserved_${crypto.randomUUID()}`;
    const accessKey = `uc_dc_reserved_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(accessKey)));
    const staticKey = "reserved-fixture-static-key";
    const workerEnv = makeLocalEnv({ RELAY_ACCESS_KEY: staticKey });
    const month = utcMonthStartMs(Date.now());
    type Settlement = { reservation_id: string; subject: string; month_start_ms: number; bytes: number };
    const remote = new Map<string, Settlement>();
    let loseSettlementResponse = false;
    const enableSettlement = (loseFirstResponse = false) => {
      loseSettlementResponse = loseFirstResponse;
      cloudSettleHandler = async (request) => {
        const { entries } = await request.json<{ entries: Settlement[] }>();
        const results = entries.map((entry) => {
          expect(entry.subject === subject && entry.bytes > 0).toBe(true);
          const old = remote.get(entry.reservation_id);
          if (old) expect(entry).toEqual(old);
          else remote.set(entry.reservation_id, entry);
          return { reservation_id: entry.reservation_id, status: "settled" };
        });
        if (loseSettlementResponse) {
          loseSettlementResponse = false;
          throw new Error("fixture lost the settlement response after recording the charge");
        }
        return Response.json({ results });
      };
    };
    const activate = async () => {
      await handoffToRelay(
        workerEnv, 1, [{ subject, quota_bytes: quotaUnits * bytes, used_bytes: 0, revision: 1 }],
        [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: null, revoked: false, revision: 1 }],
        month
      );
      await configureAccountDoEnv(subject, workerEnv);
    };
    const account = () => env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const accountState = () => runInDurableObject(account(), (_i, state) => ({
      ...state.storage.sql.exec<{ used_bytes: number; month_start_ms: number }>(
        "SELECT used_bytes, month_start_ms FROM account_state"
      ).one(),
      entries: state.storage.sql.exec<{ reservation_id: string; status: string; bytes: number; month_start_ms: number }>(
        "SELECT reservation_id, status, bytes, month_start_ms FROM reservations ORDER BY status, reservation_id"
      ).toArray(),
    }));
    const settleDueRows = async () => {
      await runInDurableObject(account(), (_i, state) => {
        state.storage.sql.exec("UPDATE reservations SET next_attempt_ms = 0 WHERE status = 'pending'");
        return state.storage.setAlarm(Date.now());
      });
      expect(await runDurableObjectAlarm(account())).toBe(true);
    };
    const createMailbox = async () => {
      const owner = await generateOwner();
      const token = `dt_reserved_${crypto.randomUUID()}`;
      const path = `/v1/relay/mailboxes/${owner.mailboxId}`;
      const call = (pathname: string, init: RequestInit, key = accessKey, workerBindings = workerEnv) => {
        const headers = new Headers(init.headers);
        if (key) headers.set("X-Unic-Relay-Key", key);
        return worker.fetch(new Request(`${OFFICIAL_ORIGIN}${path}${pathname}`, { ...init, headers }), workerBindings);
      };
      const ownerReq = async (method: string, route: string) =>
        call(route, { method, headers: await signOwnerHeaders(owner, method, path + route) });
      const sendRequest = (
        method: string, route: string, body?: string | Uint8Array, key?: string, bindings?: Env,
        extraHeaders?: Record<string, string>, senderToken = token
      ) =>
        call(route, {
          method,
          headers: {
            Authorization: `Bearer ${senderToken}`,
            "Content-Type": body instanceof Uint8Array ? "application/octet-stream" : "application/json",
            ...extraHeaders,
          },
          body,
        }, key, bindings);
      const create = (payload: ReturnType<typeof makeEnvelope>, route = "/reserved-transfers", key?: string, bindings?: Env) =>
        sendRequest("POST", route, JSON.stringify(payload), key, bindings);
      const register = async (senderToken = token) =>
        expect((await ownerReq("PUT", `/senders/${await tokenHashHex(senderToken)}`)).status).toBe(204);
      const transfers = async () => {
        const listed = await ownerReq("GET", "/transfers");
        expect(listed.status).toBe(200);
        return (await listed.json<{ transfers: Array<{ transfer_id: string; available_bitmap: string }> }>()).transfers;
      };
      return {
        get stub() { return env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId)); },
        create, ownerReq, register, sendRequest, transfers,
      };
    };
    return {
      bytes, ct, subject, staticKey, workerEnv, month, get account() { return account(); }, accountState, activate,
      createMailbox, enableSettlement, remote, settleDueRows,
    };
  }

  async function reservedGrant(response: Response): Promise<string> {
    expect(response.status).toBe(200);
    const payload = await response.json<{
      upload_mode: string;
      upload_urls: Array<{ url: string; index: number; method: string }>;
      relay_upload_fallback: boolean;
    }>();
    expect(payload.upload_mode).toBe("presigned");
    expect(payload.relay_upload_fallback).toBe(true);
    expect(payload.upload_urls).toHaveLength(1);
    const grant = payload.upload_urls[0];
    expect(grant.index).toBe(0);
    expect(grant.method).toBe("PUT");
    expect(new URL(grant.url).searchParams.get("X-Amz-SignedHeaders")).toBe("content-length;host");
    return grant.url;
  }

  it("0042 fences a reserved create that reaches the Worker after an authenticated pre-cancel", async () => {
    const f = await reservedQuotaFixture(1);
    await f.activate();
    const mb = await f.createMailbox();
    await mb.register();
    const envelope = makeEnvelope();
    const path = `/transfers/${envelope.transfer_id}`;
    const cancel = (other?: string) => mb.sendRequest("DELETE", path, undefined, undefined, undefined, PRE_CANCEL, other);
    const firstCancel = await cancel();
    const create = await mb.create(envelope);
    const entries = (await f.accountState()).entries;
    expect({
      cancel: firstCancel.status, create: create.status,
      heldBytes: entries.filter((entry) => entry.status === "held").reduce((sum, entry) => sum + entry.bytes, 0),
    }).toEqual({ cancel: 202, create: 409, heldBytes: 0 });
    expect(firstCancel.headers.get("X-Unic-Relay-Reservation-Cancel")).toBe("1");
    expect(await create.json()).toEqual({ error: "reservation_cancelled" });
    expect((await mb.transfers()).length).toBe(0);
    await expect(runInDurableObject(mb.stub, (_i, state) => state.abort("fixture restart"))).rejects.toThrow();
    expect((await cancel()).status).toBe(202);
    expect((await mb.create(envelope)).status).toBe(409);

    const other = `dt_fixture_other_${crypto.randomUUID()}`;
    await mb.register(other);
    await reservedGrant(await mb.sendRequest("POST", "/reserved-transfers", JSON.stringify(envelope),
      undefined, undefined, undefined, other));
    expect((await cancel()).status).toBe(403);
    expect((await f.accountState()).entries.map(({ status }) => status)).toEqual(["held"]);
    const actual = await cancel(other);
    expect(actual.status).toBe(204);
    expect(actual.headers.get("X-Unic-Relay-Reservation-Cancel")).toBe("1");
    expect((await cancel(other)).status).toBe(204);
    expect((await f.accountState()).entries.map(({ status }) => status)).toEqual(["released"]);
    expect((await mb.transfers()).length).toBe(0);
    expect(f.remote.size).toBe(0);
  });

  it("0042 expires and bounds pre-cancel records while retaining legacy DELETE and create behavior", async () => {
    let now = Date.now();
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const f = await reservedQuotaFixture(2);
    await f.activate();
    const mb = await f.createMailbox();
    await mb.register();
    const sender = `dt_unregistered_${crypto.randomUUID()}`;
    const legacy = makeEnvelope();
    const path = (id: string) => `/transfers/${id}`;
    const cancel = (id: string, senderToken?: string, accessKey?: string) =>
      mb.sendRequest("DELETE", path(id), undefined, accessKey, undefined, PRE_CANCEL, senderToken);
    expect((await cancel(legacy.transfer_id, sender)).status).toBe(403);
    expect((await cancel(legacy.transfer_id, undefined, f.staticKey)).status).toBe(403);
    expect((await mb.sendRequest("DELETE", path(legacy.transfer_id))).status).toBe(204);
    expect((await cancel(legacy.transfer_id)).status).toBe(202);
    expect((await mb.create(legacy, "/transfers")).status).toBe(200);
    expect((await cancel(legacy.transfer_id)).status).toBe(409);
    expect((await mb.sendRequest("DELETE", path(legacy.transfer_id))).status).toBe(204);
    expect((await f.accountState()).used_bytes).toBe(f.bytes);
    const ordinary = makeEnvelope();
    expect((await mb.sendRequest("DELETE", path(ordinary.transfer_id))).status).toBe(204);
    await reservedGrant(await mb.create(ordinary));
    expect((await cancel(ordinary.transfer_id)).status).toBe(204);

    const first = makeEnvelope();
    expect((await cancel(first.transfer_id)).status).toBe(202);
    for (let i = 0; i < 126; i++) {
      expect((await cancel(makeEnvelope().transfer_id)).status).toBe(202);
    }
    expect((await cancel(makeEnvelope().transfer_id)).status).toBe(429);
    const markerCount = () => runInDurableObject(mb.stub, (_i, state) =>
      state.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM reserved_cancellations").one().n
    );
    expect(await markerCount()).toBe(128);
    now += 1_799_000;
    expect((await cancel(first.transfer_id)).status).toBe(202);
    now += 2_000;
    expect(await runDurableObjectAlarm(mb.stub)).toBe(true);
    expect(await markerCount()).toBe(0);
    await reservedGrant(await mb.create(makeEnvelope({ transfer_id: first.transfer_id })));
    expect((await cancel(first.transfer_id)).status).toBe(204);
  });

  it("0042 holds shared balance, releases staged bytes, and bills only a committed single chunk", async () => {
    const f = await reservedQuotaFixture(1);
    await f.activate();
    f.enableSettlement();
    const first = await f.createMailbox();
    const second = await f.createMailbox();
    await Promise.all([first.register(), second.register()]);
    const t1 = makeEnvelope();
    const t2 = makeEnvelope();
    const replies = await Promise.all([first.create(t1), second.create(t2)]);
    expect(replies.map((res) => res.status).sort()).toEqual([200, 429]);
    const [winner, loser, held, denied] = replies[0].status === 200
      ? [first, second, t1, t2] : [second, first, t2, t1];
    const grant = await reservedGrant(replies.find((res) => res.status === 200)!);
    const heldPath = `/transfers/${held.transfer_id}`;
    const deniedPath = `/transfers/${denied.transfer_id}`;
    expect((await winner.create(held, "/transfers")).status).toBe(409);
    expect((await loser.create(denied, "/transfers")).status).toBe(429);
    expect((await loser.transfers()).length).toBe(0);
    expect(new URL(await reservedGrant(await winner.create(held))).pathname === new URL(grant).pathname).toBe(true);
    expect((await fetch(grant, { method: "PUT", body: f.ct })).status).toBe(200);
    expect(await f.accountState()).toMatchObject({ used_bytes: 0, entries: [{ status: "held", bytes: f.bytes }] });
    expect((await winner.ownerReq("GET", `${heldPath}/chunks/0`)).status).toBe(404);
    expect(f.remote.size).toBe(0);
    expect(cloudSettleCalls).toBe(0);

    // P2P won. Cancel even though the Relay ciphertext already landed in object storage.
    expect((await winner.sendRequest("DELETE", heldPath)).status).toBe(204);
    expect((await winner.sendRequest("DELETE", heldPath)).status).toBe(204);
    expect((await winner.ownerReq("POST", `${heldPath}/ack`)).status).toBe(204);
    expect((await winner.sendRequest("POST", `${heldPath}/chunks/0/commit`)).status).toBe(404);
    expect((await winner.create(held)).status).toBe(409);
    expect((await winner.create(held, "/transfers")).status).toBe(409);
    expect(mockGlobalObjects.size).toBe(0);
    expect(await f.accountState()).toMatchObject({ used_bytes: 0, entries: [{ status: "released" }] });

    await reservedGrant(await loser.create(denied));
    const refreshed = await loser.sendRequest("POST", `${deniedPath}/chunks/0/upload-url`);
    expect(refreshed.status).toBe(200);
    const refreshedGrant = (await refreshed.json<{ url: string }>()).url;
    expect(new URL(refreshedGrant).searchParams.get("X-Amz-SignedHeaders")).toBe("content-length;host");
    // The S3 fixture skips signature validation. A bad staged object must still fail commit.
    expect((await fetch(refreshedGrant, { method: "PUT", body: f.ct.slice(0, -1) })).status).toBe(200);
    expect((await loser.sendRequest("POST", `${deniedPath}/chunks/0/commit`)).status).toBe(400);
    expect((await f.accountState()).used_bytes).toBe(0);
    expect((await fetch(refreshedGrant, { method: "PUT", body: f.ct })).status).toBe(200);
    expect((await loser.sendRequest("POST", `${deniedPath}/chunks/0/commit`)).status).toBe(204);
    const download = await loser.ownerReq("GET", `${deniedPath}/chunks/0`);
    expect(download.status).toBe(200);
    const body = await fetch((await download.json<{ url: string }>()).url);
    expect(bytesToHex(await sha256(new Uint8Array(await body.arrayBuffer())))).toBe(bytesToHex(await sha256(f.ct)));
    expect((await loser.sendRequest("POST", `${deniedPath}/chunks/0/commit`)).status).toBe(204);
    expect((await loser.ownerReq("POST", `${deniedPath}/ack`)).status).toBe(204);
    expect((await loser.sendRequest("DELETE", deniedPath)).status).toBe(204);
    expect((await winner.create(makeEnvelope())).status).toBe(429);
    expect(mockGlobalObjects.size).toBe(0);
    expect(cloudVerifyCalls).toBe(0);
    const local = await f.accountState();
    expect(local.used_bytes).toBe(f.bytes);
    expect(local.entries.map((r) => r.status)).toEqual(["pending", "released"]);
    await f.settleDueRows();
    expect([...f.remote.values()]).toEqual([{
      reservation_id: local.entries[0].reservation_id, subject: f.subject, month_start_ms: f.month, bytes: f.bytes,
    }]);
  });

  it("0042 rejects unsupported, unauthorized, and invalid reservations without holds or grants", async () => {
    const f = await reservedQuotaFixture(2);
    const mb = await f.createMailbox();
    const envelope = makeEnvelope();
    let response = await mb.create(envelope);
    expect(response.status).toBe(404);
    expect(cloudVerifyCalls).toBe(0);
    response = await mb.create(envelope, "/reserved-transfers", f.staticKey, { ...f.workerEnv, CLOUD_PROJECTION_SECRET: undefined });
    expect(response.status).toBe(404);
    await f.activate();
    expect((await mb.create(envelope)).status).toBe(403);
    await mb.register();
    expect((await mb.create(envelope, "/reserved-transfers", f.staticKey)).status).toBe(403);
    expect((await mb.create(envelope, "/reserved-transfers", "")).status).toBe(401);
    expect((await mb.create(envelope, "/reserved-transfers", "unprojected-fixture-key")).status).toBe(401);
    expect((await mb.create({ ...envelope, expires_ms: 0 })).status).toBe(400);
    expect((await mb.create({ ...envelope, total_chunks: 2, chunk_size: 256 * 1024,
      chunk_hashes: vector.transfer.envelope.chunk_hashes })).status).toBe(400);
    expect((await mb.create({ ...envelope, total_ciphertext_bytes: 3 * 1024 * 1024 })).status).toBe(413);
    expect((await mb.create({ ...envelope, total_ciphertext_bytes: envelope.chunk_size + 17 })).status).toBe(400);
    expect((await mb.sendRequest("POST", "/reserved-transfers", "{")).status).toBe(400);
    expect((await authorityPrepare(f.workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(200);
    response = await mb.create(envelope);
    expect(response.status).toBe(503);
    expect(response.headers.get("Retry-After")).toBe("5");
    expect((await mb.transfers()).length).toBe(0);
    expect((await f.accountState()).entries).toHaveLength(0);
    expect(mockGlobalObjects.size + mockCnObjects.size).toBe(0);
    expect(cloudVerifyCalls + cloudSettleCalls).toBe(0);
  });

  it("0042 keeps legacy create-time billing and blocks cross-entry replay after legacy DELETE", async () => {
    const f = await reservedQuotaFixture(1);
    await f.activate();
    f.enableSettlement();
    const mb = await f.createMailbox();
    await mb.register();
    const unmetered = makeEnvelope();
    expect((await mb.create(unmetered, "/transfers", f.staticKey)).status).toBe(200);
    expect((await mb.sendRequest("DELETE", `/transfers/${unmetered.transfer_id}`, undefined, f.staticKey)).status).toBe(204);
    expect((await mb.create(unmetered)).status).toBe(409);
    const envelope = makeEnvelope();
    expect((await mb.create(envelope, "/transfers")).status).toBe(200);
    expect((await mb.create(envelope)).status).toBe(409);
    expect((await mb.sendRequest("DELETE", `/transfers/${envelope.transfer_id}`)).status).toBe(204);
    expect((await mb.create(envelope)).status).toBe(409);
    expect((await mb.create(envelope, "/transfers")).status).toBe(409);
    expect((await mb.create(makeEnvelope())).status).toBe(429);
    expect(await f.accountState()).toMatchObject({ used_bytes: f.bytes, entries: [{ status: "pending", bytes: f.bytes }] });
    await f.settleDueRows();
    expect([...f.remote.values()].map((row) => row.bytes)).toEqual([f.bytes]);
  });

  it("0042 lets DELETE win against a commit copying the ciphertext and cleans both object keys", async () => {
    const f = await reservedQuotaFixture(1);
    await f.activate();
    const mb = await f.createMailbox();
    await mb.register();
    const envelope = makeEnvelope();
    const grant = await reservedGrant(await mb.create(envelope));
    const path = `/transfers/${envelope.transfer_id}`;
    expect((await fetch(grant, { method: "PUT", body: f.ct })).status).toBe(200);

    let copying = false;
    let released = false;
    const mockedFetch = vi.mocked(globalThis.fetch);
    const dispatch = mockedFetch.getMockImplementation()!;
    mockedFetch.mockImplementation(async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (req.headers.has("x-amz-copy-source")) {
        const response = await dispatch(req);
        copying = true;
        while (!released) await scheduler.wait(5);
        return response;
      }
      return dispatch(req);
    });

    const commit = mb.sendRequest("POST", `${path}/chunks/0/commit`);
    await vi.waitFor(() => expect(copying).toBe(true));
    const cancel = mb.sendRequest("DELETE", path);
    try {
      await vi.waitFor(async () => {
        expect(await f.accountState()).toMatchObject({ used_bytes: 0, entries: [{ status: "released" }] });
        expect((await mb.transfers()).length).toBe(0);
      });
    } finally {
      released = true;
    }
    expect((await cancel).status).toBe(204);
    expect((await commit).status).toBe(410);
    expect(mockGlobalObjects.size).toBe(0);
    expect(cloudVerifyCalls + cloudSettleCalls).toBe(0);
  });

  it("0042 recovers a lost hold reply, abandoned intent, and late PUT after restart and expiry", async () => {
    let now = Date.now();
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const f = await reservedQuotaFixture(1);
    await f.activate();
    const mb = await f.createMailbox();
    await mb.register();
    const lost = makeEnvelope({ expires_ms: now + 20_000 });
    await runInDurableObject(mb.stub, (instance) => {
      const holder = instance as unknown as { env: Env };
      const ns = holder.env.ACCOUNT_DO;
      holder.env = { ...holder.env, ACCOUNT_DO: {
        idFromName: ns.idFromName.bind(ns),
        get: (id: DurableObjectId) => {
          const stub = ns.get(id);
          return {
            async reserveQuota(req: Parameters<typeof stub.reserveQuota>[0]) {
              const response = await stub.reserveQuota(req);
              if (response.reserved) throw new Error("fixture lost the reservation response");
              return response;
            },
          };
        },
      } as unknown as typeof ns };
    });
    expect((await mb.create(lost)).status).toBe(503);
    expect((await mb.transfers()).length).toBe(0);
    expect((await mb.create(lost, "/transfers")).status).toBe(409);
    const held = (await f.accountState()).entries[0];
    expect(held.status).toBe("held");
    await expect(runInDurableObject(mb.stub, (_i, state) => state.abort("fixture restart"))).rejects.toThrow();
    await expect(runInDurableObject(f.account, (_i, state) => state.abort("fixture restart"))).rejects.toThrow();
    expect((await mb.create(makeEnvelope())).status).toBe(429);
    now += 21_000;
    expect(await runDurableObjectAlarm(mb.stub)).toBe(true);
    expect((await f.accountState()).entries).toEqual([{ ...held, status: "released" }]);

    const staged = makeEnvelope({ expires_ms: now + 20_000 });
    const grant = await reservedGrant(await mb.create(staged));
    expect((await fetch(grant, { method: "PUT", body: f.ct })).status).toBe(200);
    const stagedPath = `/transfers/${staged.transfer_id}`;
    expect((await mb.sendRequest("DELETE", stagedPath)).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
    expect((await fetch(grant, { method: "PUT", body: f.ct })).status).toBe(200);

    const expiring = makeEnvelope({ expires_ms: now + 20_000 });
    const expiringGrant = await reservedGrant(await mb.create(expiring));
    expect((await fetch(expiringGrant, { method: "PUT", body: f.ct })).status).toBe(200);
    await expect(runInDurableObject(mb.stub, (_i, state) => state.abort("fixture restart"))).rejects.toThrow();
    now += 81_000;
    expect(await runDurableObjectAlarm(mb.stub)).toBe(true);
    expect((await mb.transfers()).length).toBe(0);
    expect(mockGlobalObjects.size).toBe(0);
    expect((await f.accountState()).entries.map((r) => r.status)).toEqual(["released", "released", "released"]);
    expect(await runInDurableObject(mb.stub, (_i, state) =>
      state.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM fallback_cleanup").one().n
    )).toBe(0);
    now += 8 * 24 * 60 * 60 * 1_000;
    expect(await runDurableObjectAlarm(mb.stub)).toBe(true);
    expect(await runDurableObjectAlarm(f.account)).toBe(true);
    expect((await mb.create(expiring)).status).toBe(400);
    expect((await f.accountState()).entries).toHaveLength(0);
    expect(cloudVerifyCalls + cloudSettleCalls).toBe(0);
  });

  it.each(["release", "commit"])("0042 recovers an undelivered %s decision after mailbox restart", async (decision) => {
    const f = await reservedQuotaFixture(1);
    await f.activate();
    const mb = await f.createMailbox();
    await mb.register();
    const envelope = makeEnvelope();
    const grant = await reservedGrant(await mb.create(envelope));
    const [held] = (await f.accountState()).entries;
    await runInDurableObject(mb.stub, (instance) => {
      const holder = instance as unknown as { env: Env };
      const ns = holder.env.ACCOUNT_DO;
      holder.env = { ...holder.env, ACCOUNT_DO: {
        idFromName: ns.idFromName.bind(ns),
        get: () => ({ finishReservedQuota: async () => { throw new Error("fixture account outage"); } }),
      } as unknown as typeof ns };
    });
    const path = `/transfers/${envelope.transfer_id}`;
    if (decision === "commit") {
      expect((await fetch(grant, { method: "PUT", body: f.ct })).status).toBe(200);
      expect((await mb.sendRequest("POST", `${path}/chunks/0/commit`)).status).toBe(204);
    }
    expect((await mb.sendRequest("DELETE", path)).status).toBe(503);
    expect((await mb.create(envelope)).status).toBe(409);
    expect((await f.accountState()).entries).toEqual([held]);
    expect((await mb.transfers()).length).toBe(0);
    await expect(runInDurableObject(mb.stub, (_i, state) => state.abort("fixture restart"))).rejects.toThrow();
    await runInDurableObject(mb.stub, (_i, state) => {
      state.storage.sql.exec("UPDATE reserved_transfers SET next_attempt_ms = 0 WHERE next_attempt_ms IS NOT NULL");
      return state.storage.setAlarm(Date.now());
    });
    expect(await runDurableObjectAlarm(mb.stub)).toBe(true);
    expect((await mb.sendRequest("DELETE", path)).status).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);
    const final = await f.accountState();
    expect(final.used_bytes).toBe(decision === "commit" ? f.bytes : 0);
    expect(final.entries).toEqual([{ ...held, status: decision === "commit" ? "pending" : "released" }]);
    expect(f.remote.size).toBe(0);
  });

  it("0042 preserves pre-rollover charge and release across Cloud outage, lost settle reply, and authority rollback", async () => {
    const date = new Date();
    const boundary = Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 1);
    let now = boundary - 5_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const f = await reservedQuotaFixture(2);
    await f.activate();
    const mb = await f.createMailbox();
    await mb.register();
    const staged = makeEnvelope();
    const cancelled = makeEnvelope();
    const stagedPath = `/transfers/${staged.transfer_id}`;
    const cancelledPath = `/transfers/${cancelled.transfer_id}`;
    await reservedGrant(await mb.create(staged));
    await reservedGrant(await mb.create(cancelled));
    expect((await mb.sendRequest("PUT", `${stagedPath}/chunks/0/upload`, f.ct)).status).toBe(204);
    expect((await mb.create(makeEnvelope())).status).toBe(429);
    const oldEntries = (await f.accountState()).entries;
    expect(oldEntries.map((row) => row.month_start_ms)).toEqual([f.month, f.month]);

    now = boundary + 1_000;
    const current = makeEnvelope();
    await reservedGrant(await mb.create(staged)); // Lost HTTP response replay retains the original hold.
    await reservedGrant(await mb.create(current));
    expect((await f.accountState()).month_start_ms).toBe(boundary);
    expect((await f.accountState()).entries.filter((row) => row.month_start_ms === f.month)).toEqual(oldEntries);

    const epoch = 2;
    expect((await authorityPrepare(f.workerEnv, { target_mode: "cloud", authority_epoch: epoch })).status).toBe(200);
    const blocked = await authorityDrain(f.workerEnv, { authority_epoch: epoch });
    expect(blocked.status).toBe(409);
    expect(await blocked.json()).toMatchObject({ error: "drain_incomplete", pending_total: 3 });
    expect((await authorityActivate(f.workerEnv, { target_mode: "cloud", authority_epoch: epoch })).status).toBe(409);
    expect((await mb.create(makeEnvelope())).status).toBe(503);
    expect((await mb.sendRequest("POST", `${stagedPath}/chunks/0/commit`)).status).toBe(204);
    expect((await mb.sendRequest("DELETE", stagedPath)).status).toBe(204);
    expect((await mb.sendRequest("DELETE", cancelledPath)).status).toBe(204);
    expect((await mb.sendRequest("DELETE", `/transfers/${current.transfer_id}`)).status).toBe(204);
    const local = await f.accountState();
    expect(local.used_bytes).toBe(0);
    expect(local.entries.map((row) => [row.status, row.month_start_ms]).sort()).toEqual([
      ["pending", f.month], ["released", f.month], ["released", boundary],
    ].sort());
    expect((await authorityDrain(f.workerEnv, { authority_epoch: epoch })).status).toBe(409);

    f.enableSettlement(true);
    expect((await authorityDrain(f.workerEnv, { authority_epoch: epoch })).status).toBe(409);
    expect(f.remote.size).toBe(1);
    expect((await authorityDrain(f.workerEnv, { authority_epoch: epoch })).status).toBe(200);
    expect((await authorityActivate(f.workerEnv, { target_mode: "cloud", authority_epoch: epoch })).status).toBe(200);
    expect([...f.remote.values()]).toEqual([{
      reservation_id: local.entries[0].reservation_id, subject: f.subject, month_start_ms: f.month, bytes: f.bytes,
    }]);
    expect(cloudVerifyCalls).toBe(0);
    expect(mockGlobalObjects.size).toBe(0);
  });

  it("runs full transfer chain (direct + fallback + commit + SSE + refresh + download + ack) with zero uc-cloud calls even when Cloud is disconnected and DOs cold-restart", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_offline_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_offline_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 1024 * 1024, used_bytes: 0, revision: 1 }],
      [
        {
          key_hash: keyHash,
          subject,
          scope: "relay",
          expires_at_ms: Date.now() + 3600_000,
          max_transfer_bytes: 1024 * 1024,
          revoked: false,
          revision: 1,
        },
      ]
    );

    // Disconnect uc-cloud completely and force cold-restart of CREDENTIAL_DO, ACCOUNT_DO, MAILBOX_DO!
    const credStub = env.CREDENTIAL_DO.get(env.CREDENTIAL_DO.idFromName(keyHash));
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    await expect(runInDurableObject(credStub, (_i, s) => s.abort("cold_restart"))).rejects.toThrow();
    await expect(runInDurableObject(acctStub, (_i, s) => s.abort("cold_restart"))).rejects.toThrow();
    clearAuthorityCache();

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    await expect(runInDurableObject(mbStub, (_i, s) => s.abort("cold_restart"))).rejects.toThrow();

    const deliveryToken = `dt_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(deliveryToken);
    const relay = (path: string, init: RequestInit, country = "US") => {
      const headers = new Headers(init.headers);
      if (!headers.has("X-Unic-Relay-Key")) headers.set("X-Unic-Relay-Key", rawKey);
      return worker.fetch(withCfCountry(new Request(`${OFFICIAL_ORIGIN}${path}`, { ...init, headers }), country), workerEnv);
    };
    const ownerReq = async (method: string, path: string) =>
      relay(path, {
        method,
        headers: await signOwnerHeaders(owner, method, path),
      });

    expect((await ownerReq("PUT", `${mbPath}/senders/${tokHash}`)).status).toBe(204);

    const sse = await ownerReq("GET", `${mbPath}/events?notification_ack=1`);
    expect(sse.status).toBe(200);
    const reader = sse.body!.getReader();
    try {
      expect(await readSSEFrame(reader)).toBe(": connected\n\n");

      const env2 = makeEnvelope({
        total_chunks: 2,
        chunk_size: 256 * 1024,
        total_ciphertext_bytes:
          hexToBytes(vector.transfer.ciphertexts_hex[0]).length + hexToBytes(vector.transfer.ciphertexts_hex[1]).length,
        chunk_hashes: vector.transfer.envelope.chunk_hashes,
      });
      const createRes = await relay(
        `${mbPath}/transfers`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${deliveryToken}`, "Content-Type": "application/json" },
          body: JSON.stringify(env2),
        },
        "US"
      );
      expect(createRes.status).toBe(200);
      const created = await createRes.json<{
        upload_urls: Array<{ url: string }>;
        relay_upload_fallback: boolean;
      }>();
      expect(created.relay_upload_fallback).toBe(true);
      expect(await readSSEFrame(reader)).toContain("event: transfer_announced");

      const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
      const tPath = `${mbPath}/transfers/${env2.transfer_id}`;
      expect(
        (
          await relay(`${tPath}/chunks/0/upload`, {
            method: "PUT",
            headers: { Authorization: `Bearer ${deliveryToken}` },
            body: ct0,
          })
        ).status
      ).toBe(204);
      expect(
        (
          await relay(`${tPath}/chunks/0/commit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${deliveryToken}` },
          })
        ).status
      ).toBe(204);
      const ready0 = JSON.parse(
        (await readSSEFrame(reader)).split("\n").find((l) => l.startsWith("data: "))!.slice(6)
      ) as { notification_id: string };
      expect(ready0.notification_id).toMatch(/^[0-9a-f]{32}$/);

      const ct1 = hexToBytes(vector.transfer.ciphertexts_hex[1]);
      const refreshRes = await relay(`${tPath}/chunks/1/upload-url`, {
        method: "POST",
        headers: { Authorization: `Bearer ${deliveryToken}` },
      });
      expect(refreshRes.status).toBe(200);
      const refreshed = await refreshRes.json<{ url: string }>();
      expect((await fetch(refreshed.url, { method: "PUT", body: ct1 })).status).toBe(200);
      expect(
        (
          await relay(`${tPath}/chunks/1/commit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${deliveryToken}` },
          })
        ).status
      ).toBe(204);
      await readSSEFrame(reader);

      const listed = await ownerReq("GET", `${mbPath}/transfers`);
      expect(listed.status).toBe(200);
      expect((await listed.json<{ transfers: unknown[] }>()).transfers).toHaveLength(1);

      const dl0 = await ownerReq("GET", `${tPath}/chunks/0`);
      expect(dl0.status).toBe(200);
      const got0 = new Uint8Array(await (await fetch((await dl0.json<{ url: string }>()).url)).arrayBuffer());
      expect(got0).toEqual(ct0);

      const dl1 = await ownerReq("GET", `${tPath}/chunks/1`);
      expect(dl1.status).toBe(200);
      const got1 = new Uint8Array(await (await fetch((await dl1.json<{ url: string }>()).url)).arrayBuffer());
      expect(got1).toEqual(ct1);

      expect((await ownerReq("POST", `${mbPath}/notifications/${ready0.notification_id}/ack`)).status).toBe(204);
      expect((await ownerReq("POST", `${tPath}/ack`)).status).toBe(204);
      expect(mockGlobalObjects.size).toBe(0);
    } finally {
      await reader.cancel();
    }

    // Unknown, expired, and non-relay-scope misses are rejected locally with 0 Cloud calls.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            headers: { "X-Unic-Relay-Key": "uc_dc_completely_unknown_cache_miss" },
          }),
          workerEnv
        )
      ).status
    ).toBe(401);

    const expiredKey = `uc_dc_expired_${crypto.randomUUID()}`;
    const wrongScopeKey = `uc_dc_wrong_scope_${crypto.randomUUID()}`;
    expect(
      (
        await project(workerEnv, {
          events: [
            {
              kind: "credential",
              key_hash: bytesToHex(await sha256(utf8Bytes(expiredKey))),
              subject,
              scope: "relay",
              expires_at_ms: Date.now() - 1_000,
              max_transfer_bytes: 1024,
              revoked: false,
              revision: 1,
            },
            {
              kind: "credential",
              key_hash: bytesToHex(await sha256(utf8Bytes(wrongScopeKey))),
              subject,
              scope: "sync",
              expires_at_ms: null,
              max_transfer_bytes: 1024,
              revoked: false,
              revision: 1,
            },
          ],
        })
      ).status
    ).toBe(200);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, { headers: { "X-Unic-Relay-Key": expiredKey } }),
          workerEnv
        )
      ).status
    ).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, { headers: { "X-Unic-Relay-Key": wrongScopeKey } }),
          workerEnv
        )
      ).status
    ).toBe(403);
    expect(cloudVerifyCalls).toBe(0);
    expect(cloudSettleCalls).toBe(0);
  });

  it("enforces shared account quota across concurrent devices/mailboxes without over-allocation and enforces per-key caps", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_concurrent_${crypto.randomUUID()}`;
    const key1 = `uc_dc_dev1_${crypto.randomUUID()}`;
    const key2 = `uc_ak_dev2_${crypto.randomUUID()}`;
    const hash1 = bytesToHex(await sha256(utf8Bytes(key1)));
    const hash2 = bytesToHex(await sha256(utf8Bytes(key2)));

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 2000, used_bytes: 500, revision: 1 }],
      [
        { key_hash: hash1, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 1200, revoked: false, revision: 1 },
        { key_hash: hash2, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 1200, revoked: false, revision: 1 },
      ]
    );

    const ownerA = await generateOwner();
    const ownerB = await generateOwner();
    const tokA = `tokA_${crypto.randomUUID()}`;
    const tokB = `tokB_${crypto.randomUUID()}`;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${ownerA.mailboxId}/senders/${await tokenHashHex(tokA)}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": key1,
              ...(await signOwnerHeaders(ownerA, "PUT", `/v1/relay/mailboxes/${ownerA.mailboxId}/senders/${await tokenHashHex(tokA)}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${ownerB.mailboxId}/senders/${await tokenHashHex(tokB)}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": key2,
              ...(await signOwnerHeaders(ownerB, "PUT", `/v1/relay/mailboxes/${ownerB.mailboxId}/senders/${await tokenHashHex(tokB)}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // Spoofing internal headers must be stripped; per-key 1200 cap applies.
    const tooLargeEnv = makeEnvelope({ chunk_size: 1201, total_ciphertext_bytes: 1201 });
    const cappedRes = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${ownerA.mailboxId}/transfers`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokA}`,
          "X-Unic-Relay-Key": key1,
          "X-Internal-Cloud-Subject": "usr_spoofed",
          "X-Internal-Authority-Epoch": "999",
          "X-Internal-Max-Transfer-Bytes": "99999999",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(tooLargeEnv),
      }),
      workerEnv
    );
    expect(cappedRes.status).toBe(413);

    const envA = makeEnvelope({ chunk_size: 1000, total_ciphertext_bytes: 1000 });
    const envB = makeEnvelope({ chunk_size: 1000, total_ciphertext_bytes: 1000 });
    const [resA, resB] = await Promise.all([
      worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${ownerA.mailboxId}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${tokA}`, "X-Unic-Relay-Key": key1, "Content-Type": "application/json" },
          body: JSON.stringify(envA),
        }),
        workerEnv
      ),
      worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${ownerB.mailboxId}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${tokB}`, "X-Unic-Relay-Key": key2, "Content-Type": "application/json" },
          body: JSON.stringify(envB),
        }),
        workerEnv
      ),
    ]);

    const statuses = [resA.status, resB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 429]);
    const deniedRes = resA.status === 429 ? resA : resB;
    expect(deniedRes.headers.get("Retry-After")).toBeTruthy();
    expect(await deniedRes.json()).toEqual({ error: "monthly_quota_exceeded" });

    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const ledger = await runInDurableObject(acctStub, (_inst, state) =>
      state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").one()
    );
    expect(ledger.used_bytes).toBe(1500);
    expect(cloudVerifyCalls).toBe(0);
  });

  it("charges exactly once across deduction crash/lost-response and transfer replay", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_crash_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_crash_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 5000, used_bytes: 0, revision: 1 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 5000, revoked: false, revision: 1 }]
    );

    const owner = await generateOwner();
    const tok = `tok_crash_${crypto.randomUUID()}`;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex(tok)}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey,
              ...(await signOwnerHeaders(owner, "PUT", `/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex(tok)}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    let dropOnce = true;
    await runInDurableObject(mbStub, (inst) => {
      const holder = inst as unknown as { env: Env };
      const origEnv = holder.env;
      const origNs = origEnv.ACCOUNT_DO;
      const wrappedNs = {
        idFromName: origNs.idFromName.bind(origNs),
        get: (id: DurableObjectId) => {
          const realStub = origNs.get(id);
          return {
            reserveQuota: async (req: Parameters<typeof realStub.reserveQuota>[0]) => {
              const res = await realStub.reserveQuota(req);
              if (dropOnce) {
                dropOnce = false;
                throw new Error("simulated RPC transport drop after deduction");
              }
              return res;
            },
          };
        },
      };
      holder.env = { ...origEnv, ACCOUNT_DO: wrappedNs as unknown as typeof origNs };
      cleanups.push(async () => {
        await runInDurableObject(env.MAILBOX_DO.get(mbStub.id), (i) => {
          (i as unknown as { env: Env }).env = origEnv;
        });
      });
    });

    const envelope = makeEnvelope({ chunk_size: 400, total_ciphertext_bytes: 400 });
    const createReq = (override?: Record<string, unknown>) =>
      worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
          body: JSON.stringify(override ? { ...envelope, ...override } : envelope),
        }),
        workerEnv
      );

    expect((await createReq()).status).toBe(503);

    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    await expect(runInDurableObject(acctStub, (_i, s) => s.abort("crash_restart"))).rejects.toThrow();
    await expect(runInDurableObject(mbStub, (_i, s) => s.abort("crash_restart"))).rejects.toThrow();

    // Mutated payload for the same reserving transfer_id must be rejected (409) without reusing the reservation.
    expect((await createReq({ chunk_size: 399 })).status).toBe(409);

    // Identical payload retry recovers cleanly (200) and only debits once.
    expect((await createReq()).status).toBe(200);
    expect((await createReq()).status).toBe(409);

    const ledger = await runInDurableObject(env.ACCOUNT_DO.get(acctStub.id), (_inst, state) => {
      const acct = state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").one();
      const count = state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations").one().c;
      return { usedBytes: acct.used_bytes, count };
    });
    expect(ledger).toEqual({ usedBytes: 400, count: 1 });
  });

  it("handles lost settle response, idempotent settle retry, conflict isolation, and UTC month rollover", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_settle_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_settle_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const curMonth = utcMonthStartMs(Date.now());
    const prevMonth = prevUtcMonthStartMs(curMonth);

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 1000, used_bytes: 0, revision: 1 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 1000, revoked: false, revision: 1 }],
      curMonth
    );

    const acctStub = await configureAccountDoEnv(subject, workerEnv);
    const owner = await generateOwner();
    const tok = `tok_settle_${crypto.randomUUID()}`;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex(tok)}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey,
              ...(await signOwnerHeaders(owner, "PUT", `/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex(tok)}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    const env1 = makeEnvelope({ chunk_size: 700, total_ciphertext_bytes: 700 });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(env1),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    await runInDurableObject(acctStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE account_state SET month_start_ms = ? WHERE id = 1", prevMonth);
      state.storage.sql.exec("UPDATE reservations SET month_start_ms = ?, next_attempt_ms = ?", prevMonth, Date.now() - 1);
    });
    await runInDurableObject(mbStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE transfer_reservations SET month_start_ms = ?", prevMonth);
    });

    const cloudLedger = new Map<string, { month_start_ms: number; bytes: number }>();
    let dropNextSettleResponse = true;
    cloudSettleHandler = async (req) => {
      expect(req.headers.get("Authorization")).toBe(`Bearer ${CLOUD_VERIFY_SECRET}`);
      const body = await req.json<{
        entries: Array<{ reservation_id: string; subject: string; month_start_ms: number; bytes: number }>;
      }>();
      const results = body.entries.map((entry) => {
        const existing = cloudLedger.get(entry.reservation_id);
        if (existing) {
          if (existing.month_start_ms === entry.month_start_ms && existing.bytes === entry.bytes) {
            return { reservation_id: entry.reservation_id, status: "settled" as const };
          }
          return { reservation_id: entry.reservation_id, status: "conflict" as const };
        }
        cloudLedger.set(entry.reservation_id, { month_start_ms: entry.month_start_ms, bytes: entry.bytes });
        return { reservation_id: entry.reservation_id, status: "settled" as const };
      });
      if (dropNextSettleResponse) {
        dropNextSettleResponse = false;
        throw new Error("simulated lost settle response");
      }
      return Response.json({ results });
    };

    expect(await runDurableObjectAlarm(acctStub)).toBe(true);
    expect(cloudLedger.size).toBe(1);
    const pendingAfterDrop = await runInDurableObject(acctStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE reservations SET next_attempt_ms = ?", Date.now() - 1);
      return state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status = 'pending'").one().c;
    });
    expect(pendingAfterDrop).toBe(1);

    expect(await runDurableObjectAlarm(acctStub)).toBe(true);
    const pendingAfterRetry = await runInDurableObject(acctStub, (_inst, state) =>
      state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status = 'pending'").one().c
    );
    expect(pendingAfterRetry).toBe(0);
    expect(Array.from(cloudLedger.values())).toEqual([{ month_start_ms: prevMonth, bytes: 700 }]);

    const env2 = makeEnvelope({ chunk_size: 700, total_ciphertext_bytes: 700 });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(env2),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    await runInDurableObject(acctStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE reservations SET next_attempt_ms = ? WHERE status = 'pending'", Date.now() - 1);
    });
    expect(await runDurableObjectAlarm(acctStub)).toBe(true);
    expect(Array.from(cloudLedger.values())).toEqual([
      { month_start_ms: prevMonth, bytes: 700 },
      { month_start_ms: curMonth, bytes: 700 },
    ]);

    const env3 = makeEnvelope({ chunk_size: 100, total_ciphertext_bytes: 100 });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(env3),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    cloudSettleHandler = async (req) => {
      const body = await req.json<{ entries: Array<{ reservation_id: string }> }>();
      return Response.json({
        results: body.entries.map((e) => ({ reservation_id: e.reservation_id, status: "conflict" as const })),
      });
    };
    await runInDurableObject(acctStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE reservations SET next_attempt_ms = ? WHERE status = 'pending'", Date.now() - 1);
    });
    expect(await runDurableObjectAlarm(acctStub)).toBe(true);
    const conflictState = await runInDurableObject(acctStub, (_inst, state) => ({
      pending: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status = 'pending'").one().c,
      conflict: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status = 'conflict'").one().c,
    }));
    expect(conflictState).toEqual({ pending: 0, conflict: 1 });
  });

  it("separates plan revision from handoff epoch, preserves used_bytes across plan updates, prevents snapshot quota downgrade, and enforces revocation monotonicity", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_rev_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_rev_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 2000, used_bytes: 500, revision: 2 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2000, revoked: false, revision: 2 }]
    );

    const owner = await generateOwner();
    const tok = `tok_rev_${crypto.randomUUID()}`;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex(tok)}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey,
              ...(await signOwnerHeaders(owner, "PUT", `/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex(tok)}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: 300, total_ciphertext_bytes: 300 })),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    // Ordinary plan update at rev 3 updates quota_bytes=3000 without modifying used_bytes=800; stale rev 1 is ignored.
    expect(
      (
        await project(workerEnv, {
          events: [
            { kind: "account", subject, quota_bytes: 3000, revision: 3 },
            { kind: "account", subject, quota_bytes: 100, revision: 1 },
          ],
        })
      ).status
    ).toBe(200);

    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const acctRow = await runInDurableObject(acctStub, (_inst, state) =>
      state.storage.sql
        .exec<{ quota_bytes: number; used_bytes: number; revision: number }>(
          "SELECT quota_bytes, used_bytes, revision FROM account_state WHERE id = 1"
        )
        .one()
    );
    expect(acctRow).toEqual({ quota_bytes: 3000, used_bytes: 800, revision: 3 });

    // Revoke at rev 3, then send out-of-order rev 1 / rev 2 / rev 3 (revoked:false) -> stays revoked.
    expect(
      (
        await project(workerEnv, {
          events: [
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2000, revoked: true, revision: 3 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2000, revoked: false, revision: 1 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2000, revoked: false, revision: 2 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2000, revoked: false, revision: 3 },
          ],
        })
      ).status
    ).toBe(200);

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: 100, total_ciphertext_bytes: 100 })),
          }),
          workerEnv
        )
      ).status
    ).toBe(401);

    // Same-revision revocation backfill.
    const rawKey2 = `uc_ak_backfill_rev_${crypto.randomUUID()}`;
    const keyHash2 = bytesToHex(await sha256(utf8Bytes(rawKey2)));
    expect(
      (
        await project(workerEnv, {
          kind: "credential",
          key_hash: keyHash2,
          subject,
          scope: "relay",
          expires_at_ms: null,
          max_transfer_bytes: 2000,
          revoked: false,
          revision: 4,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await project(workerEnv, {
          kind: "credential",
          key_hash: keyHash2,
          subject,
          scope: "relay",
          expires_at_ms: null,
          max_transfer_bytes: 2000,
          revoked: true,
          revision: 4,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers`, {
            headers: { "X-Unic-Relay-Key": rawKey2 },
          }),
          workerEnv
        )
      ).status
    ).toBe(401);
    expect(cloudVerifyCalls).toBe(0);
  });

  it("V10/V11/V10a/V11a: executes single-owner authority handoff, freezes new creates with 503 while preserving in-flight transfers, drains before rollback, rejects stale epochs, and keeps exact quota", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_handoff_${crypto.randomUUID()}`;
    const rawKey = `uc_ak_handoff_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const monthStart = utcMonthStartMs(Date.now());

    // Simulated Cloud authoritative state: mode + D1 quota ledger.
    let cloudMode: "cloud" | "draining_to_relay" | "relay" | "draining_to_cloud" = "cloud";
    let cloudUsedBytes = 0;
    let cloudQuotaBytes = 140;
    const cloudSettledIds = new Set<string>();

    cloudVerifyHandler = async (req) => {
      const body = await req.json<{ key_hash: string; reservation?: { id: string; bytes: number } }>();
      if (body.key_hash !== keyHash) return Response.json({ allowed: false });
      if (!body.reservation) return Response.json({ allowed: true, subject, max_transfer_bytes: 1000 });
      if (cloudMode !== "cloud") {
        return Response.json(
          { error: "quota_handoff_in_progress" },
          { status: 503, headers: { "Retry-After": "5" } }
        );
      }
      if (cloudUsedBytes + body.reservation.bytes > cloudQuotaBytes) {
        return Response.json({ error: "monthly_quota_exceeded" }, { status: 429, headers: { "Retry-After": "60" } });
      }
      cloudUsedBytes += body.reservation.bytes;
      return Response.json({ reserved: true });
    };

    let failSettle = false;
    cloudSettleHandler = async (req) => {
      if (failSettle) return new Response("settle unavailable", { status: 503 });
      const body = await req.json<{
        entries: Array<{ reservation_id: string; subject: string; month_start_ms: number; bytes: number }>;
      }>();
      return Response.json({
        results: body.entries.map((e) => {
          if (!cloudSettledIds.has(e.reservation_id)) {
            cloudSettledIds.add(e.reservation_id);
            cloudUsedBytes += e.bytes;
          }
          return { reservation_id: e.reservation_id, status: "settled" as const };
        }),
      });
    };

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const tok = `tok_handoff_${crypto.randomUUID()}`;
    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    await runInDurableObject(mbStub, (inst) => {
      const b = (inst as unknown as { env: Env }).env;
      const prevUrl = b.CLOUD_VERIFY_URL;
      const prevSecret = b.CLOUD_VERIFY_SECRET;
      const prevService = b.CLOUD_VERIFY_SERVICE;
      b.CLOUD_VERIFY_URL = workerEnv.CLOUD_VERIFY_URL;
      b.CLOUD_VERIFY_SECRET = workerEnv.CLOUD_VERIFY_SECRET;
      b.CLOUD_VERIFY_SERVICE = workerEnv.CLOUD_VERIFY_SERVICE;
      cleanups.push(async () => {
        await runInDurableObject(env.MAILBOX_DO.get(mbStub.id), (i) => {
          const bb = (i as unknown as { env: Env }).env;
          bb.CLOUD_VERIFY_URL = prevUrl;
          bb.CLOUD_VERIFY_SECRET = prevSecret;
          bb.CLOUD_VERIFY_SERVICE = prevService;
        });
      });
    });
    await configureAccountDoEnv(subject, workerEnv);

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${await tokenHashHex(tok)}`, {
            method: "PUT",
            headers: { "X-Unic-Relay-Key": rawKey, ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${await tokenHashHex(tok)}`)) },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // 1. Legacy Cloud mode charges 2 x 35 = 70 (revision stays 1). Also start an in-flight transfer before cutover pause.
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const inFlight1 = makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 });
    const inFlight2 = makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 });
    const create1 = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: JSON.stringify(inFlight1),
      }),
      workerEnv
    );
    expect(create1.status).toBe(200);
    const { upload_urls: urls1 } = await create1.json<{ upload_urls: Array<{ url: string }> }>();

    const create2 = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: JSON.stringify(inFlight2),
      }),
      workerEnv
    );
    expect(create2.status).toBe(200);
    expect(cloudUsedBytes).toBe(70);

    // 2. Cloud freezes D1 -> draining_to_relay and calls Relay prepare(relay, epoch=1).
    cloudMode = "draining_to_relay";
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: monthStart,
          expected_accounts: 1,
          expected_credentials: 1,
        })
      ).status
    ).toBe(200);

    // V10a: During paused, new official create returns 503 quota_handoff_in_progress + Retry-After: 5,
    // while in-flight transfer 1 completes upload -> commit -> list -> download -> ack!
    const pausedCreate = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: JSON.stringify(makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 })),
      }),
      workerEnv
    );
    expect(pausedCreate.status).toBe(503);
    expect(pausedCreate.headers.get("Retry-After")).toBe("5");
    expect(await pausedCreate.json()).toEqual({ error: "quota_handoff_in_progress" });

    expect((await fetch(urls1[0].url, { method: "PUT", body: ct0 })).status).toBe(200);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers/${inFlight1.transfer_id}/chunks/0/commit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers/${inFlight1.transfer_id}/ack`, {
            method: "POST",
            headers: { "X-Unic-Relay-Key": rawKey, ...(await signOwnerHeaders(owner, "POST", `${mbPath}/transfers/${inFlight1.transfer_id}/ack`)) },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // Activate before snapshot staging completes -> 409 staging_incomplete.
    expect((await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 1 })).status).toBe(409);

    // Push snapshot with handoff_epoch=1 (revision=1, used_bytes=70, quota_bytes=140).
    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 1,
          events: [
            {
              kind: "account",
              subject,
              quota_bytes: 140,
              used_bytes: 70,
              month_start_ms: monthStart,
              revision: 1,
              handoff_epoch: 1,
            },
            {
              kind: "credential",
              key_hash: keyHash,
              subject,
              scope: "relay",
              expires_at_ms: null,
              max_transfer_bytes: 1000,
              revoked: false,
              revision: 1,
              handoff_epoch: 1,
            },
          ],
        })
      ).status
    ).toBe(200);

    // Activate relay epoch 1.
    const act1 = await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 1 });
    expect(act1.status).toBe(200);
    expect((await act1.json<{ mode: string; auth_source: string }>())).toMatchObject({ mode: "relay", auth_source: "local" });
    cloudMode = "relay";

    // Crash recovery invariant: re-submitting prepare(relay, epoch=1) MUST NOT regress to paused!
    const rePrep1 = await authorityPrepare(workerEnv, {
      target_mode: "relay",
      authority_epoch: 1,
      month_start_ms: monthStart,
      expected_accounts: 1,
      expected_credentials: 1,
    });
    expect(rePrep1.status).toBe(200);
    expect((await rePrep1.json<{ mode: string }>()).mode).toBe("relay");

    // Stale epoch prepare / projection / init_authority_epoch must be rejected (409 stale_epoch).
    expect((await authorityPrepare(workerEnv, { target_mode: "relay", authority_epoch: 0 })).status).toBe(409);
    expect(
      (
        await project(workerEnv, {
          kind: "account",
          subject,
          quota_bytes: 999,
          used_bytes: 0,
          month_start_ms: monthStart,
          revision: 9,
          handoff_epoch: 0,
        })
      ).status
    ).toBe(409);
    const lateUser = `usr_late_init_${crypto.randomUUID()}`;
    expect(
      (
        await project(workerEnv, {
          kind: "account",
          subject: lateUser,
          quota_bytes: 1000,
          revision: 1,
          init_authority_epoch: 0,
        })
      ).status
    ).toBe(409);

    // V10: In relay mode (epoch 1, 70/140 used), first 2 x 35B succeed with 0 Cloud calls, 3rd returns 429!
    const verifyCallsAtRelay = cloudVerifyCalls;
    const relayEnv3 = makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 });
    const relayCreate3 = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: JSON.stringify(relayEnv3),
      }),
      workerEnv
    );
    expect(relayCreate3.status).toBe(200);
    const { upload_urls: urls3 } = await relayCreate3.json<{ upload_urls: Array<{ url: string }> }>();

    const relayEnv4 = makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(relayEnv4),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 })),
          }),
          workerEnv
        )
      ).status
    ).toBe(429);
    expect(cloudVerifyCalls).toBe(verifyCallsAtRelay);

    // 3. V11 Rollback: Relay -> Cloud (epoch 2).
    cloudMode = "draining_to_cloud";
    expect((await authorityPrepare(workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(200);

    // During rollback pause (auth_source='local'), in-flight transfer 3 finishes with 0 Cloud calls, while new create returns 503.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 })),
          }),
          workerEnv
        )
      ).status
    ).toBe(503);
    expect((await fetch(urls3[0].url, { method: "PUT", body: ct0 })).status).toBe(200);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers/${relayEnv3.transfer_id}/chunks/0/commit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers/${relayEnv3.transfer_id}/ack`, {
            method: "POST",
            headers: { "X-Unic-Relay-Key": rawKey, ...(await signOwnerHeaders(owner, "POST", `${mbPath}/transfers/${relayEnv3.transfer_id}/ack`)) },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);
    expect(cloudVerifyCalls).toBe(verifyCallsAtRelay);

    // Activate cloud before drain -> 409 drain_incomplete.
    expect((await authorityActivate(workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(409);

    // Drain while settle fails -> 409 drain_incomplete, AccountDO remains locked (local_deduction_enabled=0).
    failSettle = true;
    const failedDrain = await authorityDrain(workerEnv, { authority_epoch: 2 });
    expect(failedDrain.status).toBe(409);
    expect((await failedDrain.json<{ pending_total: number }>()).pending_total).toBe(2);

    // Drain succeeds once Cloud settle recovers -> settles both 35B reservations -> Cloud D1 reaches 140.
    failSettle = false;
    const okDrain = await authorityDrain(workerEnv, { authority_epoch: 2 });
    expect(okDrain.status).toBe(200);
    expect(await okDrain.json()).toEqual({ authority_epoch: 2, accounts_checked: 1, pending_total: 0, conflict_total: 0 });
    expect(cloudUsedBytes).toBe(140);

    // Duplicate drain is idempotent.
    expect((await authorityDrain(workerEnv, { authority_epoch: 2 })).status).toBe(200);

    // Activate cloud & upgrade tier to 210, charge 35 more on Cloud (175/210).
    expect((await authorityActivate(workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(200);
    cloudMode = "cloud";
    cloudQuotaBytes = 210;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 })),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(cloudUsedBytes).toBe(175);

    // Reactivate Relay in same month at epoch 3 -> Relay receives 175/210, allows 1x35 (210/210), denies next (429)!
    cloudMode = "draining_to_relay";
    await handoffToRelay(
      workerEnv,
      3,
      [{ subject, quota_bytes: 210, used_bytes: 175, revision: 2 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 1000, revoked: false, revision: 1 }]
    );
    cloudMode = "relay";
    clearAuthorityCache();

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 })),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: 35, total_ciphertext_bytes: 35 })),
          }),
          workerEnv
        )
      ).status
    ).toBe(429);
  });

  it("rejects stale-month snapshots across UTC rollover, supports E1->E2 safe re-snapshot, and prevents snapshot quota_bytes downgrade", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_roll_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_roll_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const curMonth = utcMonthStartMs(Date.now());
    const prevMonth = prevUtcMonthStartMs(curMonth);

    // 1. Prepare with previous UTC month must fail with 409 month_rolled_over.
    const oldMonthPrep = await authorityPrepare(workerEnv, {
      target_mode: "relay",
      authority_epoch: 1,
      month_start_ms: prevMonth,
      expected_accounts: 1,
      expected_credentials: 1,
    });
    expect(oldMonthPrep.status).toBe(409);
    expect(await oldMonthPrep.json()).toEqual({ error: "month_rolled_over" });

    // 2. Simulate prepare at E1 when month later rolled over before activate:
    // Prepare E1 for curMonth, inject prevMonth into AUTHORITY_DO.staged_month_start_ms -> activate(E1) returns 409 month_rolled_over.
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: curMonth,
          expected_accounts: 1,
          expected_credentials: 1,
        })
      ).status
    ).toBe(200);
    const authStub = env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global"));
    await runInDurableObject(authStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE authority_state SET staged_month_start_ms = ? WHERE id = 1", prevMonth);
    });
    const rolledActivate = await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 1 });
    expect(rolledActivate.status).toBe(409);
    expect(await rolledActivate.json()).toEqual({ error: "month_rolled_over" });

    // Re-prepare from paused at E2 for curMonth; stale E1 projection batch is rejected (409 stale_epoch).
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 2,
          month_start_ms: curMonth,
          expected_accounts: 1,
          expected_credentials: 1,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 1,
          events: [
            { kind: "account", subject, quota_bytes: 500, used_bytes: 400, month_start_ms: curMonth, revision: 1, handoff_epoch: 1 },
          ],
        })
      ).status
    ).toBe(409);

    // Pre-apply a newer plan revision (rev=5, quota=5000) before E2 snapshot (rev=3, quota=500) -> newer quota_bytes=5000 must be preserved!
    expect((await project(workerEnv, { kind: "account", subject, quota_bytes: 5000, revision: 5 })).status).toBe(200);
    await handoffToRelay(
      workerEnv,
      2,
      [{ subject, quota_bytes: 500, used_bytes: 0, revision: 3 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 5000, revoked: false, revision: 1 }],
      curMonth
    );

    const acctRow = await runInDurableObject(env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject)), (_inst, state) =>
      state.storage.sql
        .exec<{ quota_bytes: number; revision: number; authority_epoch: number }>(
          "SELECT quota_bytes, revision, authority_epoch FROM account_state WHERE id = 1"
        )
        .one()
    );
    expect(acctRow).toEqual({ quota_bytes: 5000, revision: 5, authority_epoch: 2 });

    // Confirm GET /_internal/authority reports final active state.
    const authRes = await authorityGet(workerEnv);
    expect(authRes.status).toBe(200);
    expect(await authRes.json()).toMatchObject({ mode: "relay", auth_source: "local", authority_epoch: 2 });
  });

  it("enforces internal projection and authority authentication without leaking secrets", async () => {
    const workerEnv = makeLocalEnv();
    for (const [path, method, body] of [
      ["/_internal/projection", "POST", { kind: "account", subject: "s1", quota_bytes: 100, revision: 1 }],
      ["/_internal/authority", "GET", undefined],
      ["/_internal/authority/prepare", "POST", { target_mode: "relay", authority_epoch: 1 }],
      ["/_internal/authority/drain", "POST", { authority_epoch: 1 }],
      ["/_internal/authority/activate", "POST", { target_mode: "relay", authority_epoch: 1 }],
    ] as const) {
      const unauth = await internalCall(workerEnv, path, method, body, "wrong-secret");
      expect(unauth.status).toBe(401);
      const noSecretEnv = makeLocalEnv({ CLOUD_PROJECTION_SECRET: undefined });
      expect((await internalCall(noSecretEnv, path, method, body)).status).toBe(404);
    }

    const badPayload = await project(workerEnv, { kind: "credential", key_hash: "not-hex", subject: "s1" });
    expect(badPayload.status).toBe(400);
    expect(await badPayload.text()).not.toContain(PROJECTION_SECRET);
  });

  it("V13: accepts mixed batches with scope='relay' or null, admits only exact 'relay' scope, and preserves revocation anti-resurrection", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_v13_${crypto.randomUUID()}`;
    const validKey = `uc_dc_v13_valid_${crypto.randomUUID()}`;
    const nullScopeKey = `uc_dc_v13_null_${crypto.randomUUID()}`;
    const prefixScopeKey = `uc_dc_v13_prefix_${crypto.randomUUID()}`;
    const wildcardScopeKey = `uc_dc_v13_wild_${crypto.randomUUID()}`;
    const [validHash, nullHash, prefixHash, wildHash] = await Promise.all([
      sha256(utf8Bytes(validKey)).then(bytesToHex),
      sha256(utf8Bytes(nullScopeKey)).then(bytesToHex),
      sha256(utf8Bytes(prefixScopeKey)).then(bytesToHex),
      sha256(utf8Bytes(wildcardScopeKey)).then(bytesToHex),
    ]);

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 4096, used_bytes: 0, revision: 1 }],
      [
        { key_hash: validHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2048, revoked: false, revision: 1 },
        { key_hash: nullHash, subject, scope: null, expires_at_ms: null, max_transfer_bytes: 2048, revoked: false, revision: 1 },
        { key_hash: prefixHash, subject, scope: "relay:other", expires_at_ms: null, max_transfer_bytes: 2048, revoked: false, revision: 1 },
        { key_hash: wildHash, subject, scope: "*", expires_at_ms: null, max_transfer_bytes: 2048, revoked: false, revision: 1 },
      ]
    );

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const tok = `tok_v13_${crypto.randomUUID()}`;
    const senderPath = `${mbPath}/senders/${await tokenHashHex(tok)}`;

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${senderPath}`, {
            method: "PUT",
            headers: { "X-Unic-Relay-Key": validKey, ...(await signOwnerHeaders(owner, "PUT", senderPath)) },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    for (const deniedKey of [nullScopeKey, prefixScopeKey, wildcardScopeKey]) {
      const res = await worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, { headers: { "X-Unic-Relay-Key": deniedKey } }),
        workerEnv
      );
      expect(res.status).toBe(403);
    }

    expect(
      (
        await project(workerEnv, {
          events: [
            { kind: "credential", key_hash: validHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2048, revoked: true, revision: 2 },
            { kind: "credential", key_hash: validHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2048, revoked: false, revision: 1 },
            { kind: "credential", key_hash: validHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 2048, revoked: false, revision: 2 },
          ],
        })
      ).status
    ).toBe(200);

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, { headers: { "X-Unic-Relay-Key": validKey } }),
          workerEnv
        )
      ).status
    ).toBe(401);
    expect(cloudVerifyCalls).toBe(0);
  });

  it("V14: prevents duplicate quota debit on delayed identical create retry after ACK/DELETE across DO restarts and sweeps after expiry", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_v14_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_v14_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 1000, used_bytes: 0, revision: 1 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 1000, revoked: false, revision: 1 }]
    );

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const tok = `tok_v14_${crypto.randomUUID()}`;
    const senderPath = `${mbPath}/senders/${await tokenHashHex(tok)}`;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${senderPath}`, {
            method: "PUT",
            headers: { "X-Unic-Relay-Key": rawKey, ...(await signOwnerHeaders(owner, "PUT", senderPath)) },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const envAck = makeEnvelope({ chunk_size: ct0.length, total_ciphertext_bytes: ct0.length });
    const createAckReq = () =>
      worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
          body: JSON.stringify(envAck),
        }),
        workerEnv
      );
    const createdAck = await createAckReq();
    expect(createdAck.status).toBe(200);
    const { upload_urls } = await createdAck.json<{ upload_urls: Array<{ url: string }> }>();
    expect((await fetch(upload_urls[0].url, { method: "PUT", body: ct0 })).status).toBe(200);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers/${envAck.transfer_id}/chunks/0/commit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    const ackPath = `${mbPath}/transfers/${envAck.transfer_id}/ack`;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${ackPath}`, {
            method: "POST",
            headers: { "X-Unic-Relay-Key": rawKey, ...(await signOwnerHeaders(owner, "POST", ackPath)) },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);
    expect(mockGlobalObjects.size).toBe(0);

    await expect(
      runInDurableObject(env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId)), (_i, s) => s.abort("v14_mb"))
    ).rejects.toThrow();
    await expect(
      runInDurableObject(env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject)), (_i, s) => s.abort("v14_acct"))
    ).rejects.toThrow();

    expect((await createAckReq()).status).toBe(409);

    const envDel = makeEnvelope({ chunk_size: ct0.length, total_ciphertext_bytes: ct0.length });
    const createDelReq = () =>
      worker.fetch(
        new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
          body: JSON.stringify(envDel),
        }),
        workerEnv
      );
    expect((await createDelReq()).status).toBe(200);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers/${envDel.transfer_id}`, {
            method: "DELETE",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);
    expect((await createDelReq()).status).toBe(409);

    const ledger = await runInDurableObject(env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject)), (_inst, state) => ({
      usedBytes: state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").one()
        .used_bytes,
      reservations: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations").one().c,
    }));
    expect(ledger).toEqual({ usedBytes: ct0.length * 2, reservations: 2 });

    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    await runInDurableObject(mbStub, (_inst, state) => {
      state.storage.sql.exec("UPDATE transfer_reservations SET expires_at_ms = ?", Date.now() - 1);
    });
    expect(await runDurableObjectAlarm(mbStub)).toBe(true);
    const remainingRes = await runInDurableObject(mbStub, (_inst, state) =>
      state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM transfer_reservations").one().c
    );
    expect(remainingRes).toBe(0);

    const expiredRetry = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: JSON.stringify({ ...envAck, expires_ms: Date.now() - 1 }),
      }),
      workerEnv
    );
    expect(expiredRetry.status).toBe(400);
    expect(cloudVerifyCalls).toBe(0);
  });

  it("persists AUTHORITY_DO state across DO abort/restart without reverting to dual-write", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_auth_restart_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_auth_restart_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: 500, used_bytes: 0, revision: 1 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 500, revoked: false, revision: 1 }]
    );

    await expect(
      runInDurableObject(env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global")), (_i, s) => s.abort("cold_restart"))
    ).rejects.toThrow();
    clearAuthorityCache();

    const state = await authorityGet(workerEnv);
    expect(state.status).toBe(200);
    expect(await state.json()).toMatchObject({ mode: "relay", auth_source: "local", authority_epoch: 1 });
    expect(cloudVerifyCalls).toBe(0);
  });

  it("preserves durable reservation_id across lost legacy debit reply, handoff import, DO restart, exhausted balance, and parameter conflict", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_lost_legacy_${crypto.randomUUID()}`;
    const rawKey = `uc_ak_lost_legacy_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const monthStart = utcMonthStartMs(Date.now());
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const unitBytes = ct0.length;

    let cloudUsed = 0;
    const cloudQuota = unitBytes * 2;
    const cloudDebits = new Map<string, { subject: string; month_start_ms: number; bytes: number }>();
    let dropNextReserveReply = true;
    let simulateAmbiguousHandoff = false;

    cloudVerifyHandler = async (req) => {
      const body = await req.json<{ key_hash: string; reservation?: { id: string; bytes: number } }>();
      if (body.key_hash !== keyHash) {
        return Response.json({ allowed: false, reason: "invalid" }, { status: 200 });
      }
      if (!body.reservation) {
        // Deliberately omit `subject` in legacy mode to verify keyhash alias migration too.
        return Response.json({ allowed: true, max_transfer_bytes: unitBytes * 4 });
      }
      if (simulateAmbiguousHandoff) {
        return Response.json(
          { error: "quota_handoff_in_progress" },
          { status: 503, headers: { "Retry-After": "5" } }
        );
      }
      const existing = cloudDebits.get(body.reservation.id);
      if (existing) {
        if (existing.bytes !== body.reservation.bytes) {
          return Response.json({ error: "reservation_conflict" }, { status: 409 });
        }
        return Response.json({ reserved: true });
      }
      if (cloudUsed + body.reservation.bytes > cloudQuota) {
        return Response.json({ error: "monthly_quota_exceeded" }, { status: 429, headers: { "Retry-After": "60" } });
      }
      cloudUsed += body.reservation.bytes;
      cloudDebits.set(body.reservation.id, {
        subject,
        month_start_ms: monthStart,
        bytes: body.reservation.bytes,
      });
      if (dropNextReserveReply) {
        dropNextReserveReply = false;
        return new Response("upstream reset after commit", { status: 502 });
      }
      return Response.json({ reserved: true });
    };

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    await configureMailboxDoEnv(owner.mailboxId, workerEnv);
    const tok = `tok_lost_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(tok);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${tokHash}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey,
              ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // Clear verify cache once so verify returns without subject as well as with reservation check.
    clearCloudVerifyCache();

    // First verify definite 429 cleans up reserving row, whereas ambiguous 503 retains it.
    const envTooBigForRemain = makeEnvelope({ chunk_size: unitBytes * 3, total_ciphertext_bytes: unitBytes * 3 });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envTooBigForRemain),
          }),
          workerEnv
        )
      ).status
    ).toBe(429);
    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    expect(
      await runInDurableObject(mbStub, (_inst, state) =>
        state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM transfer_reservations").one().c
      )
    ).toBe(0);

    // 1. Transfer T1 hits legacy Cloud, commits unitBytes=35B, and loses reply (502 -> 503 quota_unavailable).
    const env1 = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    const lostResp = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: JSON.stringify(env1),
      }),
      workerEnv
    );
    expect(lostResp.status).toBe(503);
    expect(cloudUsed).toBe(unitBytes);
    expect(cloudDebits.size).toBe(1);

    const [[debitedResId]] = Array.from(cloudDebits.entries());
    const storedIntent = await runInDurableObject(mbStub, (_inst, state) =>
      state.storage.sql
        .exec<{ reservation_id: string; status: string; key_hash: string }>(
          "SELECT reservation_id, status, key_hash FROM transfer_reservations WHERE transfer_id = ?",
          env1.transfer_id
        )
        .one()
    );
    expect(storedIntent).toEqual({ reservation_id: debitedResId, status: "reserving", key_hash: keyHash });

    // Also test T_conflict whose legacy reply is lost too, then replayed with changed bytes after cutover.
    const envConflict = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    // Before importing conflict reservation, simulate ambiguous 503 handoff from Cloud -> keeps reserving row.
    simulateAmbiguousHandoff = true;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envConflict),
          }),
          workerEnv
        )
      ).status
    ).toBe(503);
    expect(
      await runInDurableObject(mbStub, (_inst, state) =>
        state.storage.sql
          .exec<{ status: string }>(
            "SELECT status FROM transfer_reservations WHERE transfer_id = ?",
            envConflict.transfer_id
          )
          .one()
      )
    ).toEqual({ status: "reserving" });

    // 2. Cutover Cloud -> Relay importing snapshot + committed reservation T1 (used_bytes already includes T1!).
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: monthStart,
          expected_accounts: 1,
          expected_credentials: 1,
          expected_reservations: 1,
        })
      ).status
    ).toBe(200);

    // Paused create with T1 must return 503 WITHOUT deleting the 'reserving' intent row.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(env1),
          }),
          workerEnv
        )
      ).status
    ).toBe(503);
    expect(
      await runInDurableObject(mbStub, (_inst, state) =>
        state.storage.sql
          .exec<{ reservation_id: string }>(
            "SELECT reservation_id FROM transfer_reservations WHERE transfer_id = ?",
            env1.transfer_id
          )
          .one().reservation_id
      )
    ).toBe(debitedResId);

    // Reservation event without handoff_epoch must fail 400.
    expect(
      (
        await project(workerEnv, {
          events: [
            {
              kind: "reservation",
              subject,
              reservation_id: debitedResId,
              month_start_ms: monthStart,
              bytes: unitBytes,
            },
          ],
        })
      ).status
    ).toBe(400);

    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 1,
          events: [
            {
              kind: "account",
              subject,
              quota_bytes: cloudQuota,
              used_bytes: unitBytes,
              month_start_ms: monthStart,
              revision: 1,
            },
            {
              kind: "credential",
              key_hash: keyHash,
              subject,
              scope: "relay",
              expires_at_ms: null,
              max_transfer_bytes: cloudQuota,
              revoked: false,
              revision: 1,
            },
            {
              kind: "reservation",
              subject,
              reservation_id: debitedResId,
              month_start_ms: monthStart,
              bytes: unitBytes,
              expires_at_ms: env1.expires_ms,
            },
          ],
        })
      ).status
    ).toBe(200);

    expect((await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    // 3. Restart DOs before replay.
    await expect(runInDurableObject(mbStub, (_i, s) => s.abort("restart_mb"))).rejects.toThrow();
    await expect(
      runInDurableObject(env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject)), (_i, s) => s.abort("restart_acct"))
    ).rejects.toThrow();

    // 4. Exhaust remaining quota on a second transfer while Cloud is completely offline.
    cloudVerifyHandler = null;
    const callsBeforeRelay = cloudVerifyCalls;
    const env2 = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(env2),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    // 5. Retry T1 even though quota is now full (70/70): dedup hit runs before balance check and charges 0 more.
    const replayT1 = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: JSON.stringify(env1),
      }),
      workerEnv
    );
    expect(replayT1.status).toBe(200);

    // Parameter conflict on uncommitted 'reserving' transfer_id rejects 409 without charging.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify({ ...envConflict, total_ciphertext_bytes: unitBytes + 1 }),
          }),
          workerEnv
        )
      ).status
    ).toBe(409);

    // Replaying T1 after it became committed returns 409 already_exists.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(env1),
          }),
          workerEnv
        )
      ).status
    ).toBe(409);

    expect(cloudVerifyCalls).toBe(callsBeforeRelay);
    const finalAcct = await runInDurableObject(env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject)), (_inst, state) => ({
      used: state.storage.sql.exec<{ used_bytes: number }>("SELECT used_bytes FROM account_state WHERE id = 1").one()
        .used_bytes,
      resCount: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations").one().c,
    }));
    expect(finalAcct).toEqual({ used: cloudQuota, resCount: 2 });
  });

  it("reuses durable reservation_id across reverse rollback after lost Relay reply without double charging Cloud", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_rev_lost_${crypto.randomUUID()}`;
    const rawKey = `uc_ak_rev_lost_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const monthStart = utcMonthStartMs(Date.now());
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const unitBytes = ct0.length;

    let cloudUsed = 0;
    const cloudQuota = unitBytes;
    const cloudLedger = new Map<string, number>();

    cloudVerifyHandler = async (req) => {
      const body = await req.json<{ key_hash: string; reservation?: { id: string; bytes: number } }>();
      if (body.key_hash !== keyHash) return Response.json({ allowed: false }, { status: 200 });
      if (!body.reservation) {
        return Response.json({ allowed: true, subject, max_transfer_bytes: cloudQuota });
      }
      if (cloudLedger.has(body.reservation.id)) {
        return cloudLedger.get(body.reservation.id) === body.reservation.bytes
          ? Response.json({ reserved: true })
          : Response.json({ error: "reservation_conflict" }, { status: 409 });
      }
      if (cloudUsed + body.reservation.bytes > cloudQuota) {
        return Response.json({ error: "monthly_quota_exceeded" }, { status: 429 });
      }
      cloudUsed += body.reservation.bytes;
      cloudLedger.set(body.reservation.id, body.reservation.bytes);
      return Response.json({ reserved: true });
    };

    cloudSettleHandler = async (req) => {
      const body = await req.json<{
        entries: Array<{ reservation_id: string; subject: string; month_start_ms: number; bytes: number }>;
      }>();
      return Response.json({
        results: body.entries.map((e) => {
          if (!cloudLedger.has(e.reservation_id)) {
            cloudUsed += e.bytes;
            cloudLedger.set(e.reservation_id, e.bytes);
          }
          return { reservation_id: e.reservation_id, status: "settled" };
        }),
      });
    };

    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: cloudQuota, used_bytes: 0, revision: 1 }],
      [{ key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: cloudQuota, revoked: false, revision: 1 }]
    );

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const tok = `tok_rev_lost_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(tok);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${tokHash}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey,
              ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // Simulate crash right after ACCOUNT_DO debit succeeded while MAILBOX_DO still held 'reserving'.
    const envRev = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    const resId = crypto.randomUUID();
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    await configureAccountDoEnv(subject, workerEnv);
    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    expect(
      (
        await acctStub.reserveQuota({
          reservation_id: resId,
          subject,
          month_start_ms: monthStart,
          bytes: unitBytes,
          authority_epoch: 1,
          expires_at_ms: envRev.expires_ms,
        })
      ).reserved
    ).toBe(true);

    const bodyJson = JSON.stringify(envRev);
    const payloadHash = bytesToHex(await sha256(utf8Bytes(bodyJson)));
    await runInDurableObject(mbStub, (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO transfer_reservations (
          transfer_id, reservation_id, subject, key_hash, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash
        ) VALUES (?, ?, ?, ?, ?, ?, 'reserving', ?, ?, ?)`,
        envRev.transfer_id,
        resId,
        subject,
        keyHash,
        monthStart,
        unitBytes,
        Date.now(),
        envRev.expires_ms,
        payloadHash
      );
    });

    // Drain & rollback to Cloud.
    expect((await authorityPrepare(workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(200);
    expect((await authorityDrain(workerEnv, { authority_epoch: 2 })).status).toBe(200);
    expect((await authorityActivate(workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(200);
    expect(cloudUsed).toBe(cloudQuota);

    await expect(runInDurableObject(mbStub, (_i, s) => s.abort("restart_mb_rollback"))).rejects.toThrow();
    await configureMailboxDoEnv(owner.mailboxId, workerEnv);

    // Retry same transfer in Cloud mode even though quota is full -> deduplicates against settled UUID!
    const retryAfterRollback = await worker.fetch(
      new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
        body: bodyJson,
      }),
      workerEnv
    );
    expect(retryAfterRollback.status).toBe(200);
    expect(cloudUsed).toBe(cloudQuota);
    expect(cloudLedger.size).toBe(1);
  });

  it("retains unexpired prior-UTC-month reservations across alarm cleanup and migrates old-binary tombstones and key_hash rows", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_cross_month_${crypto.randomUUID()}`;
    const rawKey = `uc_dc_cross_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const now = Date.now();
    const curMonthStart = utcMonthStartMs(now);
    const prevMonthStart = utcMonthStartMs(curMonthStart - 24 * 60 * 60 * 1000);
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const unitBytes = ct0.length;

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const tok = `tok_cross_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(tok);
    const envCross = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    const envOldCommitted = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    const envOldReserving = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    const crossResId = crypto.randomUUID();
    const expiredSettledId = crypto.randomUUID();
    const oldReservingId = crypto.randomUUID();

    // Cutover in current month with 1x unitBytes total quota and an imported prior-month reservation.
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: curMonthStart,
          expected_accounts: 1,
          expected_credentials: 1,
          expected_reservations: 2,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 1,
          events: [
            { kind: "account", subject, quota_bytes: unitBytes, used_bytes: 0, month_start_ms: curMonthStart, revision: 1 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: unitBytes, revoked: false, revision: 1 },
            { kind: "reservation", subject, reservation_id: crossResId, month_start_ms: prevMonthStart, bytes: unitBytes, expires_at_ms: envCross.expires_ms },
            { kind: "reservation", subject, reservation_id: expiredSettledId, month_start_ms: prevMonthStart, bytes: unitBytes, expires_at_ms: now - 1000 },
          ],
        })
      ).status
    ).toBe(200);
    expect((await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    // Backdate created_at_ms > 7 days and run AccountDO alarm: expired row pruned, unexpired cross-month row preserved!
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    await runInDurableObject(acctStub, async (_inst, state) => {
      state.storage.sql.exec("UPDATE reservations SET created_at_ms = ?", now - 8 * 24 * 60 * 60 * 1000);
      await state.storage.setAlarm(Date.now());
    });
    expect(await runDurableObjectAlarm(acctStub)).toBe(true);
    const survivingIds = await runInDurableObject(acctStub, (_inst, state) =>
      state.storage.sql.exec<{ reservation_id: string }>("SELECT reservation_id FROM reservations").toArray().map((r) => r.reservation_id)
    );
    expect(survivingIds).toEqual([crossResId]);

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${tokHash}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey,
              ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // Exhaust current month quota first.
    const envCur = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envCur),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    // Seed MailboxDO rows covering: prior-month reserving, old-binary legacy:<id> committed tombstone, old-binary reserving without key_hash.
    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    const crossHash = bytesToHex(await sha256(utf8Bytes(JSON.stringify(envCross))));
    const oldReservingHash = bytesToHex(await sha256(utf8Bytes(JSON.stringify(envOldReserving))));
    await runInDurableObject(mbStub, (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO transfer_reservations (
          transfer_id, reservation_id, subject, key_hash, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash
        ) VALUES (?, ?, ?, ?, ?, ?, 'reserving', ?, ?, ?)`,
        envCross.transfer_id,
        crossResId,
        subject,
        keyHash,
        prevMonthStart,
        unitBytes,
        now - 10_000,
        envCross.expires_ms,
        crossHash
      );
      state.storage.sql.exec(
        `INSERT INTO transfer_reservations (
          transfer_id, reservation_id, subject, key_hash, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash
        ) VALUES (?, ?, ?, '', ?, ?, 'committed', ?, ?, '')`,
        envOldCommitted.transfer_id,
        `legacy:${envOldCommitted.transfer_id}`,
        keyHash,
        curMonthStart,
        unitBytes,
        now - 5_000,
        envOldCommitted.expires_ms
      );
      state.storage.sql.exec(
        `INSERT INTO transfer_reservations (
          transfer_id, reservation_id, subject, key_hash, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash
        ) VALUES (?, ?, ?, '', ?, ?, 'reserving', ?, ?, ?)`,
        envOldReserving.transfer_id,
        oldReservingId,
        keyHash,
        curMonthStart,
        unitBytes,
        now - 5_000,
        envOldReserving.expires_ms,
        oldReservingHash
      );
    });
    // Also mark oldReservingId settled in AccountDO so replay after cutover deduplicates against exhausted quota.
    await runInDurableObject(acctStub, (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO reservations (reservation_id, subject, month_start_ms, bytes, status, created_at_ms, next_attempt_ms, retry_delay_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, 'settled', ?, NULL, 0, ?)`,
        oldReservingId,
        subject,
        curMonthStart,
        unitBytes,
        now - 5_000,
        envOldReserving.expires_ms
      );
    });

    // Cross-month replay succeeds without charging current month.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envCross),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    // Old-binary committed tombstone returns 409 already_exists.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envOldCommitted),
          }),
          workerEnv
        )
      ).status
    ).toBe(409);

    // Old-binary reserving row (subject=keyHash, key_hash='') matches on cutover and deduplicates 200.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envOldReserving),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(cloudVerifyCalls).toBe(0);
  });

  it("handles credential expiry during same-epoch recovery via both fixed expired-member staging and updated expected_* convergence", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_exp_handoff_${crypto.randomUUID()}`;
    const rawValid = `uc_ak_valid_${crypto.randomUUID()}`;
    const rawExpired = `uc_ak_expired_${crypto.randomUUID()}`;
    const hashValid = bytesToHex(await sha256(utf8Bytes(rawValid)));
    const hashExpired = bytesToHex(await sha256(utf8Bytes(rawExpired)));
    const monthStart = utcMonthStartMs(Date.now());

    // Case A: Fixed snapshot membership includes an already-expired credential (counted in staged_credentials, denied 401 at admission).
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: monthStart,
          expected_accounts: 1,
          expected_credentials: 2,
          expected_reservations: 0,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 1,
          events: [
            { kind: "account", subject, quota_bytes: 500, used_bytes: 0, month_start_ms: monthStart, revision: 1 },
            { kind: "credential", key_hash: hashValid, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 500, revoked: false, revision: 1 },
            { kind: "credential", key_hash: hashExpired, subject, scope: "relay", expires_at_ms: Date.now() - 1000, max_transfer_bytes: 500, revoked: false, revision: 1 },
          ],
        })
      ).status
    ).toBe(200);
    expect((await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    const tokHash = await tokenHashHex("tok_exp_test");
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${tokHash}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawValid,
              ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${tokHash}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawExpired,
              ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(401);

    // Case B: Same-epoch restart where Cloud dropped expired member and shrunk expected_credentials from 2 to 1.
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 2,
          month_start_ms: monthStart,
          expected_accounts: 1,
          expected_credentials: 2,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 2,
          events: [
            { kind: "account", subject, quota_bytes: 500, used_bytes: 0, month_start_ms: monthStart, revision: 2 },
            { kind: "credential", key_hash: hashValid, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 500, revoked: false, revision: 2 },
          ],
        })
      ).status
    ).toBe(200);
    // Simulate process restart before activation, then retry same-epoch prepare with expected_credentials: 1.
    await expect(
      runInDurableObject(env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global")), (_i, s) => s.abort("prep_restart"))
    ).rejects.toThrow();

    const retryPrep = await authorityPrepare(workerEnv, {
      target_mode: "relay",
      authority_epoch: 2,
      month_start_ms: monthStart,
      expected_accounts: 1,
      expected_credentials: 1,
    });
    expect(retryPrep.status).toBe(200);
    expect(await retryPrep.json()).toMatchObject({
      mode: "paused",
      authority_epoch: 2,
      staged_expected_accounts: 1,
      staged_expected_credentials: 1,
      staged_applied_accounts: 0,
      staged_applied_credentials: 0,
    });

    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 2,
          events: [
            { kind: "account", subject, quota_bytes: 500, used_bytes: 0, month_start_ms: monthStart, revision: 2 },
            { kind: "credential", key_hash: hashValid, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: 500, revoked: false, revision: 2 },
          ],
        })
      ).status
    ).toBe(200);
    // Unchanged same-epoch prepare retry must preserve staged progress.
    const noopPrep = await authorityPrepare(workerEnv, {
      target_mode: "relay",
      authority_epoch: 2,
      month_start_ms: monthStart,
      expected_accounts: 1,
      expected_credentials: 1,
    });
    expect(noopPrep.status).toBe(200);
    expect(await noopPrep.json()).toMatchObject({
      staged_applied_accounts: 1,
      staged_applied_credentials: 1,
    });
    expect((await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 2 })).status).toBe(200);
    expect(cloudVerifyCalls).toBe(0);
  });

  it("Gate 3 r3 F1/F2/F3: deduplicates cross-UTC-month retries using authoritative ledger month across forward handoff, reverse rollback, pure local clock jump, and legacy Cloud responses", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_r3_month_${crypto.randomUUID()}`;
    const rawKey = `uc_ak_r3_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(rawKey)));
    const curMonth = utcMonthStartMs(Date.now());
    const prevMonth = prevUtcMonthStartMs(curMonth);
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const unitBytes = ct0.length;

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    await configureMailboxDoEnv(owner.mailboxId, workerEnv);
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    await configureAccountDoEnv(subject, workerEnv);
    const tok = `tok_r3_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(tok);
    let currentCloudMonth = curMonth;
    let cloudQuota = unitBytes * 2;
    const cloudUsageByMonth = new Map<number, number>();
    const cloudLedger = new Map<string, { subject: string; month_start_ms: number; bytes: number }>();
    let omitMonthInCloudResponse = false;
    let dropNextCloudReserve = false;

    cloudVerifyHandler = async (req) => {
      const body = await req.json<{ key_hash: string; reservation?: { id: string; bytes: number } }>();
      if (body.key_hash !== keyHash) return Response.json({ allowed: false }, { status: 200 });
      if (!body.reservation) {
        return Response.json({ allowed: true, subject, max_transfer_bytes: unitBytes * 4 });
      }
      const existing = cloudLedger.get(body.reservation.id);
      if (existing) {
        if (existing.subject !== subject || existing.bytes !== body.reservation.bytes) {
          return Response.json({ error: "reservation_conflict" }, { status: 409 });
        }
        return Response.json(
          omitMonthInCloudResponse
            ? { reserved: true }
            : { reserved: true, month_start_ms: existing.month_start_ms }
        );
      }
      const used = cloudUsageByMonth.get(currentCloudMonth) ?? 0;
      if (used + body.reservation.bytes > cloudQuota) {
        return Response.json({ error: "monthly_quota_exceeded" }, { status: 429, headers: { "Retry-After": "60" } });
      }
      cloudUsageByMonth.set(currentCloudMonth, used + body.reservation.bytes);
      cloudLedger.set(body.reservation.id, {
        subject,
        month_start_ms: currentCloudMonth,
        bytes: body.reservation.bytes,
      });
      if (dropNextCloudReserve) {
        dropNextCloudReserve = false;
        return new Response("dropped after D1 commit", { status: 502 });
      }
      return Response.json(
        omitMonthInCloudResponse ? { reserved: true } : { reserved: true, month_start_ms: currentCloudMonth }
      );
    };

    cloudSettleHandler = async (req) => {
      const body = await req.json<{
        entries: Array<{ reservation_id: string; subject: string; month_start_ms: number; bytes: number }>;
      }>();
      return Response.json({
        results: body.entries.map((e) => {
          const existing = cloudLedger.get(e.reservation_id);
          if (existing) {
            if (
              existing.subject !== e.subject ||
              existing.month_start_ms !== e.month_start_ms ||
              existing.bytes !== e.bytes
            ) {
              return { reservation_id: e.reservation_id, status: "conflict" as const };
            }
            return { reservation_id: e.reservation_id, status: "settled" as const };
          }
          cloudUsageByMonth.set(e.month_start_ms, (cloudUsageByMonth.get(e.month_start_ms) ?? 0) + e.bytes);
          cloudLedger.set(e.reservation_id, {
            subject: e.subject,
            month_start_ms: e.month_start_ms,
            bytes: e.bytes,
          });
          return { reservation_id: e.reservation_id, status: "settled" as const };
        }),
      });
    };

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${tokHash}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey,
              ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // 0. Compatibility check: old Cloud 200 omitting month_start_ms still commits cleanly with month_start_ms = 0.
    omitMonthInCloudResponse = true;
    const envCompat = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envCompat),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    expect(
      await runInDurableObject(mbStub, (_inst, state) =>
        state.storage.sql
          .exec<{ status: string; month_start_ms: number }>(
            "SELECT status, month_start_ms FROM transfer_reservations WHERE transfer_id = ?",
            envCompat.transfer_id
          )
          .one()
      )
    ).toEqual({ status: "committed", month_start_ms: 0 });
    omitMonthInCloudResponse = false;

    // Reset simulated Cloud usage for clean F1 balance accounting.
    cloudUsageByMonth.clear();
    cloudLedger.clear();

    // F1: Legacy Cloud commits in curMonth and loses reply while Mailbox intent carried unconfirmed prevMonth/0.
    dropNextCloudReserve = true;
    const envF1 = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envF1),
          }),
          workerEnv
        )
      ).status
    ).toBe(503);

    const [f1ResId] = Array.from(cloudLedger.keys());
    expect(cloudUsageByMonth.get(curMonth)).toBe(unitBytes);
    // Explicitly simulate pre-fix / clock-skewed unconfirmed prevMonth written in MailboxDO intent row.
    await runInDurableObject(mbStub, (_inst, state) => {
      state.storage.sql.exec(
        "UPDATE transfer_reservations SET month_start_ms = ? WHERE transfer_id = ?",
        prevMonth,
        envF1.transfer_id
      );
    });

    // Forward cutover imports (f1ResId, curMonth, unitBytes) into AccountDO.
    expect(
      (
        await authorityPrepare(workerEnv, {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: curMonth,
          expected_accounts: 1,
          expected_credentials: 1,
          expected_reservations: 1,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await project(workerEnv, {
          handoff_epoch: 1,
          events: [
            { kind: "account", subject, quota_bytes: cloudQuota, used_bytes: unitBytes, month_start_ms: curMonth, revision: 1 },
            { kind: "credential", key_hash: keyHash, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: unitBytes * 4, revoked: false, revision: 1 },
            { kind: "reservation", subject, reservation_id: f1ResId, month_start_ms: curMonth, bytes: unitBytes, expires_at_ms: envF1.expires_ms },
          ],
        })
      ).status
    ).toBe(200);
    expect((await authorityActivate(workerEnv, { target_mode: "relay", authority_epoch: 1 })).status).toBe(200);

    // Fill remaining curMonth quota (70/70) with another transfer while Cloud is offline.
    cloudVerifyHandler = null;
    const callsAfterCutover = cloudVerifyCalls;
    const envFill = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envFill),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    // Retry F1: FIRST retry returns 200 (not 409 reservation_conflict), updates Mailbox month to curMonth, keeps 70/70!
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envF1),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(
      await runInDurableObject(mbStub, (_inst, state) =>
        state.storage.sql
          .exec<{ reservation_id: string; status: string; month_start_ms: number }>(
            "SELECT reservation_id, status, month_start_ms FROM transfer_reservations WHERE transfer_id = ?",
            envF1.transfer_id
          )
          .one()
      )
    ).toEqual({ reservation_id: f1ResId, status: "committed", month_start_ms: curMonth });

    // Second replay gets 409 already_exists, and new transfer gets 429 monthly_quota_exceeded.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(envF1),
          }),
          workerEnv
        )
      ).status
    ).toBe(409);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes })),
          }),
          workerEnv
        )
      ).status
    ).toBe(429);
    expect(cloudVerifyCalls).toBe(callsAfterCutover);

    // F3: Pure local cross-month replay (AccountDO rolled to curMonth, RPC reply dropped while Mailbox holds prevMonth/0, quota full).
    const envF3 = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    const f3Body = JSON.stringify(envF3);
    const f3Hash = bytesToHex(await sha256(utf8Bytes(f3Body)));
    const f3ResId = crypto.randomUUID();
    await runInDurableObject(acctStub, (_inst, state) => {
      // Simulate rollover from prevMonth with fresh curMonth quota=unitBytes and AccountDO local deduction dropping its reply.
      state.storage.sql.exec("UPDATE account_state SET month_start_ms = ?, used_bytes = 0, quota_bytes = ? WHERE id = 1", curMonth, unitBytes);
    });
    expect(
      (
        await acctStub.reserveQuota({
          reservation_id: f3ResId,
          subject,
          month_start_ms: prevMonth, // intentionally ignored in favor of acctMonthStart (curMonth)
          bytes: unitBytes,
          authority_epoch: 1,
          expires_at_ms: envF3.expires_ms,
        })
      ).reserved
    ).toBe(true);
    // Verify reservations.month_start_ms matches account_state.month_start_ms (curMonth, NOT prevMonth).
    const f3Stored = await runInDurableObject(acctStub, (_inst, state) => ({
      acctMonth: state.storage.sql.exec<{ month_start_ms: number }>("SELECT month_start_ms FROM account_state WHERE id = 1").one().month_start_ms,
      resMonth: state.storage.sql.exec<{ month_start_ms: number }>("SELECT month_start_ms FROM reservations WHERE reservation_id = ?", f3ResId).one().month_start_ms,
    }));
    expect(f3Stored).toEqual({ acctMonth: curMonth, resMonth: curMonth });

    await runInDurableObject(mbStub, (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO transfer_reservations (
          transfer_id, reservation_id, subject, key_hash, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash
        ) VALUES (?, ?, ?, ?, ?, ?, 'reserving', ?, ?, ?)`,
        envF3.transfer_id,
        f3ResId,
        subject,
        keyHash,
        prevMonth,
        unitBytes,
        Date.now(),
        envF3.expires_ms,
        f3Hash
      );
    });
    // Retry F3 at full curMonth quota (35/35) -> deduplicates to 200 with curMonth and charges 0 extra!
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: f3Body,
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    // F2: Reverse cross-month rollback: Relay committed prevMonth and lost reply -> drain settles prevMonth on Cloud -> curMonth on Cloud is full (35/35) -> replay returns 200 with prevMonth!
    const envF2 = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    const f2Body = JSON.stringify(envF2);
    const f2Hash = bytesToHex(await sha256(utf8Bytes(f2Body)));
    const f2ResId = crypto.randomUUID();
    await runInDurableObject(acctStub, (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO reservations (reservation_id, subject, month_start_ms, bytes, status, created_at_ms, next_attempt_ms, retry_delay_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, 'pending', ?, ?, 1000, ?)`,
        f2ResId,
        subject,
        prevMonth,
        unitBytes,
        Date.now() - 1000,
        Date.now() - 1,
        envF2.expires_ms
      );
    });
    await runInDurableObject(mbStub, (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO transfer_reservations (
          transfer_id, reservation_id, subject, key_hash, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash
        ) VALUES (?, ?, ?, ?, 0, ?, 'reserving', ?, ?, ?)`,
        envF2.transfer_id,
        f2ResId,
        subject,
        keyHash,
        unitBytes,
        Date.now(),
        envF2.expires_ms,
        f2Hash
      );
    });

    // Re-enable Cloud handlers for rollback drain & exhausted curMonth Cloud quota (F1 + envFill + F3 = 3 * unitBytes).
    cloudQuota = unitBytes * 3;
    cloudVerifyHandler = async (req) => {
      const body = await req.json<{ key_hash: string; reservation?: { id: string; bytes: number } }>();
      if (body.key_hash !== keyHash) return Response.json({ allowed: false }, { status: 200 });
      if (!body.reservation) {
        return Response.json({ allowed: true, subject, max_transfer_bytes: unitBytes * 4 });
      }
      const existing = cloudLedger.get(body.reservation.id);
      if (existing) {
        if (existing.subject !== subject || existing.bytes !== body.reservation.bytes) {
          return Response.json({ error: "reservation_conflict" }, { status: 409 });
        }
        return Response.json({ reserved: true, month_start_ms: existing.month_start_ms });
      }
      const used = cloudUsageByMonth.get(curMonth) ?? 0;
      if (used + body.reservation.bytes > cloudQuota) {
        return Response.json({ error: "monthly_quota_exceeded" }, { status: 429, headers: { "Retry-After": "60" } });
      }
      cloudUsageByMonth.set(curMonth, used + body.reservation.bytes);
      cloudLedger.set(body.reservation.id, { subject, month_start_ms: curMonth, bytes: body.reservation.bytes });
      return Response.json({ reserved: true, month_start_ms: curMonth });
    };

    expect((await authorityPrepare(workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(200);
    expect((await authorityDrain(workerEnv, { authority_epoch: 2 })).status).toBe(200);
    expect((await authorityActivate(workerEnv, { target_mode: "cloud", authority_epoch: 2 })).status).toBe(200);
    expect(cloudUsageByMonth.get(prevMonth)).toBe(unitBytes);
    expect(cloudUsageByMonth.get(curMonth)).toBe(unitBytes * 3);

    // Exhausted curMonth rejects a fresh transfer_id with 429, yet F2 replay succeeds 200 and records prevMonth!
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: JSON.stringify(makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes })),
          }),
          workerEnv
        )
      ).status
    ).toBe(429);
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey, "Content-Type": "application/json" },
            body: f2Body,
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(
      await runInDurableObject(mbStub, (_inst, state) =>
        state.storage.sql
          .exec<{ reservation_id: string; status: string; month_start_ms: number }>(
            "SELECT reservation_id, status, month_start_ms FROM transfer_reservations WHERE transfer_id = ?",
            envF2.transfer_id
          )
          .one()
      )
    ).toEqual({ reservation_id: f2ResId, status: "committed", month_start_ms: prevMonth });
    expect(cloudUsageByMonth.get(curMonth)).toBe(unitBytes * 3);
  });

  it("Gate 3 r3 F4/F5/F6: preserves intent UUID across 409/401/tamper conflicts and key revocation replacement while clearing confirmed uncharged 429", async () => {
    const workerEnv = makeLocalEnv();
    const subject = `usr_r3_intent_${crypto.randomUUID()}`;
    const rawKey1 = `uc_ak_r3_k1_${crypto.randomUUID()}`;
    const rawKey2 = `uc_ak_r3_k2_${crypto.randomUUID()}`;
    const keyHash1 = bytesToHex(await sha256(utf8Bytes(rawKey1)));
    const keyHash2 = bytesToHex(await sha256(utf8Bytes(rawKey2)));
    const curMonth = utcMonthStartMs(Date.now());
    const prevMonth = prevUtcMonthStartMs(curMonth);
    const ct0 = hexToBytes(vector.transfer.ciphertexts_hex[0]);
    const unitBytes = ct0.length;

    const owner = await generateOwner();
    const mbPath = `/v1/relay/mailboxes/${owner.mailboxId}`;
    await configureMailboxDoEnv(owner.mailboxId, workerEnv);
    const mbStub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    const tok = `tok_r3_intent_${crypto.randomUUID()}`;
    const tokHash = await tokenHashHex(tok);

    let key1RevokedOnReserve = false;
    let cloudQuota = unitBytes * 2;
    let cloudUsed = 0;
    const cloudDebits = new Map<string, { subject: string; month_start_ms: number; bytes: number }>();
    let dropNextReserve = false;
    let forceCloudConflictOnce = false;

    cloudVerifyHandler = async (req) => {
      const body = await req.json<{ key_hash: string; reservation?: { id: string; bytes: number } }>();
      if (body.key_hash !== keyHash1 && body.key_hash !== keyHash2) {
        return Response.json({ allowed: false }, { status: 200 });
      }
      if (!body.reservation) {
        if (body.key_hash === keyHash1 && key1RevokedOnReserve) {
          return Response.json({ allowed: false, reason: "invalid_or_revoked" }, { status: 200 });
        }
        return Response.json({ allowed: true, subject, max_transfer_bytes: unitBytes * 4 });
      }
      if (body.key_hash === keyHash1 && key1RevokedOnReserve) {
        return Response.json({ error: "invalid_or_revoked" }, { status: 401 });
      }
      if (forceCloudConflictOnce) {
        forceCloudConflictOnce = false;
        return Response.json({ error: "reservation_conflict" }, { status: 409 });
      }
      const existing = cloudDebits.get(body.reservation.id);
      if (existing) {
        if (existing.subject !== subject || existing.bytes !== body.reservation.bytes) {
          return Response.json({ error: "reservation_conflict" }, { status: 409 });
        }
        return Response.json({ reserved: true, month_start_ms: existing.month_start_ms });
      }
      if (cloudUsed + body.reservation.bytes > cloudQuota) {
        return Response.json({ error: "monthly_quota_exceeded" }, { status: 429, headers: { "Retry-After": "60" } });
      }
      cloudUsed += body.reservation.bytes;
      cloudDebits.set(body.reservation.id, { subject, month_start_ms: curMonth, bytes: body.reservation.bytes });
      if (dropNextReserve) {
        dropNextReserve = false;
        return new Response("dropped reply", { status: 502 });
      }
      return Response.json({ reserved: true, month_start_ms: curMonth });
    };

    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/senders/${tokHash}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": rawKey1,
              ...(await signOwnerHeaders(owner, "PUT", `${mbPath}/senders/${tokHash}`)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // F6: 429 clears intent; upgrading quota allows retrying the SAME transfer_id with 200.
    const envF6 = makeEnvelope({ chunk_size: unitBytes * 3, total_ciphertext_bytes: unitBytes * 3 });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey1, "Content-Type": "application/json" },
            body: JSON.stringify(envF6),
          }),
          workerEnv
        )
      ).status
    ).toBe(429);
    expect(
      await runInDurableObject(mbStub, (_i, state) =>
        state.storage.sql
          .exec<{ c: number }>("SELECT COUNT(*) AS c FROM transfer_reservations WHERE transfer_id = ?", envF6.transfer_id)
          .one().c
      )
    ).toBe(0);
    cloudQuota = unitBytes * 10;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey1, "Content-Type": "application/json" },
            body: JSON.stringify(envF6),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(cloudDebits.size).toBe(1);

    // F5 + F4a + F4b: Key 1 commits 35B and loses reply -> tamper returns 409 (intent retained) ->
    // authoritative 409 retains intent -> Key 1 revoked returns 401 (intent retained) ->
    // replacement Key 2 for SAME subject reuses the original UUID and commits 200 with ONLY 1 additional charge!
    cloudUsed = 0;
    cloudDebits.clear();
    dropNextReserve = true;
    const envF5 = makeEnvelope({ chunk_size: unitBytes, total_ciphertext_bytes: unitBytes });
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey1, "Content-Type": "application/json" },
            body: JSON.stringify(envF5),
          }),
          workerEnv
        )
      ).status
    ).toBe(503);
    const [originalUuid] = Array.from(cloudDebits.keys());

    // F4a: Tamper bytes while reserving -> 409 without deleting originalUuid.
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey1, "Content-Type": "application/json" },
            body: JSON.stringify({ ...envF5, total_ciphertext_bytes: unitBytes + 1 }),
          }),
          workerEnv
        )
      ).status
    ).toBe(409);

    // F4b: Simulated 409 reservation_conflict from Cloud keeps originalUuid in MailboxDO.
    forceCloudConflictOnce = true;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey1, "Content-Type": "application/json" },
            body: JSON.stringify(envF5),
          }),
          workerEnv
        )
      ).status
    ).toBe(409);

    // F5: Key 1 revoked during reserve (while edge cache still had Key 1 valid) -> 401 retains originalUuid.
    key1RevokedOnReserve = true;
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey1, "Content-Type": "application/json" },
            body: JSON.stringify(envF5),
          }),
          workerEnv
        )
      ).status
    ).toBe(401);

    expect(
      await runInDurableObject(mbStub, (_i, state) =>
        state.storage.sql
          .exec<{ reservation_id: string; status: string }>(
            "SELECT reservation_id, status FROM transfer_reservations WHERE transfer_id = ?",
            envF5.transfer_id
          )
          .one()
      )
    ).toEqual({ reservation_id: originalUuid, status: "reserving" });

    // Switch to valid replacement Key 2 on same account -> 200 and NO second Cloud charge!
    expect(
      (
        await worker.fetch(
          new Request(`${OFFICIAL_ORIGIN}${mbPath}/transfers`, {
            method: "POST",
            headers: { Authorization: `Bearer ${tok}`, "X-Unic-Relay-Key": rawKey2, "Content-Type": "application/json" },
            body: JSON.stringify(envF5),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(cloudDebits.size).toBe(1);
    expect(cloudUsed).toBe(unitBytes);

    // F4c: applyHandoffReservation must still strictly reject month/bytes mutation for committed reservations.
    await handoffToRelay(
      workerEnv,
      1,
      [{ subject, quota_bytes: unitBytes * 10, used_bytes: unitBytes, revision: 1 }],
      [{ key_hash: keyHash2, subject, scope: "relay", expires_at_ms: null, max_transfer_bytes: unitBytes * 4, revoked: false, revision: 1 }]
    );
    await expect(
      acctStub.applyHandoffReservation(
        { kind: "reservation", subject, reservation_id: originalUuid, month_start_ms: curMonth, bytes: unitBytes },
        2
      )
    ).resolves.toEqual({ kind: "reservation", applied: true });
    await expect(
      acctStub.applyHandoffReservation(
        { kind: "reservation", subject, reservation_id: originalUuid, month_start_ms: prevMonth, bytes: unitBytes },
        2
      )
    ).resolves.toEqual({ kind: "reservation", applied: false, reason: "reservation_conflict" });
    await expect(
      acctStub.applyHandoffReservation(
        { kind: "reservation", subject, reservation_id: originalUuid, month_start_ms: curMonth, bytes: unitBytes + 1 },
        2
      )
    ).resolves.toEqual({ kind: "reservation", applied: false, reason: "reservation_conflict" });
  });
});
