// SPDX-License-Identifier: AGPL-3.0-only

import { createExecutionContext, env, evictDurableObject, runDurableObjectAlarm, runInDurableObject, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, expect, it, vi } from "vitest";
import vector from "../../../vectors/hybrid-relay-v1.json";
import {
  base64UrlEncode, bytesToHex, concatBytes, deriveMailboxId, encodeSingleFrame, hexToBytes, ownerAuthPayload,
  sha256, tokenHashHex, utf8Bytes,
} from "../src/crypto";
import worker from "../src/index";
import { getNodeRegistry } from "../src/node-registration";
import { nextUtcMonthStartMs, utcMonthStartMs } from "../src/quota-do";

const ORIGIN = "https://region.relay.example";
const CLOUD = "https://cloud.example";
const MANAGEMENT = "test-management-key-for-official-lease";
const NODE = "regional-test";
const CREDENTIAL = "uc_rn_test_specific_credential_for_this_node";
const SUBJECT = "lease-test-account";
const ACCESS = "uc_dc_test-device-credential";
const TOKEN = "test-sender-delivery-token";
const CHUNK = hexToBytes(vector.transfer.ciphertexts_hex[0]);
const BYTES = CHUNK.byteLength;

afterEach(() => vi.restoreAllMocks());

it.each(["lease", "mailbox"])("batches %s receipt deadlines without deleting live rows", async (kind) => {
  let now = Date.now();
  vi.spyOn(Date, "now").mockImplementation(() => now);
  const first = now + 120_000;
  const account = kind === "lease";
  const namespace = account ? env.LEASE_ACCOUNT_DO : env.MAILBOX_DO;
  const stub: DurableObjectStub = namespace.get(namespace.idFromName("receipt-burst"));
  const table = account ? "reservations" : "transfer_reservations";
  const column = account ? "retain_until_ms" : "expires_at_ms";
  await runInDurableObject(stub, async (_instance, state) => {
    state.storage.sql.exec(`WITH RECURSIVE burst(num) AS (
      VALUES(0) UNION ALL SELECT num + 1 FROM burst WHERE num < 179
    ) ${account
      ? `INSERT INTO reservations (reservation_id, bytes, releasable, retain_until_ms)
         SELECT num, 1, 0, ? + num * 1000 FROM burst`
      : `INSERT INTO transfer_reservations
           (transfer_id, reservation_id, subject, month_start_ms, bytes, status, created_at_ms, expires_at_ms)
         SELECT num, num, 'fixture', 0, 1, 'reserving', 0, ? + num * 1000 FROM burst`
    }`, first);
    await state.storage.setAlarm(first);
  });
  expect(await runDurableObjectAlarm(stub)).toBe(true);
  let alarms = 0;
  while (alarms <= 180) {
    const next = await runInDurableObject(stub, async (_instance, state) => {
      const row = state.storage.sql.exec<{ count: number; earliest: number | null }>(
        `SELECT COUNT(*) AS count, MIN(${column}) AS earliest FROM ${table}`
      ).one();
      const expired = now < first ? 0 : 1 + Math.floor((now - first) / 1000);
      expect(row.count).toBe(180 - expired);
      const due = await state.storage.getAlarm();
      if (row.earliest === null) expect(due).toBeNull();
      else {
        expect(due).toBeGreaterThanOrEqual(row.earliest);
        expect(due).toBeLessThanOrEqual(row.earliest + 60_000);
      }
      return due;
    });
    if (next === null) break;
    expect(next).toBeGreaterThan(now);
    now = next;
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    alarms++;
  }
  expect(alarms).toBe(3);
});

it("keeps transfer expiry ahead of a mailbox receipt batch", async () => {
  const mailbox = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName("transfer-deadline"));
  const now = Date.now();
  const expires = now + 90_000;
  await runInDurableObject(mailbox, async (_instance, state) => {
    state.storage.sql.exec(`INSERT INTO transfers_v2
      (transfer_id, sender_hash, envelope_json, chunk_sizes_json, available_b64,
       total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms)
      VALUES ('active', 'fixture', '{}', '[1]', 'AA', 1, 1, 1, ?)`, expires);
    state.storage.sql.exec(`INSERT INTO transfer_reservations
      (transfer_id, reservation_id, subject, month_start_ms, bytes, status, created_at_ms, expires_at_ms)
      VALUES ('early', 'early', 'fixture', 0, 1, 'reserving', 0, ?),
             ('late', 'late', 'fixture', 0, 1, 'reserving', 0, ?)`, now + 60_000, now + 120_000);
    await state.storage.setAlarm(expires);
  });
  expect(await runDurableObjectAlarm(mailbox)).toBe(true);
  await runInDurableObject(mailbox, async (_instance, state) => {
    expect(await state.storage.getAlarm()).toBe(expires);
    expect(state.storage.sql.exec("SELECT COUNT(*) AS count FROM transfer_reservations").one().count).toBe(2);
    await state.storage.deleteAlarm();
  });
});

it("cleans up local receipts without consulting the registry and preserves the next deadline", async () => {
  const account = env.LEASE_ACCOUNT_DO.get(env.LEASE_ACCOUNT_DO.idFromName("idle-receipts"));
  const next = Date.now() + 120_000;
  const registry = await runInDurableObject(account, (instance, state) => {
    const bindings = (instance as unknown as { env: Env }).env;
    const lookup = vi.spyOn(bindings.NODE_REGISTRATION_DO, "get");
    state.storage.sql.exec("INSERT INTO activity VALUES (1, 'idle-receipts', 'hash', 0, NULL, 0)");
    state.storage.sql.exec(`INSERT INTO reservations
      (reservation_id, bytes, releasable, settled, retain_until_ms) VALUES
      ('direct', 1, 0, 0, 0), ('final', 1, 1, 1, 0), ('held', 1, 1, 0, 0), ('later', 1, 0, 0, ?)`, next);
    return lookup;
  });
  await runInDurableObject(account, (_instance, state) => state.storage.setAlarm(next));
  expect(await runDurableObjectAlarm(account)).toBe(true);
  expect(registry).not.toHaveBeenCalled();
  await runInDurableObject(account, async (_instance, state) => {
    expect(state.storage.sql.exec("SELECT reservation_id FROM reservations ORDER BY reservation_id").toArray())
      .toEqual([{ reservation_id: "held" }, { reservation_id: "later" }]);
    expect(await state.storage.getAlarm()).toBe(next);
  });
});

it("rearms receipt cleanup even when cancellation happened before the first reservation", async () => {
  const account = env.LEASE_ACCOUNT_DO.get(env.LEASE_ACCOUNT_DO.idFromName("late-reservations"));
  const next = Date.now() + 120_000;
  await runInDurableObject(account, async (_instance, state) => {
    state.storage.sql.exec(`INSERT INTO reservations
      (reservation_id, bytes, releasable, terminal_bytes, settled, retain_until_ms) VALUES
      ('first', 1, 1, 0, 1, 0), ('later', 1, 1, 0, 1, ?)`, next);
    await state.storage.setAlarm(next);
  });
  expect(await runDurableObjectAlarm(account)).toBe(true);
  await runInDurableObject(account, async (_instance, state) => {
    expect(await state.storage.getAlarm()).toBe(next);
  });
});

it("keeps settlement ahead of a receipt batch and preserves unsettled holds", async () => {
  const account = env.LEASE_ACCOUNT_DO.get(env.LEASE_ACCOUNT_DO.idFromName("quota-deadline"));
  const now = Date.now();
  const syncAt = now + 90_000;
  await runInDurableObject(account, async (_instance, state) => {
    state.storage.sql.exec(`INSERT INTO leases
      (lease_id, month_start_ms, expires_at_ms, granted_bytes, closed, next_sync_ms)
      VALUES ('closed', 0, 0, 1, 1, ?)`, syncAt);
    state.storage.sql.exec(`INSERT INTO reservations
      (reservation_id, bytes, releasable, settled, retain_until_ms) VALUES
      ('early', 1, 0, 0, ?), ('late', 1, 1, 1, ?), ('held', 1, 1, 0, 0)`, now + 60_000, now + 120_000);
    await state.storage.setAlarm(syncAt);
  });
  expect(await runDurableObjectAlarm(account)).toBe(true);
  await runInDurableObject(account, async (_instance, state) => {
    expect(await state.storage.getAlarm()).toBe(syncAt);
    expect(state.storage.sql.exec("SELECT COUNT(*) AS count FROM reservations").one().count).toBe(3);
    await state.storage.deleteAlarm();
  });
});

it.each(["missing", "offline"])("backs off a due quota retry when the registry is %s", async (failure) => {
  const account = env.LEASE_ACCOUNT_DO.get(env.LEASE_ACCOUNT_DO.idFromName(`node-${failure}`));
  await runInDurableObject(account, async (instance, state) => {
    const bindings = (instance as unknown as { env: Env }).env;
    vi.spyOn(bindings.NODE_REGISTRATION_DO, "get").mockReturnValue({
      getNode: async () => {
        if (failure === "offline") throw new Error("registry unavailable");
        return null;
      },
    } as unknown as ReturnType<Env["NODE_REGISTRATION_DO"]["get"]>);
    state.storage.sql.exec("INSERT INTO activity VALUES (1, 'node-unavailable', 'hash', 0, 'pending', 0)");
    await state.storage.setAlarm(Date.now() + 120_000);
  });
  const before = Date.now();
  expect(await runDurableObjectAlarm(account)).toBe(true);
  await runInDurableObject(account, async (_instance, state) => {
    expect(await state.storage.getAlarm()).toBeGreaterThanOrEqual(before + 5000);
    expect(state.storage.sql.exec("SELECT acquire_id FROM activity").one().acquire_id).toBe("pending");
    await state.storage.deleteAlarm();
  });
});

function envelope(bytes = BYTES) {
  const now = Date.now();
  return {
    ...vector.transfer.envelope,
    transfer_id: crypto.randomUUID().replaceAll("-", ""),
    created_ms: now, expires_ms: now + 60_000,
    total_chunks: 1, chunk_size: bytes, total_ciphertext_bytes: bytes,
    chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
  };
}

it("provisions a regional node, pins ambiguous quota paths, and drains an existing mailbox", async () => {
  const bindings = { ...env, RELAY_MANAGEMENT_KEY: MANAGEMENT };
  await runInDurableObject(getNodeRegistry(env), (instance) => {
    (instance as unknown as { env: Env }).env.RELAY_MANAGEMENT_KEY = MANAGEMENT;
  });

  const month = utcMonthStartMs(Date.now());
  const keyHash = bytesToHex(await sha256(utf8Bytes(ACCESS)));
  const recordedFallbacks = new Map<string, number>();
  const acquired = new Set<string>();
  const settlements: { lease_id: string; used_bytes: number; closed: boolean }[] = [];
  const objects = new Map<string, Uint8Array>();
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const url = new URL(request.url);
    expect(url.origin).toBe("https://mock-s3.example");
    if (request.method === "PUT") {
      const body = new Uint8Array(await request.arrayBuffer());
      objects.set(url.pathname, body);
      return new Response(null, { headers: { ETag: `"${bytesToHex(await sha256(body))}"` } });
    }
    if (request.method === "DELETE") {
      objects.delete(url.pathname);
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 405 });
  });
  let fallbackCalls = 0;
  let verifyCalls = 0;
  let cloudOffline = false;
  let loseFirstFallback = true;
  let denyNewFallbacks = false;
  const cloud: Pick<Fetcher, "fetch"> = { fetch: async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const url = new URL(request.url);
    expect(url.origin).toBe(CLOUD);
    expect(request.headers.get("Host")).toBe(url.host);
    expect(request.redirect).toBe("manual");
    expect(request.headers.get("Authorization")).toBe(`Bearer ${CREDENTIAL}`);
    expect(request.headers.get("X-Relay-Node-Id")).toBe(NODE);
    if (cloudOffline) throw new Error("fixture Cloud offline");
    const body = await request.json<Record<string, unknown>>();
    if (url.pathname.endsWith("/keys/verify")) {
      verifyCalls++;
      expect(body.key_hash).toBe(keyHash);
      return Response.json({ allowed: true, subject: SUBJECT, expires_at_ms: Date.now() + 60_000 });
    }
    expect(body.subject).toBe(SUBJECT);
    if (url.pathname.endsWith("/leases/acquire")) {
      expect(body.key_hash).toBe(keyHash);
      const id = String(body.lease_id);
      acquired.add(id);
      return Response.json({
        lease_id: id, subject: SUBJECT, month_start_ms: month,
        expires_at_ms: Math.min(Date.now() + 60_000, nextUtcMonthStartMs(month)), granted_bytes: BYTES * 3,
      });
    }
    if (url.pathname.endsWith("/leases/settle")) {
      expect(acquired.has(String(body.lease_id))).toBe(true);
      settlements.push({
        lease_id: String(body.lease_id), used_bytes: Number(body.used_bytes), closed: body.closed === true,
      });
      return Response.json({ settled: true });
    }
    if (url.pathname.endsWith("/reservations/acquire")) {
      fallbackCalls++;
      if (denyNewFallbacks) return Response.json({ error: "monthly_quota_exceeded" }, {
        status: 429, headers: { "Retry-After": "19" },
      });
      expect(body.key_hash).toBe(keyHash);
      const id = String(body.reservation_id);
      const previous = recordedFallbacks.get(id);
      if (previous !== undefined) expect(body.bytes).toBe(previous);
      else recordedFallbacks.set(id, Number(body.bytes));
      if (loseFirstFallback) {
        loseFirstFallback = false;
        throw new Error("fixture lost the response after Cloud recorded the reservation");
      }
      return Response.json({ reserved: true, month_start_ms: month });
    }
    return new Response(null, { status: 404 });
  } };
  const cloudService = cloud as Fetcher;
  const workerEnv: Env = { ...bindings, CLOUD_VERIFY_SERVICE: cloudService };
  const account = env.LEASE_ACCOUNT_DO.get(env.LEASE_ACCOUNT_DO.idFromName(SUBJECT));
  await runInDurableObject(account, (instance) => {
    (instance as unknown as { env: Env }).env.CLOUD_VERIFY_SERVICE = cloudService;
  });

  const manage = (path: string, body: object, secret = MANAGEMENT) => worker.fetch(new Request(
    `${ORIGIN}/_internal/registration${path}`, {
      method: "POST", headers: { Authorization: `Bearer ${secret}` }, body: JSON.stringify(body),
    }
  ), workerEnv);
  const registration = { node_id: NODE, cloud_url: CLOUD, node_credential: CREDENTIAL, origin: ORIGIN };
  expect((await manage("", registration, "invalid")).status).toBe(401);
  expect((await manage("", { ...registration, origin: "http://region.relay.example" })).status).toBe(400);
  expect(await (await manage("", registration)).json()).toEqual({ registered: true });

  const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as CryptoKeyPair;
  const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey) as ArrayBuffer);
  const mailbox = await deriveMailboxId(ORIGIN, publicBytes);
  const path = `/v1/relay/mailboxes/${mailbox}`;
  const call = async (route: string, method: string, headers: Record<string, string>, body?: string | Uint8Array) => {
    const ctx = createExecutionContext();
    const response = await worker.fetch(new Request(`${ORIGIN}${path}${route}`, {
      method, headers: { "X-Unic-Relay-Key": ACCESS, ...headers }, body,
    }), workerEnv, ctx);
    await waitOnExecutionContext(ctx);
    return response;
  };
  const ownerCall = async (route: string, method: string) => {
    const time = String(Math.floor(Date.now() / 1000));
    const nonce = crypto.randomUUID();
    const auth = ownerAuthPayload(ORIGIN, method, path + route, time, nonce, await sha256(new Uint8Array()))!;
    const payload = concatBytes(utf8Bytes("unic/relay-auth/v1\0"), auth);
    const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, payload));
    return call(route, method, {
      "X-Unic-PubKey": base64UrlEncode(publicBytes), "X-Unic-Timestamp": time,
      "X-Unic-Nonce": nonce, "X-Unic-Sig": base64UrlEncode(sig),
    });
  };
  const senderRoute = `/senders/${await tokenHashHex(TOKEN)}`;
  const senderHeaders = { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" };
  const create = (item: ReturnType<typeof envelope>, reserved = false) =>
    call(reserved ? "/reserved-transfers" : "/transfers", "POST", senderHeaders, JSON.stringify(item));
  const setState = (revision: number, draining: boolean) =>
    manage("/state", { node_id: NODE, enabled: !draining, draining, revision });

  expect((await ownerCall(senderRoute, "PUT")).status).toBe(503);
  expect(await (await setState(1, false)).json()).toEqual({ updated: true });
  const registeredSender = await ownerCall(senderRoute, "PUT");
  expect({ status: registeredSender.status, body: await registeredSender.text(), verifyCalls })
    .toEqual({ status: 204, body: "", verifyCalls: 1 });
  await runInDurableObject(account, async (_instance, state) => {
    expect(state.storage.sql.exec("SELECT COUNT(*) AS count FROM activity").one().count).toBe(0);
    expect(await state.storage.getAlarm()).toBeNull();
  });
  const first = envelope();
  const lost = await create(first);
  expect(lost.status).toBe(503);
  expect(lost.headers.get("Retry-After")).toBe("5");
  expect((await create(first)).status).toBe(200);
  expect(recordedFallbacks.size).toBe(1);
  expect(fallbackCalls).toBe(2);

  await vi.waitFor(() => expect(acquired.size).toBe(1), { timeout: 6000 });
  cloudOffline = true;
  const reserved = envelope();
  const local = await create(reserved, true);
  expect(local.status).toBe(200);
  expect(await local.json()).toMatchObject({ relay_upload_fallback: true });
  const cancelReserved = (id: string) => call(`/transfers/${id}`, "DELETE", {
    ...senderHeaders, "X-Unic-Relay-Reservation-Cancel": "1",
  });
  const cancel = await cancelReserved(reserved.transfer_id);
  expect(cancel.status).toBe(204);
  expect(cancel.headers.get("X-Unic-Relay-Reservation-Cancel")).toBe("1");
  expect((await create(reserved, true)).status).toBe(409);

  const direct = await call("/transfers", "POST", {
    ...senderHeaders, "Content-Type": "application/vnd.unic.relay-direct-v1",
  }, encodeSingleFrame(envelope(), CHUNK));
  expect(direct.status).toBe(200);
  expect(await direct.json()).toMatchObject({ upload_mode: "direct" });
  expect(objects.size).toBe(1);
  expect((await create(envelope(BYTES * 4))).status).toBe(503);
  expect(verifyCalls).toBe(1);

  const held = envelope();
  expect((await create(held, true)).status).toBe(200);
  cloudOffline = false;
  denyNewFallbacks = true;
  const denied = await create(envelope(BYTES * 4));
  expect(denied.status).toBe(429);
  expect(denied.headers.get("Retry-After")).toBe("19");
  expect((await create(envelope())).status).toBe(200);
  const originalLease = [...acquired][0];
  await vi.waitFor(() => {
    expect(settlements).toEqual([{ lease_id: originalLease, used_bytes: BYTES * 2, closed: false }]);
    expect(acquired.size).toBeGreaterThanOrEqual(2);
  }, { timeout: 6000 });
  expect((await cancelReserved(held.transfer_id)).status).toBe(204);
  await vi.waitFor(() => expect(settlements).toContainEqual({
    lease_id: originalLease, used_bytes: BYTES * 2, closed: true,
  }), { timeout: 6000 });

  expect(await (await setState(2, true)).json()).toEqual({ updated: true });
  expect(await (await setState(1, false)).json()).toEqual({ updated: true });
  expect((await create(envelope())).status).toBe(503);
  const listing = await ownerCall("/transfers", "GET");
  expect(listing.status).toBe(200);
  expect(listing.headers.has("X-Unic-Relay-TTL")).toBe(false);
  expect((await ownerCall(`/transfers/${first.transfer_id}/ack`, "POST")).status).toBe(204);
}, 20_000);


it("keeps legacy admission during global registration and closes it after the first lifecycle update", async () => {
  const registry = getNodeRegistry(env);
  await runInDurableObject(registry, async (_instance, state) => {
    await state.storage.delete("registration");
  });
  await evictDurableObject(registry);
  await runInDurableObject(registry, (instance) => {
    (instance as unknown as { env: Env }).env.RELAY_MANAGEMENT_KEY = MANAGEMENT;
  });

  const legacySecret = "test-legacy-cloud-verify-secret";
  const verify = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    expect(request.url).toBe(`${CLOUD}/api/relay/v2/keys/verify`);
    expect(request.headers.get("Host")).toBe(new URL(CLOUD).host);
    expect(await request.json()).toEqual({ key_hash: await tokenHashHex(ACCESS) });
    const nodeId = request.headers.get("X-Relay-Node-Id");
    expect(request.headers.get("Authorization")).toBe(`Bearer ${nodeId ? CREDENTIAL : legacySecret}`);
    return Response.json({ allowed: true, subject: SUBJECT });
  });
  const workerEnv = {
    ...env,
    RELAY_ORIGIN: ORIGIN,
    RELAY_MANAGEMENT_KEY: MANAGEMENT,
    RELAY_ALLOW_LEGACY_BOOTSTRAP: "true",
    CLOUD_VERIFY_URL: `${CLOUD}/api/relay/v2/keys/verify`,
    CLOUD_VERIFY_SECRET: legacySecret,
    CLOUD_VERIFY_SERVICE: { fetch: verify } as unknown as Fetcher,
  };
  const manage = (path: string, body: object) => worker.fetch(new Request(
    `${ORIGIN}/_internal/registration${path}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${MANAGEMENT}` },
      body: JSON.stringify(body),
    }
  ), workerEnv);
  const registration = { node_id: NODE, cloud_url: CLOUD, node_credential: CREDENTIAL, origin: ORIGIN };
  const setState = (revision: number, enabled: boolean) =>
    manage("/state", { node_id: NODE, enabled, draining: false, revision });

  const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as CryptoKeyPair;
  const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey) as ArrayBuffer);
  const ownerList = async (origin = ORIGIN, bindings = workerEnv) => {
    const mailbox = await deriveMailboxId(origin, publicBytes);
    const path = `/v1/relay/mailboxes/${mailbox}/transfers`;
    const time = String(Math.floor(Date.now() / 1000));
    const nonce = crypto.randomUUID();
    const auth = ownerAuthPayload(origin, "GET", path, time, nonce, await sha256(new Uint8Array()))!;
    const payload = concatBytes(utf8Bytes("unic/relay-auth/v1\0"), auth);
    const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, payload));
    const ctx = createExecutionContext();
    const response = await worker.fetch(new Request(origin + path, {
      headers: {
        "X-Unic-Relay-Key": ACCESS,
        "X-Unic-PubKey": base64UrlEncode(publicBytes),
        "X-Unic-Timestamp": time,
        "X-Unic-Nonce": nonce,
        "X-Unic-Sig": base64UrlEncode(signature),
      },
    }), bindings, ctx);
    await waitOnExecutionContext(ctx);
    return response;
  };

  expect((await ownerList(ORIGIN, { ...workerEnv, RELAY_ALLOW_LEGACY_BOOTSTRAP: "false" })).status, "flag disabled").toBe(503);
  expect((await ownerList("https://other.relay.example")).status, "non-canonical origin").toBe(503);
  expect((await ownerList()).status, "before registration").toBe(200);
  expect(await (await manage("", registration)).json()).toEqual({ registered: true });
  expect((await ownerList()).status, "provisioned with no lifecycle revision").toBe(200);
  expect(await (await setState(1, true)).json()).toEqual({ updated: true });
  const leases = vi.spyOn(env.LEASE_ACCOUNT_DO, "get");
  expect((await ownerList()).status, "enabled").toBe(200);
  expect(leases).not.toHaveBeenCalled();
  const verifiedNodeIds = () => verify.mock.calls.map(([input, init]) =>
    new Request(input, init).headers.get("X-Relay-Node-Id"));
  expect(verifiedNodeIds()).toEqual([null, null, NODE]);

  await runInDurableObject(registry, async (_instance, state) => {
    const stored = await state.storage.get<Record<string, unknown>>("registration");
    await state.storage.put("registration", { ...stored, credential: new ArrayBuffer(0) });
  });
  await evictDurableObject(registry);
  expect((await ownerList()).status, "credential unreadable after restart").toBe(503);
  await runInDurableObject(registry, (instance) => {
    (instance as unknown as { env: Env }).env.RELAY_MANAGEMENT_KEY = MANAGEMENT;
  });
  expect(await (await manage("", registration)).json()).toEqual({ registered: true });
  expect((await ownerList()).status, "credential restored").toBe(200);
  expect(await (await setState(2, false)).json()).toEqual({ updated: true });
  expect((await ownerList()).status, "node disabled").toBe(503);
  const mailbox = await deriveMailboxId(ORIGIN, publicBytes);
  const legacy = await worker.fetch(new Request(`${ORIGIN}/v1/relay/mailboxes/${mailbox}/events`, {
    headers: { Accept: "text/event-stream" },
  }), workerEnv);
  expect(legacy.status, "SSE on a disabled node").toBe(426);
  expect(legacy.headers.get("Upgrade")).toBe("websocket");
  expect(verifiedNodeIds()).toEqual([null, null, NODE, NODE]);
});
