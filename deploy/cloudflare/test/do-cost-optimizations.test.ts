// SPDX-License-Identifier: AGPL-3.0-only

import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import vector from "../../../vectors/hybrid-relay-v1.json";
import { clearCloudVerifyCache, OWNER_VERIFIED_HEADER, RESERVATION_CANCEL_HEADER } from "../src/auth";
import {
  base64UrlEncode,
  bytesToHex,
  concatBytes,
  deriveMailboxId,
  type Envelope,
  ownerAuthPayload,
  sha256,
  tokenHashHex,
  utf8Bytes,
} from "../src/crypto";
import worker, { clearAuthorityCache } from "../src/index";

const ORIGIN = "https://relay.uniclipboard.app";
const MOCK_S3_ORIGIN = "https://mock-s3.example";
const MOCK_CLOUD_VERIFY_URL = "https://mock-cloud.example/api/relay/v2/keys/verify";
const PROJECTION_SECRET = "test-projection-secret-do-opt-0123456789";
const CLOUD_VERIFY_SECRET = "test-cloud-verify-secret-do-opt-0123456789";

function utcMonthStartMs(nowMs: number): number {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1, 0, 0, 0, 0);
}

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
  origin = ORIGIN,
  tsOverride?: number
): Promise<Record<string, string>> {
  const ts = String(tsOverride ?? Math.floor(Date.now() / 1000));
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

function makeEnvelope(overrides: Partial<Envelope> = {}): Envelope {
  const now = Date.now();
  return {
    ...vector.transfer.envelope,
    transfer_id: crypto.randomUUID().replaceAll("-", ""),
    created_ms: now,
    expires_ms: now + 60_000,
    total_chunks: 1,
    chunk_size: 1024,
    total_ciphertext_bytes: 512,
    chunk_hashes: [vector.transfer.envelope.chunk_hashes[0]],
    ...overrides,
  };
}

describe("DO Cost & Long-Tail Risk Optimizations", () => {
  let s3DeleteHandler: ((url: URL) => Response) | null = null;
  let cloudSettleHandler: ((req: Request) => Promise<Response>) | null = null;

  beforeEach(async () => {
    clearAuthorityCache();
    clearCloudVerifyCache();
    s3DeleteHandler = null;
    cloudSettleHandler = null;

    await runInDurableObject(env.AUTHORITY_DO.get(env.AUTHORITY_DO.idFromName("global")), (_inst, state) => {
      state.storage.sql.exec("DELETE FROM known_subjects");
      state.storage.sql.exec("DELETE FROM staged_accounts");
      state.storage.sql.exec("DELETE FROM staged_credentials");
      state.storage.sql.exec("DELETE FROM staged_reservations");
      state.storage.sql.exec(
        `UPDATE authority_state
         SET mode = 'cloud', auth_source = 'cloud', authority_epoch = 0,
             staged_epoch = NULL, staged_month_start_ms = NULL,
             staged_expected_accounts = NULL, staged_expected_credentials = NULL,
             staged_expected_reservations = NULL, drained_epoch = NULL, updated_at_ms = 0
         WHERE id = 1`
      );
    });

    const origFetch = globalThis.fetch.bind(globalThis);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (url.origin === MOCK_S3_ORIGIN) {
        if (req.method === "DELETE" && s3DeleteHandler) {
          return s3DeleteHandler(url);
        }
        if (req.method === "HEAD") {
          return new Response(null, { status: 404 });
        }
        if (req.method === "DELETE") {
          return new Response(null, { status: 204 });
        }
      }
      return origFetch(input, init);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    clearAuthorityCache();
    clearCloudVerifyCache();
  });

  function makeAuthorityEnv(overrides: Partial<Env> = {}): Env {
    const cloudService: Fetcher = {
      fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        if (new URL(req.url).pathname === "/api/relay/v2/quota/settle") {
          if (cloudSettleHandler) return cloudSettleHandler(req);
          return new Response(null, { status: 503 });
        }
        return Response.json({ error: "quota_handoff_in_progress" }, { status: 503 });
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

  async function internalCall(workerEnv: Env, path: string, method: string, payload?: unknown): Promise<Response> {
    return worker.fetch(
      new Request(`${ORIGIN}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${PROJECTION_SECRET}`,
          ...(payload !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        ...(payload !== undefined ? { body: JSON.stringify(payload) } : {}),
      }),
      workerEnv
    );
  }

  // =========================================================================
  // Optimization #1: AUTHORITY_DO caching, paused bypass, and 503 invalidation
  // =========================================================================

  it("Opt #1: caches steady-state AUTHORITY_DO for read & hot paths, never caches paused, and invalidates on 503", async () => {
    const workerEnv = makeAuthorityEnv();
    const owner = await generateOwner(ORIGIN);
    const subject = `user-opt1-${crypto.randomUUID()}`;
    const accessKey = `uc_live_opt1_${crypto.randomUUID()}`;
    const keyHash = bytesToHex(await sha256(utf8Bytes(accessKey)));
    const senderToken = `sender-token-${crypto.randomUUID()}`;
    const senderHash = await tokenHashHex(senderToken);
    const monthStart = utcMonthStartMs(Date.now());

    // Activate relay mode at epoch 1.
    expect(
      (
        await internalCall(workerEnv, "/_internal/authority/prepare", "POST", {
          target_mode: "relay",
          authority_epoch: 1,
          month_start_ms: monthStart,
          expected_accounts: 1,
          expected_credentials: 1,
        })
      ).status
    ).toBe(200);
    expect(
      (
        await internalCall(workerEnv, "/_internal/projection", "POST", {
          handoff_epoch: 1,
          events: [
            {
              kind: "account",
              subject,
              quota_bytes: 1024 * 1024,
              used_bytes: 0,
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
              max_transfer_bytes: null,
              revoked: false,
              revision: 1,
              handoff_epoch: 1,
            },
          ],
        })
      ).status
    ).toBe(200);
    expect(
      (
        await internalCall(workerEnv, "/_internal/authority/activate", "POST", {
          target_mode: "relay",
          authority_epoch: 1,
        })
      ).status
    ).toBe(200);

    // Register sender on mailbox.
    const senderPath = `/v1/relay/mailboxes/${owner.mailboxId}/senders/${senderHash}`;
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${senderPath}`, {
            method: "PUT",
            headers: {
              "X-Unic-Relay-Key": accessKey,
              ...(await signOwnerHeaders(owner, "PUT", senderPath)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // Spy on AUTHORITY_DO.get after clearing cache.
    clearAuthorityCache();
    const authoritySpy = vi.spyOn(workerEnv.AUTHORITY_DO, "get");

    // 1. First GET /transfers populates the cache (1 AUTHORITY_DO call).
    const listPath = `/v1/relay/mailboxes/${owner.mailboxId}/transfers`;
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${listPath}`, {
            method: "GET",
            headers: {
              "X-Unic-Relay-Key": accessKey,
              ...(await signOwnerHeaders(owner, "GET", listPath)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(authoritySpy).toHaveBeenCalledTimes(1);

    // 2. Subsequent GET /transfers, POST /transfers, POST /reserved-transfers, and reservation-cancel DELETE
    //    all hit the steady-state cache with 0 additional AUTHORITY_DO calls.
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${listPath}`, {
            method: "GET",
            headers: {
              "X-Unic-Relay-Key": accessKey,
              ...(await signOwnerHeaders(owner, "GET", listPath)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    const env1 = makeEnvelope();
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${listPath}`, {
            method: "POST",
            headers: {
              "X-Unic-Relay-Key": accessKey,
              Authorization: `Bearer ${senderToken}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify(env1),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    const reservedEnv = makeEnvelope();
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/reserved-transfers`, {
            method: "POST",
            headers: {
              "X-Unic-Relay-Key": accessKey,
              Authorization: `Bearer ${senderToken}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify(reservedEnv),
          }),
          workerEnv
        )
      ).status
    ).toBe(200);

    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}/v1/relay/mailboxes/${owner.mailboxId}/transfers/${reservedEnv.transfer_id}`, {
            method: "DELETE",
            headers: {
              "X-Unic-Relay-Key": accessKey,
              Authorization: `Bearer ${senderToken}`,
              [RESERVATION_CANCEL_HEADER]: "1",
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(204);

    // Still only 1 AUTHORITY_DO call across all 5 requests!
    expect(authoritySpy).toHaveBeenCalledTimes(1);

    // 3. Stale-cache 503 invalidation: drain ACCOUNT_DO directly to epoch 2 without clearing Worker cache.
    const accountStub = workerEnv.ACCOUNT_DO.get(workerEnv.ACCOUNT_DO.idFromName(subject));
    await accountStub.pauseAndDrain(2);

    const staleCreate = await worker.fetch(
      new Request(`${ORIGIN}${listPath}`, {
        method: "POST",
        headers: {
          "X-Unic-Relay-Key": accessKey,
          Authorization: `Bearer ${senderToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(makeEnvelope()),
      }),
      workerEnv
    );
    expect(staleCreate.status).toBe(503);
    expect(await staleCreate.json()).toEqual({ error: "quota_handoff_in_progress" });

    // Cache was invalidated by 503, so next request hits AUTHORITY_DO fresh.
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${listPath}`, {
            method: "GET",
            headers: {
              "X-Unic-Relay-Key": accessKey,
              ...(await signOwnerHeaders(owner, "GET", listPath)),
            },
          }),
          workerEnv
        )
      ).status
    ).toBe(200);
    expect(authoritySpy).toHaveBeenCalledTimes(2);

    // 4. Transitional paused state is NEVER cached.
    expect(
      (
        await internalCall(workerEnv, "/_internal/authority/prepare", "POST", {
          target_mode: "cloud",
          authority_epoch: 2,
        })
      ).status
    ).toBe(200);

    authoritySpy.mockClear();
    for (let i = 0; i < 2; i++) {
      const pausedResp = await worker.fetch(
        new Request(`${ORIGIN}${listPath}`, {
          method: "POST",
          headers: {
            "X-Unic-Relay-Key": accessKey,
            Authorization: `Bearer ${senderToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(makeEnvelope()),
        }),
        workerEnv
      );
      expect(pausedResp.status).toBe(503);
      expect(await pausedResp.json()).toEqual({ error: "quota_handoff_in_progress" });
    }
    // Every request during paused bypassed cache and queried AUTHORITY_DO.
    expect(authoritySpy).toHaveBeenCalledTimes(2);
  });

  // =========================================================================
  // Optimization #2: Bounded alarm() retry backoff & zombie DO elimination
  // =========================================================================

  it("Opt #2a: fallback_cleanup deletes unconfigured profile and 404/NoSuchKey rows immediately without infinite alarms", async () => {
    const owner = await generateOwner(ORIGIN);
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    const nowMs = Date.now();
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);

    // 1. Unconfigured storage_profile ('cn' when S3_CN_* is unset).
    await runInDurableObject(stub, (instance, state) => {
      const holder = instance as unknown as { env: Env };
      holder.env = { ...holder.env, S3_CN_ENDPOINT: "", S3_CN_BUCKET: "", S3_CN_ACCESS_KEY_ID: "", S3_CN_SECRET_ACCESS_KEY: "" };
      state.storage.sql.exec(
        `INSERT INTO fallback_cleanup (object_key, storage_profile, next_attempt_ms, deadline_ms, attempt_count, created_at_ms)
         VALUES ('mailboxes/test/missing-profile', 'cn', ?, ?, 0, ?)`,
        nowMs - 1_000,
        nowMs - 1_000,
        nowMs - 1_000
      );
      return state.storage.setAlarm(nowMs);
    });

    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const afterMissingProfile = await runInDurableObject(stub, async (_inst, state) => ({
      rows: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM fallback_cleanup").one().c,
      alarm: await state.storage.getAlarm(),
    }));
    expect(afterMissingProfile.rows).toBe(0);
    expect(afterMissingProfile.alarm).toBeNull();
    expect(warnSpy).toHaveBeenCalled();

    // 2. S3 DELETE returning 404 -> terminal removal, no lingering alarm.
    s3DeleteHandler = () => new Response("<Error><Code>NoSuchKey</Code></Error>", { status: 404 });
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO fallback_cleanup (object_key, storage_profile, next_attempt_ms, deadline_ms, attempt_count, created_at_ms)
         VALUES ('mailboxes/test/not-found-key', 'global', ?, ?, 0, ?)`,
        nowMs - 1_000,
        nowMs - 1_000,
        nowMs - 1_000
      );
      await state.storage.setAlarm(nowMs);
    });

    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const after404 = await runInDurableObject(stub, async (_inst, state) => ({
      rows: state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM fallback_cleanup").one().c,
      alarm: await state.storage.getAlarm(),
    }));
    expect(after404.rows).toBe(0);
    expect(after404.alarm).toBeNull();
  });

  it("Opt #2b: fallback_cleanup applies exponential backoff (60s -> 5m -> 30m -> 2h -> 6h) and abandons after 10 attempts", async () => {
    const owner = await generateOwner(ORIGIN);
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);

    let now = Date.now();
    vi.spyOn(Date, "now").mockImplementation(() => now);
    s3DeleteHandler = () => new Response("internal error", { status: 500 });

    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO fallback_cleanup (object_key, storage_profile, next_attempt_ms, deadline_ms, attempt_count, created_at_ms)
         VALUES ('mailboxes/test/failing-key', 'global', ?, ?, 0, ?)`,
        now,
        now,
        now
      );
      await state.storage.setAlarm(now);
    });

    const expectedDelays = [
      60_000,
      5 * 60_000,
      30 * 60_000,
      2 * 60 * 60_000,
      6 * 60 * 60_000,
    ];

    for (let attempt = 1; attempt <= 10; attempt++) {
      expect(await runDurableObjectAlarm(stub)).toBe(true);
      const stateRow = await runInDurableObject(stub, async (_inst, state) => ({
        row: state.storage.sql
          .exec<{ next_attempt_ms: number; attempt_count: number }>(
            "SELECT next_attempt_ms, attempt_count FROM fallback_cleanup WHERE object_key = 'mailboxes/test/failing-key'"
          )
          .toArray()[0],
        alarm: await state.storage.getAlarm(),
      }));

      if (attempt < 10) {
        expect(stateRow.row).toBeDefined();
        expect(stateRow.row!.attempt_count).toBe(attempt);
        const expectedDelay = expectedDelays[Math.min(attempt - 1, expectedDelays.length - 1)];
        expect(stateRow.row!.next_attempt_ms - now).toBe(expectedDelay);
        // Advance clock to next_attempt_ms, keeping age < 24h so we test the 10-attempt cap cleanly.
        now = stateRow.row!.next_attempt_ms;
        // Keep created_at_ms fresh so we verify the exact 10-attempt cap (not 24h age cap first).
        await runInDurableObject(stub, (_inst, state) => {
          state.storage.sql.exec("UPDATE fallback_cleanup SET created_at_ms = ?", now);
        });
      } else {
        // Attempt 10 -> abandoned, row deleted, alarm cleared.
        expect(stateRow.row).toBeUndefined();
        expect(stateRow.alarm).toBeNull();
        expect(warnSpy).toHaveBeenCalled();
      }
    }
  });

  it("Opt #2c: AccountDurableObject.alarm() backs off up to 30m, tracks retry_count, never drops ledger rows, and settles on recovery", async () => {
    const subject = `user-settle-backoff-${crypto.randomUUID()}`;
    const reservationId = crypto.randomUUID();
    const monthStart = utcMonthStartMs(Date.now());
    let now = Date.now();
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);

    let cloudHealthy = false;
    const settleStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(subject));
    await runInDurableObject(settleStub, (instance, state) => {
      const holder = instance as unknown as { env: Env };
      holder.env = {
        ...holder.env,
        CLOUD_VERIFY_URL: MOCK_CLOUD_VERIFY_URL,
        CLOUD_VERIFY_SECRET,
        CLOUD_VERIFY_SERVICE: {
          fetch: async () => {
            if (!cloudHealthy) return new Response(null, { status: 503 });
            return Response.json({ results: [{ reservation_id: reservationId, status: "settled" }] });
          },
        } as unknown as Fetcher,
      };
      state.storage.sql.exec(
        `INSERT INTO reservations (
          reservation_id, subject, month_start_ms, bytes, status, created_at_ms, next_attempt_ms, retry_delay_ms, retry_count
        ) VALUES (?, ?, ?, 512, 'pending', ?, ?, 1000, 0)`,
        reservationId,
        subject,
        monthStart,
        now,
        now
      );
      return state.storage.setAlarm(now);
    });

    // Run 13 failed settlement alarms to reach the 30m (1_800_000 ms) cap.
    let lastDelay = 0;
    for (let i = 1; i <= 13; i++) {
      expect(await runDurableObjectAlarm(settleStub)).toBe(true);
      const row = await runInDurableObject(settleStub, (_inst, state) =>
        state.storage.sql
          .exec<{ status: string; next_attempt_ms: number; retry_delay_ms: number; retry_count: number }>(
            "SELECT status, next_attempt_ms, retry_delay_ms, retry_count FROM reservations WHERE reservation_id = ?",
            reservationId
          )
          .one()
      );
      // Ledger row MUST NEVER be dropped during outage.
      expect(row.status).toBe("pending");
      expect(row.retry_count).toBe(i);
      lastDelay = row.retry_delay_ms;
      now = row.next_attempt_ms;
    }
    expect(lastDelay).toBe(30 * 60_000);
    expect(warnSpy).toHaveBeenCalled();

    // Once Cloud recovers, the preserved pending row settles cleanly.
    cloudHealthy = true;
    expect(await runDurableObjectAlarm(settleStub)).toBe(true);
    const settled = await runInDurableObject(settleStub, (_inst, state) =>
      state.storage.sql
        .exec<{ status: string; next_attempt_ms: number | null }>(
          "SELECT status, next_attempt_ms FROM reservations WHERE reservation_id = ?",
          reservationId
        )
        .one()
    );
    expect(settled.status).toBe("settled");
    expect(settled.next_attempt_ms).toBeNull();
  });

  it("Opt #2d: MailboxDurableObject reserved_transfers settlement backs off up to 30m, preserves ledger, and finishes on recovery", async () => {
    const owner = await generateOwner(ORIGIN);
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));
    const subject = `user-mb-reserved-backoff-${crypto.randomUUID()}`;
    const transferId = crypto.randomUUID().replaceAll("-", "");
    const reservationId = crypto.randomUUID();
    const monthStart = utcMonthStartMs(Date.now());
    let now = Date.now();
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);

    let accountHealthy = false;
    await runInDurableObject(stub, (instance, state) => {
      const holder = instance as unknown as { env: Env };
      const origNs = holder.env.ACCOUNT_DO;
      holder.env = {
        ...holder.env,
        ACCOUNT_DO: {
          idFromName: origNs.idFromName.bind(origNs),
          get: () => ({
            finishReservedQuota: async () => {
              if (!accountHealthy) throw new Error("account_do_outage");
              return true;
            },
          }),
        } as unknown as typeof origNs,
      };
      state.storage.sql.exec(
        `INSERT INTO reserved_transfers (
          transfer_id, reservation_id, subject, sender_hash, payload_hash, bytes,
          expires_at_ms, retain_until_ms, month_start_ms, committed_bytes, terminal, next_attempt_ms, retry_delay_ms, retry_count
        ) VALUES (?, ?, ?, 'senderhash', 'payloadhash', 512, ?, ?, ?, 512, 1, ?, 1000, 0)`,
        transferId,
        reservationId,
        subject,
        now + 60_000,
        now + 120_000,
        monthStart,
        now
      );
      return state.storage.setAlarm(now);
    });

    let lastDelay = 0;
    for (let i = 1; i <= 13; i++) {
      expect(await runDurableObjectAlarm(stub)).toBe(true);
      const row = await runInDurableObject(stub, (_inst, state) =>
        state.storage.sql
          .exec<{ next_attempt_ms: number | null; retry_delay_ms: number; retry_count: number }>(
            "SELECT next_attempt_ms, retry_delay_ms, retry_count FROM reserved_transfers WHERE transfer_id = ?",
            transferId
          )
          .one()
      );
      expect(row.next_attempt_ms).not.toBeNull();
      expect(row.retry_count).toBe(i);
      lastDelay = row.retry_delay_ms;
      now = row.next_attempt_ms!;
    }
    expect(lastDelay).toBe(30 * 60_000);
    expect(warnSpy).toHaveBeenCalled();

    // Once ACCOUNT_DO recovers, settlement completes cleanly.
    accountHealthy = true;
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const finished = await runInDurableObject(stub, (_inst, state) =>
      state.storage.sql
        .exec<{ next_attempt_ms: number | null }>(
          "SELECT next_attempt_ms FROM reserved_transfers WHERE transfer_id = ?",
          transferId
        )
        .toArray()
    );
    // Row is either swept (retain_until_ms passed) or has next_attempt_ms = NULL.
    expect(finished.length === 0 || finished[0].next_attempt_ms === null).toBe(true);
  });

  // =========================================================================
  // Optimization #3: Throttled nonces DELETE cleanup with 100% replay safety
  // =========================================================================

  it("Opt #3: throttles expired nonces DELETE while preserving 120s replay rejection and expired nonce reuse", async () => {
    const owner = await generateOwner(ORIGIN);
    const senderPath = `/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex("sender-tok-opt3-0123456789")}`;
    const stub = env.MAILBOX_DO.get(env.MAILBOX_DO.idFromName(owner.mailboxId));

    // Seed an already-expired nonce row directly into the DO.
    const expiredNonce = "expired-nonce-00000001";
    await runInDurableObject(stub, (_inst, state) => {
      state.storage.sql.exec("INSERT INTO nonces (nonce, expires_at_ms) VALUES (?, ?)", expiredNonce, Date.now() - 10_000);
    });

    // 1. Send a fresh Owner Auth request -> succeeds, and does NOT eagerly DELETE the expired nonce.
    const activeNonce = "active-nonce-00000001";
    const activeHeaders = await signOwnerHeaders(owner, "PUT", senderPath, new Uint8Array(0), activeNonce);
    expect(
      (await worker.fetch(new Request(`${ORIGIN}${senderPath}`, { method: "PUT", headers: activeHeaders }), env)).status
    ).toBe(204);

    const expiredStillPresent = await runInDurableObject(stub, (_inst, state) =>
      state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM nonces WHERE nonce = ?", expiredNonce).one().c
    );
    expect(expiredStillPresent).toBe(1);

    // 2. Replaying the active nonce within 120s MUST still be rejected with 401.
    expect(
      (await worker.fetch(new Request(`${ORIGIN}${senderPath}`, { method: "PUT", headers: activeHeaders }), env)).status
    ).toBe(401);

    // 3. Reusing the expired nonce even BEFORE throttled DELETE runs MUST succeed (120s window expired).
    const reusedExpiredHeaders = await signOwnerHeaders(owner, "PUT", senderPath, new Uint8Array(0), expiredNonce);
    expect(
      (await worker.fetch(new Request(`${ORIGIN}${senderPath}`, { method: "PUT", headers: reusedExpiredHeaders }), env))
        .status
    ).toBe(204);

    // 4. Seed another expired nonce, then exceed the 32-write threshold -> throttled DELETE prunes it.
    const pruneTargetNonce = "prune-target-nonce-0001";
    await runInDurableObject(stub, (_inst, state) => {
      state.storage.sql.exec(
        "INSERT INTO nonces (nonce, expires_at_ms) VALUES (?, ?)",
        pruneTargetNonce,
        Date.now() - 10_000
      );
    });
    for (let i = 0; i < 32; i++) {
      const h = await signOwnerHeaders(owner, "PUT", senderPath, new Uint8Array(0), `burst-nonce-${String(i).padStart(4, "0")}`);
      expect((await worker.fetch(new Request(`${ORIGIN}${senderPath}`, { method: "PUT", headers: h }), env)).status).toBe(204);
    }
    const prunedCount = await runInDurableObject(stub, (_inst, state) =>
      state.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM nonces WHERE nonce = ?", pruneTargetNonce).one().c
    );
    expect(prunedCount).toBe(0);
  });

  // =========================================================================
  // Optimization #4: Stateless edge Owner Auth (0 DO calls on invalid traffic)
  // =========================================================================

  it("Opt #4: rejects invalid/expired/mismatched/disallowed Owner Auth at Worker edge with 0 MAILBOX_DO calls", async () => {
    const owner = await generateOwner(ORIGIN);
    const other = await generateOwner(ORIGIN);
    const relayKey = "edge-auth-test-relay-key";
    const allowedEnv: Env = {
      ...env,
      RELAY_ACCESS_KEY: relayKey,
      RELAY_ALLOWED_PUBKEYS: base64UrlEncode(owner.pub),
    };
    const mailboxDoSpy = vi.spyOn(allowedEnv.MAILBOX_DO, "get");

    const listPath = `/v1/relay/mailboxes/${owner.mailboxId}/transfers`;
    const eventsPath = `/v1/relay/mailboxes/${owner.mailboxId}/events`;
    const senderPath = `/v1/relay/mailboxes/${owner.mailboxId}/senders/${await tokenHashHex("edge-sender-token-012345")}`;
    const transferAckPath = `/v1/relay/mailboxes/${owner.mailboxId}/transfers/0123456789abcdef/ack`;
    const notifAckPath = `/v1/relay/mailboxes/${owner.mailboxId}/notifications/${"a".repeat(32)}/ack`;
    const deleteTransferPath = `/v1/relay/mailboxes/${owner.mailboxId}/transfers/0123456789abcdef`;

    // 1. Missing X-Unic-Relay-Key returns 401 before RELAY_ALLOWED_PUBKEYS (403), with 0 DO calls.
    const noKeyResp = await worker.fetch(
      new Request(`${ORIGIN}${listPath}`, {
        method: "GET",
        headers: await signOwnerHeaders(other, "GET", listPath),
      }),
      allowedEnv
    );
    expect(noKeyResp.status).toBe(401);
    expect(mailboxDoSpy).not.toHaveBeenCalled();

    // 2. Disallowed pubkey returns 403 at edge with 0 DO calls.
    const disallowedResp = await worker.fetch(
      new Request(`${ORIGIN}${listPath}`, {
        method: "GET",
        headers: {
          "X-Unic-Relay-Key": relayKey,
          ...(await signOwnerHeaders(other, "GET", listPath)),
        },
      }),
      allowedEnv
    );
    expect(disallowedResp.status).toBe(403);
    expect(mailboxDoSpy).not.toHaveBeenCalled();

    // 3. Invalid Ed25519 signature (plus spoofed X-Internal-Owner-Verified header) -> 401 with 0 DO calls.
    const validHeaders = await signOwnerHeaders(owner, "GET", listPath);
    const badSigHeaders = {
      "X-Unic-Relay-Key": relayKey,
      ...validHeaders,
      "X-Unic-Sig": base64UrlEncode(new Uint8Array(64).fill(7)),
      [OWNER_VERIFIED_HEADER]: "1",
    };
    expect((await worker.fetch(new Request(`${ORIGIN}${listPath}`, { method: "GET", headers: badSigHeaders }), allowedEnv)).status).toBe(401);

    // 4. Expired timestamp (>60s skew) -> 401 with 0 DO calls.
    const expiredTsHeaders = await signOwnerHeaders(
      owner,
      "GET",
      eventsPath,
      new Uint8Array(0),
      crypto.randomUUID(),
      ORIGIN,
      Math.floor(Date.now() / 1000) - 120
    );
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${eventsPath}`, {
            method: "GET",
            headers: {
              Upgrade: "websocket",
              "X-Unic-Relay-Key": relayKey,
              ...expiredTsHeaders,
            },
          }),
          allowedEnv
        )
      ).status
    ).toBe(401);

    // 5. Mismatched mailbox_id (valid key signing for another mailbox) -> 401 with 0 DO calls.
    const wrongMailboxPath = `/v1/relay/mailboxes/${other.mailboxId}/transfers`;
    const wrongMailboxHeaders = await signOwnerHeaders(owner, "GET", wrongMailboxPath);
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${wrongMailboxPath}`, {
            method: "GET",
            headers: { "X-Unic-Relay-Key": relayKey, ...wrongMailboxHeaders },
          }),
          allowedEnv
        )
      ).status
    ).toBe(401);

    // 6. Body-bearing Owner Auth routes with tampered body -> 401 with 0 DO calls.
    const signedBody = utf8Bytes(JSON.stringify({ max_bytes: 2048 }));
    const putHeaders = await signOwnerHeaders(owner, "PUT", senderPath, signedBody);
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${senderPath}`, {
            method: "PUT",
            headers: { "X-Unic-Relay-Key": relayKey, ...putHeaders },
            body: JSON.stringify({ max_bytes: 9999 }),
          }),
          allowedEnv
        )
      ).status
    ).toBe(401);

    // 7. Other Owner Auth routes without valid headers -> 401 (when allowlist is unset) with 0 DO calls.
    const openEnv: Env = { ...env, RELAY_ACCESS_KEY: relayKey };
    const openDoSpy = vi.spyOn(openEnv.MAILBOX_DO, "get");
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${transferAckPath}`, { method: "POST", headers: { "X-Unic-Relay-Key": relayKey } }),
          openEnv
        )
      ).status
    ).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${notifAckPath}`, { method: "POST", headers: { "X-Unic-Relay-Key": relayKey } }),
          openEnv
        )
      ).status
    ).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${ORIGIN}${deleteTransferPath}`, { method: "DELETE", headers: { "X-Unic-Relay-Key": relayKey } }),
          openEnv
        )
      ).status
    ).toBe(401);

    // ZERO MAILBOX_DO calls across all rejected requests!
    expect(mailboxDoSpy).not.toHaveBeenCalled();
    expect(openDoSpy).not.toHaveBeenCalled();

    // 8. Valid Owner Auth with JSON body passes edge, forwards body intact without double-consumption, and persists.
    const okPut = await worker.fetch(
      new Request(`${ORIGIN}${senderPath}`, {
        method: "PUT",
        headers: {
          "X-Unic-Relay-Key": relayKey,
          "Content-Type": "application/json",
          ...(await signOwnerHeaders(owner, "PUT", senderPath, signedBody)),
        },
        body: signedBody,
      }),
      allowedEnv
    );
    expect(okPut.status).toBe(204);
    expect(mailboxDoSpy).toHaveBeenCalledTimes(1);

    const stub = allowedEnv.MAILBOX_DO.get(allowedEnv.MAILBOX_DO.idFromName(owner.mailboxId));
    const storedMax = await runInDurableObject(stub, (_inst, state) =>
      state.storage.sql
        .exec<{ max_bytes: number }>("SELECT max_bytes FROM senders")
        .one().max_bytes
    );
    expect(storedMax).toBe(2048);
  });
});
