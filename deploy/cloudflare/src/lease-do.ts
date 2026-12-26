// SPDX-License-Identifier: AGPL-3.0-only

import { telemetry, type Identity } from "./telemetry";
import { DurableObject } from "cloudflare:workers";
import { callOfficialCloud } from "./auth";
import { getNodeRegistry, type OfficialRelayNode } from "./node-registration";
import { nextUtcMonthStartMs, utcMonthStartMs } from "./quota-do";
import type { FinishReservedQuotaRequest, ReserveQuotaResult } from "./quota-do";

const LEASE_BATCH = 16;
const WARMUP_MS = 1000;
const ACTIVE_MS = 2 * 60_000;
const RETRY_MS = 5000;
const QUOTA_RETRY_MS = 30_000;
const MAX_GRANT_BYTES = 100 * 1024 * 1024;
const MAX_LEASE_MS = 10 * 60_000;
const RETAIN_RECEIPT_MS = 60 * 60_000;
export const RECEIPT_CLEANUP_WINDOW_MS = 60_000;

interface LeaseReservation {
  reservation_id: string;
  subject: string;
  key_hash: string;
  bytes: number;
  expires_at_ms: number;
  releasable?: true;
}

type Lease = {
  lease_id: string;
  month_start_ms: number;
  expires_at_ms: number;
  granted_bytes: number;
  used_bytes: number;
  held_bytes: number;
  closed: number;
  reported_bytes: number;
  next_sync_ms: number;
};

type Reservation = {
  reservation_id: string;
  lease_id: string | null;
  month_start_ms: number | null;
  bytes: number;
  releasable: number;
  terminal_bytes: number | null;
  settled: number;
};

type ActiveAccount = {
  subject: string;
  key_hash: string;
  active_until_ms: number;
  acquire_id: string | null;
  next_acquire_ms: number;
};

const unavailable = (): ReserveQuotaResult => ({
  reserved: false, status: 503, error: "quota_unavailable", retry_after_sec: 5,
});
const conflict = (): ReserveQuotaResult => ({ reserved: false, status: 409, error: "reservation_conflict" });

function confirmed(monthStart: number): ReserveQuotaResult {
  return { reserved: true, month_start_ms: monthStart };
}

function validMonth(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && utcMonthStartMs(value) === value;
}

async function bodyObject(response: Response): Promise<Record<string, unknown>> {
  const result: unknown = await response.json();
  return result !== null && typeof result === "object" ? result as Record<string, unknown> : {};
}

export function leaseAccount(env: Env, subject: string) {
  const namespace = env.LEASE_ACCOUNT_DO;
  return namespace.get(namespace.idFromName(subject));
}

export class LeaseAccountDurableObject extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS leases (
          lease_id TEXT PRIMARY KEY,
          month_start_ms INTEGER NOT NULL,
          expires_at_ms INTEGER NOT NULL,
          granted_bytes INTEGER NOT NULL,
          used_bytes INTEGER NOT NULL DEFAULT 0,
          held_bytes INTEGER NOT NULL DEFAULT 0,
          closed INTEGER NOT NULL DEFAULT 0,
          reported_bytes INTEGER NOT NULL DEFAULT 0,
          next_sync_ms INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS reservations (
          reservation_id TEXT PRIMARY KEY,
          lease_id TEXT,
          month_start_ms INTEGER,
          bytes INTEGER NOT NULL,
          releasable INTEGER NOT NULL,
          terminal_bytes INTEGER,
          settled INTEGER NOT NULL DEFAULT 0,
          retain_until_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS reservation_retention ON reservations (retain_until_ms);
        CREATE TABLE IF NOT EXISTS activity (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          subject TEXT NOT NULL,
          key_hash TEXT NOT NULL,
          active_until_ms INTEGER NOT NULL,
          acquire_id TEXT,
          next_acquire_ms INTEGER NOT NULL
        );
      `);
    });
  }

  private get sql() {
    return this.ctx.storage.sql;
  }

  private async arm(at: number): Promise<void> {
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null || existing > at) await this.ctx.storage.setAlarm(Math.max(Date.now(), at));
  }

  private recordActivity(subject: string, keyHash: string, now: number): void {
    this.sql.exec(
      `INSERT INTO activity (id, subject, key_hash, active_until_ms, next_acquire_ms)
       VALUES (1, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE
       SET key_hash = excluded.key_hash, active_until_ms = excluded.active_until_ms`,
      subject, keyHash, now + ACTIVE_MS, now + WARMUP_MS
    );
  }

  private reservation(id: string): Reservation | undefined {
    return this.sql.exec<Reservation>("SELECT * FROM reservations WHERE reservation_id = ?", id).toArray()[0];
  }

  private async settle(node: OfficialRelayNode, path: "reservations/settle" | "leases/settle",
    body: Parameters<typeof callOfficialCloud>[3]): Promise<boolean> {
    const metrics = telemetry(this.env, this.ctx, node);
    const start = metrics ? performance.now() : 0;
    let settled = false;
    try {
      const response = await callOfficialCloud(this.env, node, path, body);
      settled = response.ok && (await bodyObject(response)).settled === true;
      return settled;
    } finally {
      if (!settled) metrics?.count("lease_settle_err");
      metrics?.duration("lease_settle_ms", performance.now() - start);
    }
  }

  async reserve(request: LeaseReservation, identity?: Identity): Promise<ReserveQuotaResult> {
    const now = Date.now();
    const existing = this.reservation(request.reservation_id);
    if (existing) {
      if (existing.bytes !== request.bytes || existing.releasable !== Number(Boolean(request.releasable)) ||
          existing.terminal_bytes === 0) return conflict();
      if (existing.month_start_ms !== null) return confirmed(existing.month_start_ms);
    }
    if (request.expires_at_ms <= now) return { reserved: false, status: 400, error: "expired" };

    if (!existing) {
      const month = this.ctx.storage.transactionSync(() => {
        const lease = this.sql.exec<Lease>(
          `SELECT * FROM leases WHERE closed = 0 AND month_start_ms = ? AND expires_at_ms > ?
           AND granted_bytes - used_bytes - held_bytes >= ?
           ORDER BY expires_at_ms LIMIT 1`,
          utcMonthStartMs(now), now, request.bytes
        ).toArray()[0];
        this.recordActivity(request.subject, request.key_hash, now);
        this.sql.exec(
          `INSERT INTO reservations
            (reservation_id, lease_id, month_start_ms, bytes, releasable, terminal_bytes, retain_until_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          request.reservation_id, lease?.lease_id ?? null, lease?.month_start_ms ?? null,
          request.bytes, Number(Boolean(request.releasable)), request.releasable ? null : request.bytes,
          request.expires_at_ms + RETAIN_RECEIPT_MS
        );
        if (!lease) return null;
        this.sql.exec(
          "UPDATE leases SET used_bytes = used_bytes + ?, held_bytes = held_bytes + ? WHERE lease_id = ?",
          request.releasable ? 0 : request.bytes, request.releasable ? request.bytes : 0, lease.lease_id
        );
        return lease.month_start_ms;
      });
      // Persist the path decision and recovery alarm before any call to Cloud.
      await this.schedule();
      if (month !== null) {
        telemetry(this.env,this.ctx,identity)?.count("lease_local_hit");
        return confirmed(month);
      }
    }

    try {
      const node = await getNodeRegistry(this.env).getNode();
      if (!node?.enabled || node.draining) return unavailable();
      const metrics = telemetry(this.env, this.ctx, node);
      metrics?.count("lease_cloud_sync_fallback");
      const start = metrics ? performance.now() : 0;
      const response = await callOfficialCloud(this.env, node, "reservations/acquire", request)
        .finally(() => metrics?.duration("lease_cloud_sync_ms", performance.now() - start));
      const body = await bodyObject(response);
      if (response.ok && body.reserved === true && validMonth(body.month_start_ms)) {
        const { rowsWritten } = this.sql.exec(
          `UPDATE reservations SET month_start_ms = ?
           WHERE reservation_id = ? AND terminal_bytes IS NOT 0
           AND (month_start_ms IS NULL OR month_start_ms = ?)`,
          body.month_start_ms, request.reservation_id, body.month_start_ms
        );
        return rowsWritten > 0 ? confirmed(body.month_start_ms) : conflict();
      }
      switch (response.status) {
        case 401:
          return { reserved: false, status: 401, error: "unauthorized" };
        case 413:
          return { reserved: false, status: 413, error: "payload_too_large" };
        case 429:
          if (body.error !== "monthly_quota_exceeded") return unavailable();
          const retryAfter = Number(response.headers.get("Retry-After"));
          return {
            reserved: false, status: 429, error: "monthly_quota_exceeded",
            ...(Number.isSafeInteger(retryAfter) && retryAfter > 0 && { retry_after_sec: retryAfter }),
          };
        case 409:
          return conflict();
      }
    } catch {
      // A lost response leaves the Cloud path pinned to this reservation ID.
    }
    return unavailable();
  }

  async finishReservedQuota(request: FinishReservedQuotaRequest): Promise<boolean> {
    const id = request.reservation_id;
    const bytes = request.committed_bytes;
    if (bytes !== 0 && bytes !== request.bytes) return false;
    const outcome = this.ctx.storage.transactionSync(() => {
      const existing = this.reservation(id);
      if (!existing) {
        if (bytes !== 0) return "conflict";
        // The mailbox can expire before its RPC reaches this account. Fence late admission.
        this.sql.exec(
          `INSERT INTO reservations
            (reservation_id, lease_id, month_start_ms, bytes, releasable, terminal_bytes, settled, retain_until_ms)
           VALUES (?, NULL, NULL, ?, 1, 0, 1, ?)`,
          id, request.bytes, request.expires_at_ms + RETAIN_RECEIPT_MS
        );
        return "local";
      }
      if (existing.bytes !== request.bytes || existing.releasable !== 1 ||
          (existing.terminal_bytes !== null && existing.terminal_bytes !== bytes) ||
          (request.month_start_ms !== null && existing.month_start_ms !== request.month_start_ms)) {
        return "conflict";
      }
      if (existing.settled) return "local";
      if (existing.terminal_bytes === null) {
        this.sql.exec(
          "UPDATE reservations SET terminal_bytes = ?, settled = ? WHERE reservation_id = ?",
          bytes, Number(existing.lease_id !== null), id
        );
        if (existing.lease_id !== null) {
          this.sql.exec(
            "UPDATE leases SET used_bytes = used_bytes + ?, held_bytes = held_bytes - ? WHERE lease_id = ?",
            bytes, existing.bytes, existing.lease_id
          );
        }
      }
      return existing.lease_id === null ? "cloud" : "local";
    });
    if (outcome === "conflict") return false;
    await this.schedule();
    if (outcome === "local") return true;
    try {
      const node = await getNodeRegistry(this.env).getNode();
      if (!node) return false;
      const settled = await this.settle(node, "reservations/settle", {
        subject: request.subject, reservation_id: id, used_bytes: bytes,
      });
      if (!settled) return false;
      this.sql.exec("UPDATE reservations SET settled = 1 WHERE reservation_id = ?", id);
      await this.schedule();
      return true;
    } catch {
      return false;
    }
  }

  private deadlines(now: number) {
    return this.sql.exec<{ quota: number | null; cleanup: number | null }>(`
      SELECT MIN(due) AS quota,
        (SELECT MAX(retain_until_ms) FROM reservations
         WHERE (settled = 1 OR releasable = 0) AND retain_until_ms <= (
           SELECT MIN(retain_until_ms) FROM reservations WHERE settled = 1 OR releasable = 0
         ) + ?) AS cleanup
      FROM (
        SELECT MIN(CASE
          WHEN closed = 0 AND (used_bytes + held_bytes) * 10 >= granted_bytes * 7 THEN 0
          WHEN closed = 0 THEN expires_at_ms
          WHEN held_bytes = 0 OR used_bytes > reported_bytes THEN next_sync_ms
        END) AS due FROM leases
        UNION ALL
        SELECT next_acquire_ms FROM activity WHERE
          (active_until_ms > ? OR acquire_id IS NOT NULL) AND NOT EXISTS (SELECT 1 FROM leases WHERE closed = 0)
      )
    `, RECEIPT_CLEANUP_WINDOW_MS, now).one();
  }

  private async schedule({ quota, cleanup } = this.deadlines(Date.now())): Promise<void> {
    const due = Math.min(quota ?? Infinity, cleanup ?? Infinity);
    if (due === Infinity) await this.ctx.storage.deleteAlarm();
    else await this.ctx.storage.setAlarm(Math.max(Date.now(), due));
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    this.sql.exec("DELETE FROM reservations WHERE (settled = 1 OR releasable = 0) AND retain_until_ms <= ?", now);
    this.sql.exec(
      `UPDATE leases SET closed = 1 WHERE closed = 0 AND
       (expires_at_ms <= ? OR (used_bytes + held_bytes) * 10 >= granted_bytes * 7)`,
      now
    );
    const deadlines = this.deadlines(now);
    if (deadlines.quota === null || deadlines.quota > now) return this.schedule(deadlines);
    const account = this.sql.exec<ActiveAccount>("SELECT * FROM activity WHERE id = 1").toArray()[0];
    if (!account) return;
    // Keep recovery armed before making any remote request.
    await this.arm(now + RETRY_MS);
    const node = await getNodeRegistry(this.env).getNode().catch(() => null);
    if (!node) return;
    try {
      if (!node.enabled || node.draining) this.sql.exec("UPDATE leases SET closed = 1 WHERE closed = 0");
      await this.flushLeases(node, account.subject, now);
      await this.acquire(node, account, now);
    } finally {
      await this.schedule();
    }
  }

  private async flushLeases(node: OfficialRelayNode, subject: string, now: number): Promise<void> {
    const leases = this.sql.exec<Lease>(
      `SELECT * FROM leases WHERE closed = 1 AND next_sync_ms <= ?
       AND (held_bytes = 0 OR used_bytes > reported_bytes) ORDER BY next_sync_ms LIMIT ?`,
      now, LEASE_BATCH
    ).toArray();
    await Promise.all(leases.map(async (lease) => {
      this.sql.exec("UPDATE leases SET next_sync_ms = ? WHERE lease_id = ?", now + RETRY_MS, lease.lease_id);
      try {
        const final = lease.held_bytes === 0;
        const settled = await this.settle(node, "leases/settle", {
          subject, lease_id: lease.lease_id, used_bytes: lease.used_bytes, closed: final,
        });
        if (!settled) return;
        if (final) {
          this.sql.exec("DELETE FROM leases WHERE lease_id = ?", lease.lease_id);
        } else {
          this.sql.exec(
            "UPDATE leases SET reported_bytes = MAX(reported_bytes, ?), next_sync_ms = 0 WHERE lease_id = ?",
            lease.used_bytes, lease.lease_id
          );
        }
      } catch {
        // The cumulative settlement and immutable final amount both support retry.
      }
    }));
  }

  private async acquire(node: OfficialRelayNode, account: ActiveAccount, now: number): Promise<void> {
    if (account.next_acquire_ms > now || (account.active_until_ms <= now && !account.acquire_id) ||
        this.sql.exec("SELECT 1 FROM leases WHERE closed = 0 LIMIT 1").toArray().length > 0) return;
    if (!node.enabled || node.draining || account.active_until_ms <= now) {
      const id = account.acquire_id;
      this.sql.exec("UPDATE activity SET next_acquire_ms = ? WHERE id = 1", now + QUOTA_RETRY_MS);
      if (id) await this.cancelPendingAcquire(node, account.subject, id);
      return;
    }
    const id = account.acquire_id ?? crypto.randomUUID();
    this.sql.exec("UPDATE activity SET acquire_id = ?, next_acquire_ms = ? WHERE id = 1", id, now + RETRY_MS);
    try {
      const response = await callOfficialCloud(this.env, node, "leases/acquire", {
        subject: account.subject, key_hash: account.key_hash, lease_id: id,
      });
      if (response.status === 429 || response.status === 401 || response.status === 403) {
        // Keep the ID in case a previous request already created the grant.
        this.sql.exec("UPDATE activity SET next_acquire_ms = ? WHERE id = 1", now + QUOTA_RETRY_MS);
        return;
      }
      if (!response.ok) return;
      const body = await bodyObject(response);
      if (body.lease_id !== id || body.subject !== account.subject || !validMonth(body.month_start_ms) ||
          typeof body.expires_at_ms !== "number" || !Number.isSafeInteger(body.expires_at_ms) ||
          body.expires_at_ms <= body.month_start_ms || body.expires_at_ms > nextUtcMonthStartMs(body.month_start_ms) ||
          body.expires_at_ms > now + MAX_LEASE_MS + RETRY_MS ||
          typeof body.granted_bytes !== "number" || !Number.isSafeInteger(body.granted_bytes) ||
          body.granted_bytes <= 0 || body.granted_bytes > MAX_GRANT_BYTES) return;
      this.ctx.storage.transactionSync(() => {
        this.sql.exec(
          "INSERT OR IGNORE INTO leases (lease_id, month_start_ms, expires_at_ms, granted_bytes) VALUES (?, ?, ?, ?)",
          id, body.month_start_ms as number, body.expires_at_ms as number, body.granted_bytes as number
        );
        this.clearAcquire(id);
      });
    } catch {
      // Keep the same acquisition ID until Cloud acknowledges it.
    }
  }

  private async cancelPendingAcquire(node: OfficialRelayNode, subject: string, id: string): Promise<void> {
    try {
      const settled = await this.settle(node, "leases/settle", {
        subject, lease_id: id, used_bytes: 0, closed: true,
      });
      if (settled) this.clearAcquire(id);
    } catch {
      // Cloud retains the hold until the pending acquisition can be reconciled.
    }
  }

  private clearAcquire(id: string): void {
    this.sql.exec("UPDATE activity SET acquire_id = NULL WHERE id = 1 AND acquire_id = ?", id);
  }
}
