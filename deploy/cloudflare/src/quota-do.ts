// SPDX-License-Identifier: AGPL-3.0-only

import { DurableObject } from "cloudflare:workers";
import { type AccessKeyResult, cloudFetcher, resolveCloudSettleUrl } from "./auth";

const DEFAULT_SETTLE_DELAY_MS = 1_000;
const INITIAL_SETTLE_RETRY_MS = 1_000;
const MAX_SETTLE_RETRY_MS = 30 * 60_000;
const SETTLE_BATCH_SIZE = 50;
const SETTLE_TIMEOUT_MS = 5_000;
const SETTLED_RETENTION_MS = 7 * 24 * 60 * 60 * 1_000;

export type AuthorityMode = "cloud" | "paused" | "relay";
export type AuthorityAuthSource = "cloud" | "local";

export interface AuthorityStateSnapshot {
  mode: AuthorityMode;
  auth_source: AuthorityAuthSource;
  authority_epoch: number;
  staged_epoch: number | null;
  staged_month_start_ms: number | null;
  staged_applied_accounts: number;
  staged_expected_accounts: number | null;
  staged_applied_credentials: number;
  staged_expected_credentials: number | null;
  staged_applied_reservations: number;
  staged_expected_reservations: number | null;
  drained_epoch: number | null;
}

export interface PrepareAuthorityRequest {
  target_mode: "relay" | "cloud";
  authority_epoch: number;
  month_start_ms?: number;
  expected_accounts?: number;
  expected_credentials?: number;
  expected_reservations?: number;
}

export interface CredentialProjectionEvent {
  kind: "credential";
  key_hash: string;
  subject: string;
  scope: string | null;
  expires_at_ms: number | null;
  max_transfer_bytes: number | null;
  revoked: boolean;
  revision: number;
  handoff_epoch?: number;
}

export interface AccountProjectionEvent {
  kind: "account";
  subject: string;
  quota_bytes: number;
  revision: number;
  month_start_ms?: number;
  used_bytes?: number;
  handoff_epoch?: number;
  init_authority_epoch?: number;
}

export interface ReservationProjectionEvent {
  kind: "reservation";
  subject: string;
  reservation_id: string;
  month_start_ms: number;
  bytes: number;
  expires_at_ms?: number | null;
  handoff_epoch?: number;
}

export type ProjectionEvent =
  | CredentialProjectionEvent
  | AccountProjectionEvent
  | ReservationProjectionEvent;

export interface ParsedProjectionBatch {
  events: ProjectionEvent[];
  batchHandoffEpoch?: number;
}

export interface ProjectionApplyResult {
  kind: "credential" | "account" | "reservation";
  applied: boolean;
  reason?: string;
}

export interface ReserveQuotaRequest {
  reservation_id: string;
  subject: string;
  month_start_ms?: number;
  bytes: number;
  authority_epoch: number;
  expires_at_ms?: number;
  releasable?: true;
}

export interface FinishReservedQuotaRequest {
  reservation_id: string;
  subject: string;
  month_start_ms: number | null;
  bytes: number;
  committed_bytes: number;
  expires_at_ms: number;
}

export interface ReserveQuotaResult {
  reserved: boolean;
  deduplicated?: boolean;
  month_start_ms?: number;
  status?: number;
  error?: string;
  retry_after_sec?: number;
}

export interface DrainAccountResult {
  authority_epoch: number;
  pending_count: number;
  conflict_count: number;
  stale?: boolean;
}

type CredentialRow = {
  key_hash: string;
  subject: string;
  scope: string | null;
  expires_at_ms: number | null;
  max_transfer_bytes: number | null;
  revoked: number;
  revision: number;
  updated_at_ms: number;
};

type AccountRow = {
  subject: string;
  quota_bytes: number;
  revision: number;
  month_start_ms: number;
  used_bytes: number;
  authority_epoch: number;
  local_deduction_enabled: number;
};

type ReservationRow = {
  reservation_id: string;
  subject: string;
  month_start_ms: number;
  bytes: number;
  status: string;
  created_at_ms: number;
  next_attempt_ms: number | null;
  retry_delay_ms: number;
  retry_count: number;
  expires_at_ms: number | null;
  releasable: number;
};

type AuthorityRow = {
  mode: AuthorityMode;
  auth_source: AuthorityAuthSource;
  authority_epoch: number;
  staged_epoch: number | null;
  staged_month_start_ms: number | null;
  staged_expected_accounts: number | null;
  staged_expected_credentials: number | null;
  staged_expected_reservations: number | null;
  drained_epoch: number | null;
  updated_at_ms: number;
};

export function utcMonthStartMs(nowMs: number): number {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1, 0, 0, 0, 0);
}

export function nextUtcMonthStartMs(monthStartMs: number): number {
  const d = new Date(monthStartMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1, 0, 0, 0, 0);
}

export function hasRelayScope(scope: string | null): boolean {
  return scope === "relay";
}

export function parseProjectionBatch(raw: unknown): ParsedProjectionBatch | null {
  let rawEvents: unknown[];
  let topHandoffEpoch: number | undefined;
  if (raw && typeof raw === "object" && !Array.isArray(raw) && "events" in raw) {
    const obj = raw as { events?: unknown; handoff_epoch?: unknown };
    if (!Array.isArray(obj.events) || obj.events.length === 0 || obj.events.length > 512) return null;
    if (obj.handoff_epoch !== undefined && obj.handoff_epoch !== null) {
      if (typeof obj.handoff_epoch !== "number" || !Number.isSafeInteger(obj.handoff_epoch) || obj.handoff_epoch < 0) {
        return null;
      }
      topHandoffEpoch = obj.handoff_epoch;
    }
    rawEvents = obj.events;
  } else if (raw && typeof raw === "object" && !Array.isArray(raw) && "kind" in raw) {
    rawEvents = [raw];
  } else {
    return null;
  }

  const parsed: ProjectionEvent[] = [];
  for (const item of rawEvents) {
    const ev = parseSingleProjectionEvent(item);
    if (!ev) return null;
    if (topHandoffEpoch !== undefined && ev.handoff_epoch === undefined) {
      if (ev.kind === "account" && (ev.month_start_ms === undefined || ev.used_bytes === undefined)) {
        return null;
      }
      if (ev.kind === "account" && ev.init_authority_epoch !== undefined) {
        return null;
      }
      ev.handoff_epoch = topHandoffEpoch;
    } else if (topHandoffEpoch !== undefined && ev.handoff_epoch !== topHandoffEpoch) {
      return null;
    }
    parsed.push(ev);
  }
  return { events: parsed, batchHandoffEpoch: topHandoffEpoch };
}

function parseSingleProjectionEvent(item: unknown): ProjectionEvent | null {
  if (!item || typeof item !== "object" || Array.isArray(item)) return null;
  const obj = item as Record<string, unknown>;

  if (obj.kind === "credential") {
    if (typeof obj.key_hash !== "string" || !/^[0-9a-fA-F]{64}$/.test(obj.key_hash)) return null;
    if (typeof obj.subject !== "string" || !obj.subject.trim() || obj.subject.length > 256) return null;
    let scope: string | null;
    if (obj.scope === null) {
      scope = null;
    } else if (typeof obj.scope === "string" && obj.scope.length <= 256) {
      scope = obj.scope.trim();
    } else {
      return null;
    }
    if (typeof obj.revoked !== "boolean") return null;
    if (typeof obj.revision !== "number" || !Number.isSafeInteger(obj.revision) || obj.revision < 0) return null;

    let expiresAtMs: number | null = null;
    if (obj.expires_at_ms !== undefined && obj.expires_at_ms !== null) {
      if (typeof obj.expires_at_ms !== "number" || !Number.isFinite(obj.expires_at_ms) || obj.expires_at_ms < 0) {
        return null;
      }
      expiresAtMs = Math.floor(obj.expires_at_ms);
    }

    let maxTransferBytes: number | null = null;
    if (obj.max_transfer_bytes !== undefined && obj.max_transfer_bytes !== null) {
      if (
        typeof obj.max_transfer_bytes !== "number" ||
        !Number.isSafeInteger(obj.max_transfer_bytes) ||
        obj.max_transfer_bytes < 0
      ) {
        return null;
      }
      maxTransferBytes = obj.max_transfer_bytes > 0 ? obj.max_transfer_bytes : null;
    }

    let handoffEpoch: number | undefined;
    if (obj.handoff_epoch !== undefined && obj.handoff_epoch !== null) {
      if (typeof obj.handoff_epoch !== "number" || !Number.isSafeInteger(obj.handoff_epoch) || obj.handoff_epoch < 0) {
        return null;
      }
      handoffEpoch = obj.handoff_epoch;
    }

    return {
      kind: "credential",
      key_hash: obj.key_hash.toLowerCase(),
      subject: obj.subject.trim(),
      scope,
      expires_at_ms: expiresAtMs,
      max_transfer_bytes: maxTransferBytes,
      revoked: obj.revoked,
      revision: obj.revision,
      ...(handoffEpoch !== undefined ? { handoff_epoch: handoffEpoch } : {}),
    };
  }

  if (obj.kind === "account") {
    if (typeof obj.subject !== "string" || !obj.subject.trim() || obj.subject.length > 256) return null;
    if (typeof obj.quota_bytes !== "number" || !Number.isSafeInteger(obj.quota_bytes) || obj.quota_bytes < 0) {
      return null;
    }
    if (typeof obj.revision !== "number" || !Number.isSafeInteger(obj.revision) || obj.revision < 0) return null;

    const hasMonthStart = obj.month_start_ms !== undefined && obj.month_start_ms !== null;
    const hasUsedBytes = obj.used_bytes !== undefined && obj.used_bytes !== null;
    if (hasMonthStart !== hasUsedBytes) return null;

    let monthStartMs: number | undefined;
    let usedBytes: number | undefined;
    if (hasMonthStart && hasUsedBytes) {
      if (
        typeof obj.month_start_ms !== "number" ||
        !Number.isSafeInteger(obj.month_start_ms) ||
        obj.month_start_ms < 0
      ) {
        return null;
      }
      if (typeof obj.used_bytes !== "number" || !Number.isSafeInteger(obj.used_bytes) || obj.used_bytes < 0) {
        return null;
      }
      monthStartMs = obj.month_start_ms;
      usedBytes = obj.used_bytes;
    }

    let handoffEpoch: number | undefined;
    if (obj.handoff_epoch !== undefined && obj.handoff_epoch !== null) {
      if (typeof obj.handoff_epoch !== "number" || !Number.isSafeInteger(obj.handoff_epoch) || obj.handoff_epoch < 0) {
        return null;
      }
      if (monthStartMs === undefined || usedBytes === undefined) {
        return null;
      }
      handoffEpoch = obj.handoff_epoch;
    }

    let initAuthorityEpoch: number | undefined;
    if (obj.init_authority_epoch !== undefined && obj.init_authority_epoch !== null) {
      if (
        typeof obj.init_authority_epoch !== "number" ||
        !Number.isSafeInteger(obj.init_authority_epoch) ||
        obj.init_authority_epoch < 0
      ) {
        return null;
      }
      if (handoffEpoch !== undefined) {
        return null;
      }
      initAuthorityEpoch = obj.init_authority_epoch;
    }

    return {
      kind: "account",
      subject: obj.subject.trim(),
      quota_bytes: obj.quota_bytes,
      revision: obj.revision,
      ...(monthStartMs !== undefined ? { month_start_ms: monthStartMs, used_bytes: usedBytes } : {}),
      ...(handoffEpoch !== undefined ? { handoff_epoch: handoffEpoch } : {}),
      ...(initAuthorityEpoch !== undefined ? { init_authority_epoch: initAuthorityEpoch } : {}),
    };
  }

  if (obj.kind === "reservation") {
    if (typeof obj.subject !== "string" || !obj.subject.trim() || obj.subject.length > 256) return null;
    if (
      typeof obj.reservation_id !== "string" ||
      !obj.reservation_id.trim() ||
      obj.reservation_id.length > 256
    ) {
      return null;
    }
    if (
      typeof obj.month_start_ms !== "number" ||
      !Number.isSafeInteger(obj.month_start_ms) ||
      obj.month_start_ms < 0
    ) {
      return null;
    }
    if (typeof obj.bytes !== "number" || !Number.isSafeInteger(obj.bytes) || obj.bytes < 0) {
      return null;
    }

    let expiresAtMs: number | null | undefined;
    if (obj.expires_at_ms === null) {
      expiresAtMs = null;
    } else if (obj.expires_at_ms !== undefined) {
      if (
        typeof obj.expires_at_ms !== "number" ||
        !Number.isSafeInteger(obj.expires_at_ms) ||
        obj.expires_at_ms < 0
      ) {
        return null;
      }
      expiresAtMs = obj.expires_at_ms;
    }

    let handoffEpoch: number | undefined;
    if (obj.handoff_epoch !== undefined && obj.handoff_epoch !== null) {
      if (
        typeof obj.handoff_epoch !== "number" ||
        !Number.isSafeInteger(obj.handoff_epoch) ||
        obj.handoff_epoch < 0
      ) {
        return null;
      }
      handoffEpoch = obj.handoff_epoch;
    }

    return {
      kind: "reservation",
      subject: obj.subject.trim(),
      reservation_id: obj.reservation_id.trim(),
      month_start_ms: obj.month_start_ms,
      bytes: obj.bytes,
      ...(expiresAtMs !== undefined ? { expires_at_ms: expiresAtMs } : {}),
      ...(handoffEpoch !== undefined ? { handoff_epoch: handoffEpoch } : {}),
    };
  }

  return null;
}

export class QuotaAuthorityDurableObject extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS authority_state (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          mode TEXT NOT NULL CHECK (mode IN ('cloud', 'paused', 'relay')),
          auth_source TEXT NOT NULL CHECK (auth_source IN ('cloud', 'local')),
          authority_epoch INTEGER NOT NULL DEFAULT 0,
          staged_epoch INTEGER,
          staged_month_start_ms INTEGER,
          staged_expected_accounts INTEGER,
          staged_expected_credentials INTEGER,
          staged_expected_reservations INTEGER,
          drained_epoch INTEGER,
          updated_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS known_subjects (
          subject TEXT PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS staged_accounts (
          subject TEXT PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS staged_credentials (
          key_hash TEXT PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS staged_reservations (
          reservation_id TEXT PRIMARY KEY
        );
        INSERT OR IGNORE INTO authority_state (
          id, mode, auth_source, authority_epoch, updated_at_ms
        ) VALUES (1, 'cloud', 'cloud', 0, 0);
      `);
      const cols = this.ctx.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(authority_state)")
        .toArray();
      if (!cols.some((c) => c.name === "staged_expected_reservations")) {
        this.ctx.storage.sql.exec(
          "ALTER TABLE authority_state ADD COLUMN staged_expected_reservations INTEGER"
        );
      }
    });
  }

  private loadRow(): AuthorityRow {
    return this.ctx.storage.sql
      .exec<AuthorityRow>(
        `SELECT mode, auth_source, authority_epoch, staged_epoch, staged_month_start_ms,
                staged_expected_accounts, staged_expected_credentials, staged_expected_reservations,
                drained_epoch, updated_at_ms
         FROM authority_state WHERE id = 1`
      )
      .one();
  }

  private snapshot(): AuthorityStateSnapshot {
    const row = this.loadRow();
    const stagedAccounts = this.ctx.storage.sql
      .exec<{ c: number }>("SELECT COUNT(*) AS c FROM staged_accounts")
      .one().c;
    const stagedCredentials = this.ctx.storage.sql
      .exec<{ c: number }>("SELECT COUNT(*) AS c FROM staged_credentials")
      .one().c;
    const stagedReservations = this.ctx.storage.sql
      .exec<{ c: number }>("SELECT COUNT(*) AS c FROM staged_reservations")
      .one().c;
    return {
      mode: row.mode,
      auth_source: row.auth_source,
      authority_epoch: row.authority_epoch,
      staged_epoch: row.staged_epoch,
      staged_month_start_ms: row.staged_month_start_ms,
      staged_applied_accounts: stagedAccounts,
      staged_expected_accounts: row.staged_expected_accounts,
      staged_applied_credentials: stagedCredentials,
      staged_expected_credentials: row.staged_expected_credentials,
      staged_applied_reservations: stagedReservations,
      staged_expected_reservations: row.staged_expected_reservations,
      drained_epoch: row.drained_epoch,
    };
  }

  async getState(): Promise<AuthorityStateSnapshot> {
    return this.snapshot();
  }

  async prepare(req: PrepareAuthorityRequest): Promise<{ status: number; error?: string; state?: AuthorityStateSnapshot }> {
    const nowMs = Date.now();
    const curMonthStart = utcMonthStartMs(nowMs);

    return this.ctx.storage.transactionSync(() => {
      const cur = this.loadRow();
      if (req.authority_epoch < cur.authority_epoch) {
        return { status: 409, error: "stale_epoch" };
      }

      if (req.authority_epoch === cur.authority_epoch) {
        if (cur.mode === req.target_mode) {
          // Idempotent re-submission of an already-activated epoch must not regress to paused.
          return { status: 200, state: this.snapshot() };
        }
        if (cur.mode !== "paused") {
          return { status: 409, error: "stale_epoch" };
        }

        if (req.target_mode === "relay") {
          const monthStart = req.month_start_ms ?? cur.staged_month_start_ms ?? curMonthStart;
          if (monthStart !== curMonthStart) {
            return { status: 409, error: "month_rolled_over" };
          }
          if (cur.staged_epoch === req.authority_epoch) {
            if (cur.staged_month_start_ms !== null && req.month_start_ms !== undefined && req.month_start_ms !== cur.staged_month_start_ms) {
              return { status: 409, error: "stale_epoch" };
            }
            const nextExpAccts = req.expected_accounts !== undefined ? req.expected_accounts : cur.staged_expected_accounts;
            const nextExpCreds = req.expected_credentials !== undefined ? req.expected_credentials : cur.staged_expected_credentials;
            const nextExpRes = req.expected_reservations !== undefined ? req.expected_reservations : cur.staged_expected_reservations;
            const expectationsChanged =
              (req.expected_accounts !== undefined && req.expected_accounts !== cur.staged_expected_accounts) ||
              (req.expected_credentials !== undefined && req.expected_credentials !== cur.staged_expected_credentials) ||
              (req.expected_reservations !== undefined && req.expected_reservations !== cur.staged_expected_reservations);
            if (expectationsChanged) {
              // When same-epoch recovery recomputes snapshot membership (e.g., expired credentials dropped),
              // reset staged sets so Cloud re-stages the updated snapshot cleanly without mixing old members.
              this.ctx.storage.sql.exec("DELETE FROM staged_accounts");
              this.ctx.storage.sql.exec("DELETE FROM staged_credentials");
              this.ctx.storage.sql.exec("DELETE FROM staged_reservations");
            }
            this.ctx.storage.sql.exec(
              `UPDATE authority_state
               SET staged_month_start_ms = ?, staged_expected_accounts = ?, staged_expected_credentials = ?,
                   staged_expected_reservations = ?, updated_at_ms = ?
               WHERE id = 1`,
              monthStart,
              nextExpAccts,
              nextExpCreds,
              nextExpRes,
              nowMs
            );
          } else {
            this.ctx.storage.sql.exec("DELETE FROM staged_accounts");
            this.ctx.storage.sql.exec("DELETE FROM staged_credentials");
            this.ctx.storage.sql.exec("DELETE FROM staged_reservations");
            this.ctx.storage.sql.exec(
              `UPDATE authority_state
               SET staged_epoch = ?, staged_month_start_ms = ?, staged_expected_accounts = ?,
                   staged_expected_credentials = ?, staged_expected_reservations = ?, updated_at_ms = ?
               WHERE id = 1`,
              req.authority_epoch,
              monthStart,
              req.expected_accounts ?? null,
              req.expected_credentials ?? null,
              req.expected_reservations ?? null,
              nowMs
            );
          }
        }
        return { status: 200, state: this.snapshot() };
      }

      // Advance epoch (req.authority_epoch > cur.authority_epoch); keep auth_source intact so in-flight requests continue seamlessly.
      this.ctx.storage.sql.exec("DELETE FROM staged_accounts");
      this.ctx.storage.sql.exec("DELETE FROM staged_credentials");
      this.ctx.storage.sql.exec("DELETE FROM staged_reservations");
      if (req.target_mode === "relay") {
        const monthStart = req.month_start_ms ?? curMonthStart;
        if (monthStart !== curMonthStart) {
          return { status: 409, error: "month_rolled_over" };
        }
        this.ctx.storage.sql.exec(
          `UPDATE authority_state
           SET mode = 'paused', authority_epoch = ?, staged_epoch = ?, staged_month_start_ms = ?,
               staged_expected_accounts = ?, staged_expected_credentials = ?, staged_expected_reservations = ?, updated_at_ms = ?
           WHERE id = 1`,
          req.authority_epoch,
          req.authority_epoch,
          monthStart,
          req.expected_accounts ?? null,
          req.expected_credentials ?? null,
          req.expected_reservations ?? null,
          nowMs
        );
      } else {
        this.ctx.storage.sql.exec(
          `UPDATE authority_state
           SET mode = 'paused', authority_epoch = ?, staged_epoch = NULL, staged_month_start_ms = NULL,
               staged_expected_accounts = NULL, staged_expected_credentials = NULL, staged_expected_reservations = NULL,
               updated_at_ms = ?
           WHERE id = 1`,
          req.authority_epoch,
          nowMs
        );
      }
      return { status: 200, state: this.snapshot() };
    });
  }

  async beginProjectionBatch(req: {
    subjects: string[];
    handoff_epoch?: number;
    handoff_month_start_ms?: number;
    init_authority_epoch?: number;
  }): Promise<{ ok: boolean; status?: number; error?: string; auth_state: AuthorityStateSnapshot }> {
    const nowMs = Date.now();
    const curMonthStart = utcMonthStartMs(nowMs);

    return this.ctx.storage.transactionSync(() => {
      const cur = this.loadRow();
      if (req.handoff_epoch !== undefined) {
        if (
          cur.mode !== "paused" ||
          cur.authority_epoch !== req.handoff_epoch ||
          cur.staged_epoch !== req.handoff_epoch
        ) {
          return { ok: false, status: 409, error: "stale_epoch", auth_state: this.snapshot() };
        }
        if (req.handoff_month_start_ms !== undefined) {
          if (
            req.handoff_month_start_ms !== curMonthStart ||
            (cur.staged_month_start_ms !== null && req.handoff_month_start_ms !== cur.staged_month_start_ms)
          ) {
            return { ok: false, status: 409, error: "month_rolled_over", auth_state: this.snapshot() };
          }
        }
      }

      if (req.init_authority_epoch !== undefined) {
        if (
          req.init_authority_epoch < cur.authority_epoch ||
          (cur.mode !== "relay" && req.init_authority_epoch <= cur.authority_epoch)
        ) {
          return { ok: false, status: 409, error: "stale_epoch", auth_state: this.snapshot() };
        }
      }

      for (const subject of req.subjects) {
        this.ctx.storage.sql.exec("INSERT OR IGNORE INTO known_subjects (subject) VALUES (?)", subject);
      }
      return { ok: true, auth_state: this.snapshot() };
    });
  }

  async recordStagedBatch(req: {
    staged_epoch: number;
    subjects: string[];
    key_hashes: string[];
    reservation_ids?: string[];
  }): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      const cur = this.loadRow();
      if (cur.mode !== "paused" || cur.staged_epoch !== req.staged_epoch) return;
      for (const subject of req.subjects) {
        this.ctx.storage.sql.exec("INSERT OR IGNORE INTO staged_accounts (subject) VALUES (?)", subject);
      }
      for (const keyHash of req.key_hashes) {
        this.ctx.storage.sql.exec("INSERT OR IGNORE INTO staged_credentials (key_hash) VALUES (?)", keyHash);
      }
      for (const reservationId of req.reservation_ids ?? []) {
        this.ctx.storage.sql.exec(
          "INSERT OR IGNORE INTO staged_reservations (reservation_id) VALUES (?)",
          reservationId
        );
      }
    });
  }

  async beginDrain(
    authorityEpoch: number,
    extraSubjects: string[]
  ): Promise<{ status: number; error?: string; subjects?: string[]; already_completed?: boolean }> {
    return this.ctx.storage.transactionSync(() => {
      const cur = this.loadRow();
      if (authorityEpoch < cur.authority_epoch) {
        return { status: 409, error: "stale_epoch" };
      }
      if (cur.mode === "cloud" && cur.authority_epoch === authorityEpoch && cur.drained_epoch === authorityEpoch) {
        return { status: 200, already_completed: true, subjects: [] };
      }
      if (cur.mode !== "paused" || cur.authority_epoch !== authorityEpoch) {
        return { status: 409, error: "invalid_authority_state" };
      }
      for (const subject of extraSubjects) {
        this.ctx.storage.sql.exec("INSERT OR IGNORE INTO known_subjects (subject) VALUES (?)", subject);
      }
      const rows = this.ctx.storage.sql.exec<{ subject: string }>("SELECT subject FROM known_subjects").toArray();
      return { status: 200, subjects: rows.map((r) => r.subject) };
    });
  }

  async completeDrain(authorityEpoch: number): Promise<{ status: number; error?: string; state?: AuthorityStateSnapshot }> {
    return this.ctx.storage.transactionSync(() => {
      const cur = this.loadRow();
      if (cur.authority_epoch !== authorityEpoch || cur.mode !== "paused") {
        return { status: 409, error: "stale_epoch" };
      }
      this.ctx.storage.sql.exec(
        "UPDATE authority_state SET drained_epoch = ?, updated_at_ms = ? WHERE id = 1",
        authorityEpoch,
        Date.now()
      );
      return { status: 200, state: this.snapshot() };
    });
  }

  async activate(
    targetMode: "relay" | "cloud",
    authorityEpoch: number
  ): Promise<{ status: number; error?: string; state?: AuthorityStateSnapshot }> {
    const nowMs = Date.now();
    const curMonthStart = utcMonthStartMs(nowMs);

    return this.ctx.storage.transactionSync(() => {
      const cur = this.loadRow();
      if (authorityEpoch < cur.authority_epoch) {
        return { status: 409, error: "stale_epoch" };
      }
      if (cur.mode === targetMode && cur.authority_epoch === authorityEpoch) {
        return { status: 200, state: this.snapshot() };
      }
      if (cur.mode !== "paused" || cur.authority_epoch !== authorityEpoch) {
        return { status: 409, error: "invalid_authority_state" };
      }

      if (targetMode === "relay") {
        if (cur.staged_epoch !== authorityEpoch) {
          return { status: 409, error: "staging_incomplete" };
        }
        if (cur.staged_month_start_ms === null || cur.staged_month_start_ms !== curMonthStart) {
          return { status: 409, error: "month_rolled_over" };
        }
        const appliedAccounts = this.ctx.storage.sql
          .exec<{ c: number }>("SELECT COUNT(*) AS c FROM staged_accounts")
          .one().c;
        const appliedCreds = this.ctx.storage.sql
          .exec<{ c: number }>("SELECT COUNT(*) AS c FROM staged_credentials")
          .one().c;
        const appliedReservations = this.ctx.storage.sql
          .exec<{ c: number }>("SELECT COUNT(*) AS c FROM staged_reservations")
          .one().c;
        if (
          (cur.staged_expected_accounts !== null && appliedAccounts !== cur.staged_expected_accounts) ||
          (cur.staged_expected_credentials !== null && appliedCreds !== cur.staged_expected_credentials) ||
          (cur.staged_expected_reservations !== null && appliedReservations !== cur.staged_expected_reservations)
        ) {
          return { status: 409, error: "staging_incomplete" };
        }
        this.ctx.storage.sql.exec(
          "UPDATE authority_state SET mode = 'relay', auth_source = 'local', updated_at_ms = ? WHERE id = 1",
          nowMs
        );
        return { status: 200, state: this.snapshot() };
      }

      if (cur.drained_epoch !== authorityEpoch) {
        return { status: 409, error: "drain_incomplete" };
      }
      this.ctx.storage.sql.exec(
        "UPDATE authority_state SET mode = 'cloud', auth_source = 'cloud', updated_at_ms = ? WHERE id = 1",
        nowMs
      );
      return { status: 200, state: this.snapshot() };
    });
  }
}

export class CredentialDurableObject extends DurableObject<Env> {
  private cached: CredentialRow | null | undefined = undefined;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS credential_projection (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          key_hash TEXT NOT NULL,
          subject TEXT NOT NULL,
          scope TEXT,
          expires_at_ms INTEGER,
          max_transfer_bytes INTEGER,
          revoked INTEGER NOT NULL,
          revision INTEGER NOT NULL,
          updated_at_ms INTEGER NOT NULL
        );
      `);
      const cols = this.ctx.storage.sql
        .exec<{ name: string; notnull: number }>("PRAGMA table_info(credential_projection)")
        .toArray();
      const scopeCol = cols.find((c) => c.name === "scope");
      if (scopeCol && scopeCol.notnull !== 0) {
        this.ctx.storage.sql.exec(`
          CREATE TABLE credential_projection_v2 (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            key_hash TEXT NOT NULL,
            subject TEXT NOT NULL,
            scope TEXT,
            expires_at_ms INTEGER,
            max_transfer_bytes INTEGER,
            revoked INTEGER NOT NULL,
            revision INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
          );
          INSERT INTO credential_projection_v2
            SELECT id, key_hash, subject, scope, expires_at_ms, max_transfer_bytes, revoked, revision, updated_at_ms
            FROM credential_projection;
          DROP TABLE credential_projection;
          ALTER TABLE credential_projection_v2 RENAME TO credential_projection;
        `);
      }
    });
  }

  private load(): CredentialRow | null {
    if (this.cached !== undefined) return this.cached;
    const rows = this.ctx.storage.sql
      .exec<CredentialRow>(
        "SELECT key_hash, subject, scope, expires_at_ms, max_transfer_bytes, revoked, revision, updated_at_ms FROM credential_projection WHERE id = 1"
      )
      .toArray();
    this.cached = rows[0] ?? null;
    return this.cached;
  }

  async applyProjection(event: CredentialProjectionEvent): Promise<ProjectionApplyResult> {
    const nowMs = Date.now();
    const cur = this.load();
    const nextRevoked = event.revoked ? 1 : 0;

    if (cur) {
      if (event.revision < cur.revision) {
        return { kind: "credential", applied: false, reason: "stale_revision" };
      }
      if (event.revision === cur.revision) {
        if (nextRevoked === 1 && cur.revoked === 0) {
          this.ctx.storage.sql.exec(
            "UPDATE credential_projection SET revoked = 1, updated_at_ms = ? WHERE id = 1",
            nowMs
          );
          this.cached = { ...cur, revoked: 1, updated_at_ms: nowMs };
          return { kind: "credential", applied: true };
        }
        return { kind: "credential", applied: false, reason: "duplicate_revision" };
      }
    }

    const updated: CredentialRow = {
      key_hash: event.key_hash,
      subject: event.subject,
      scope: event.scope,
      expires_at_ms: event.expires_at_ms,
      max_transfer_bytes: event.max_transfer_bytes,
      revoked: nextRevoked,
      revision: event.revision,
      updated_at_ms: nowMs,
    };
    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO credential_projection (
        id, key_hash, subject, scope, expires_at_ms, max_transfer_bytes, revoked, revision, updated_at_ms
      ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)`,
      updated.key_hash,
      updated.subject,
      updated.scope,
      updated.expires_at_ms,
      updated.max_transfer_bytes,
      updated.revoked,
      updated.revision,
      updated.updated_at_ms
    );
    this.cached = updated;
    return { kind: "credential", applied: true };
  }

  async verifyCredential(nowMs = Date.now()): Promise<AccessKeyResult> {
    const cur = this.load();
    if (!cur || cur.revoked === 1) {
      return { allowed: false, status: 401, error: "unauthorized" };
    }
    if (cur.expires_at_ms !== null && nowMs >= cur.expires_at_ms) {
      return { allowed: false, status: 401, error: "unauthorized" };
    }
    if (!hasRelayScope(cur.scope)) {
      return { allowed: false, status: 403, error: "forbidden" };
    }
    return {
      allowed: true,
      status: 200,
      subject: cur.subject,
      ...(cur.max_transfer_bytes !== null && cur.max_transfer_bytes > 0
        ? { maxTransferBytes: cur.max_transfer_bytes }
        : {}),
      cloudKeyHash: cur.key_hash,
    };
  }
}

export class AccountDurableObject extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS account_state (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          subject TEXT NOT NULL,
          quota_bytes INTEGER NOT NULL,
          revision INTEGER NOT NULL,
          month_start_ms INTEGER NOT NULL,
          used_bytes INTEGER NOT NULL,
          authority_epoch INTEGER NOT NULL DEFAULT 0,
          local_deduction_enabled INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS reservations (
          reservation_id TEXT PRIMARY KEY,
          subject TEXT NOT NULL,
          month_start_ms INTEGER NOT NULL,
          bytes INTEGER NOT NULL,
          status TEXT NOT NULL,
          created_at_ms INTEGER NOT NULL,
          next_attempt_ms INTEGER,
          retry_delay_ms INTEGER NOT NULL,
          retry_count INTEGER NOT NULL DEFAULT 0,
          expires_at_ms INTEGER,
          releasable INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS reservations_due
          ON reservations (next_attempt_ms)
          WHERE status = 'pending' AND next_attempt_ms IS NOT NULL;
      `);
      const cols = this.ctx.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(account_state)")
        .toArray();
      if (!cols.some((c) => c.name === "authority_epoch")) {
        this.ctx.storage.sql.exec(
          "ALTER TABLE account_state ADD COLUMN authority_epoch INTEGER NOT NULL DEFAULT 0"
        );
      }
      if (!cols.some((c) => c.name === "local_deduction_enabled")) {
        this.ctx.storage.sql.exec(
          "ALTER TABLE account_state ADD COLUMN local_deduction_enabled INTEGER NOT NULL DEFAULT 0"
        );
      }
      const resCols = this.ctx.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(reservations)")
        .toArray();
      if (!resCols.some((c) => c.name === "expires_at_ms")) {
        this.ctx.storage.sql.exec("ALTER TABLE reservations ADD COLUMN expires_at_ms INTEGER");
      }
      if (!resCols.some((c) => c.name === "releasable")) {
        this.ctx.storage.sql.exec("ALTER TABLE reservations ADD COLUMN releasable INTEGER NOT NULL DEFAULT 0");
      }
      if (!resCols.some((c) => c.name === "retry_count")) {
        this.ctx.storage.sql.exec("ALTER TABLE reservations ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0");
      }
      this.ctx.storage.sql.exec(
        "CREATE INDEX IF NOT EXISTS reservations_held ON reservations (month_start_ms) WHERE status = 'held'"
      );
    });
  }

  private get settleDelayMs(): number {
    const raw = this.env.QUOTA_SETTLE_DELAY_MS;
    if (!raw) return DEFAULT_SETTLE_DELAY_MS;
    const n = Number.parseInt(raw.trim(), 10);
    return Number.isFinite(n) && n >= 0 ? n : DEFAULT_SETTLE_DELAY_MS;
  }

  private loadAccount(): AccountRow | null {
    const rows = this.ctx.storage.sql
      .exec<AccountRow>(
        "SELECT subject, quota_bytes, revision, month_start_ms, used_bytes, authority_epoch, local_deduction_enabled FROM account_state WHERE id = 1"
      )
      .toArray();
    return rows[0] ?? null;
  }

  private async scheduleNextAlarm(): Promise<void> {
    const duePending = this.ctx.storage.sql
      .exec<{ m: number | null }>(
        "SELECT MIN(next_attempt_ms) AS m FROM reservations WHERE status = 'pending' AND next_attempt_ms IS NOT NULL"
      )
      .one().m;
    const dueCleanup = this.ctx.storage.sql
      .exec<{ m: number | null }>(
        `SELECT MIN(
          CASE
            WHEN expires_at_ms IS NOT NULL AND expires_at_ms > (created_at_ms + ?)
              THEN expires_at_ms
            ELSE created_at_ms + ?
          END
        ) AS m
         FROM reservations
         WHERE status IN ('settled', 'released')`,
        SETTLED_RETENTION_MS,
        SETTLED_RETENTION_MS
      )
      .one().m;
    const due =
      duePending === null
        ? dueCleanup
        : dueCleanup === null
          ? duePending
          : Math.min(duePending, dueCleanup);
    if (due === null) {
      await this.ctx.storage.deleteAlarm();
      return;
    }
    await this.ctx.storage.setAlarm(Math.max(due, Date.now()));
  }

  async applyProjection(event: AccountProjectionEvent): Promise<ProjectionApplyResult> {
    const curMonthStart = utcMonthStartMs(Date.now());
    return this.ctx.storage.transactionSync(() => {
      const cur = this.loadAccount();
      if (!cur) {
        const initEpoch = event.init_authority_epoch ?? 0;
        const initEnabled = event.init_authority_epoch !== undefined ? 1 : 0;
        this.ctx.storage.sql.exec(
          `INSERT INTO account_state (
            id, subject, quota_bytes, revision, month_start_ms, used_bytes, authority_epoch, local_deduction_enabled
          ) VALUES (1, ?, ?, ?, ?, 0, ?, ?)`,
          event.subject,
          event.quota_bytes,
          event.revision,
          curMonthStart,
          initEpoch,
          initEnabled
        );
        return { kind: "account", applied: true };
      }

      if (event.revision < cur.revision) {
        return { kind: "account", applied: false, reason: "stale_revision" };
      }
      if (event.revision === cur.revision) {
        return { kind: "account", applied: false, reason: "duplicate_revision" };
      }

      // Ordinary plan updates never mutate used_bytes, month_start_ms, authority_epoch, or local_deduction_enabled.
      this.ctx.storage.sql.exec(
        "UPDATE account_state SET subject = ?, quota_bytes = ?, revision = ? WHERE id = 1",
        event.subject,
        event.quota_bytes,
        event.revision
      );
      return { kind: "account", applied: true };
    });
  }

  async applyHandoffSnapshot(event: AccountProjectionEvent): Promise<ProjectionApplyResult> {
    if (event.handoff_epoch === undefined || event.month_start_ms === undefined || event.used_bytes === undefined) {
      return { kind: "account", applied: false, reason: "invalid_handoff_snapshot" };
    }
    const handoffEpoch = event.handoff_epoch;
    const curMonthStart = utcMonthStartMs(Date.now());
    const snapMonthStart = event.month_start_ms < curMonthStart ? curMonthStart : event.month_start_ms;
    const snapUsedBytes = event.month_start_ms < curMonthStart ? 0 : event.used_bytes;

    return this.ctx.storage.transactionSync(() => {
      const pendingCount = this.ctx.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status IN ('pending', 'held')")
        .one().c;
      if (pendingCount > 0) {
        return { kind: "account", applied: false, reason: "pending_reservations_exist" };
      }

      const cur = this.loadAccount();
      if (cur) {
        if (handoffEpoch < cur.authority_epoch) {
          return { kind: "account", applied: false, reason: "stale_epoch" };
        }
        if (handoffEpoch === cur.authority_epoch && cur.local_deduction_enabled === 1) {
          return { kind: "account", applied: false, reason: "duplicate_epoch" };
        }
      }

      // Do not allow an older plan revision in a handoff snapshot to overwrite a newer applied quota_bytes.
      const nextQuotaBytes = cur && event.revision < cur.revision ? cur.quota_bytes : event.quota_bytes;
      const nextRevision = cur ? Math.max(cur.revision, event.revision) : event.revision;

      this.ctx.storage.sql.exec(
        `INSERT OR REPLACE INTO account_state (
          id, subject, quota_bytes, revision, month_start_ms, used_bytes, authority_epoch, local_deduction_enabled
        ) VALUES (1, ?, ?, ?, ?, ?, ?, 1)`,
        event.subject,
        nextQuotaBytes,
        nextRevision,
        snapMonthStart,
        snapUsedBytes,
        handoffEpoch
      );
      return { kind: "account", applied: true };
    });
  }

  async applyHandoffReservation(
    event: ReservationProjectionEvent,
    handoffEpoch: number
  ): Promise<ProjectionApplyResult> {
    const nowMs = Date.now();
    const res = this.ctx.storage.transactionSync((): ProjectionApplyResult => {
      const cur = this.loadAccount();
      if (cur && handoffEpoch < cur.authority_epoch) {
        return { kind: "reservation", applied: false, reason: "stale_epoch" };
      }

      const existing = this.ctx.storage.sql
        .exec<ReservationRow>("SELECT * FROM reservations WHERE reservation_id = ?", event.reservation_id)
        .toArray()[0];
      if (existing) {
        if (
          existing.subject === event.subject &&
          existing.month_start_ms === event.month_start_ms &&
          existing.bytes === event.bytes
        ) {
          if (
            event.expires_at_ms !== undefined &&
            event.expires_at_ms !== null &&
            (existing.expires_at_ms === null || event.expires_at_ms > existing.expires_at_ms)
          ) {
            this.ctx.storage.sql.exec(
              "UPDATE reservations SET expires_at_ms = ? WHERE reservation_id = ?",
              event.expires_at_ms,
              event.reservation_id
            );
          }
          return { kind: "reservation", applied: true };
        }
        return { kind: "reservation", applied: false, reason: "reservation_conflict" };
      }

      // Imported reservations are already reflected in the frozen monthly snapshot used_bytes,
      // so record them as settled deduplication entries without deducting or enqueueing settlement.
      this.ctx.storage.sql.exec(
        `INSERT INTO reservations (
          reservation_id, subject, month_start_ms, bytes, status, created_at_ms, next_attempt_ms, retry_delay_ms, expires_at_ms
        ) VALUES (?, ?, ?, ?, 'settled', ?, NULL, 0, ?)`,
        event.reservation_id,
        event.subject,
        event.month_start_ms,
        event.bytes,
        nowMs,
        event.expires_at_ms ?? null
      );
      return { kind: "reservation", applied: true };
    });
    if (res.applied) {
      await this.scheduleNextAlarm();
    }
    return res;
  }

  async reserveQuota(req: ReserveQuotaRequest): Promise<ReserveQuotaResult> {
    const nowMs = Date.now();
    const curMonthStart = utcMonthStartMs(nowMs);
    const settleDelay = this.settleDelayMs;

    const outcome = this.ctx.storage.transactionSync((): ReserveQuotaResult => {
      const acct = this.loadAccount();
      if (!acct || acct.local_deduction_enabled !== 1 || acct.authority_epoch !== req.authority_epoch) {
        return {
          reserved: false,
          status: 503,
          error: "quota_handoff_in_progress",
          retry_after_sec: 5,
        };
      }

      const existing = this.ctx.storage.sql
        .exec<ReservationRow>("SELECT * FROM reservations WHERE reservation_id = ?", req.reservation_id)
        .toArray()[0];
      if (existing) {
        // Authoritative billing month belongs solely to the ledger that committed this reservation_id;
        // do not reject cross-UTC-month retries whose unconfirmed intent carried a different month.
        if (existing.subject === req.subject && existing.bytes === req.bytes &&
            existing.releasable === Number(Boolean(req.releasable)) && existing.status !== "released") {
          return { reserved: true, deduplicated: true, month_start_ms: existing.month_start_ms };
        }
        return { reserved: false, status: 409, error: "reservation_conflict" };
      }

      if (req.releasable && (!req.expires_at_ms || req.expires_at_ms <= nowMs)) {
        return { reserved: false, status: 400, error: "expired" };
      }

      let acctMonthStart = acct.month_start_ms;
      let acctUsed = acct.used_bytes;
      if (acctMonthStart < curMonthStart) {
        acctMonthStart = curMonthStart;
        acctUsed = 0;
      }

      const heldBytes = this.ctx.storage.sql.exec<{ n: number }>(
        "SELECT COALESCE(SUM(bytes), 0) AS n FROM reservations WHERE status = 'held' AND month_start_ms = ?",
        acctMonthStart
      ).one().n;
      if (acctUsed + heldBytes + req.bytes > acct.quota_bytes) {
        if (acctMonthStart !== acct.month_start_ms) {
          this.ctx.storage.sql.exec(
            "UPDATE account_state SET month_start_ms = ?, used_bytes = ? WHERE id = 1",
            acctMonthStart,
            acctUsed
          );
        }
        const retryAfterSec = Math.max(1, Math.ceil((nextUtcMonthStartMs(acctMonthStart) - nowMs) / 1000));
        return {
          reserved: false,
          status: 429,
          error: "monthly_quota_exceeded",
          retry_after_sec: retryAfterSec,
        };
      }

      this.ctx.storage.sql.exec(
        "UPDATE account_state SET month_start_ms = ?, used_bytes = ? WHERE id = 1",
        acctMonthStart,
        acctUsed + (req.releasable ? 0 : req.bytes)
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO reservations (
          reservation_id, subject, month_start_ms, bytes, status, created_at_ms, next_attempt_ms, retry_delay_ms, expires_at_ms, releasable
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        req.reservation_id,
        req.subject,
        acctMonthStart,
        req.bytes,
        req.releasable ? "held" : "pending",
        nowMs,
        req.releasable ? null : nowMs + settleDelay,
        INITIAL_SETTLE_RETRY_MS,
        req.expires_at_ms ?? null,
        Number(Boolean(req.releasable))
      );
      return { reserved: true, deduplicated: false, month_start_ms: acctMonthStart };
    });

    if (outcome.reserved && !outcome.deduplicated && !req.releasable) {
      await this.scheduleNextAlarm();
    }
    return outcome;
  }

  async finishReservedQuota(req: FinishReservedQuotaRequest): Promise<boolean> {
    const nowMs = Date.now();
    const done = this.ctx.storage.transactionSync(() => {
      // Phase 1 commits exactly one complete chunk, so the final amount is zero or the full hold.
      if (req.committed_bytes !== 0 && req.committed_bytes !== req.bytes) return false;
      const row = this.ctx.storage.sql.exec<ReservationRow>(
        "SELECT * FROM reservations WHERE reservation_id = ?", req.reservation_id
      ).toArray()[0];
      if (!row) {
        if (req.month_start_ms !== null) {
          // Held and pending rows are never collected. After receipt retention, a
          // missing confirmed hold means this mailbox decision already finished.
          return req.expires_at_ms + SETTLED_RETENTION_MS <= nowMs;
        }
        if (req.committed_bytes !== 0) return false;
        // Fence a create RPC that may still be in transit when an unconfirmed intent is cancelled.
        if (nowMs < req.expires_at_ms) {
          this.ctx.storage.sql.exec(
            `INSERT INTO reservations (
              reservation_id, subject, month_start_ms, bytes, status, created_at_ms, retry_delay_ms, expires_at_ms, releasable
            ) VALUES (?, ?, 0, ?, 'released', ?, 0, ?, 1)`,
            req.reservation_id, req.subject, req.bytes, nowMs, req.expires_at_ms
          );
        }
        return true;
      }
      if (row.releasable !== 1 || row.subject !== req.subject || row.bytes !== req.bytes ||
          (req.month_start_ms !== null && row.month_start_ms !== req.month_start_ms)) return false;
      if (row.status !== "held") {
        return req.committed_bytes === 0 ? row.status === "released" : row.status !== "released";
      }
      if (req.committed_bytes > 0) {
        this.ctx.storage.sql.exec(
          "UPDATE account_state SET used_bytes = used_bytes + ? WHERE id = 1 AND month_start_ms = ?",
          req.committed_bytes, row.month_start_ms
        );
      }
      this.ctx.storage.sql.exec(
        "UPDATE reservations SET status = ?, next_attempt_ms = ? WHERE reservation_id = ?",
        req.committed_bytes > 0 ? "pending" : "released",
        req.committed_bytes > 0 ? nowMs + this.settleDelayMs : null,
        row.reservation_id
      );
      return true;
    });
    if (done) await this.scheduleNextAlarm();
    return done;
  }

  private async settleRows(rows: ReservationRow[]): Promise<{ ok: boolean; settled: number; conflict: number }> {
    const settleUrl = resolveCloudSettleUrl(this.env);
    const verifySecret = (this.env.CLOUD_VERIFY_SECRET ?? "").trim();
    if (!settleUrl || !verifySecret || rows.length === 0) {
      return { ok: false, settled: 0, conflict: 0 };
    }

    try {
      const send = cloudFetcher(this.env);
      const response = await send(settleUrl, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${verifySecret}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          entries: rows.map((row) => ({
            reservation_id: row.reservation_id,
            subject: row.subject,
            month_start_ms: row.month_start_ms,
            bytes: row.bytes,
          })),
        }),
        signal: AbortSignal.timeout(SETTLE_TIMEOUT_MS),
      });
      if (!response.ok) return { ok: false, settled: 0, conflict: 0 };

      const parsed = (await response.json()) as {
        results?: Array<{ reservation_id?: unknown; status?: unknown }>;
      };
      if (!Array.isArray(parsed?.results)) return { ok: false, settled: 0, conflict: 0 };

      let settledCount = 0;
      let conflictCount = 0;
      this.ctx.storage.transactionSync(() => {
        for (const item of parsed.results!) {
          if (typeof item?.reservation_id !== "string") continue;
          if (item.status === "settled") {
            const res = this.ctx.storage.sql.exec(
              "UPDATE reservations SET status = 'settled', next_attempt_ms = NULL WHERE reservation_id = ? AND status = 'pending'",
              item.reservation_id
            );
            if (res.rowsWritten > 0) settledCount++;
          } else if (item.status === "conflict") {
            const res = this.ctx.storage.sql.exec(
              "UPDATE reservations SET status = 'conflict', next_attempt_ms = NULL WHERE reservation_id = ? AND status = 'pending'",
              item.reservation_id
            );
            if (res.rowsWritten > 0) conflictCount++;
          }
        }
      });
      if (settledCount > 0 || conflictCount > 0) {
        console.info({
          relay_step: "quota_settle",
          settled_count: settledCount,
          conflict_count: conflictCount,
        });
      }
      return { ok: true, settled: settledCount, conflict: conflictCount };
    } catch {
      return { ok: false, settled: 0, conflict: 0 };
    }
  }

  async pauseAndDrain(authorityEpoch: number): Promise<DrainAccountResult> {
    const stale = this.ctx.storage.transactionSync(() => {
      const acct = this.loadAccount();
      if (acct) {
        if (authorityEpoch < acct.authority_epoch) return true;
        this.ctx.storage.sql.exec(
          "UPDATE account_state SET authority_epoch = ?, local_deduction_enabled = 0 WHERE id = 1",
          authorityEpoch
        );
      }
      return false;
    });

    if (stale) {
      const pending = this.ctx.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status IN ('pending', 'held')")
        .one().c;
      const conflict = this.ctx.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status = 'conflict'")
        .one().c;
      return { authority_epoch: authorityEpoch, pending_count: pending, conflict_count: conflict, stale: true };
    }

    for (;;) {
      const batch = this.ctx.storage.sql
        .exec<ReservationRow>(
          `SELECT reservation_id, subject, month_start_ms, bytes, status, created_at_ms, next_attempt_ms, retry_delay_ms
           FROM reservations
           WHERE status = 'pending'
           ORDER BY created_at_ms ASC
           LIMIT ?`,
          SETTLE_BATCH_SIZE
        )
        .toArray();
      if (batch.length === 0) break;

      const res = await this.settleRows(batch);
      if (!res.ok || res.settled === 0) break;
    }

    await this.scheduleNextAlarm();
    const pendingCount = this.ctx.storage.sql
      .exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status IN ('pending', 'held')")
      .one().c;
    const conflictCount = this.ctx.storage.sql
      .exec<{ c: number }>("SELECT COUNT(*) AS c FROM reservations WHERE status = 'conflict'")
      .one().c;
    return {
      authority_epoch: authorityEpoch,
      pending_count: pendingCount,
      conflict_count: conflictCount,
    };
  }

  override async alarm(): Promise<void> {
    const nowMs = Date.now();
    this.ctx.storage.sql.exec(
      `DELETE FROM reservations
       WHERE status IN ('settled', 'released')
         AND (
           (expires_at_ms IS NOT NULL AND expires_at_ms <= ? AND created_at_ms <= ?)
           OR (expires_at_ms IS NULL AND created_at_ms <= ?)
         )`,
      nowMs,
      nowMs - SETTLED_RETENTION_MS,
      nowMs - SETTLED_RETENTION_MS
    );

    const due = this.ctx.storage.sql
      .exec<ReservationRow>(
        `SELECT reservation_id, subject, month_start_ms, bytes, status, created_at_ms, next_attempt_ms, retry_delay_ms, retry_count
         FROM reservations
         WHERE status = 'pending' AND next_attempt_ms IS NOT NULL AND next_attempt_ms <= ?
         ORDER BY created_at_ms ASC
         LIMIT ?`,
        nowMs,
        SETTLE_BATCH_SIZE
      )
      .toArray();

    if (due.length > 0) {
      let maxRetryCount = 0;
      let maxDelayMs = 0;
      this.ctx.storage.transactionSync(() => {
        for (const row of due) {
          const nextDelay = Math.min(row.retry_delay_ms * 2, MAX_SETTLE_RETRY_MS);
          const nextCount = row.retry_count + 1;
          if (nextCount > maxRetryCount) maxRetryCount = nextCount;
          if (row.retry_delay_ms > maxDelayMs) maxDelayMs = row.retry_delay_ms;
          this.ctx.storage.sql.exec(
            "UPDATE reservations SET next_attempt_ms = ?, retry_delay_ms = ?, retry_count = ? WHERE reservation_id = ? AND status = 'pending'",
            nowMs + row.retry_delay_ms,
            nextDelay,
            nextCount,
            row.reservation_id
          );
        }
      });
      await this.scheduleNextAlarm();
      const res = await this.settleRows(due);
      if (!res.ok) {
        console.warn(JSON.stringify({
          relay_step: "quota_settle_retry",
          pending_batch: due.length,
          max_retry_count: maxRetryCount,
          max_delay_ms: maxDelayMs,
        }));
      }
    }

    await this.scheduleNextAlarm();
  }
}
