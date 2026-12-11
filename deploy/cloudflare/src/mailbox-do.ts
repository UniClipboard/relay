// SPDX-License-Identifier: AGPL-3.0-only

import { DurableObject } from "cloudflare:workers";
import { isPubKeyAllowed, parseAllowedPubKeys, RESERVATION_CANCEL_HEADER, reserveCloudTransfer } from "./auth";
import {
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  decodeBitmap,
  decodeSingleFrame,
  encodeBitmap,
  type Envelope,
  GCM_TAG_SIZE,
  hasBit,
  MAX_CHUNK_SIZE,
  MAX_CHUNKS,
  MAX_ENVELOPE_JSON_BYTES,
  MIN_CHUNK_SIZE,
  newBitmap,
  NONCE_REPLAY_WINDOW_MS,
  normalizeRelayOrigin,
  setBit,
  sha256,
  SINGLE_CHUNK_THRESHOLD,
  timingSafeEqualBytes,
  tokenHashHex,
  utf8Bytes,
  validHex64,
  validMailboxId,
  validTransferId,
  verifyOwnerAuth,
  VERSION,
} from "./crypto";
import { timeRelayStep } from "./latency";
import { leaseAccount } from "./lease-do";
import type { ReserveQuotaResult } from "./quota-do";
import {
  hasS3Profile,
  loadS3ConfigForProfile,
  type ObjectMeta,
  parseStorageProfile,
  type PresignedURL,
  resolveStorageProfile,
  S3Client,
  S3Error,
  type StorageProfile,
} from "./s3";

import {
  MAX_SHARED_RECIPIENTS,
  sameSharedPayload,
  SHARED_CANCEL_HEADER,
  SHARED_ENVELOPE_VERSION,
  type SharedBatchRow,
  type SharedDelivery,
  type SharedDeliveryRow,
  type SharedRejection,
  sharedEnvelope,
  sharedObjectScope,
  validSharedDelivery,
} from "./shared-transfer";

const MAX_SHARED_MANIFEST_BYTES = MAX_SHARED_RECIPIENTS * MAX_ENVELOPE_JSON_BYTES;
const SHARED_PENDING = 0;
const SHARED_ACCEPTED = 1;
const SHARED_REJECTED = 2;
const SHARED_RETRY_MS = 1_000;
const MAX_SHARED_RETRY_MS = 15_000;
const DEFAULT_MAX_TRANSFER_BYTES = 25 * 1024 * 1024;
const DEFAULT_TTL_SEC = 600;
const DEFAULT_MAX_TTL_SEC = 1800;
const DEFAULT_MAX_SENDERS = 64;
const DEFAULT_MAX_TRANSFERS = 32;
const DEFAULT_EVENT_BUFFER = 128;
const MAX_INLINE_UPLOAD_URLS = 16;
const OFFICIAL_RELAY_ORIGIN = "https://relay.uniclipboard.app";
const FALLBACK_UPLOAD_BUDGET = 4 * (MAX_CHUNK_SIZE + GCM_TAG_SIZE);
const FALLBACK_CLEANUP_RETRY_MS = 60_000;
const FALLBACK_CLEANUP_WINDOW_MS = 24 * 60 * 60 * 1_000;
const RESERVED_UPLOAD_CLEANUP_GRACE_MS = 60_000;
const NOTIFICATION_RETRY_MS = 1_000;
const MAX_NOTIFICATION_RETRY_MS = 30_000;
const MAX_INLINE_CIPHERTEXT_BYTES = 64 * 1024;
const MAX_DIRECT_CIPHERTEXT_BYTES = SINGLE_CHUNK_THRESHOLD + GCM_TAG_SIZE;
const MAX_MAILBOX_INLINE_BYTES = 1024 * 1024;
const RESERVED_QUOTA_RETRY_MS = 1_000;
const MAX_RESERVED_QUOTA_RETRY_MS = 60_000;
const MAX_PRE_CANCELS_PER_SENDER = 128;
const MAX_PRE_CANCELS_PER_MAILBOX = 4096;
const INLINE_CONTENT_TYPE = "application/vnd.unic.relay-inline-v1";
const DIRECT_CONTENT_TYPE = "application/vnd.unic.relay-direct-v1";
const INLINE_CAP_HEADER = "X-Unic-Relay-Inline-Max-Bytes";
const DIRECT_CAP_HEADER = "X-Unic-Relay-Direct-Max-Bytes";
const INLINE_SUB_HEADER = "X-Unic-Relay-Subscription-ID";
// An empty base64url availability bitmap contains only A characters.
const HAS_AVAILABLE_CHUNKS = "t.available_b64 GLOB '*[^A]*'";

interface RelayEvent {
  id?: string;
  event: string;
  transfer_id: string;
  envelope?: Envelope;
  chunk_index?: number;
  available_bitmap?: string;
  expires_at_ms?: number;
  notification_id?: string;
  inline_chunk_b64?: string;
  download_grant?: DownloadGrant;
}

type TransferRow = {
  transfer_id: string;
  sender_hash: string;
  envelope_json: string;
  chunk_sizes_json: string;
  available_b64: string;
  total_chunks: number;
  chunk_size: number;
  total_ciphertext_bytes: number;
  expires_at_ms: number;
  storage_profile: string;
  direct_pending: number;
};

type SharedReceiptRow = {
  scope: string;
  manifest_hash: string;
  expires_at_ms: number;
};
type SharedCreate = { sender: SenderRow; payloadHash: string };
type SharedRetry = {
  transfer_id: string;
  next_attempt_ms: number | null;
  retry_delay_ms: number;
};
type SharedPublishJob = SharedRetry & { account_max: number };
type SharedJobTable = "shared_publish_jobs" | "shared_release_jobs";

type CommittedChunk = { size: number; key: string; etag: string; fallback?: true };
type FallbackChunk = { size: number; key: string; fallback: true; staged_etag?: string };
type InlineChunkMeta = { size: number; inline: true };
type ChunkSizes = Record<string, number | CommittedChunk | FallbackChunk | InlineChunkMeta>;
type FallbackCleanupRow = { object_key: string; storage_profile: string; deadline_ms: number };
type DownloadGrant = PresignedURL & { size: number };

type ReservedTransfer = {
  transfer_id: string;
  reservation_id: string;
  subject: string;
  sender_hash: string;
  payload_hash: string;
  bytes: number;
  expires_at_ms: number;
  retain_until_ms: number;
  month_start_ms: number | null;
  upload_key: string | null;
  committed_bytes: number | null;
  terminal: number;
  next_attempt_ms: number | null;
  retry_delay_ms: number;
  official: number;
};

function quotaFailure(result: ReserveQuotaResult): Response {
  const headers = new Headers();
  if (result.retry_after_sec) headers.set("Retry-After", String(result.retry_after_sec));
  return Response.json({ error: result.error ?? "quota_unavailable" }, { status: result.status ?? 503, headers });
}

function allowsUploadFallback(request: Request): boolean {
  return request.headers.get("X-Internal-Official-Node") === "1" || new URL(request.url).origin === OFFICIAL_RELAY_ORIGIN;
}

function isInlineChunkMeta(chunk: ChunkSizes[string] | undefined): chunk is InlineChunkMeta {
  return Boolean(chunk && typeof chunk !== "number" && "inline" in chunk && chunk.inline === true);
}

function isPureInlineTransfer(tr: TransferRow): boolean {
  if (tr.total_chunks !== 1) return false;
  const sizes = readChunkSizes(tr);
  if (!isInlineChunkMeta(sizes["0"])) return false;
  return !Object.values(sizes).some((chunk) => typeof chunk !== "number" && "key" in chunk);
}

function acceptsOctetStream(rawAccept: string | null): boolean {
  if (!rawAccept) return false;
  return rawAccept
    .split(",")
    .some((part) => part.split(";")[0]?.trim().toLowerCase() === "application/octet-stream");
}

function readChunkSizes(tr: TransferRow): ChunkSizes {
  return JSON.parse(tr.chunk_sizes_json) as ChunkSizes;
}

function totalChunkBytes(sizes: ChunkSizes): number {
  return Object.values(sizes).reduce<number>(
    (bytes, chunk) => bytes + (typeof chunk === "number" ? chunk : chunk.size),
    0
  );
}

type SenderRow = {
  token_hash: string;
  max_bytes: number;
};

type EventRow = {
  id: number;
  event: string;
  payload_json: string;
};
type PendingNotification = {
  notification_id: string;
  next_attempt_ms: number;
  retry_delay_ms: number;
  transfer_id: string;
  envelope_json: string;
  available_b64: string;
  expires_at_ms: number;
};

interface WsAttachment {
  subId?: string;
  inline: boolean;
  notifications: boolean;
}

export class MailboxDurableObject extends DurableObject<Env> {
  // Serialize fallback and commit per chunk. Track storage mutations for cleanup.
  private readonly chunkOperations = new Map<string, Map<number, Promise<void> | null>>();
  private readonly deletingTransfers = new Set<string>();
  private readonly fallbackWrites = new Set<string>();
  private fallbackUploadBytes = 0;
  private readonly sharedCreates = new Set<string>();
  private readonly sharedPublishes = new Set<string>();
  private readonly sharedReleases = new Set<string>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
    });
  }

  private ensureSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS senders (
        token_hash TEXT PRIMARY KEY,
        max_bytes INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS transfers_v2 (
        transfer_id TEXT PRIMARY KEY,
        sender_hash TEXT NOT NULL,
        envelope_json TEXT NOT NULL,
        chunk_sizes_json TEXT NOT NULL,
        available_b64 TEXT NOT NULL,
        total_chunks INTEGER NOT NULL,
        chunk_size INTEGER NOT NULL,
        total_ciphertext_bytes INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        storage_profile TEXT NOT NULL DEFAULT 'global',
        direct_pending INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS nonces (
        nonce TEXT PRIMARY KEY,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS notifications (
        notification_id TEXT PRIMARY KEY,
        transfer_id TEXT NOT NULL UNIQUE REFERENCES transfers_v2 (transfer_id) ON DELETE CASCADE,
        next_attempt_ms INTEGER,
        retry_delay_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS pending_notification_deadline
        ON notifications (next_attempt_ms) WHERE next_attempt_ms IS NOT NULL;
      CREATE INDEX IF NOT EXISTS transfer_expiry ON transfers_v2 (expires_at_ms);
      CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces (expires_at_ms);
      CREATE TABLE IF NOT EXISTS fallback_cleanup (
        object_key TEXT PRIMARY KEY,
        storage_profile TEXT NOT NULL,
        next_attempt_ms INTEGER NOT NULL,
        deadline_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS fallback_cleanup_due ON fallback_cleanup (next_attempt_ms);
      CREATE TABLE IF NOT EXISTS transfer_reservations (
        transfer_id TEXT PRIMARY KEY,
        reservation_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        key_hash TEXT NOT NULL DEFAULT '',
        month_start_ms INTEGER NOT NULL,
        bytes INTEGER NOT NULL,
        status TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL DEFAULT 0,
        payload_hash TEXT NOT NULL DEFAULT '',
        official INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS inline_chunks (
        transfer_id TEXT PRIMARY KEY REFERENCES transfers_v2 (transfer_id) ON DELETE CASCADE,
        ciphertext BLOB NOT NULL
      );
      CREATE TABLE IF NOT EXISTS reserved_transfers (
        transfer_id TEXT PRIMARY KEY,
        reservation_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        sender_hash TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        bytes INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        retain_until_ms INTEGER NOT NULL,
        month_start_ms INTEGER,
        upload_key TEXT,
        committed_bytes INTEGER,
        terminal INTEGER NOT NULL DEFAULT 0,
        next_attempt_ms INTEGER,
        retry_delay_ms INTEGER NOT NULL DEFAULT ${RESERVED_QUOTA_RETRY_MS},
        official INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS reserved_cancellations (
        sender_hash TEXT NOT NULL,
        transfer_id TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        PRIMARY KEY (sender_hash, transfer_id)
      );
      CREATE INDEX IF NOT EXISTS reserved_cancellation_expiry ON reserved_cancellations (expires_at_ms);
      CREATE TABLE IF NOT EXISTS shared_batches (
        transfer_id TEXT PRIMARY KEY,
        manifest_hash TEXT NOT NULL,
        anchor_sender_hash TEXT NOT NULL,
        account_id TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        exclusion_json TEXT,
        published INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS shared_deliveries (
        transfer_id TEXT NOT NULL REFERENCES shared_batches (transfer_id) ON DELETE CASCADE,
        mailbox_id TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        envelope_json TEXT NOT NULL,
        outcome INTEGER NOT NULL,
        rejection_reason TEXT,
        released INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (transfer_id, mailbox_id)
      );
      CREATE TABLE IF NOT EXISTS shared_receipts (
        transfer_id TEXT PRIMARY KEY,
        scope TEXT NOT NULL,
        manifest_hash TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS shared_publish_jobs (
        transfer_id TEXT PRIMARY KEY REFERENCES shared_batches (transfer_id) ON DELETE CASCADE,
        account_max INTEGER NOT NULL,
        next_attempt_ms INTEGER NOT NULL,
        retry_delay_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS shared_release_jobs (
        transfer_id TEXT PRIMARY KEY REFERENCES shared_receipts (transfer_id) ON DELETE CASCADE,
        next_attempt_ms INTEGER,
        retry_delay_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS shared_cancellations (
        sender_hash TEXT NOT NULL,
        transfer_id TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        PRIMARY KEY (sender_hash, transfer_id)
      );
      CREATE INDEX IF NOT EXISTS shared_publish_due ON shared_publish_jobs (next_attempt_ms);
      CREATE INDEX IF NOT EXISTS shared_release_due ON shared_release_jobs (next_attempt_ms);
      CREATE INDEX IF NOT EXISTS shared_cancel_expiry ON shared_cancellations (expires_at_ms);
      CREATE INDEX IF NOT EXISTS shared_batch_expiry ON shared_batches (expires_at_ms);
      CREATE INDEX IF NOT EXISTS shared_receipt_expiry ON shared_receipts (expires_at_ms);
    `);

    const deliveryCols = this.ctx.storage.sql.exec<{ name: string }>(
      "PRAGMA table_info(shared_deliveries)"
    ).toArray();
    if (!deliveryCols.some((column) => column.name === "rejection_reason")) {
      this.ctx.storage.sql.exec("ALTER TABLE shared_deliveries ADD COLUMN rejection_reason TEXT");
    }

    const cols = this.ctx.storage.sql
      .exec<{ name: string }>("PRAGMA table_info(transfers_v2)")
      .toArray();
    if (!cols.some((c) => c.name === "storage_profile")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE transfers_v2 ADD COLUMN storage_profile TEXT NOT NULL DEFAULT 'global'"
      );
    }
    if (!cols.some((c) => c.name === "direct_pending")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE transfers_v2 ADD COLUMN direct_pending INTEGER NOT NULL DEFAULT 0"
      );
    }

    const resCols = this.ctx.storage.sql
      .exec<{ name: string }>("PRAGMA table_info(transfer_reservations)")
      .toArray();
    if (!resCols.some((c) => c.name === "key_hash")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE transfer_reservations ADD COLUMN key_hash TEXT NOT NULL DEFAULT ''"
      );
    }
    if (!resCols.some((c) => c.name === "expires_at_ms")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE transfer_reservations ADD COLUMN expires_at_ms INTEGER NOT NULL DEFAULT 0"
      );
    }
    if (!resCols.some((c) => c.name === "payload_hash")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE transfer_reservations ADD COLUMN payload_hash TEXT NOT NULL DEFAULT ''"
      );
    }
    if (!resCols.some((c) => c.name === "official")) {
      this.ctx.storage.sql.exec("ALTER TABLE transfer_reservations ADD COLUMN official INTEGER NOT NULL DEFAULT 0");
    }
    const reservedCols = this.ctx.storage.sql.exec<{ name: string }>("PRAGMA table_info(reserved_transfers)").toArray();
    if (!reservedCols.some((c) => c.name === "official")) {
      this.ctx.storage.sql.exec("ALTER TABLE reserved_transfers ADD COLUMN official INTEGER NOT NULL DEFAULT 0");
    }
    this.ctx.storage.sql.exec(
      "CREATE INDEX IF NOT EXISTS transfer_reservation_expiry ON transfer_reservations (expires_at_ms)"
    );
  }

  private getS3ClientForProfile(profile: StorageProfile): S3Client | null {
    const cfg = loadS3ConfigForProfile(this.env, profile);
    if (!cfg) return null;
    const r2 = profile === "global" && hasS3Profile(this.env, "global") ? this.env.R2_BUCKET : undefined;
    return new S3Client(cfg, r2);
  }

  private async deleteStoredTransfer(
    mailboxId: string | null,
    transfer: TransferRow,
    reserved = this.getReservedTransfer(transfer.transfer_id)
  ): Promise<boolean> {
    const id = transfer.transfer_id;
    const receipt = this.getSharedReceipt(id);
    if (receipt) {
      this.ctx.storage.transactionSync(() => this.queueSharedReceiptRelease(id, receipt, Date.now()));
      if (mailboxId) await this.kickSharedReleases(mailboxId, [id]);
      return true;
    }
    const shared = this.getSharedBatch(id);
    const operations = this.chunkOperations.get(id);
    this.deletingTransfers.add(id);
    this.chunkOperations.delete(id);
    try {
      const profile = parseStorageProfile(transfer.storage_profile);
      const s3 = !reserved || hasS3Profile(this.env, profile) ? this.getS3ClientForProfile(profile) : null;
      const reservedUploadKey = reserved?.upload_key;
      const nowMs = Date.now();
      const storedKeys = reserved ? this.storedObjectKeys(transfer) : [];
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec("DELETE FROM inline_chunks WHERE transfer_id = ?", id);
        this.ctx.storage.sql.exec("DELETE FROM transfers_v2 WHERE transfer_id = ?", id);
        // Retain the idempotency record until expires_at_ms so delayed create retries after ACK/DELETE cannot re-debit.
        this.ctx.storage.sql.exec(
          "UPDATE transfer_reservations SET status = 'released' WHERE transfer_id = ? AND status = 'committed'",
          id
        );
        if (shared && mailboxId && s3) {
          for (const key of this.storedObjectKeys(transfer)) {
            this.queueObjectCleanup(key, profile, nowMs, nowMs + FALLBACK_CLEANUP_WINDOW_MS);
          }
          const cleanupAt = Math.max(nowMs, transfer.expires_at_ms + RESERVED_UPLOAD_CLEANUP_GRACE_MS);
          for (let index = 0; index < transfer.total_chunks; index++) {
            this.queueObjectCleanup(s3.objectKey(mailboxId, id, index), profile, cleanupAt,
              cleanupAt + FALLBACK_CLEANUP_WINDOW_MS);
          }
        }
        if (reserved) {
          this.terminateReservedTransfer(reserved, nowMs);
          for (const key of storedKeys) {
            this.queueObjectCleanup(key, profile, nowMs, nowMs);
          }
          if (reservedUploadKey) {
            // A grant already in the client's hands can still write after DELETE.
            const cleanupAt = Math.max(nowMs, transfer.expires_at_ms + RESERVED_UPLOAD_CLEANUP_GRACE_MS);
            this.queueObjectCleanup(reservedUploadKey, profile, cleanupAt, cleanupAt);
          }
        }
      });
      const finishing = reserved ? this.flushReservedQuota(id) : Promise.resolve(true);
      if (reserved || shared) await this.scheduleNextAlarm();
      // Removing the operation map prevents new mutations by in-flight handlers.
      if (operations) await Promise.allSettled(operations.values());
      if (reserved) {
        await Promise.all([
          ...storedKeys.map((key) => s3?.deleteObject(key).then(
            () => this.clearFallbackCleanup(key), () => undefined
          )),
          reservedUploadKey && s3 ? s3.deleteObject(reservedUploadKey).catch(() => undefined) : null,
        ]);
      } else if (shared && s3) {
        await Promise.all(this.storedObjectKeys(transfer).map((key) =>
          s3.deleteObject(key).then(() => this.clearFallbackCleanup(key), () => undefined)));
      } else if (!isPureInlineTransfer(transfer) && mailboxId && s3) {
        await this.deleteTransferObjects(s3, mailboxId, transfer);
      }
      return await finishing;
    } finally {
      this.deletingTransfers.delete(id);
    }
  }

  private async withChunkOperation(
    transferId: string,
    index: number,
    run: (operations: Map<number, Promise<void> | null>) => Promise<Response>
  ): Promise<Response> {
    const operations = this.chunkOperations.get(transferId) ?? new Map<number, Promise<void> | null>();
    if (operations.has(index)) return jsonErr(409, "upload_in_progress");
    operations.set(index, null);
    this.chunkOperations.set(transferId, operations);
    try {
      return await run(operations);
    } finally {
      operations.delete(index);
      if (operations.size === 0 && this.chunkOperations.get(transferId) === operations) {
        this.chunkOperations.delete(transferId);
      }
    }
  }

  private cfgInt(raw: string | undefined, fallback: number): number {
    if (!raw) return fallback;
    const n = Number.parseInt(raw, 10);
    return Number.isFinite(n) && n > 0 ? n : fallback;
  }

  private get maxTransferBytes(): number {
    return this.cfgInt(this.env.HYPER_MAX_TRANSFER_BYTES, DEFAULT_MAX_TRANSFER_BYTES);
  }

  private get defaultTtlMs(): number {
    const def = this.cfgInt(this.env.HYPER_DEFAULT_TTL_SEC, DEFAULT_TTL_SEC);
    const max = this.maxTtlMs / 1000;
    return Math.min(def, max) * 1000;
  }

  private get maxTtlMs(): number {
    return this.cfgInt(this.env.HYPER_MAX_TTL_SEC, DEFAULT_MAX_TTL_SEC) * 1000;
  }

  private get maxSenders(): number {
    return this.cfgInt(this.env.HYPER_MAX_SENDERS, DEFAULT_MAX_SENDERS);
  }

  private get maxTransfers(): number {
    return this.cfgInt(this.env.HYPER_MAX_TRANSFERS, DEFAULT_MAX_TRANSFERS);
  }

  private activeWebSockets(): WebSocket[] {
    return this.ctx.getWebSockets().filter((ws) => ws.readyState === WebSocket.OPEN);
  }

  private notificationWebSockets(): WebSocket[] {
    return this.activeWebSockets().filter((ws) => {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      return Boolean(att?.notifications);
    });
  }

  private sendWsFrame(ws: WebSocket, frame: string): boolean {
    try {
      ws.send(frame);
      return true;
    } catch {
      try {
        ws.close(1011, "send_failed");
      } catch {
        // Already closed.
      }
      return false;
    }
  }

  private canDeliverInlineNow(): boolean {
    const sockets = this.activeWebSockets();
    if (sockets.length === 0) return false;
    for (const ws of sockets) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      if (!att?.inline) return false;
    }
    return true;
  }

  private get presignTtlSec(): number {
    return this.cfgInt(this.env.S3_PRESIGN_TTL_SEC, 300);
  }

  private presignTtlFor(nowMs: number, expiresAtMs: number, maxPresignTtlSec?: number): number {
    const remainingSec = Math.floor((expiresAtMs - nowMs) / 1000);
    if (remainingSec <= 0) return 1;
    return Math.min(remainingSec, maxPresignTtlSec ?? this.presignTtlSec);
  }

  private setMailboxId(mailboxId: string): void {
    this.ctx.storage.sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('mailbox_id', ?)", mailboxId);
  }

  private getMailboxId(): string | null {
    const rows = this.ctx.storage.sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = 'mailbox_id'").toArray();
    return rows.length > 0 ? rows[0].v : null;
  }

  private async scheduleNextAlarm(): Promise<void> {
    const candidates: number[] = [];
    const row = this.ctx.storage.sql
      .exec<{
        t: number | null;
        n: number | null;
        f: number | null;
        r: number | null;
        rt: number | null;
        rc: number | null;
        sb: number | null;
        sr: number | null;
        sp: number | null;
        sl: number | null;
        sc: number | null;
      }>(
        `SELECT
           (SELECT MIN(expires_at_ms) FROM transfers_v2) AS t,
           (SELECT MIN(expires_at_ms) FROM nonces) AS n,
           (SELECT MIN(next_attempt_ms) FROM fallback_cleanup) AS f,
           (SELECT MIN(expires_at_ms) FROM transfer_reservations WHERE expires_at_ms > 0) AS r,
           (SELECT MIN(CASE
             WHEN next_attempt_ms IS NOT NULL THEN next_attempt_ms
             WHEN terminal = 1 THEN retain_until_ms
             ELSE expires_at_ms END) FROM reserved_transfers) AS rt,
           (SELECT MIN(expires_at_ms) FROM reserved_cancellations) AS rc,
           (SELECT MIN(expires_at_ms) FROM shared_batches) AS sb,
           (SELECT MIN(expires_at_ms) FROM shared_receipts) AS sr,
           (SELECT MIN(next_attempt_ms) FROM shared_publish_jobs) AS sp,
           (SELECT MIN(next_attempt_ms) FROM shared_release_jobs) AS sl,
           (SELECT MIN(expires_at_ms) FROM shared_cancellations) AS sc`
      )
      .one();
    for (const v of [row.t, row.n, row.f, row.r, row.rt, row.rc, row.sb, row.sr, row.sp, row.sl, row.sc]) {
      if (v !== null) candidates.push(v);
    }
    if (this.notificationWebSockets().length > 0) {
      const { m } = this.ctx.storage.sql.exec<{ m: number | null }>(
        `SELECT MIN(n.next_attempt_ms) AS m FROM notifications n
         JOIN transfers_v2 t ON t.transfer_id = n.transfer_id
         WHERE n.next_attempt_ms IS NOT NULL AND ${HAS_AVAILABLE_CHUNKS}`
      ).one();
      if (m !== null) candidates.push(m);
    }

    if (candidates.length === 0) {
      await this.ctx.storage.deleteAlarm();
      return;
    }
    const earliest = Math.min(...candidates);
    await this.ctx.storage.setAlarm(Math.max(earliest, Date.now()));
  }

  private sweepExpiredReservations(nowMs: number): void {
    this.ctx.storage.sql.exec(
      "DELETE FROM transfer_reservations WHERE (expires_at_ms > 0 AND expires_at_ms <= ?) OR (expires_at_ms = 0 AND created_at_ms <= ?)",
      nowMs,
      nowMs - this.maxTtlMs
    );
    this.ctx.storage.sql.exec(
      "DELETE FROM reserved_transfers WHERE terminal = 1 AND next_attempt_ms IS NULL AND retain_until_ms <= ?",
      nowMs
    );
    this.ctx.storage.sql.exec("DELETE FROM reserved_cancellations WHERE expires_at_ms <= ?", nowMs);
  }

  private sweepExpired(mailboxId: string | null, nowMs: number): Promise<void> {
    this.ctx.storage.sql.exec("DELETE FROM nonces WHERE expires_at_ms <= ?", nowMs);
    this.sweepExpiredReservations(nowMs);
    const expiredTransfers = this.ctx.storage.sql
      .exec<TransferRow>(
        "SELECT * FROM transfers_v2 WHERE expires_at_ms <= ?",
        nowMs
      )
      .toArray();

    const mbId = mailboxId ?? this.getMailboxId();
    const expiredIntents = this.ctx.storage.sql.exec<ReservedTransfer>(
      `SELECT * FROM reserved_transfers r WHERE terminal = 0 AND expires_at_ms <= ?
       AND NOT EXISTS (SELECT 1 FROM transfers_v2 t WHERE t.transfer_id = r.transfer_id)`,
      nowMs
    ).toArray();
    if (expiredTransfers.length === 0 && expiredIntents.length === 0) {
      this.sweepExpiredSharedState(nowMs);
      return Promise.resolve();
    }
    const cleanup = Promise.all([
      ...expiredTransfers.map((tr) => this.deleteStoredTransfer(mbId, tr)),
      ...expiredIntents.map((r) => this.cancelReservedIntent(r, nowMs)),
    ]).then(() => this.sweepExpiredSharedState(nowMs));
    this.ctx.waitUntil(cleanup);
    return cleanup;
  }

  private sweepExpiredSharedState(nowMs: number): void {
    this.ctx.storage.sql.exec("DELETE FROM shared_cancellations WHERE expires_at_ms <= ?", nowMs);
    this.ctx.storage.sql.exec(
      `DELETE FROM shared_batches WHERE expires_at_ms <= ?
       AND NOT EXISTS (SELECT 1 FROM transfers_v2 t WHERE t.transfer_id = shared_batches.transfer_id)`, nowMs
    );
    this.ctx.storage.sql.exec(
      `DELETE FROM shared_receipts WHERE expires_at_ms <= ?
       AND NOT EXISTS (SELECT 1 FROM transfers_v2 t WHERE t.transfer_id = shared_receipts.transfer_id)`, nowMs
    );
  }

  private clearFallbackCleanup(key: string): void {
    this.ctx.storage.sql.exec("DELETE FROM fallback_cleanup WHERE object_key = ?", key);
  }

  private queueObjectCleanup(key: string, profile: StorageProfile, due: number, deadline: number): void {
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO fallback_cleanup VALUES (?, ?, ?, ?)", key, profile, due, deadline
    );
  }

  private async reconcileFallbackCleanup(nowMs: number): Promise<void> {
    const due = this.ctx.storage.sql.exec<FallbackCleanupRow>(
      `SELECT object_key, storage_profile, deadline_ms FROM fallback_cleanup
       WHERE next_attempt_ms <= ? ORDER BY next_attempt_ms LIMIT 32`,
      nowMs
    ).toArray();
    if (due.length === 0) return;
    this.ctx.storage.transactionSync(() => {
      for (const { object_key } of due) {
        this.ctx.storage.sql.exec(
          "UPDATE fallback_cleanup SET next_attempt_ms = ? WHERE object_key = ?",
          nowMs + FALLBACK_CLEANUP_RETRY_MS,
          object_key
        );
      }
    });
    await this.scheduleNextAlarm();
    await Promise.all(due.map(async ({ object_key: key, storage_profile, deadline_ms }) => {
      if (this.fallbackWrites.has(key)) return;
      const profile = parseStorageProfile(storage_profile);
      const s3 = hasS3Profile(this.env, profile) ? this.getS3ClientForProfile(profile) : null;
      if (!s3) return;
      try {
        // A missing object can still appear after the storage request timed out.
        if (nowMs < deadline_ms && !await s3.headObject(key)) return;
        await s3.deleteObject(key);
        this.clearFallbackCleanup(key);
      } catch {
        // Keep the durable record for the next alarm.
      }
    }));
  }

  private getTransfer(transferId: string): TransferRow | undefined {
    return this.ctx.storage.sql
      .exec<TransferRow>("SELECT * FROM transfers_v2 WHERE transfer_id = ?", transferId)
      .toArray()[0];
  }

  private getReservedTransfer(id: string): ReservedTransfer | undefined {
    return this.ctx.storage.sql.exec<ReservedTransfer>(
      "SELECT * FROM reserved_transfers WHERE transfer_id = ?", id
    ).toArray()[0];
  }

  private terminateReservedTransfer(reserved: ReservedTransfer, nowMs: number): void {
    // A commit and a terminal operation decide in the same mailbox SQLite database.
    this.ctx.storage.sql.exec(
      `UPDATE reserved_transfers SET terminal = 1,
         next_attempt_ms = CASE WHEN committed_bytes IS NULL THEN ? ELSE next_attempt_ms END,
         committed_bytes = COALESCE(committed_bytes, 0)
       WHERE transfer_id = ? AND terminal = 0`,
      nowMs, reserved.transfer_id
    );
  }

  private async cancelReservedIntent(reserved: ReservedTransfer, nowMs: number): Promise<boolean> {
    this.terminateReservedTransfer(reserved, nowMs);
    return this.flushReservedQuota(reserved.transfer_id);
  }

  private async flushReservedQuota(id: string): Promise<boolean> {
    const reserved = this.getReservedTransfer(id);
    if (!reserved || reserved.next_attempt_ms === null || reserved.committed_bytes === null) return true;
    const ns = this.env.ACCOUNT_DO;
    this.ctx.storage.sql.exec(
      "UPDATE reserved_transfers SET next_attempt_ms = ?, retry_delay_ms = ? WHERE transfer_id = ?",
      Date.now() + reserved.retry_delay_ms,
      Math.min(reserved.retry_delay_ms * 2, MAX_RESERVED_QUOTA_RETRY_MS), id
    );
    try {
      // Arm recovery before crossing the Durable Object boundary.
      await this.scheduleNextAlarm();
      const account = reserved.official
        ? leaseAccount(this.env, reserved.subject)
        : ns?.get(ns.idFromName(reserved.subject));
      const done = await account?.finishReservedQuota({
        reservation_id: reserved.reservation_id,
        subject: reserved.subject,
        bytes: reserved.bytes,
        committed_bytes: reserved.committed_bytes,
        month_start_ms: reserved.month_start_ms,
        expires_at_ms: reserved.expires_at_ms,
      });
      if (!done) return false;
      this.ctx.storage.sql.exec(
        "UPDATE reserved_transfers SET next_attempt_ms = NULL WHERE transfer_id = ? AND reservation_id = ?",
        id, reserved.reservation_id
      );
      return true;
    } catch {
      return false;
    }
  }

  private getCurrentTransfer(previous: TransferRow): TransferRow | undefined {
    const current = this.getTransfer(previous.transfer_id);
    if (!current ||
        current.envelope_json !== previous.envelope_json ||
        current.expires_at_ms !== previous.expires_at_ms ||
        current.sender_hash !== previous.sender_hash ||
        current.storage_profile !== previous.storage_profile) return undefined;
    return current;
  }

  private saveChunkState(transferId: string, availableB64: string, sizes: ChunkSizes): void {
    this.ctx.storage.sql.exec(
      "UPDATE transfers_v2 SET available_b64 = ?, chunk_sizes_json = ? WHERE transfer_id = ?",
      availableB64,
      JSON.stringify(sizes),
      transferId
    );
  }

  private activeTransferCount(): number {
    return this.ctx.storage.sql.exec<{ c: number }>(
      `SELECT (SELECT COUNT(*) FROM transfers_v2) +
         (SELECT COUNT(*) FROM reserved_transfers WHERE terminal = 0 AND month_start_ms IS NULL) AS c`
    ).one().c;
  }

  private storedObjectKeys(tr: TransferRow): string[] {
    return Object.values(readChunkSizes(tr)).flatMap((chunk) =>
      typeof chunk !== "number" && "key" in chunk ? [chunk.key] : []
    );
  }

  private async deleteTransferObjects(s3: S3Client, mailboxId: string, tr: TransferRow): Promise<void> {
    await s3.deleteTransfer(mailboxId, tr.transfer_id, tr.total_chunks, this.storedObjectKeys(tr));
  }

  private async snapshotChunk(
    s3: S3Client, uploadKey: string, meta: ObjectMeta,
    key = `${uploadKey}/committed/${crypto.randomUUID()}`
  ): Promise<CommittedChunk> {
    // No upload grant can write this key, including grants issued before the commit.
    // Conditional CopyObject (x-amz-copy-source-if-match) atomically verifies meta.etag
    // and therefore meta.size without a redundant post-copy HEAD round-trip.
    try {
      await timeRelayStep("storage_snapshot_copy", () => s3.copyObject(uploadKey, key, meta.etag));
      return { size: meta.size, key, etag: meta.etag };
    } catch (error) {
      await s3.deleteObject(key).catch(() => undefined);
      throw error;
    }
  }

  private async removeRejectedChunk(s3: S3Client, uploadKey: string, previous: TransferRow, index: number): Promise<void> {
    await s3.deleteObject(uploadKey).catch(() => undefined);
    const tr = this.getCurrentTransfer(previous);
    if (!tr) return;

    const bm = decodeBitmap(tr.available_b64, tr.total_chunks) ?? newBitmap(tr.total_chunks);
    bm[index >>> 3] &= ~(1 << (index & 7));
    const sizes = readChunkSizes(tr);
    const rejected = sizes[index];
    delete sizes[index];
    this.saveChunkState(tr.transfer_id, encodeBitmap(bm), sizes);
    if (rejected && typeof rejected !== "number" && "key" in rejected) {
      await s3.deleteObject(rejected.key).catch(() => undefined);
    }
  }

  override async alarm(): Promise<void> {
    const nowMs = Date.now();
    const notifSockets = this.notificationWebSockets();
    if (notifSockets.length > 0) {
      for (const pending of this.pendingNotifications(nowMs, nowMs)) {
        const delay = Math.min(pending.retry_delay_ms * 2, MAX_NOTIFICATION_RETRY_MS);
        this.ctx.storage.sql.exec(
          "UPDATE notifications SET next_attempt_ms = ?, retry_delay_ms = ? WHERE notification_id = ?",
          nowMs + delay,
          delay,
          pending.notification_id
        );
        const frame = wsFrame(this.notificationEvent(pending));
        for (const ws of notifSockets) this.sendWsFrame(ws, frame);
        console.info({
          relay_step: "notification_retry",
          interval_ms: nowMs - pending.next_attempt_ms + pending.retry_delay_ms,
        });
      }
    }
    const mailboxId = this.getMailboxId();
    const expiredCleanup = this.sweepExpired(mailboxId, nowMs);
    const dueQuota = this.ctx.storage.sql.exec<{ transfer_id: string }>(
      "SELECT transfer_id FROM reserved_transfers WHERE next_attempt_ms <= ? ORDER BY next_attempt_ms LIMIT 32",
      nowMs
    ).toArray();
    await Promise.all([
      expiredCleanup,
      this.reconcileFallbackCleanup(nowMs),
      ...(mailboxId ? this.resumeSharedWork(mailboxId, nowMs) : []),
      ...dueQuota.map(({ transfer_id }) => this.flushReservedQuota(transfer_id)),
    ]);
    await this.scheduleNextAlarm();
  }

  private resolveOrigin(request: Request): string {
    const configured = (this.env.RELAY_ORIGIN ?? "").trim();
    if (configured) {
      return normalizeRelayOrigin(configured) ?? configured;
    }
    const url = new URL(request.url);
    const proto =
      request.headers.get("X-Forwarded-Proto")?.toLowerCase() === "https"
        ? "https"
        : url.protocol.replace(/:$/, "");
    return normalizeRelayOrigin(`${proto}://${url.host}`) ?? `${proto}://${url.host}`;
  }

  private async verifyOwner(request: Request, mailboxId: string, body: Uint8Array): Promise<Response | null> {
    const pubKey = request.headers.get("X-Unic-PubKey") ?? "";
    const timestamp = request.headers.get("X-Unic-Timestamp") ?? request.headers.get("X-Unic-TS") ?? "";
    const nonce = request.headers.get("X-Unic-Nonce") ?? "";
    const sig = request.headers.get("X-Unic-Sig") ?? "";

    const allowed = parseAllowedPubKeys(this.env.RELAY_ALLOWED_PUBKEYS);
    if (!isPubKeyAllowed(pubKey, allowed)) {
      return jsonErr(403, "forbidden");
    }

    const url = new URL(request.url);
    const pathAndQuery = url.pathname + url.search;
    const nowMs = Date.now();
    const verifiedPk = await verifyOwnerAuth(
      this.resolveOrigin(request),
      mailboxId,
      request.method,
      pathAndQuery,
      body,
      { pubKey, timestamp, nonce, sig },
      nowMs
    );
    if (!verifiedPk) {
      return jsonErr(401, "unauthorized");
    }

    this.ctx.storage.sql.exec("DELETE FROM nonces WHERE expires_at_ms <= ?", nowMs);
    const dup = this.ctx.storage.sql.exec<{ nonce: string }>("SELECT nonce FROM nonces WHERE nonce = ?", nonce).toArray();
    if (dup.length > 0) {
      return jsonErr(401, "unauthorized");
    }
    this.ctx.storage.sql.exec(
      "INSERT INTO nonces (nonce, expires_at_ms) VALUES (?, ?)",
      nonce,
      nowMs + NONCE_REPLAY_WINDOW_MS
    );
    await this.scheduleNextAlarm();
    return null;
  }

  private bearerToken(request: Request): string | null {
    const auth = (request.headers.get("Authorization") ?? "").trim();
    if (!auth.startsWith("Bearer ")) return null;
    const token = auth.slice("Bearer ".length).trim();
    if (token.length < 16 || token.length > 256) return null;
    return token;
  }

  private readSender(tokenHash: string): SenderRow | null {
    const rows = this.ctx.storage.sql
      .exec<SenderRow>("SELECT token_hash, max_bytes FROM senders WHERE token_hash = ?", tokenHash)
      .toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  private effectiveSenderMaxBytes(sender: SenderRow, rawInternalMax: string | null): number {
    let maxBytes = Math.min(sender.max_bytes, this.maxTransferBytes);
    if (rawInternalMax) {
      const keyMax = Number.parseInt(rawInternalMax, 10);
      if (Number.isFinite(keyMax) && keyMax > 0 && keyMax < maxBytes) {
        maxBytes = keyMax;
      }
    }
    return maxBytes;
  }

  private async authorizeSender(token: string): Promise<SenderRow | null> {
    return this.readSender(await tokenHashHex(token));
  }

  private pendingNotifications(nowMs: number, dueByMs = Number.MAX_SAFE_INTEGER): PendingNotification[] {
    return this.ctx.storage.sql.exec<PendingNotification>(
      `SELECT n.notification_id, n.next_attempt_ms, n.retry_delay_ms, t.transfer_id,
              t.envelope_json, t.available_b64, t.expires_at_ms
       FROM notifications n JOIN transfers_v2 t ON t.transfer_id = n.transfer_id
       WHERE n.next_attempt_ms <= ? AND t.expires_at_ms > ? AND ${HAS_AVAILABLE_CHUNKS}
       ORDER BY n.next_attempt_ms`,
      dueByMs,
      nowMs
    ).toArray();
  }

  private notificationEvent(pending: PendingNotification): RelayEvent {
    return {
      event: "chunk_ready",
      transfer_id: pending.transfer_id,
      notification_id: pending.notification_id,
      envelope: JSON.parse(pending.envelope_json) as Envelope,
      available_bitmap: pending.available_b64,
      expires_at_ms: pending.expires_at_ms,
    };
  }

  private recordNotification(transferId: string, nowMs: number, restartPending = false): string | undefined {
    return this.ctx.storage.sql.exec<{ notification_id: string }>(
      `INSERT INTO notifications (notification_id, transfer_id, next_attempt_ms, retry_delay_ms)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(transfer_id) DO UPDATE
         SET next_attempt_ms = excluded.next_attempt_ms, retry_delay_ms = excluded.retry_delay_ms
         WHERE ? AND notifications.next_attempt_ms IS NOT NULL
       RETURNING notification_id`,
      crypto.randomUUID().replaceAll("-", ""),
      transferId,
      nowMs + NOTIFICATION_RETRY_MS,
      NOTIFICATION_RETRY_MS,
      restartPending ? 1 : 0
    ).toArray()[0]?.notification_id;
  }

  private recordEvent(evt: Omit<RelayEvent, "id">): RelayEvent {
    const inserted = this.ctx.storage.sql
      .exec<{ id: number }>(
        "INSERT INTO events (event, payload_json) VALUES (?, ?) RETURNING id",
        evt.event,
        JSON.stringify(evt)
      )
      .one();

    this.ctx.storage.sql.exec("DELETE FROM events WHERE id <= ?", inserted.id - DEFAULT_EVENT_BUFFER);
    return { id: String(inserted.id), ...evt };
  }

  private broadcastEvent(
    evt: RelayEvent,
    downloadGrant?: DownloadGrant,
    notification?: Pick<RelayEvent, "notification_id" | "envelope">,
    inlineChunkB64?: string
  ): void {
    const sockets = this.activeWebSockets();
    if (sockets.length === 0) return;

    // Only connections that passed owner authentication receive live frames.
    const liveEvent: RelayEvent = downloadGrant && downloadGrant.expires_at_ms > Date.now()
      ? { ...evt, download_grant: downloadGrant }
      : evt;
    const baseFrame = wsFrame(liveEvent);
    let baseNotificationFrame: string | null = null;
    let inlineFrame: string | null = null;
    let inlineNotificationFrame: string | null = null;

    for (const ws of sockets) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      const isInline = Boolean(att?.inline);
      const hasNotif = Boolean(att?.notifications) && Boolean(notification);

      if (isInline && inlineChunkB64) {
        if (hasNotif) {
          inlineNotificationFrame ??= wsFrame({ ...liveEvent, ...notification, inline_chunk_b64: inlineChunkB64 });
          this.sendWsFrame(ws, inlineNotificationFrame);
        } else {
          inlineFrame ??= wsFrame({ ...liveEvent, inline_chunk_b64: inlineChunkB64 });
          this.sendWsFrame(ws, inlineFrame);
        }
      } else if (hasNotif) {
        baseNotificationFrame ??= wsFrame({ ...liveEvent, ...notification });
        this.sendWsFrame(ws, baseNotificationFrame);
      } else {
        this.sendWsFrame(ws, baseFrame);
      }
    }
  }

  private async presignDownload(
    s3: S3Client, chunk: CommittedChunk, expiresAtMs: number, nowMs: number
  ): Promise<DownloadGrant> {
    const signed = await s3.presignGet(chunk.key, this.presignTtlFor(nowMs, expiresAtMs, s3.presignTtlSec), nowMs);
    return { ...signed, size: chunk.size };
  }

  private validateEnvelope(env: Envelope, maxBytes: number, nowMs: number, version = VERSION): { expiresAtMs: number } | Response {
    if (!env || env.v !== version || !validTransferId(env.transfer_id)) {
      return jsonErr(400, "invalid_envelope");
    }
    if (
      !Number.isInteger(env.total_chunks) ||
      env.total_chunks <= 0 ||
      env.total_chunks > MAX_CHUNKS ||
      !Array.isArray(env.chunk_hashes) ||
      env.chunk_hashes.length !== env.total_chunks
    ) {
      return jsonErr(400, "invalid_chunk_count");
    }
    if (!Number.isInteger(env.total_ciphertext_bytes) || env.total_ciphertext_bytes <= 0 || env.total_ciphertext_bytes > maxBytes) {
      return jsonErr(413, "payload_too_large");
    }
    if (env.total_chunks === 1) {
      if (!Number.isInteger(env.chunk_size) || env.chunk_size <= 0 || env.chunk_size > SINGLE_CHUNK_THRESHOLD) {
        return jsonErr(400, "invalid_chunk_size");
      }
    } else {
      if (!Number.isInteger(env.chunk_size) || env.chunk_size < MIN_CHUNK_SIZE || env.chunk_size > MAX_CHUNK_SIZE) {
        return jsonErr(400, "invalid_chunk_size");
      }
    }

    for (const hs of env.chunk_hashes) {
      if (typeof hs !== "string") return jsonErr(400, "invalid_chunk_hash");
      const hb = base64UrlDecode(hs);
      if (!hb || hb.length !== 32) return jsonErr(400, "invalid_chunk_hash");
    }

    let expiresAtMs = nowMs + this.defaultTtlMs;
    if (env.expires_ms > 0) {
      if (nowMs >= env.expires_ms) {
        return jsonErr(400, "expired");
      }
      expiresAtMs = Math.min(env.expires_ms, nowMs + this.maxTtlMs);
    }

    return { expiresAtMs };
  }

  override async fetch(request: Request): Promise<Response> {
    const resp = await this.routeRequest(request);
    if (resp.status === 101 && resp.webSocket) {
      return resp;
    }
    const headers = new Headers(resp.headers);
    headers.set(INLINE_CAP_HEADER, String(MAX_INLINE_CIPHERTEXT_BYTES));
    headers.set(DIRECT_CAP_HEADER, String(MAX_DIRECT_CIPHERTEXT_BYTES));
    return new Response(resp.body, {
      status: resp.status,
      statusText: resp.statusText,
      headers,
    });
  }

  private async routeRequest(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const prefix = "/v1/relay/mailboxes/";
    if (!url.pathname.startsWith(prefix)) {
      return jsonErr(404, "not_found");
    }
    const parts = url.pathname.slice(prefix.length).split("/");
    if (parts.length < 2 || !validMailboxId(parts[0])) {
      return jsonErr(400, "invalid_path");
    }
    const mailboxId = parts[0];
    if (parts[1] === "shared-transfers") return this.routeSharedRequest(request, mailboxId, parts);
    if (parts.length === 2 && parts[1] === "reserved-transfers") {
      if (request.method !== "POST") return jsonErr(405, "method_not_allowed");
      return this.handleCreateTransfer(request, mailboxId, true);
    }
    this.setMailboxId(mailboxId);

    if (parts.length === 3 && parts[1] === "senders") {
      if (request.method === "PUT") return this.handlePutSender(request, mailboxId, parts[2]);
      if (request.method === "DELETE") return this.handleDeleteSender(request, mailboxId, parts[2]);
      return jsonErr(405, "method_not_allowed");
    }

    if (parts.length === 2 && parts[1] === "events") {
      if (request.method === "GET") return this.handleEvents(request, mailboxId);
      if (request.method === "DELETE") return this.handleDeleteSubscription(request, mailboxId);
      return jsonErr(405, "method_not_allowed");
    }

    if (parts.length === 4 && parts[1] === "notifications" && parts[3] === "ack") {
      if (request.method !== "POST") return jsonErr(405, "method_not_allowed");
      if (!/^[0-9a-f]{32}$/.test(parts[2])) return jsonErr(400, "invalid_notification_id");
      return this.handleAckNotification(request, mailboxId, parts[2]);
    }

    if (parts.length === 2 && parts[1] === "transfers") {
      if (request.method === "GET") return this.handleListTransfers(request, mailboxId);
      if (request.method === "POST") return this.handleCreateTransfer(request, mailboxId);
      return jsonErr(405, "method_not_allowed");
    }

    if (parts.length === 6 && parts[1] === "transfers" && parts[3] === "chunks" && parts[5] === "upload-url") {
      if (request.method !== "POST") return jsonErr(405, "method_not_allowed");
      if (!validTransferId(parts[2])) return jsonErr(400, "invalid_transfer_id");
      const idx = parseChunkIndex(parts[4]);
      if (idx === null) return jsonErr(400, "invalid_chunk_index");
      return this.handleChunkUploadURL(request, mailboxId, parts[2], idx);
    }

    if (parts.length === 6 && parts[1] === "transfers" && parts[3] === "chunks" && parts[5] === "upload" &&
        allowsUploadFallback(request)) {
      if (request.method !== "PUT") return jsonErr(405, "method_not_allowed");
      if (!validTransferId(parts[2])) return jsonErr(400, "invalid_transfer_id");
      const idx = parseChunkIndex(parts[4]);
      if (idx === null) return jsonErr(400, "invalid_chunk_index");
      return this.handleRelayChunkUpload(request, mailboxId, parts[2], idx);
    }

    if (parts.length === 6 && parts[1] === "transfers" && parts[3] === "chunks" && parts[5] === "commit") {
      if (request.method !== "POST") return jsonErr(405, "method_not_allowed");
      if (!validTransferId(parts[2])) return jsonErr(400, "invalid_transfer_id");
      const idx = parseChunkIndex(parts[4]);
      if (idx === null) return jsonErr(400, "invalid_chunk_index");
      return this.handleCommitChunk(request, mailboxId, parts[2], idx);
    }

    if (parts.length === 5 && parts[1] === "transfers" && parts[3] === "chunks") {
      if (request.method !== "GET") return jsonErr(405, "method_not_allowed");
      if (!validTransferId(parts[2])) return jsonErr(400, "invalid_transfer_id");
      const idx = parseChunkIndex(parts[4]);
      if (idx === null) return jsonErr(400, "invalid_chunk_index");
      return this.handleChunkDownloadURL(request, mailboxId, parts[2], idx);
    }

    if (parts.length === 4 && parts[1] === "transfers" && parts[3] === "ack") {
      if (request.method !== "POST") return jsonErr(405, "method_not_allowed");
      if (!validTransferId(parts[2])) return jsonErr(400, "invalid_transfer_id");
      return this.handleAckTransfer(request, mailboxId, parts[2]);
    }

    if (parts.length === 3 && parts[1] === "transfers") {
      if (request.method !== "DELETE") return jsonErr(405, "method_not_allowed");
      if (!validTransferId(parts[2])) return jsonErr(400, "invalid_transfer_id");
      return this.handleDeleteTransfer(request, mailboxId, parts[2]);
    }

    return jsonErr(404, "not_found");
  }

  private async handlePutSender(request: Request, mailboxId: string, tokenHash: string): Promise<Response> {
    if (!validHex64(tokenHash)) return jsonErr(400, "invalid_token_hash");
    const body = await readLimited(request.body, 4096);
    if (body === null) return jsonErr(413, "body_too_large");

    const authErr = await this.verifyOwner(request, mailboxId, body);
    if (authErr) return authErr;

    let maxBytes = this.maxTransferBytes;
    if (body.length > 0) {
      try {
        const parsed = JSON.parse(new TextDecoder().decode(body)) as { max_bytes?: number };
        if (parsed.max_bytes !== undefined) {
          if (typeof parsed.max_bytes !== "number" || parsed.max_bytes < 0) {
            return jsonErr(400, "invalid_json");
          }
          if (parsed.max_bytes > 0 && parsed.max_bytes < maxBytes) {
            maxBytes = Math.floor(parsed.max_bytes);
          }
        }
      } catch {
        return jsonErr(400, "invalid_json");
      }
    }

    const exists = this.ctx.storage.sql
      .exec<{ token_hash: string }>("SELECT token_hash FROM senders WHERE token_hash = ?", tokenHash)
      .toArray();
    if (exists.length === 0) {
      const count = this.ctx.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM senders").one().c;
      if (count >= this.maxSenders) {
        return jsonErr(429, "too_many_senders");
      }
    }

    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO senders (token_hash, max_bytes) VALUES (?, ?)",
      tokenHash,
      maxBytes
    );
    return new Response(null, { status: 204 });
  }

  private async handleDeleteSender(request: Request, mailboxId: string, tokenHash: string): Promise<Response> {
    if (!validHex64(tokenHash)) return jsonErr(400, "invalid_token_hash");
    const body = await readLimited(request.body, 1024);
    if (body === null) return jsonErr(413, "body_too_large");

    const authErr = await this.verifyOwner(request, mailboxId, body);
    if (authErr) return authErr;

    const ids = this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM senders WHERE token_hash = ?", tokenHash);
      const receipts = this.ctx.storage.sql.exec<SharedReceiptRow & { transfer_id: string }>(
        `SELECT s.* FROM shared_receipts s JOIN transfers_v2 t USING (transfer_id)
         WHERE t.sender_hash = ?`, tokenHash
      ).toArray();
      const now = Date.now();
      for (const receipt of receipts) this.queueSharedReceiptRelease(receipt.transfer_id, receipt, now);
      return receipts.map((receipt) => receipt.transfer_id);
    });
    await this.kickSharedReleases(mailboxId, ids);
    return new Response(null, { status: 204 });
  }

  private mailboxStub(scope: string): DurableObjectStub<MailboxDurableObject> {
    return this.env.MAILBOX_DO.get(this.env.MAILBOX_DO.idFromName(scope));
  }

  private getSharedBatch(id: string): SharedBatchRow | undefined {
    return this.ctx.storage.sql.exec<SharedBatchRow>(
      "SELECT * FROM shared_batches WHERE transfer_id = ?", id
    ).toArray()[0];
  }

  private getSharedReceipt(id: string): SharedReceiptRow | undefined {
    return this.ctx.storage.sql.exec<SharedReceiptRow>(
      "SELECT * FROM shared_receipts WHERE transfer_id = ?", id
    ).toArray()[0];
  }

  private sharedDeliveries(id: string): SharedDeliveryRow[] {
    return this.ctx.storage.sql.exec<SharedDeliveryRow>(
      "SELECT * FROM shared_deliveries WHERE transfer_id = ? ORDER BY mailbox_id", id
    ).toArray();
  }

  private sharedAccount(request: Request): string {
    return request.headers.get("X-Internal-Cloud-Subject")?.trim() ||
      request.headers.get("X-Internal-Cloud-Key-Hash")?.trim() || "";
  }

  private async routeSharedRequest(request: Request, mailboxId: string, parts: string[]): Promise<Response> {
    if (request.method !== "POST") return jsonErr(405, "method_not_allowed");
    const token = this.bearerToken(request);
    if (!token) return jsonErr(401, "unauthorized");
    const senderHash = await tokenHashHex(token);
    const scope = sharedObjectScope(mailboxId);
    if (parts.length === 2) return this.handleSharedCreate(request, mailboxId, scope, senderHash);

    const id = parts[2];
    if (!validTransferId(id)) return jsonErr(400, "invalid_transfer_id");
    const batch = this.getSharedBatch(id);
    if (!batch || batch.expires_at_ms <= Date.now()) return jsonErr(404, "not_found");
    if (batch.anchor_sender_hash !== senderHash || batch.account_id !== this.sharedAccount(request)) {
      return jsonErr(403, "forbidden");
    }
    if (parts.length === 4 && parts[3] === "publish") return this.handleSharedPublish(request, scope, batch);
    if (parts.length !== 6 || parts[3] !== "chunks") return jsonErr(404, "not_found");
    const index = parseChunkIndex(parts[4]);
    if (index === null) return jsonErr(400, "invalid_chunk_index");
    if (batch.exclusion_json !== null) return jsonErr(409, "shared_publish_started");

    // The batch is already authenticated against its own creation intent. The
    // anchor recipient can revoke its delivery token without blocking other recipients.
    const sender = { token_hash: senderHash, max_bytes: this.maxTransferBytes };
    if (parts[5] === "upload-url") return this.handleChunkUploadURL(request, scope, id, index, sender);
    if (parts[5] === "commit") return this.handleCommitChunk(request, scope, id, index, sender);
    return jsonErr(404, "not_found");
  }

  private async handleSharedCreate(
    request: Request, mailboxId: string, scope: string, senderHash: string
  ): Promise<Response> {
    const raw = await readLimited(request.body, MAX_SHARED_MANIFEST_BYTES);
    if (!raw) return jsonErr(413, "envelope_too_large");
    let deliveries: SharedDelivery[];
    try {
      deliveries = (JSON.parse(new TextDecoder().decode(raw)) as {
        deliveries?: SharedDelivery[];
      })?.deliveries ?? [];
    } catch {
      return jsonErr(400, "invalid_json");
    }
    if (!Array.isArray(deliveries) || deliveries.length < 2 || deliveries.length > MAX_SHARED_RECIPIENTS ||
        !deliveries.every(validSharedDelivery) || deliveries[0].mailbox_id !== mailboxId ||
        new Set(deliveries.map((d) => d.mailbox_id)).size !== deliveries.length ||
        new Set(deliveries.map((d) => d.envelope.recipient_id)).size !== deliveries.length) {
      return jsonErr(400, "invalid_shared_manifest");
    }

    const now = Date.now();
    const primary = sharedEnvelope(deliveries[0].envelope);
    const validated = this.validateEnvelope(primary, this.maxTransferBytes, now, SHARED_ENVELOPE_VERSION);
    if (validated instanceof Response) return validated;
    const fullChunks = (primary.total_chunks - 1) * (primary.chunk_size + GCM_TAG_SIZE);
    const lastChunkBytes = primary.total_ciphertext_bytes - fullChunks;
    if (primary.created_ms > now + 5 * 60_000 || primary.expires_ms > now + this.maxTtlMs ||
        lastChunkBytes <= GCM_TAG_SIZE || lastChunkBytes > primary.chunk_size + GCM_TAG_SIZE) {
      return jsonErr(400, "invalid_shared_manifest");
    }

    const candidates: Omit<SharedDeliveryRow, "rejection_reason">[] = [];
    for (const delivery of deliveries) {
      const env = sharedEnvelope(delivery.envelope);
      const valid = this.validateEnvelope(env, this.maxTransferBytes, now, SHARED_ENVELOPE_VERSION);
      if (valid instanceof Response) return valid;
      if (!sameSharedPayload(primary, env)) return jsonErr(400, "invalid_shared_manifest");
      const envelopeJson = JSON.stringify(env);
      if (utf8Bytes(envelopeJson).length > MAX_ENVELOPE_JSON_BYTES) return jsonErr(413, "envelope_too_large");
      candidates.push({
        mailbox_id: delivery.mailbox_id,
        recipient_id: env.recipient_id,
        token_hash: await tokenHashHex(delivery.delivery_token),
        envelope_json: envelopeJson,
        outcome: SHARED_PENDING,
        released: 0,
      });
    }
    if (candidates[0].token_hash !== senderHash) return jsonErr(403, "forbidden");
    candidates.sort((a, b) => a.mailbox_id.localeCompare(b.mailbox_id));
    const manifestHash = bytesToHex(await sha256(utf8Bytes(JSON.stringify(candidates))));
    const transferId = primary.transfer_id;
    if (this.sharedCreates.has(transferId)) return jsonErr(503, "shared_create_pending");
    this.sharedCreates.add(transferId);
    try {
      return await this.createSharedBatch(request, scope, primary, candidates, senderHash, manifestHash, validated.expiresAtMs);
    } finally {
      this.sharedCreates.delete(transferId);
    }
  }

  private async createSharedBatch(
    request: Request, scope: string, primary: Envelope, candidates: Omit<SharedDeliveryRow, "rejection_reason">[],
    senderHash: string, manifestHash: string, expiresAtMs: number
  ): Promise<Response> {
    const account = this.sharedAccount(request);
    const transferId = primary.transfer_id;
    const now = Date.now();
    this.setMailboxId(scope);
    this.sweepExpired(scope, now);
    const batch = this.getSharedBatch(transferId);
    let maxBytes = this.maxTransferBytes;
    if (!batch) {
      const rawMax = request.headers.get("X-Internal-Max-Transfer-Bytes");
      const allowed = await Promise.all(candidates.map((candidate) => this.mailboxStub(candidate.mailbox_id)
        .sharedSenderMax(candidate.token_hash, rawMax)));
      // The anchor is a routing choice and may have lost its delivery authorization.
      maxBytes = Math.max(...allowed);
      if (maxBytes === 0) return jsonErr(403, "forbidden");
      if (primary.total_ciphertext_bytes > maxBytes) return jsonErr(413, "payload_too_large");

      const count = this.ctx.storage.sql.exec<{ n: number }>(
        `SELECT COUNT(*) AS n FROM shared_batches b WHERE b.account_id = ? AND b.expires_at_ms > ?
         AND (b.published = 0 OR EXISTS (SELECT 1 FROM transfers_v2 t WHERE t.transfer_id = b.transfer_id))`,
        account, now
      ).one().n;
      if (count >= this.maxTransfers) return jsonErr(429, "mailbox_full");
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(
          `INSERT INTO shared_batches (transfer_id, manifest_hash, anchor_sender_hash, account_id, expires_at_ms)
           VALUES (?, ?, ?, ?, ?)`, transferId, manifestHash, senderHash, account, expiresAtMs
        );
        candidates.forEach((candidate, index) => {
          const limit = allowed[index];
          const rejection = limit === 0 ? "forbidden" : limit < primary.total_ciphertext_bytes ? "payload_too_large" : null;
          this.ctx.storage.sql.exec(
            `INSERT INTO shared_deliveries
              (transfer_id, mailbox_id, recipient_id, token_hash, envelope_json, outcome, rejection_reason)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
            transferId, candidate.mailbox_id, candidate.recipient_id, candidate.token_hash, candidate.envelope_json,
            rejection ? SHARED_REJECTED : SHARED_PENDING, rejection
          );
        });
      });
    }
    if (batch && (batch.manifest_hash !== manifestHash || batch.account_id !== account ||
        batch.anchor_sender_hash !== senderHash)) return jsonErr(409, "already_exists");
    if (batch?.published) {
      const existing = this.getTransfer(transferId);
      return Response.json({
        transfer_id: transferId,
        expires_at_ms: existing?.expires_at_ms ?? batch.expires_at_ms,
        max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
        upload_mode: "presigned",
        upload_urls: [],
      });
    }

    await this.scheduleNextAlarm();
    const headers = new Headers(request.headers);
    headers.set("Content-Type", "application/json");
    headers.delete("Content-Length");
    const create = new Request(request.url, { method: "POST", headers, body: JSON.stringify(primary) });
    const response = await this.handleCreateTransfer(create, scope, false, {
      sender: { token_hash: senderHash, max_bytes: maxBytes },
      payloadHash: manifestHash,
    });
    const storageUnavailable = response.status === 503 &&
      (await response.clone().json<{ error?: string }>().catch(() => ({ error: undefined }))).error === "s3_not_configured";
    if (storageUnavailable || [400, 401, 403, 413, 429].includes(response.status)) {
      // The request is serialized per ID. Keep the manifest whenever the ledger or payload
      // may already exist. An earlier uncertain quota attempt keeps its reservation row.
      this.ctx.storage.sql.exec(
        `DELETE FROM shared_batches WHERE transfer_id = ? AND manifest_hash = ? AND exclusion_json IS NULL
         AND NOT EXISTS (SELECT 1 FROM transfer_reservations r WHERE r.transfer_id = shared_batches.transfer_id)
         AND NOT EXISTS (SELECT 1 FROM transfers_v2 t WHERE t.transfer_id = shared_batches.transfer_id)`,
        transferId, manifestHash
      );
      await this.scheduleNextAlarm();
    }
    return response;
  }

  async sharedSenderMax(tokenHash: string, accountMax: string | null): Promise<number> {
    const sender = this.readSender(tokenHash);
    return sender ? this.effectiveSenderMaxBytes(sender, accountMax) : 0;
  }

  private async sharedUploadResponse(scope: string, transfer: TransferRow): Promise<Response> {
    const now = Date.now();
    if (transfer.expires_at_ms <= now) return jsonErr(410, "gone");
    const s3 = this.getS3ClientForProfile(parseStorageProfile(transfer.storage_profile));
    if (!s3) return jsonErr(503, "s3_not_configured");
    const bitmap = decodeBitmap(transfer.available_b64, transfer.total_chunks);
    const ttl = this.presignTtlFor(now, transfer.expires_at_ms, s3.presignTtlSec);
    const indexes = Array.from({ length: Math.min(transfer.total_chunks, MAX_INLINE_UPLOAD_URLS) }, (_, i) => i);
    const urls = await Promise.all(indexes.filter((i) => !bitmap || !hasBit(bitmap, i)).map(async (index) => ({
      index,
      ...await s3.presignPut(s3.objectKey(scope, transfer.transfer_id, index), ttl, now),
    })));
    return Response.json({
      transfer_id: transfer.transfer_id,
      expires_at_ms: transfer.expires_at_ms,
      max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
      upload_mode: "presigned",
      upload_urls: urls,
    });
  }

  private async handleSharedPublish(request: Request, scope: string, batch: SharedBatchRow): Promise<Response> {
    const raw = await readLimited(request.body, 1024);
    if (!raw) return jsonErr(413, "body_too_large");
    let exclude: string[];
    try {
      exclude = raw.length === 0 ? [] :
        (JSON.parse(new TextDecoder().decode(raw)) as { exclude?: string[] })?.exclude ?? [];
    } catch {
      return jsonErr(400, "invalid_json");
    }
    const id = batch.transfer_id;
    const deliveries = this.sharedDeliveries(id);
    if (!Array.isArray(exclude) || new Set(exclude).size !== exclude.length ||
        exclude.some((recipient) => !deliveries.some((delivery) => delivery.recipient_id === recipient))) {
      return jsonErr(400, "invalid_shared_exclusion");
    }

    const exclusionJson = JSON.stringify(exclude.sort());
    const latest = this.getSharedBatch(id);
    if (!latest || latest.expires_at_ms <= Date.now()) return jsonErr(410, "gone");
    if (latest.exclusion_json !== null && latest.exclusion_json !== exclusionJson) {
      return jsonErr(409, "shared_publish_conflict");
    }
    if (latest.published) return this.sharedResult(id);
    if (this.sharedPublishes.has(id)) return this.sharedResult(id, true);

    const transfer = this.getTransfer(id);
    if (!transfer || transfer.expires_at_ms <= Date.now() || this.deletingTransfers.has(id)) {
      return jsonErr(410, "gone");
    }
    if (this.chunkOperations.has(id)) return jsonErr(409, "upload_in_progress");
    const sizes = readChunkSizes(transfer);
    for (let index = 0; index < transfer.total_chunks; index++) {
      const part = sizes[index];
      const fullSize = transfer.chunk_size + GCM_TAG_SIZE;
      const expected = index === transfer.total_chunks - 1
        ? transfer.total_ciphertext_bytes - index * fullSize : fullSize;
      if (!part || typeof part === "number" || !("etag" in part) || part.size !== expected) {
        return jsonErr(409, "shared_payload_incomplete");
      }
    }

    const accountMax = this.effectiveSenderMaxBytes(
      { token_hash: latest.anchor_sender_hash, max_bytes: this.maxTransferBytes },
      request.headers.get("X-Internal-Max-Transfer-Bytes")
    );
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("UPDATE shared_batches SET exclusion_json = ? WHERE transfer_id = ?", exclusionJson, id);
      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO shared_publish_jobs VALUES (?, ?, ?, ?)",
        id, accountMax, Date.now(), SHARED_RETRY_MS
      );
    });
    await this.resumeSharedPublish(scope, id).catch(() => undefined);
    return this.sharedResult(id, !this.getSharedBatch(id)?.published);
  }

  private resumeSharedWork(mailboxId: string, nowMs: number): Promise<void>[] {
    const duePublishes = this.dueSharedJobs("shared_publish_jobs", nowMs);
    const dueReleases = this.dueSharedJobs("shared_release_jobs", nowMs);
    return [
      ...duePublishes.map((job) => this.resumeSharedPublish(mailboxId, job.transfer_id, nowMs)),
      ...dueReleases.map((job) => this.flushSharedReceiptRelease(mailboxId, job.transfer_id, nowMs)),
    ];
  }

  private dueSharedJobs(table: SharedJobTable, nowMs: number): SharedRetry[] {
    return this.ctx.storage.sql.exec<SharedRetry>(
      `SELECT transfer_id, next_attempt_ms, retry_delay_ms FROM ${table}
       WHERE next_attempt_ms <= ? ORDER BY next_attempt_ms LIMIT 8`, nowMs
    ).toArray();
  }

  private deferSharedJob(table: SharedJobTable, id: string, expiresAtMs: number, delay: number, nextDelay: number): void {
    this.ctx.storage.sql.exec(
      `UPDATE ${table} SET next_attempt_ms = ?, retry_delay_ms = ? WHERE transfer_id = ?`,
      Math.min(Date.now() + delay, expiresAtMs), nextDelay, id
    );
  }

  private async resumeSharedPublish(scope: string, id: string, alarmAt?: number): Promise<void> {
    const job = this.ctx.storage.sql.exec<SharedPublishJob>(
      "SELECT * FROM shared_publish_jobs WHERE transfer_id = ?", id
    ).toArray()[0];
    const batch = this.getSharedBatch(id);
    const transfer = this.getTransfer(id);
    if (!job || !batch?.exclusion_json || batch.published || !transfer ||
        transfer.expires_at_ms <= Date.now()) return;
    if (this.sharedPublishes.has(id)) {
      if (alarmAt !== undefined && (job.next_attempt_ms ?? Infinity) <= alarmAt) {
        this.deferSharedJob("shared_publish_jobs", id, transfer.expires_at_ms, SHARED_RETRY_MS, job.retry_delay_ms);
      }
      return;
    }

    const excluded = new Set(JSON.parse(batch.exclusion_json) as string[]);
    this.sharedPublishes.add(id);
    try {
      this.deferSharedJob("shared_publish_jobs", id, transfer.expires_at_ms, job.retry_delay_ms,
        Math.min(job.retry_delay_ms * 2, MAX_SHARED_RETRY_MS));
      // Arm the next durable attempt before any mailbox RPC can fail or time out.
      await this.scheduleNextAlarm();
      const deliveries = this.sharedDeliveries(id).filter((delivery) => delivery.outcome === SHARED_PENDING);
      await Promise.allSettled(deliveries.map(async (delivery) => {
        const result = excluded.has(delivery.recipient_id) ? "excluded" :
          await this.mailboxStub(delivery.mailbox_id).publishSharedReceipt(
            delivery.mailbox_id, scope, batch.manifest_hash, delivery, transfer, job.account_max
          );
        this.ctx.storage.sql.exec(
          `UPDATE shared_deliveries SET outcome = ?, rejection_reason = ?
           WHERE transfer_id = ? AND mailbox_id = ? AND outcome = ?`,
          result === "accepted" ? SHARED_ACCEPTED : SHARED_REJECTED,
          result === "accepted" ? null : result, id, delivery.mailbox_id, SHARED_PENDING
        );
      }));
      if (this.sharedDeliveries(id).some((delivery) => delivery.outcome === SHARED_PENDING)) return;

      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec("UPDATE shared_batches SET published = 1 WHERE transfer_id = ?", id);
        this.ctx.storage.sql.exec("DELETE FROM shared_publish_jobs WHERE transfer_id = ?", id);
      });
      await this.releaseSharedPayloadIfComplete(id, scope);
    } finally {
      this.sharedPublishes.delete(id);
      await this.scheduleNextAlarm();
    }
  }

  private sharedResult(id: string, pending = false): Response {
    const deliveries = this.sharedDeliveries(id);
    return Response.json({
      delivered: deliveries.filter((delivery) => delivery.outcome === SHARED_ACCEPTED)
        .map((delivery) => delivery.recipient_id),
      rejected: Object.fromEntries(deliveries
        .filter((delivery) => delivery.outcome === SHARED_REJECTED && delivery.rejection_reason !== null)
        .map((delivery) => [delivery.recipient_id, delivery.rejection_reason])),
      ...(pending ? { error: "shared_publish_pending" } : {}),
    }, { status: pending ? 503 : 200 });
  }

  async publishSharedReceipt(
    mailboxId: string, scope: string, manifestHash: string,
    delivery: SharedDeliveryRow, transfer: TransferRow, accountMax: number
  ): Promise<"accepted" | SharedRejection> {
    const id = transfer.transfer_id;
    const now = Date.now();
    if (now >= transfer.expires_at_ms) return "expired";
    const receipt = this.getSharedReceipt(id);
    if (receipt) {
      if (receipt.scope !== scope || receipt.manifest_hash !== manifestHash) return "already_exists";
      await this.scheduleNextAlarm();
      return "accepted";
    }
    if (this.hasSharedCancellation(delivery.token_hash, id, now)) return "excluded";
    const sender = this.readSender(delivery.token_hash);
    if (!sender) return "forbidden";
    if (transfer.total_ciphertext_bytes > Math.min(sender.max_bytes, this.maxTransferBytes, accountMax)) {
      return "payload_too_large";
    }
    if (this.getTransfer(id) || this.getReservedTransfer(id) || this.deletingTransfers.has(id) ||
        this.ctx.storage.sql.exec("SELECT 1 FROM transfer_reservations WHERE transfer_id = ?", id).toArray().length > 0) {
      return "already_exists";
    }
    if (this.activeTransferCount() >= this.maxTransfers) return "mailbox_full";

    this.setMailboxId(mailboxId);
    const envelope = JSON.parse(delivery.envelope_json) as Envelope;
    const { event, notificationId } = this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "INSERT INTO shared_receipts VALUES (?, ?, ?, ?)", id, scope, manifestHash, transfer.expires_at_ms
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO transfers_v2 (transfer_id, sender_hash, envelope_json, chunk_sizes_json, available_b64,
          total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms, storage_profile)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id, sender.token_hash, delivery.envelope_json, transfer.chunk_sizes_json, transfer.available_b64,
        transfer.total_chunks, transfer.chunk_size, transfer.total_ciphertext_bytes, transfer.expires_at_ms,
        transfer.storage_profile
      );
      const notificationId = this.recordNotification(id, now);
      const event = this.recordEvent({
        event: "transfer_announced",
        transfer_id: id,
        envelope,
        available_bitmap: transfer.available_b64,
        expires_at_ms: transfer.expires_at_ms,
      });
      return { event, notificationId };
    });
    this.broadcastEvent(event, undefined, notificationId ? { notification_id: notificationId, envelope } : undefined);
    await this.scheduleNextAlarm();
    return "accepted";
  }

  private queueSharedReceiptRelease(id: string, receipt: SharedReceiptRow, nowMs: number): void {
    // Keep the receipt tombstone through expiry to make publish replay harmless.
    this.ctx.storage.sql.exec("DELETE FROM transfers_v2 WHERE transfer_id = ?", id);
    if (receipt.expires_at_ms > nowMs) {
      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO shared_release_jobs VALUES (?, ?, ?)", id, nowMs, SHARED_RETRY_MS
      );
    }
  }

  private async kickSharedReleases(mailboxId: string, ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await this.scheduleNextAlarm();
    this.ctx.waitUntil(Promise.allSettled(ids.map((id) => this.flushSharedReceiptRelease(mailboxId, id))));
  }

  private async repairSharedRelease(mailboxId: string, id: string): Promise<boolean> {
    const receipt = this.getSharedReceipt(id);
    if (!receipt) return false;
    this.ctx.storage.transactionSync(() => this.queueSharedReceiptRelease(id, receipt, Date.now()));
    await this.kickSharedReleases(mailboxId, [id]);
    return true;
  }

  private async flushSharedReceiptRelease(mailboxId: string, id: string, alarmAt?: number): Promise<void> {
    const receipt = this.getSharedReceipt(id);
    const job = this.ctx.storage.sql.exec<SharedRetry>(
      "SELECT * FROM shared_release_jobs WHERE transfer_id = ?", id
    ).toArray()[0];
    if (!receipt || !job || job.next_attempt_ms === null || receipt.expires_at_ms <= Date.now()) return;
    if (this.sharedReleases.has(id)) {
      if (alarmAt !== undefined && job.next_attempt_ms <= alarmAt) {
        this.deferSharedJob("shared_release_jobs", id, receipt.expires_at_ms, SHARED_RETRY_MS, job.retry_delay_ms);
      }
      return;
    }

    this.sharedReleases.add(id);
    try {
      this.deferSharedJob("shared_release_jobs", id, receipt.expires_at_ms, job.retry_delay_ms,
        Math.min(job.retry_delay_ms * 2, MAX_SHARED_RETRY_MS));
      await this.scheduleNextAlarm();
      try {
        await this.mailboxStub(receipt.scope).releaseSharedReceipt(id, mailboxId, receipt.manifest_hash);
      } catch {
        // The alarm retries this durable local release even when the sender is no longer running.
        return;
      }
      this.ctx.storage.sql.exec(
        "UPDATE shared_release_jobs SET next_attempt_ms = NULL WHERE transfer_id = ?", id
      );
    } finally {
      this.sharedReleases.delete(id);
      await this.scheduleNextAlarm();
    }
  }

  private hasSharedCancellation(senderHash: string, transferId: string, nowMs: number): boolean {
    return this.ctx.storage.sql.exec(
      "SELECT 1 FROM shared_cancellations WHERE sender_hash = ? AND transfer_id = ? AND expires_at_ms > ?",
      senderHash, transferId, nowMs
    ).toArray().length > 0;
  }

  private async recordSharedCancellation(senderHash: string, transferId: string): Promise<boolean> {
    const nowMs = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM shared_cancellations WHERE expires_at_ms <= ?", nowMs);
    if (this.hasSharedCancellation(senderHash, transferId, nowMs)) return true;
    const { total, sender } = this.ctx.storage.sql.exec<{ total: number; sender: number }>(
      "SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE sender_hash = ?) AS sender FROM shared_cancellations",
      senderHash
    ).one();
    if (sender >= MAX_PRE_CANCELS_PER_SENDER || total >= MAX_PRE_CANCELS_PER_MAILBOX) return false;
    this.ctx.storage.sql.exec(
      "INSERT INTO shared_cancellations VALUES (?, ?, ?)", senderHash, transferId, nowMs + this.maxTtlMs
    );
    await this.scheduleNextAlarm();
    return true;
  }

  async releaseSharedReceipt(id: string, mailboxId: string, manifestHash: string): Promise<void> {
    const batch = this.getSharedBatch(id);
    if (!batch || batch.manifest_hash !== manifestHash) return;
    this.ctx.storage.sql.exec(
      "UPDATE shared_deliveries SET released = 1 WHERE transfer_id = ? AND mailbox_id = ?", id, mailboxId
    );
    const scope = this.getMailboxId();
    if (scope) await this.releaseSharedPayloadIfComplete(id, scope);
  }

  private async releaseSharedPayloadIfComplete(id: string, scope: string): Promise<void> {
    const batch = this.getSharedBatch(id);
    if (!batch?.published || this.deletingTransfers.has(id) ||
        this.sharedDeliveries(id).some((delivery) => delivery.outcome === SHARED_ACCEPTED && !delivery.released)) return;
    const transfer = this.getTransfer(id);
    if (transfer) await this.deleteStoredTransfer(scope, transfer);
  }

  private async handleCreateTransfer(request: Request, mailboxId: string, releasable = false, shared?: SharedCreate): Promise<Response> {
    const tok = this.bearerToken(request);
    if (!tok) return jsonErr(401, "unauthorized");
    const sender = shared?.sender ?? await this.authorizeSender(tok);
    if (!sender) return jsonErr(403, "forbidden");

    const requestedProfile = parseStorageProfile(request.headers.get("X-Internal-Storage-Profile"));
    const storageProfile = resolveStorageProfile(this.env, requestedProfile);
    const s3 = this.getS3ClientForProfile(storageProfile);
    if (!s3) return jsonErr(503, "s3_not_configured");

    const rawContentType = (request.headers.get("Content-Type") ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
    const isEdgeUploadedDirect = !releasable && request.headers.get("X-Internal-Direct-Uploaded") === "1";
    const isInlineReq = !isEdgeUploadedDirect && rawContentType === INLINE_CONTENT_TYPE;
    const isDirectReq = !isEdgeUploadedDirect && rawContentType === DIRECT_CONTENT_TYPE;
    if (releasable && rawContentType !== "application/json") return jsonErr(415, "unsupported_media_type");

    let reservedDirectBudget = 0;
    if (isDirectReq) {
      if (MAX_DIRECT_CIPHERTEXT_BYTES > FALLBACK_UPLOAD_BUDGET - this.fallbackUploadBytes) {
        return Response.json({ error: "upload_busy" }, { status: 429, headers: { "Retry-After": "1" } });
      }
      reservedDirectBudget = MAX_DIRECT_CIPHERTEXT_BYTES;
      this.fallbackUploadBytes += reservedDirectBudget;
    }

    try {
      let env: Envelope;
      let inlineCt: Uint8Array | null = null;
      let directCt: Uint8Array | null = null;
      let directDigest: Uint8Array | null = null;
      let edgeDirect: { key: string; size: number; etag: string } | null = null;
      if (isEdgeUploadedDirect) {
        const body = await readLimited(request.body, MAX_ENVELOPE_JSON_BYTES + 4096);
        if (body === null) return jsonErr(413, "envelope_too_large");
        let parsed: { envelope?: Envelope; direct_key?: unknown; size?: unknown; etag?: unknown };
        try {
          parsed = JSON.parse(new TextDecoder().decode(body)) as typeof parsed;
        } catch {
          return jsonErr(400, "invalid_json");
        }
        if (
          !parsed?.envelope ||
          typeof parsed.direct_key !== "string" ||
          typeof parsed.size !== "number" ||
          !Number.isSafeInteger(parsed.size) ||
          typeof parsed.etag !== "string" ||
          parsed.etag.length === 0
        ) {
          return jsonErr(400, "invalid_direct_frame");
        }
        env = parsed.envelope;
        edgeDirect = { key: parsed.direct_key, size: parsed.size, etag: parsed.etag };
      } else if (isInlineReq || isDirectReq) {
        const maxCtBytes = isDirectReq ? MAX_DIRECT_CIPHERTEXT_BYTES : MAX_INLINE_CIPHERTEXT_BYTES;
        const frameBody = await readLimited(request.body, MAX_ENVELOPE_JSON_BYTES + maxCtBytes + 4);
        if (frameBody === null) return jsonErr(413, "payload_too_large");
        const decoded = decodeSingleFrame(frameBody);
        if (!decoded) return jsonErr(400, isDirectReq ? "invalid_direct_frame" : "invalid_inline_frame");
        env = decoded.envelope;
        if (isDirectReq) {
          directCt = decoded.ciphertext;
        } else {
          inlineCt = decoded.ciphertext;
        }
      } else {
        const body = await readLimited(request.body, MAX_ENVELOPE_JSON_BYTES);
        if (body === null) return jsonErr(413, "envelope_too_large");

        try {
          env = JSON.parse(new TextDecoder().decode(body)) as Envelope;
        } catch {
          return jsonErr(400, "invalid_json");
        }
      }

      const rawInternalMax = request.headers.get("X-Internal-Max-Transfer-Bytes");
      const senderMaxBytes = this.effectiveSenderMaxBytes(sender, rawInternalMax);
      const effectiveMaxBytes = releasable
        ? Math.min(senderMaxBytes, SINGLE_CHUNK_THRESHOLD + GCM_TAG_SIZE)
        : senderMaxBytes;

      const nowMs = Date.now();
      const validated = this.validateEnvelope(env, effectiveMaxBytes, nowMs, shared ? SHARED_ENVELOPE_VERSION : VERSION);
      if (validated instanceof Response) return validated;
      if (releasable) {
        if (env.total_chunks !== 1) return jsonErr(400, "invalid_chunk_count");
        if (env.total_ciphertext_bytes > env.chunk_size + GCM_TAG_SIZE) return jsonErr(400, "size_mismatch");
        if (!Number.isSafeInteger(env.expires_ms) || env.expires_ms <= 0 || env.expires_ms > nowMs + this.maxTtlMs) {
          return jsonErr(400, "invalid_expiry");
        }
      }

      if (edgeDirect !== null) {
        const expectedPrefix = `${s3.objectKey(mailboxId, env.transfer_id, 0)}/direct/`;
        if (env.total_chunks !== 1) return jsonErr(400, "invalid_chunk_count");
        if (!edgeDirect.key.startsWith(expectedPrefix)) return jsonErr(400, "invalid_direct_frame");
        if (edgeDirect.size > MAX_DIRECT_CIPHERTEXT_BYTES) return jsonErr(413, "payload_too_large");
        if (
          edgeDirect.size < GCM_TAG_SIZE ||
          edgeDirect.size !== env.total_ciphertext_bytes ||
          edgeDirect.size > env.chunk_size + GCM_TAG_SIZE
        ) {
          return jsonErr(400, "size_mismatch");
        }
      }

      const frameCt = directCt ?? inlineCt;
      if (frameCt !== null) {
        const maxCtBytes = directCt !== null ? MAX_DIRECT_CIPHERTEXT_BYTES : MAX_INLINE_CIPHERTEXT_BYTES;
        if (env.total_chunks !== 1) return jsonErr(400, "invalid_chunk_count");
        if (frameCt.byteLength > maxCtBytes) return jsonErr(413, "payload_too_large");
        if (
          frameCt.byteLength === 0 ||
          (directCt !== null && frameCt.byteLength < GCM_TAG_SIZE) ||
          frameCt.byteLength !== env.total_ciphertext_bytes ||
          frameCt.byteLength > env.chunk_size + GCM_TAG_SIZE
        ) {
          return jsonErr(400, "size_mismatch");
        }
        const expectedHash = base64UrlDecode(env.chunk_hashes[0]);
        const actualHash = await sha256(frameCt);
        if (!expectedHash || !timingSafeEqualBytes(actualHash, expectedHash)) {
          return jsonErr(400, "chunk_hash_mismatch");
        }
        if (directCt !== null) {
          directDigest = actualHash;
        }
      }

      const envJson = JSON.stringify(env);
      const payloadHash = shared?.payloadHash ?? bytesToHex(await sha256(utf8Bytes(envJson)));
      this.sweepExpired(mailboxId, nowMs);

      type DirectUploadHandoff = {
        kind: "direct_upload";
        tr: TransferRow;
        directKey: string;
        operations: Map<number, Promise<void> | null>;
        s3: S3Client;
      };

      // Serialize transfer creation while Cloud commits the quota reservation.
      const barrierResult = await this.ctx.blockConcurrencyWhile<Response | DirectUploadHandoff>(async () => {
        const signingAtMs = Date.now();
        // Re-read sender authorization & max_bytes inside the creation barrier after reading request.body,
        // before any quota charge, DB write, presigning, or SSE event.
        const currentSender = shared?.sender ?? this.readSender(sender.token_hash);
        if (!currentSender) return jsonErr(403, "forbidden");
        const barrierValidated = this.validateEnvelope(
          env,
          this.effectiveSenderMaxBytes(currentSender, rawInternalMax),
          signingAtMs, shared ? SHARED_ENVELOPE_VERSION : VERSION
        );
        if (barrierValidated instanceof Response) return barrierValidated;
        this.sweepExpiredReservations(signingAtMs);
        if (releasable) {
          return this.createReservedTransfer(request, mailboxId, env, sender, payloadHash, storageProfile, s3, signingAtMs);
        }
        if (this.deletingTransfers.has(env.transfer_id) || this.getReservedTransfer(env.transfer_id) ||
            this.getSharedReceipt(env.transfer_id)) {
          return jsonErr(409, "already_exists");
        }
        const existingTransfer = this.getTransfer(env.transfer_id);
        if (existingTransfer) {
          if (shared) return this.sharedUploadResponse(mailboxId, existingTransfer);
          if (
            existingTransfer.direct_pending !== 1 ||
            this.chunkOperations.has(env.transfer_id) ||
            existingTransfer.sender_hash !== currentSender.token_hash ||
            existingTransfer.envelope_json !== envJson ||
            inlineCt !== null
          ) {
            return jsonErr(409, "already_exists");
          }
          if (existingTransfer.expires_at_ms <= signingAtMs) {
            return jsonErr(400, "expired");
          }
          const existingRes = this.ctx.storage.sql
            .exec<{ subject: string; key_hash: string; status: string }>(
              "SELECT subject, key_hash, status FROM transfer_reservations WHERE transfer_id = ?",
              env.transfer_id
            )
            .toArray()[0];
          if (existingRes && existingRes.status !== "unmetered") {
            const retryCloudSubject = request.headers.get("X-Internal-Cloud-Subject")?.trim() || null;
            const retryCloudKeyHash = request.headers.get("X-Internal-Cloud-Key-Hash")?.trim() || null;
            const storedIsAlias =
              existingRes.subject === "" ||
              existingRes.subject.startsWith("keyhash:") ||
              existingRes.subject === existingRes.key_hash ||
              (retryCloudKeyHash !== null && existingRes.subject === retryCloudKeyHash);
            const identityMatches =
              retryCloudSubject && !storedIsAlias
                ? existingRes.subject === retryCloudSubject
                : retryCloudKeyHash
                  ? existingRes.key_hash === retryCloudKeyHash ||
                    existingRes.subject === retryCloudKeyHash ||
                    existingRes.subject === `keyhash:${retryCloudKeyHash}`
                  : false;
            if (!identityMatches) {
              return jsonErr(409, "already_exists");
            }
          }

          const existingProfile = parseStorageProfile(existingTransfer.storage_profile);
          const existingS3 = this.getS3ClientForProfile(existingProfile);
          if (!existingS3) return jsonErr(503, "s3_not_configured");

          if (directCt !== null) {
            const startedAtMs = Date.now();
            const directKey = `${existingS3.objectKey(mailboxId, env.transfer_id, 0)}/direct/${crypto.randomUUID()}`;
            this.queueObjectCleanup(
              directKey,
              existingProfile,
              startedAtMs + FALLBACK_CLEANUP_RETRY_MS,
              startedAtMs + FALLBACK_CLEANUP_WINDOW_MS
            );
            await this.scheduleNextAlarm();
            const operations = new Map<number, Promise<void> | null>([[0, null]]);
            this.chunkOperations.set(env.transfer_id, operations);
            this.fallbackWrites.add(directKey);
            return { kind: "direct_upload", tr: existingTransfer, directKey, operations, s3: existingS3 };
          }

          const presignAtMs = Date.now();
          const presignTtl = this.presignTtlFor(presignAtMs, existingTransfer.expires_at_ms, existingS3.presignTtlSec);
          const signed = await existingS3.presignPut(
            existingS3.objectKey(mailboxId, env.transfer_id, 0),
            presignTtl,
            presignAtMs
          );
          if (Date.now() >= existingTransfer.expires_at_ms) {
            return jsonErr(400, "expired");
          }
          const announcedEvt = this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec("UPDATE transfers_v2 SET direct_pending = 0 WHERE transfer_id = ?", env.transfer_id);
            return this.recordEvent({
              event: "transfer_announced",
              transfer_id: env.transfer_id,
              envelope: env,
              available_bitmap: existingTransfer.available_b64,
              expires_at_ms: existingTransfer.expires_at_ms,
            });
          });
          this.broadcastEvent(announcedEvt);
          return Response.json({
            transfer_id: env.transfer_id,
            expires_at_ms: existingTransfer.expires_at_ms,
            max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
            upload_mode: "presigned",
            upload_urls: [{ index: 0, ...signed }],
            ...(allowsUploadFallback(request) && { relay_upload_fallback: true }),
          });
        }

        if (!shared && this.activeTransferCount() >= this.maxTransfers) return jsonErr(429, "mailbox_full");

        const cloudSubject = request.headers.get("X-Internal-Cloud-Subject")?.trim() || null;
        const authorityEpochHeader = request.headers.get("X-Internal-Authority-Epoch")?.trim() || null;
        const cloudKeyHash = request.headers.get("X-Internal-Cloud-Key-Hash")?.trim() || null;
        const isLocalRelayMode = authorityEpochHeader !== null;
        const useOfficialLease = request.headers.get("X-Internal-Official-Node") === "1";
        const isManagedTransfer = Boolean(cloudSubject || cloudKeyHash);
        let appliedMonthStart: number | null = null;

        if (!isManagedTransfer &&
            this.ctx.storage.sql.exec(
              "SELECT 1 FROM transfer_reservations WHERE transfer_id = ? AND status <> 'unmetered'", env.transfer_id
            ).toArray().length) {
          return jsonErr(409, "already_exists");
        }

        if (isManagedTransfer) {
          let authorityEpoch = 0;
          if (isLocalRelayMode) {
            if (!this.env.ACCOUNT_DO) return jsonErr(503, "quota_unavailable");
            authorityEpoch = Number.parseInt(authorityEpochHeader, 10);
            if (!cloudSubject || !Number.isSafeInteger(authorityEpoch) || authorityEpoch < 0) {
              return Response.json(
                { error: "quota_handoff_in_progress" },
                { status: 503, headers: { "Retry-After": "5" } }
              );
            }
          }

          type TransferReservationRow = {
            reservation_id: string;
            subject: string;
            key_hash: string;
            bytes: number;
            status: string;
            payload_hash: string;
            official: number;
          };
          const existingRes = this.ctx.storage.sql
            .exec<TransferReservationRow>(
              "SELECT reservation_id, subject, key_hash, bytes, status, payload_hash, official FROM transfer_reservations WHERE transfer_id = ?",
              env.transfer_id
            )
            .toArray()[0];

          let reservationId: string;
          const officialQuota = existingRes ? existingRes.official === 1 : useOfficialLease;
          if (existingRes) {
            if (existingRes.status !== "reserving") {
              return jsonErr(409, "already_exists");
            }
            const storedIsAlias =
              existingRes.subject === "" ||
              existingRes.subject.startsWith("keyhash:") ||
              existingRes.subject === existingRes.key_hash ||
              (cloudKeyHash !== null && existingRes.subject === cloudKeyHash);
            const identityMatches =
              cloudSubject && !storedIsAlias
                ? existingRes.subject === cloudSubject
                : cloudKeyHash
                  ? existingRes.key_hash === cloudKeyHash ||
                    existingRes.subject === cloudKeyHash ||
                    existingRes.subject === `keyhash:${cloudKeyHash}`
                  : false;
            if (
              !identityMatches ||
              existingRes.bytes !== env.total_ciphertext_bytes ||
              (existingRes.payload_hash !== "" && existingRes.payload_hash !== payloadHash)
            ) {
              await this.scheduleNextAlarm();
              return jsonErr(409, "already_exists");
            }
            if (cloudSubject && storedIsAlias) {
              this.ctx.storage.sql.exec(
                `UPDATE transfer_reservations
                 SET subject = ?, key_hash = CASE WHEN key_hash = '' THEN ? ELSE key_hash END
                 WHERE transfer_id = ? AND status = 'reserving'`,
                cloudSubject,
                cloudKeyHash ?? "",
                env.transfer_id
              );
            }
            reservationId = existingRes.reservation_id;
          } else {
            reservationId = crypto.randomUUID();
            const persistedSubject = cloudSubject ?? (cloudKeyHash ? `keyhash:${cloudKeyHash}` : "");
            // Unconfirmed intent leaves month_start_ms = 0; only the authoritative debiting ledger sets billing month.
            this.ctx.storage.sql.exec(
              `INSERT INTO transfer_reservations (
                transfer_id, reservation_id, subject, key_hash, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash, official
              ) VALUES (?, ?, ?, ?, 0, ?, 'reserving', ?, ?, ?, ?)`,
              env.transfer_id,
              reservationId,
              persistedSubject,
              cloudKeyHash ?? "",
              env.total_ciphertext_bytes,
              signingAtMs,
              validated.expiresAtMs,
              payloadHash,
              Number(officialQuota)
            );
          }

          if (officialQuota) {
            if (!useOfficialLease || !cloudSubject || !cloudKeyHash) return jsonErr(503, "quota_unavailable");
            let result: ReserveQuotaResult;
            try {
              result = await leaseAccount(this.env, cloudSubject).reserve({
                reservation_id: reservationId, subject: cloudSubject, key_hash: cloudKeyHash,
                bytes: env.total_ciphertext_bytes, expires_at_ms: validated.expiresAtMs,
              });
            } catch {
              result = { reserved: false, status: 503, error: "quota_unavailable", retry_after_sec: 5 };
            }
            if (!result.reserved || result.month_start_ms === undefined) {
              if (shared && !existingRes && (
                result.status === 401 && result.error === "unauthorized" ||
                result.status === 413 && result.error === "payload_too_large" ||
                result.status === 429 && result.error === "monthly_quota_exceeded"
              )) {
                this.ctx.storage.sql.exec(
                  "DELETE FROM transfer_reservations WHERE transfer_id = ? AND reservation_id = ? AND status = 'reserving'",
                  env.transfer_id, reservationId
                );
              }
              await this.scheduleNextAlarm();
              return quotaFailure(result);
            }
            appliedMonthStart = result.month_start_ms;
          } else if (isLocalRelayMode && cloudSubject) {
            let reserveRes;
            try {
              const accountStub = this.env.ACCOUNT_DO!.get(this.env.ACCOUNT_DO!.idFromName(cloudSubject));
              reserveRes = await accountStub.reserveQuota({
                reservation_id: reservationId,
                subject: cloudSubject,
                bytes: env.total_ciphertext_bytes,
                authority_epoch: authorityEpoch,
                expires_at_ms: validated.expiresAtMs,
              });
            } catch {
              // Keep 'reserving' record so client retry reuses reservation_id idempotently, and schedule expiry cleanup.
              await this.scheduleNextAlarm();
              return jsonErr(503, "quota_unavailable");
            }

            if (!reserveRes.reserved) {
              // Only clear intent on definite uncharged rejections (429/413/403); keep 409/401/503/unknown.
              if ((!shared || !existingRes) &&
                  (reserveRes.status === 429 || reserveRes.status === 413 || reserveRes.status === 403)) {
                this.ctx.storage.sql.exec(
                  "DELETE FROM transfer_reservations WHERE transfer_id = ? AND status = 'reserving'",
                  env.transfer_id
                );
              }
              await this.scheduleNextAlarm();
              if (reserveRes.status === 429 || reserveRes.status === 503) {
                const headers = new Headers();
                if (reserveRes.retry_after_sec) headers.set("Retry-After", String(reserveRes.retry_after_sec));
                return Response.json(
                  {
                    error:
                      reserveRes.error ??
                      (reserveRes.status === 503 ? "quota_handoff_in_progress" : "monthly_quota_exceeded"),
                  },
                  { status: reserveRes.status, headers }
                );
              }
              return jsonErr(reserveRes.status || 403, reserveRes.error ?? "forbidden");
            }
            appliedMonthStart = reserveRes.month_start_ms ?? 0;
          } else if (cloudKeyHash) {
            const cloudRes = await reserveCloudTransfer(
              this.env,
              cloudKeyHash,
              env.total_ciphertext_bytes,
              reservationId
            );
            if (!cloudRes.ok) {
              if (cloudRes.clearIntent && (!shared || !existingRes)) {
                this.ctx.storage.sql.exec(
                  "DELETE FROM transfer_reservations WHERE transfer_id = ? AND status = 'reserving'",
                  env.transfer_id
                );
              }
              await this.scheduleNextAlarm();
              return cloudRes.response;
            }
            appliedMonthStart = cloudRes.monthStartMs ?? 0;
          }
        }

        const commitExpiredReservation = async () => {
          if (isManagedTransfer && appliedMonthStart !== null) {
            this.ctx.storage.sql.exec(
              `UPDATE transfer_reservations
               SET status = 'committed', month_start_ms = ?
               WHERE transfer_id = ? AND status = 'reserving'`,
              appliedMonthStart,
              env.transfer_id
            );
            await this.scheduleNextAlarm();
          }
        };

        const markReservationCommittedSql = () => {
          if (!isManagedTransfer) {
            // Preserve legacy unmetered recreation, but fence a switch to quota-backed creation.
            this.ctx.storage.sql.exec(
              `INSERT OR REPLACE INTO transfer_reservations (
                transfer_id, reservation_id, subject, month_start_ms, bytes, status, created_at_ms, expires_at_ms, payload_hash
              ) VALUES (?, '', '', 0, ?, 'unmetered', ?, ?, ?)`,
              env.transfer_id, env.total_ciphertext_bytes, signingAtMs, validated.expiresAtMs, payloadHash
            );
          }
          if (isManagedTransfer && appliedMonthStart !== null) {
            this.ctx.storage.sql.exec(
              `UPDATE transfer_reservations
               SET status = 'committed',
                   subject = CASE WHEN ? IS NOT NULL THEN ? ELSE subject END,
                   key_hash = CASE WHEN key_hash = '' AND ? IS NOT NULL THEN ? ELSE key_hash END,
                   month_start_ms = ?,
                   expires_at_ms = ?
               WHERE transfer_id = ?`,
              cloudSubject,
              cloudSubject,
              cloudKeyHash,
              cloudKeyHash,
              appliedMonthStart,
              validated.expiresAtMs,
              env.transfer_id
            );
          }
        };

        if (Date.now() >= validated.expiresAtMs) {
          await commitExpiredReservation();
          return jsonErr(400, "expired");
        }

        // Edge-streamed single-RTT direct upload: ciphertext is already verified and stored
        // in R2/S3 by the Edge Worker, so commit metadata + broadcast in one atomic step.
        if (edgeDirect !== null) {
          const snapshot: CommittedChunk = {
            size: edgeDirect.size,
            key: edgeDirect.key,
            etag: edgeDirect.etag,
          };
          const signAtMs = Date.now();
          const canSendGrant = this.activeWebSockets().length > 0 && validated.expiresAtMs - signAtMs >= 1000;
          const downloadGrant = canSendGrant
            ? await this.presignDownload(s3, snapshot, validated.expiresAtMs, signAtMs).catch(() => undefined)
            : undefined;
          const committedAtMs = Date.now();
          if (committedAtMs >= validated.expiresAtMs) {
            await commitExpiredReservation();
            return jsonErr(400, "expired");
          }

          const bm = newBitmap(1);
          setBit(bm, 0);
          const updatedB64 = encodeBitmap(bm);
          const { announcedEvt, readyEvt, notificationId } = this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              `INSERT INTO transfers_v2 (
                transfer_id, sender_hash, envelope_json, chunk_sizes_json,
                available_b64, total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms, storage_profile, direct_pending
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
              env.transfer_id,
              sender.token_hash,
              envJson,
              JSON.stringify({ "0": snapshot }),
              updatedB64,
              env.total_chunks,
              env.chunk_size,
              env.total_ciphertext_bytes,
              validated.expiresAtMs,
              storageProfile
            );
            markReservationCommittedSql();
            const notificationId = this.recordNotification(env.transfer_id, committedAtMs);
            const announcedEvt = this.recordEvent({
              event: "transfer_announced",
              transfer_id: env.transfer_id,
              envelope: env,
              available_bitmap: updatedB64,
              expires_at_ms: validated.expiresAtMs,
            });
            const readyEvt = this.recordEvent({
              event: "chunk_ready",
              transfer_id: env.transfer_id,
              chunk_index: 0,
              available_bitmap: updatedB64,
              expires_at_ms: validated.expiresAtMs,
            });
            return { announcedEvt, readyEvt, notificationId };
          });

          await this.scheduleNextAlarm();
          this.broadcastEvent(announcedEvt);
          this.broadcastEvent(
            readyEvt,
            downloadGrant,
            notificationId ? { notification_id: notificationId, envelope: env } : undefined
          );
          const notifCount = this.notificationWebSockets().length;
          if (notificationId) {
            console.info({ relay_step: "notification_publish", subscriber_count: notifCount });
          }

          return Response.json({
            transfer_id: env.transfer_id,
            expires_at_ms: validated.expiresAtMs,
            max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
            upload_mode: "direct",
          });
        }

        // Single-RTT edge direct upload: persist transfer metadata and cleanup guard inside the barrier,
        // then release the barrier before streaming ciphertext to R2/S3.
        if (directCt !== null && directDigest !== null) {
          const startedAtMs = Date.now();
          const availableB64 = encodeBitmap(newBitmap(1));
          const directKey = `${s3.objectKey(mailboxId, env.transfer_id, 0)}/direct/${crypto.randomUUID()}`;
          const tr: TransferRow = {
            transfer_id: env.transfer_id,
            sender_hash: sender.token_hash,
            envelope_json: envJson,
            chunk_sizes_json: "{}",
            available_b64: availableB64,
            total_chunks: env.total_chunks,
            chunk_size: env.chunk_size,
            total_ciphertext_bytes: env.total_ciphertext_bytes,
            expires_at_ms: validated.expiresAtMs,
            storage_profile: storageProfile,
            direct_pending: 1,
          };
          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              `INSERT INTO transfers_v2 (
                transfer_id, sender_hash, envelope_json, chunk_sizes_json,
                available_b64, total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms, storage_profile, direct_pending
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              tr.transfer_id,
              tr.sender_hash,
              tr.envelope_json,
              tr.chunk_sizes_json,
              tr.available_b64,
              tr.total_chunks,
              tr.chunk_size,
              tr.total_ciphertext_bytes,
              tr.expires_at_ms,
              tr.storage_profile,
              tr.direct_pending
            );
            markReservationCommittedSql();
            this.queueObjectCleanup(
              directKey,
              storageProfile,
              startedAtMs + FALLBACK_CLEANUP_RETRY_MS,
              startedAtMs + FALLBACK_CLEANUP_WINDOW_MS
            );
          });
          await this.scheduleNextAlarm();
          const operations = new Map<number, Promise<void> | null>([[0, null]]);
          this.chunkOperations.set(env.transfer_id, operations);
          this.fallbackWrites.add(directKey);
          return { kind: "direct_upload", tr, directKey, operations, s3 };
        }

        // Decide inline vs presigned only AFTER quota wait finishes, and re-verify at commit instant.
        if (inlineCt !== null && inlineCt.byteLength <= MAX_INLINE_CIPHERTEXT_BYTES && this.canDeliverInlineNow()) {
          const inlineBm = newBitmap(1);
          setBit(inlineBm, 0);
          const inlineAvailableB64 = encodeBitmap(inlineBm);
          const inlineResult = this.ctx.storage.transactionSync(() => {
            if (!this.canDeliverInlineNow()) return null;
            const usedInline = this.ctx.storage.sql
              .exec<{ u: number }>("SELECT COALESCE(SUM(LENGTH(ciphertext)), 0) AS u FROM inline_chunks")
              .one().u;
            if (usedInline + inlineCt.byteLength > MAX_MAILBOX_INLINE_BYTES) return null;

            const committedAtMs = Date.now();
            this.ctx.storage.sql.exec(
              `INSERT INTO transfers_v2 (
                transfer_id, sender_hash, envelope_json, chunk_sizes_json,
                available_b64, total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms, storage_profile
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              env.transfer_id,
              sender.token_hash,
              envJson,
              JSON.stringify({ "0": { size: inlineCt.byteLength, inline: true } satisfies InlineChunkMeta }),
              inlineAvailableB64,
              env.total_chunks,
              env.chunk_size,
              env.total_ciphertext_bytes,
              validated.expiresAtMs,
              storageProfile
            );
            this.ctx.storage.sql.exec(
              "INSERT INTO inline_chunks (transfer_id, ciphertext) VALUES (?, ?)",
              env.transfer_id,
              inlineCt
            );
            const notificationId = this.recordNotification(env.transfer_id, committedAtMs);
            markReservationCommittedSql();
            const evt = this.recordEvent({
              event: "transfer_announced",
              transfer_id: env.transfer_id,
              envelope: env,
              available_bitmap: inlineAvailableB64,
              expires_at_ms: validated.expiresAtMs,
            });
            return { evt, notificationId };
          });

          if (inlineResult) {
            await this.scheduleNextAlarm();
            this.broadcastEvent(
              inlineResult.evt,
              undefined,
              inlineResult.notificationId ? { notification_id: inlineResult.notificationId, envelope: env } : undefined,
              base64UrlEncode(inlineCt)
            );
            return Response.json({
              transfer_id: env.transfer_id,
              expires_at_ms: validated.expiresAtMs,
              max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
              upload_mode: "inline",
            });
          }
        }

        const presignAtMs = Date.now();
        const inlineCount = Math.min(env.total_chunks, MAX_INLINE_UPLOAD_URLS);
        const presignTtl = this.presignTtlFor(presignAtMs, validated.expiresAtMs, s3.presignTtlSec);
        const uploadUrls = await Promise.all(
          Array.from({ length: inlineCount }, async (_, i) => {
            const signed = await s3.presignPut(s3.objectKey(mailboxId, env.transfer_id, i), presignTtl, presignAtMs);
            return { index: i, ...signed };
          })
        );

        if (Date.now() >= validated.expiresAtMs) {
          await commitExpiredReservation();
          return jsonErr(400, "expired");
        }

        const availableB64 = encodeBitmap(newBitmap(env.total_chunks));
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec(
            `INSERT INTO transfers_v2 (
              transfer_id, sender_hash, envelope_json, chunk_sizes_json,
              available_b64, total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms, storage_profile
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            env.transfer_id,
            sender.token_hash,
            envJson,
            "{}",
            availableB64,
            env.total_chunks,
            env.chunk_size,
            env.total_ciphertext_bytes,
            validated.expiresAtMs,
            storageProfile
          );
          markReservationCommittedSql();
        });
        await this.scheduleNextAlarm();

        if (!shared) this.broadcastEvent(this.recordEvent({
          event: "transfer_announced",
          transfer_id: env.transfer_id,
          envelope: env,
          available_bitmap: availableB64,
          expires_at_ms: validated.expiresAtMs,
        }));

        return Response.json({
          transfer_id: env.transfer_id,
          expires_at_ms: validated.expiresAtMs,
          max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
          upload_mode: "presigned",
          upload_urls: uploadUrls,
          ...(!shared && allowsUploadFallback(request) && { relay_upload_fallback: true }),
        });
      });

      if (barrierResult instanceof Response) {
        return barrierResult;
      }

      return await this.completeDirectUpload(
        request,
        mailboxId,
        env,
        directCt!,
        directDigest!,
        barrierResult.s3,
        barrierResult.tr,
        barrierResult.directKey,
        barrierResult.operations
      );
    } finally {
      if (reservedDirectBudget > 0) {
        this.fallbackUploadBytes -= reservedDirectBudget;
      }
    }
  }

  private async completeDirectUpload(
    request: Request,
    mailboxId: string,
    env: Envelope,
    ciphertext: Uint8Array,
    digest: Uint8Array,
    s3: S3Client,
    tr: TransferRow,
    directKey: string,
    operations: Map<number, Promise<void> | null>
  ): Promise<Response> {
    const transferId = tr.transfer_id;
    const isActive = () =>
      tr.expires_at_ms > Date.now() &&
      this.chunkOperations.get(transferId) === operations &&
      Boolean(this.getCurrentTransfer(tr));

    const uploading = (async (): Promise<Response> => {
      if (!isActive()) {
        this.clearFallbackCleanup(directKey);
        return jsonErr(410, "gone");
      }

      let etag: string;
      try {
        etag = await timeRelayStep("storage_direct_put", () => s3.putObject(directKey, ciphertext, digest));
      } catch (error) {
        const isPermanentStorageError =
          error instanceof S3Error && error.status >= 400 && error.status < 500 && error.status !== 408 && error.status !== 429;
        if (error instanceof S3Error && error.status < 500 && error.status !== 408) {
          this.clearFallbackCleanup(directKey);
        }
        if (!isActive()) {
          return jsonErr(410, "gone");
        }
        if (isPermanentStorageError) {
          // Do not return a presigned 200 after a permanent storage failure (e.g. 403 write permission error).
          // Leave direct_pending = 1 so a matching retry can resume the upload or request a presigned grant
          // without double-charging quota, or the sender can DELETE the transfer.
          return jsonErr(502, "storage_error");
        }
        // Downgrade gracefully to presigned in the same RTT so quota is never wasted on transient storage errors.
        const presignAtMs = Date.now();
        const presignTtl = this.presignTtlFor(presignAtMs, tr.expires_at_ms, s3.presignTtlSec);
        const signed = await s3.presignPut(s3.objectKey(mailboxId, transferId, 0), presignTtl, presignAtMs);
        if (!isActive()) {
          return jsonErr(410, "gone");
        }
        const announcedEvt = this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec("UPDATE transfers_v2 SET direct_pending = 0 WHERE transfer_id = ?", transferId);
          return this.recordEvent({
            event: "transfer_announced",
            transfer_id: transferId,
            envelope: env,
            available_bitmap: tr.available_b64,
            expires_at_ms: tr.expires_at_ms,
          });
        });
        this.broadcastEvent(announcedEvt);
        return Response.json({
          transfer_id: transferId,
          expires_at_ms: tr.expires_at_ms,
          max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
          upload_mode: "presigned",
          upload_urls: [{ index: 0, ...signed }],
          ...(allowsUploadFallback(request) && { relay_upload_fallback: true }),
        });
      }

      if (!isActive()) {
        await s3.deleteObject(directKey).then(() => this.clearFallbackCleanup(directKey), () => undefined);
        return jsonErr(410, "gone");
      }

      const snapshot: CommittedChunk = {
        size: ciphertext.byteLength,
        key: directKey,
        etag: etag || bytesToHex(digest),
      };
      const signAtMs = Date.now();
      const canSendGrant = this.activeWebSockets().length > 0 && tr.expires_at_ms - signAtMs >= 1000;
      const downloadGrant = canSendGrant
        ? await this.presignDownload(s3, snapshot, tr.expires_at_ms, signAtMs).catch(() => undefined)
        : undefined;

      const committedAtMs = Date.now();
      if (!isActive() || tr.expires_at_ms <= committedAtMs) {
        await s3.deleteObject(directKey).then(() => this.clearFallbackCleanup(directKey), () => undefined);
        return jsonErr(410, "gone");
      }

      const bm = newBitmap(1);
      setBit(bm, 0);
      const updatedB64 = encodeBitmap(bm);
      const { announcedEvt, readyEvt, notificationId } = this.ctx.storage.transactionSync(() => {
        this.saveChunkState(transferId, updatedB64, { "0": snapshot });
        this.ctx.storage.sql.exec("UPDATE transfers_v2 SET direct_pending = 0 WHERE transfer_id = ?", transferId);
        this.clearFallbackCleanup(directKey);
        const notificationId = this.recordNotification(transferId, committedAtMs);
        const announcedEvt = this.recordEvent({
          event: "transfer_announced",
          transfer_id: transferId,
          envelope: env,
          available_bitmap: updatedB64,
          expires_at_ms: tr.expires_at_ms,
        });
        const readyEvt = this.recordEvent({
          event: "chunk_ready",
          transfer_id: transferId,
          chunk_index: 0,
          available_bitmap: updatedB64,
          expires_at_ms: tr.expires_at_ms,
        });
        return { announcedEvt, readyEvt, notificationId };
      });

      this.broadcastEvent(announcedEvt);
      this.broadcastEvent(
        readyEvt,
        downloadGrant,
        notificationId ? { notification_id: notificationId, envelope: env } : undefined
      );
      const notifCount = this.notificationWebSockets().length;
      if (notificationId) {
        console.info({ relay_step: "notification_publish", subscriber_count: notifCount });
      }
      if (notifCount > 0) await this.scheduleNextAlarm();

      return Response.json({
        transfer_id: transferId,
        expires_at_ms: tr.expires_at_ms,
        max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
        upload_mode: "direct",
      });
    })();

    operations.set(0, uploading.then(() => undefined, () => undefined));
    try {
      return await uploading;
    } finally {
      this.fallbackWrites.delete(directKey);
      operations.delete(0);
      if (operations.size === 0 && this.chunkOperations.get(transferId) === operations) {
        this.chunkOperations.delete(transferId);
      }
    }
  }

  private async createReservedTransfer(
    request: Request, mailboxId: string, envelope: Envelope, sender: SenderRow, payloadHash: string,
    profile: StorageProfile, s3: S3Client, nowMs: number
  ): Promise<Response> {
    const subject = request.headers.get("X-Internal-Cloud-Subject");
    const epochHeader = request.headers.get("X-Internal-Authority-Epoch");
    const authorityEpoch = Number(epochHeader);
    const ns = this.env.ACCOUNT_DO;
    const useOfficialLease = request.headers.get("X-Internal-Official-Node") === "1";
    const keyHash = request.headers.get("X-Internal-Cloud-Key-Hash");
    if (!subject || (useOfficialLease && !keyHash) ||
        (!useOfficialLease && (!ns || epochHeader === null || !Number.isSafeInteger(authorityEpoch) || authorityEpoch < 0))) {
      return jsonErr(503, "quota_unavailable");
    }

    const id = envelope.transfer_id;
    if (this.hasReservationCancellation(sender.token_hash, id, nowMs)) {
      return jsonErr(409, "reservation_cancelled");
    }
    const existing = this.getTransfer(id);
    let reserved = this.getReservedTransfer(id);
    const newIntent = reserved === undefined;
    if (this.deletingTransfers.has(id) || (existing && !reserved) ||
        this.ctx.storage.sql.exec("SELECT 1 FROM transfer_reservations WHERE transfer_id = ?", id).toArray().length) {
      return jsonErr(409, "already_exists");
    }
    if (reserved) {
      if (reserved.terminal || reserved.expires_at_ms <= nowMs || reserved.subject !== subject ||
          reserved.sender_hash !== sender.token_hash || reserved.payload_hash !== payloadHash) {
        return jsonErr(409, "already_exists");
      }
    } else {
      if (this.activeTransferCount() >= this.maxTransfers) return jsonErr(429, "mailbox_full");
      reserved = this.ctx.storage.sql.exec<ReservedTransfer>(
        `INSERT INTO reserved_transfers (
          transfer_id, reservation_id, subject, sender_hash, payload_hash, bytes, expires_at_ms, retain_until_ms, official
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`,
        id, crypto.randomUUID(), subject, sender.token_hash, payloadHash, envelope.total_ciphertext_bytes,
        envelope.expires_ms, nowMs + this.maxTtlMs, Number(useOfficialLease)
      ).one();
    }

    if (existing) {
      profile = parseStorageProfile(existing.storage_profile);
      const currentStorage = hasS3Profile(this.env, profile) && this.getS3ClientForProfile(profile);
      if (!currentStorage) return jsonErr(503, "s3_not_configured");
      s3 = currentStorage;
    }

    if (reserved.month_start_ms === null) {
      // Persist the intent and its expiry alarm before the account can create a hold.
      await this.scheduleNextAlarm();
      let result: ReserveQuotaResult;
      try {
        const debit = {
          reservation_id: reserved.reservation_id, subject, bytes: reserved.bytes,
          expires_at_ms: reserved.expires_at_ms, releasable: true as const,
        };
        if (reserved.official && useOfficialLease && keyHash) {
          result = await leaseAccount(this.env, subject).reserve({ ...debit, key_hash: keyHash });
        } else if (!reserved.official && !useOfficialLease && ns) {
          result = await ns.get(ns.idFromName(subject)).reserveQuota({ ...debit, authority_epoch: authorityEpoch });
        } else {
          return jsonErr(503, "quota_unavailable");
        }
      } catch {
        return jsonErr(503, "quota_unavailable");
      }
      if (!result.reserved || result.month_start_ms === undefined) {
        // A definite budget rejection leaves no hold. Keep intents with uncertain outcomes.
        if (!reserved.official && (result.status === 429 || result.status === 400 || (newIntent && result.status === 503))) {
          this.ctx.storage.sql.exec("DELETE FROM reserved_transfers WHERE transfer_id = ?", id);
          await this.scheduleNextAlarm();
        }
        return quotaFailure(result);
      }
      reserved.month_start_ms = result.month_start_ms;
    }

    const signAtMs = Date.now();
    if (signAtMs >= reserved.expires_at_ms) {
      await this.cancelReservedIntent(reserved, signAtMs);
      return jsonErr(400, "expired");
    }
    const uploadKey = reserved.upload_key ?? `${s3.objectKey(mailboxId, id, 0)}/reserved/${reserved.reservation_id}`;
    const signed = await s3.presignPut(
      uploadKey,
      this.presignTtlFor(signAtMs, reserved.expires_at_ms, s3.presignTtlSec), signAtMs, reserved.bytes
    );
    if (Date.now() >= reserved.expires_at_ms) {
      await this.cancelReservedIntent(reserved, Date.now());
      return jsonErr(400, "expired");
    }

    if (!existing) {
      const available = encodeBitmap(newBitmap(1));
      const evt = this.ctx.storage.transactionSync(() => {
        this.setMailboxId(mailboxId);
        this.ctx.storage.sql.exec(
          "UPDATE reserved_transfers SET month_start_ms = ?, upload_key = ? WHERE transfer_id = ?",
          reserved.month_start_ms, uploadKey, id
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO transfers_v2 (
            transfer_id, sender_hash, envelope_json, chunk_sizes_json, available_b64,
            total_chunks, chunk_size, total_ciphertext_bytes, expires_at_ms, storage_profile
          ) VALUES (?, ?, ?, '{}', ?, 1, ?, ?, ?, ?)`,
          id, sender.token_hash, JSON.stringify(envelope), available, envelope.chunk_size,
          reserved.bytes, reserved.expires_at_ms, profile
        );
        return this.recordEvent({
          event: "transfer_announced", transfer_id: id, envelope,
          available_bitmap: available, expires_at_ms: reserved.expires_at_ms,
        });
      });
      this.broadcastEvent(evt);
    }

    return Response.json({
      transfer_id: id,
      expires_at_ms: reserved.expires_at_ms,
      max_chunk_bytes: MAX_CHUNK_SIZE + GCM_TAG_SIZE,
      upload_mode: "presigned",
      upload_urls: [{ index: 0, ...signed }],
      ...(allowsUploadFallback(request) && { relay_upload_fallback: true }),
    });
  }

  private async handleRelayChunkUpload(
    request: Request,
    mailboxId: string,
    transferId: string,
    index: number
  ): Promise<Response> {
    const tok = this.bearerToken(request);
    if (!tok) return jsonErr(401, "unauthorized");
    const sender = await this.authorizeSender(tok);
    if (!sender) return jsonErr(403, "forbidden");

    const tr = this.getTransfer(transferId);
    if (!tr || tr.expires_at_ms <= Date.now()) return jsonErr(404, "not_found");
    if (this.getSharedReceipt(transferId)) return jsonErr(409, "shared_receipt");
    if (tr.sender_hash !== sender.token_hash) return jsonErr(403, "forbidden");
    if (index >= tr.total_chunks) return jsonErr(400, "invalid_chunk_index");
    if (isInlineChunkMeta(readChunkSizes(tr)[index])) return jsonErr(409, "conflict");

    const profile = parseStorageProfile(tr.storage_profile);
    const s3 = hasS3Profile(this.env, profile) ? this.getS3ClientForProfile(profile) : null;
    if (!s3) return jsonErr(503, "s3_not_configured");

    return this.withChunkOperation(transferId, index, async (operations) => {
      const limit = Math.min(tr.chunk_size + GCM_TAG_SIZE, tr.total_ciphertext_bytes);
      if (limit > FALLBACK_UPLOAD_BUDGET - this.fallbackUploadBytes) {
        return Response.json({ error: "upload_busy" }, { status: 429, headers: { "Retry-After": "1" } });
      }
      this.fallbackUploadBytes += limit;
      try {
        const body = await readLimited(request.body, limit).catch(() => undefined);
        if (body === undefined) return jsonErr(400, "invalid_body");
        if (body === null) return jsonErr(413, "chunk_too_large");
        if (body.byteLength === 0 || (tr.total_chunks === 1 && body.byteLength !== tr.total_ciphertext_bytes)) {
          return jsonErr(400, "size_mismatch");
        }

        const envelope = JSON.parse(tr.envelope_json) as Envelope;
        const expected = base64UrlDecode(envelope.chunk_hashes[index]);
        const digest = await sha256(body);
        if (!expected || !timingSafeEqualBytes(digest, expected)) return jsonErr(400, "chunk_hash_mismatch");

        const latest = this.getCurrentTransfer(tr);
        if (!latest || latest.expires_at_ms <= Date.now() || this.chunkOperations.get(transferId) !== operations) {
          return jsonErr(410, "gone");
        }
        const registered = this.ctx.storage.sql
          .exec("SELECT 1 FROM senders WHERE token_hash = ?", sender.token_hash)
          .toArray();
        if (registered.length === 0) return jsonErr(403, "forbidden");
        const bitmap = decodeBitmap(latest.available_b64, latest.total_chunks);
        if (bitmap && hasBit(bitmap, index)) return new Response(null, { status: 204 });

        // Count staged fallback bytes against the same budget as committed bytes.
        // Keep the size after an ambiguous storage failure so retries cannot exceed it.
        const sizes = readChunkSizes(latest);
        const previous = sizes[index];
        if (previous && typeof previous !== "number" && "fallback" in previous && previous.fallback) {
          return new Response(null, { status: 204 });
        }
        sizes[index] = body.byteLength;
        if (totalChunkBytes(sizes) > latest.total_ciphertext_bytes) return jsonErr(413, "payload_too_large");
        this.saveChunkState(transferId, latest.available_b64, sizes);

        // Each attempt has its own key outside the sender's presigned PUT grants.
        const key = `${s3.objectKey(mailboxId, transferId, index)}/fallback/${crypto.randomUUID()}`;
        const startedAtMs = Date.now();
        this.queueObjectCleanup(key, profile,
          startedAtMs + FALLBACK_CLEANUP_RETRY_MS, startedAtMs + FALLBACK_CLEANUP_WINDOW_MS);
        await this.scheduleNextAlarm();
        const isActive = () => latest.expires_at_ms > Date.now() && this.chunkOperations.get(transferId) === operations;
        if (!isActive()) {
          this.clearFallbackCleanup(key);
          return jsonErr(410, "gone");
        }

        this.fallbackWrites.add(key);
        const writing = s3.putObject(key, body, digest).then(async (etag) => {
          if (!isActive()) {
            // The transfer row is gone or about to expire. Keep the record if DELETE fails.
            await s3.deleteObject(key).then(() => this.clearFallbackCleanup(key), () => undefined);
            return jsonErr(410, "gone");
          }

          const current = this.getTransfer(transferId)!;
          const currentSizes = readChunkSizes(current);
          currentSizes[index] = { size: body.byteLength, key, fallback: true, staged_etag: etag || bytesToHex(digest) };
          this.ctx.storage.transactionSync(() => {
            this.saveChunkState(transferId, current.available_b64, currentSizes);
            this.clearFallbackCleanup(key);
          });
          return new Response(null, { status: 204 });
        }, (error: unknown) => {
          if (error instanceof S3Error && error.status < 500 && error.status !== 408) {
            this.clearFallbackCleanup(key);
          }
          return isActive() ? jsonErr(502, "storage_error") : jsonErr(410, "gone");
        }).finally(() => this.fallbackWrites.delete(key));
        operations.set(index, writing.then(() => undefined, () => undefined));
        return await writing;
      } finally {
        this.fallbackUploadBytes -= limit;
      }
    });
  }

  private async handleChunkUploadURL(
    request: Request,
    mailboxId: string,
    transferId: string,
    index: number,
    sharedSender?: SenderRow
  ): Promise<Response> {
    const tok = this.bearerToken(request);
    if (!tok) return jsonErr(401, "unauthorized");
    const sender = sharedSender ?? await this.authorizeSender(tok);
    if (!sender) return jsonErr(403, "forbidden");

    const nowMs = Date.now();
    this.sweepExpired(mailboxId, nowMs);

    const tr = this.getTransfer(transferId);
    if (!tr) return jsonErr(404, "not_found");
    if (this.getSharedReceipt(transferId)) return jsonErr(409, "shared_receipt");
    if (tr.sender_hash !== sender.token_hash) return jsonErr(403, "forbidden");
    if (index < 0 || index >= tr.total_chunks) return jsonErr(400, "invalid_chunk_index");
    if (isInlineChunkMeta(readChunkSizes(tr)[index])) return jsonErr(409, "conflict");

    const reserved = this.getReservedTransfer(transferId);
    const profile = parseStorageProfile(tr.storage_profile);
    const s3 = (!reserved || hasS3Profile(this.env, profile)) && this.getS3ClientForProfile(profile);
    if (!s3) return jsonErr(503, "s3_not_configured");

    const signed = await s3.presignPut(
      reserved?.upload_key ?? s3.objectKey(mailboxId, transferId, index),
      this.presignTtlFor(nowMs, tr.expires_at_ms, s3.presignTtlSec),
      nowMs, reserved?.bytes
    );
    return Response.json(signed);
  }

  private async handleCommitChunk(
    request: Request,
    mailboxId: string,
    transferId: string,
    index: number,
    sharedSender?: SenderRow
  ): Promise<Response> {
    const tok = this.bearerToken(request);
    if (!tok) return jsonErr(401, "unauthorized");
    const sender = sharedSender ?? await this.authorizeSender(tok);
    if (!sender) return jsonErr(403, "forbidden");

    const nowMs = Date.now();
    this.sweepExpired(mailboxId, nowMs);

    const tr = this.getTransfer(transferId);
    if (!tr) return jsonErr(404, "not_found");
    if (this.getSharedReceipt(transferId)) return jsonErr(409, "shared_receipt");
    if (tr.sender_hash !== sender.token_hash) return jsonErr(403, "forbidden");
    if (index < 0 || index >= tr.total_chunks) return jsonErr(400, "invalid_chunk_index");
    if (isInlineChunkMeta(readChunkSizes(tr)[index])) return jsonErr(409, "conflict");

    const sharedBitmap = sharedSender && decodeBitmap(tr.available_b64, tr.total_chunks);
    if (sharedBitmap && hasBit(sharedBitmap, index)) {
      return new Response(null, { status: 204 });
    }
    const reserved = this.getReservedTransfer(transferId);
    if (reserved?.committed_bytes) return new Response(null, { status: 204 });
    const profile = parseStorageProfile(tr.storage_profile);
    const s3 = (!reserved || hasS3Profile(this.env, profile)) && this.getS3ClientForProfile(profile);
    if (!s3) return jsonErr(503, "s3_not_configured");

    return this.withChunkOperation(transferId, index, async (operations) => {
      const entry = readChunkSizes(tr)[index];
      const fallback = entry && typeof entry !== "number" && "fallback" in entry && entry.fallback ? entry : undefined;
      const uploadKey = reserved?.upload_key ?? s3.objectKey(mailboxId, transferId, index);
      const key = fallback?.key ?? uploadKey;
      let meta: ObjectMeta | null;
      if (fallback && "staged_etag" in fallback && fallback.staged_etag) {
        // Fallback upload already verified byte length and SHA-256 and wrote to a private key.
        meta = { size: fallback.size, etag: fallback.staged_etag };
      } else {
        try {
          meta = await timeRelayStep("storage_upload_head", () => s3.headObject(key, nowMs));
        } catch {
          return jsonErr(502, "storage_error");
        }
        if (!meta) return jsonErr(404, "chunk_not_uploaded");
      }

      const beforeCopy = this.getCurrentTransfer(tr);
      if (!beforeCopy || beforeCopy.expires_at_ms <= Date.now() ||
          this.chunkOperations.get(transferId) !== operations) {
        return jsonErr(410, "gone");
      }

      const maxChunk = beforeCopy.chunk_size + GCM_TAG_SIZE;
      if (meta.size <= 0 || meta.size > maxChunk ||
          (fallback && meta.size !== fallback.size) ||
          (beforeCopy.total_chunks === 1 && meta.size !== beforeCopy.total_ciphertext_bytes)) {
        const cleanup = this.removeRejectedChunk(s3, key, tr, index);
        operations.set(index, cleanup);
        await cleanup;
        return meta.size > maxChunk ? jsonErr(413, "chunk_too_large") : jsonErr(400, "size_mismatch");
      }

      const committed = readChunkSizes(beforeCopy)[index];
      if (committed && typeof committed !== "number" && "etag" in committed &&
          committed.size === meta.size && committed.etag === meta.etag) {
        return new Response(null, { status: 204 });
      }

      // A fallback key already holds the verified bytes and has no public PUT grant.
      const snapshotKey = (reserved || sharedSender) && !fallback ? `${key}/committed/${crypto.randomUUID()}` : undefined;
      if (snapshotKey) {
        this.queueObjectCleanup(snapshotKey, profile,
          Date.now() + FALLBACK_CLEANUP_RETRY_MS, Date.now() + FALLBACK_CLEANUP_WINDOW_MS);
        await this.scheduleNextAlarm();
        if (this.chunkOperations.get(transferId) !== operations) {
          this.clearFallbackCleanup(snapshotKey);
          return jsonErr(410, "gone");
        }
        this.fallbackWrites.add(snapshotKey);
      }
      const snapshotting = fallback
        ? Promise.resolve<CommittedChunk>({ size: meta.size, key, etag: meta.etag, fallback: true })
        : this.snapshotChunk(s3, key, meta, snapshotKey);
      const committing = snapshotting.then(async (snapshot) => {
        // Sign before re-reading the transfer so the state update and live publication stay synchronous.
        const signAtMs = Date.now();
        const canSendGrant = tr.total_chunks === 1 && index === 0 && this.activeWebSockets().length > 0 &&
          tr.expires_at_ms - signAtMs >= 1000;
        const downloadGrant = canSendGrant
          ? await this.presignDownload(s3, snapshot, tr.expires_at_ms, signAtMs).catch(() => undefined)
          : undefined;

        const latest = this.getCurrentTransfer(tr);
        const committedAtMs = Date.now();
        if (!latest || latest.expires_at_ms <= committedAtMs || this.chunkOperations.get(transferId) !== operations) {
          await s3.deleteObject(snapshot.key).then(
            () => { if (snapshotKey) this.clearFallbackCleanup(snapshotKey); },
            () => undefined
          );
          return jsonErr(410, "gone");
        }
        const sizes = readChunkSizes(latest);
        const previous = sizes[index];
        if (previous && typeof previous !== "number" && "etag" in previous &&
            previous.size === snapshot.size && previous.etag === snapshot.etag) {
          await s3.deleteObject(snapshot.key).catch(() => undefined);
          return new Response(null, { status: 204 });
        }
        sizes[index] = snapshot;
        if (totalChunkBytes(sizes) > latest.total_ciphertext_bytes) {
          await Promise.all([
            this.removeRejectedChunk(s3, key, tr, index),
            s3.deleteObject(snapshot.key).catch(() => undefined),
          ]);
          return jsonErr(413, "payload_too_large");
        }

        const bm = decodeBitmap(latest.available_b64, latest.total_chunks) ?? newBitmap(latest.total_chunks);
        const wasUnavailable = !bm.some((byte) => byte !== 0);
        setBit(bm, index);
        const updatedB64 = encodeBitmap(bm);
        if (sharedSender) {
          this.ctx.storage.transactionSync(() => {
            this.saveChunkState(transferId, updatedB64, sizes);
            if (snapshotKey) this.clearFallbackCleanup(snapshotKey);
          });
          this.ctx.waitUntil(s3.deleteObject(uploadKey).catch(() => undefined));
          return new Response(null, { status: 204 });
        }
        const { evt, notificationId } = this.ctx.storage.transactionSync(() => {
          this.saveChunkState(transferId, updatedB64, sizes);
          if (reserved) {
            this.ctx.storage.sql.exec(
              "UPDATE reserved_transfers SET committed_bytes = ?, next_attempt_ms = ? WHERE transfer_id = ?",
              snapshot.size, committedAtMs, transferId
            );
            if (snapshotKey) this.clearFallbackCleanup(snapshotKey);
          }
          const notificationId = this.recordNotification(transferId, committedAtMs, wasUnavailable);
          const evt = this.recordEvent({
            event: "chunk_ready",
            transfer_id: transferId,
            chunk_index: index,
            available_bitmap: updatedB64,
            expires_at_ms: latest.expires_at_ms,
          });
          return { evt, notificationId };
        });
        if (reserved) this.ctx.waitUntil(this.flushReservedQuota(transferId));
        this.broadcastEvent(evt, downloadGrant, notificationId ? {
          notification_id: notificationId,
          envelope: JSON.parse(latest.envelope_json) as Envelope,
        } : undefined);
        const notifCount = this.notificationWebSockets().length;
        if (notificationId) {
          console.info({ relay_step: "notification_publish", subscriber_count: notifCount });
        }
        if (notifCount > 0) await this.scheduleNextAlarm();

        if (previous && typeof previous !== "number" && "key" in previous && previous.key !== snapshot.key) {
          this.ctx.waitUntil(s3.deleteObject(previous.key).catch(() => undefined));
        }
        return new Response(null, { status: 204 });
      }, () => jsonErr(502, "storage_error")).finally(() => {
        if (snapshotKey) this.fallbackWrites.delete(snapshotKey);
      });
      operations.set(index, committing.then(() => undefined, () => undefined));
      return committing;
    });
  }

  private async handleListTransfers(request: Request, mailboxId: string): Promise<Response> {
    const authErr = await this.verifyOwner(request, mailboxId, new Uint8Array(0));
    if (authErr) return authErr;

    this.sweepExpired(mailboxId, Date.now());
    const rows = this.ctx.storage.sql.exec<TransferRow>("SELECT * FROM transfers_v2").toArray();
    const transfers = rows.map((tr) => ({
      transfer_id: tr.transfer_id,
      envelope: JSON.parse(tr.envelope_json) as Envelope,
      available_bitmap: tr.available_b64,
      expires_at_ms: tr.expires_at_ms,
    }));
    return Response.json({ transfers });
  }

  private async handleChunkDownloadURL(
    request: Request,
    mailboxId: string,
    transferId: string,
    index: number
  ): Promise<Response> {
    const authErr = await this.verifyOwner(request, mailboxId, new Uint8Array(0));
    if (authErr) return authErr;

    const nowMs = Date.now();
    this.sweepExpired(mailboxId, nowMs);
    const tr = this.getTransfer(transferId);
    if (!tr) return jsonErr(404, "not_found");
    const bm = decodeBitmap(tr.available_b64, tr.total_chunks);
    if (!bm || !hasBit(bm, index)) return jsonErr(404, "not_found");

    let chunk = readChunkSizes(tr)[index];
    if (chunk === undefined) return jsonErr(404, "not_found");
    if (isInlineChunkMeta(chunk)) {
      if (!acceptsOctetStream(request.headers.get("Accept"))) {
        return jsonErr(406, "not_acceptable");
      }
      const row = this.ctx.storage.sql
        .exec<{ ciphertext: ArrayBuffer }>("SELECT ciphertext FROM inline_chunks WHERE transfer_id = ?", transferId)
        .toArray()[0];
      if (!row) return jsonErr(404, "not_found");
      const bytes = new Uint8Array(row.ciphertext);
      return new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          "Cache-Control": "no-store",
          "Content-Length": String(bytes.byteLength),
        },
      });
    }

    const profile = parseStorageProfile(tr.storage_profile);
    const reserved = this.getReservedTransfer(transferId);
    const s3 = (!reserved || hasS3Profile(this.env, profile)) && this.getS3ClientForProfile(profile);
    if (!s3) return jsonErr(503, "s3_not_configured");

    if (typeof chunk === "number") {
      // Older transfers recorded only a size. Pin the object before issuing another grant.
      const key = s3.objectKey(mailboxId, transferId, index);
      let snapshot: CommittedChunk;
      try {
        const meta = await s3.headObject(key);
        if (!meta || meta.size !== chunk) return jsonErr(404, "not_found");
        snapshot = await this.snapshotChunk(s3, key, meta);
      } catch {
        return jsonErr(502, "storage_error");
      }
      const latest = this.getCurrentTransfer(tr);
      const sizes = latest && readChunkSizes(latest);
      if (latest && sizes && sizes[index] === chunk) {
        sizes[index] = snapshot;
        this.saveChunkState(transferId, latest.available_b64, sizes);
        chunk = snapshot;
      } else {
        const current = sizes?.[index];
        await s3.deleteObject(snapshot.key).catch(() => undefined);
        if (current === undefined || typeof current === "number") return jsonErr(404, "not_found");
        chunk = current;
      }
    }

    if (!("etag" in chunk)) return jsonErr(404, "not_found");
    return Response.json(await this.presignDownload(s3, chunk, tr.expires_at_ms, nowMs));
  }

  private async handleAckTransfer(request: Request, mailboxId: string, transferId: string): Promise<Response> {
    const body = await readLimited(request.body, 1024);
    if (body === null) return jsonErr(413, "body_too_large");

    const authErr = await this.verifyOwner(request, mailboxId, body);
    if (authErr) return authErr;

    const transfer = this.getTransfer(transferId);
    const reserved = this.getReservedTransfer(transferId);
    let finished = true;
    if (transfer) {
      finished = await this.deleteStoredTransfer(mailboxId, transfer, reserved);
    } else if (reserved) {
      finished = await this.cancelReservedIntent(reserved, Date.now());
    } else {
      await this.repairSharedRelease(mailboxId, transferId);
    }
    if (transfer || reserved) await this.scheduleNextAlarm();
    if (!finished) return jsonErr(503, "quota_unavailable");
    console.info({ relay_step: "transfer_receipt", outcome: transfer ? "recorded" : "settled" });
    return new Response(null, { status: 204 });
  }

  private async handleAckNotification(request: Request, mailboxId: string, notificationId: string): Promise<Response> {
    const body = await readLimited(request.body, 0);
    if (body === null) return jsonErr(400, "expected_empty_body");

    const authErr = await this.verifyOwner(request, mailboxId, body);
    if (authErr) return authErr;

    const { rowsWritten } = this.ctx.storage.sql.exec(
      `UPDATE notifications SET next_attempt_ms = NULL
       WHERE notification_id = ? AND next_attempt_ms IS NOT NULL`,
      notificationId
    );
    if (rowsWritten > 0) await this.scheduleNextAlarm();
    console.info({ relay_step: "notification_ack", outcome: rowsWritten > 0 ? "recorded" : "settled" });
    return new Response(null, { status: 204 });
  }

  private async handleDeleteTransfer(request: Request, mailboxId: string, transferId: string): Promise<Response> {
    const reservationCancel = request.headers.get(RESERVATION_CANCEL_HEADER) === "1";
    const rawSharedCancel = request.headers.get(SHARED_CANCEL_HEADER);
    const sharedCancel = rawSharedCancel === "1";
    if (rawSharedCancel !== null && (!sharedCancel || reservationCancel)) return jsonErr(400, "invalid_shared_cancel");
    const tok = this.bearerToken(request);
    let senderHash: string | undefined;
    if (tok) {
      const sender = await this.authorizeSender(tok);
      if (!sender) return jsonErr(403, "forbidden");
      senderHash = sender.token_hash;
    } else {
      if (reservationCancel || sharedCancel) return jsonErr(401, "unauthorized");
      const authErr = await this.verifyOwner(request, mailboxId, new Uint8Array(0));
      if (authErr) return authErr;
    }

    const transfer = this.getTransfer(transferId);
    const reserved = this.getReservedTransfer(transferId);
    if (senderHash && ((transfer && transfer.sender_hash !== senderHash) ||
        (reserved && reserved.sender_hash !== senderHash))) return jsonErr(403, "forbidden");
    const sharedReceipt = (sharedCancel || !transfer) && this.getSharedReceipt(transferId);
    if (sharedCancel && (reserved || transfer && !sharedReceipt)) return jsonErr(409, "not_shared_transfer");
    if (reservationCancel && senderHash && !reserved) {
      if (transfer) return jsonErr(409, "not_reserved_transfer");
      return this.recordReservationCancellation(senderHash, transferId);
    }
    let finished = true;
    if (transfer) {
      finished = await this.deleteStoredTransfer(mailboxId, transfer, reserved);
    } else if (reserved) {
      finished = await this.cancelReservedIntent(reserved, Date.now());
    } else if (sharedReceipt) {
      await this.repairSharedRelease(mailboxId, transferId);
    } else if (sharedCancel && senderHash && !await this.recordSharedCancellation(senderHash, transferId)) {
      return jsonErr(503, "shared_cancel_limit");
    }
    if (transfer || reserved) await this.scheduleNextAlarm();
    const headers = new Headers();
    if (reservationCancel) headers.set(RESERVATION_CANCEL_HEADER, "1");
    if (sharedCancel) headers.set(SHARED_CANCEL_HEADER, "1");
    return finished ? new Response(null, { status: 204, headers }) : jsonErr(503, "quota_unavailable");
  }

  private hasReservationCancellation(senderHash: string, transferId: string, nowMs: number): boolean {
    return this.ctx.storage.sql.exec(
      "SELECT 1 FROM reserved_cancellations WHERE sender_hash = ? AND transfer_id = ? AND expires_at_ms > ?",
      senderHash, transferId, nowMs
    ).toArray().length > 0;
  }

  private async recordReservationCancellation(senderHash: string, transferId: string): Promise<Response> {
    const nowMs = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM reserved_cancellations WHERE expires_at_ms <= ?", nowMs);
    if (!this.hasReservationCancellation(senderHash, transferId, nowMs)) {
      const { total, sender } = this.ctx.storage.sql.exec<{ total: number; sender: number }>(
        "SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE sender_hash = ?) AS sender FROM reserved_cancellations",
        senderHash
      ).one();
      if (sender >= MAX_PRE_CANCELS_PER_SENDER || total >= MAX_PRE_CANCELS_PER_MAILBOX) {
        return jsonErr(429, "reservation_cancel_limit");
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO reserved_cancellations VALUES (?, ?, ?)",
        senderHash, transferId, nowMs + this.maxTtlMs
      );
      await this.scheduleNextAlarm();
    }
    return new Response(null, { status: 202, headers: { [RESERVATION_CANCEL_HEADER]: "1" } });
  }

  private async handleDeleteSubscription(request: Request, mailboxId: string): Promise<Response> {
    const body = await readLimited(request.body, 1024);
    if (body === null) return jsonErr(413, "body_too_large");

    const authErr = await this.verifyOwner(request, mailboxId, body);
    if (authErr) return authErr;

    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(body));
    } catch {
      return jsonErr(400, "invalid_json");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonErr(400, "invalid_subscription_id");
    }
    const subId = (parsed as { subscription_id?: unknown }).subscription_id;
    if (
      typeof subId !== "string" ||
      subId.length === 0 ||
      subId.length > 128 ||
      /[\s\u0000-\u001f\u007f]/.test(subId)
    ) {
      return jsonErr(400, "invalid_subscription_id");
    }

    let closedNotif = false;
    for (const ws of this.ctx.getWebSockets(subId)) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      if (att?.notifications) closedNotif = true;
      try {
        ws.close(1000, "unsubscribed");
      } catch {
        // Already closed.
      }
    }
    if (closedNotif) {
      await this.scheduleNextAlarm();
    }
    return new Response(null, { status: 204 });
  }

  private async handleEvents(request: Request, mailboxId: string): Promise<Response> {
    if (request.headers.get("Upgrade")?.trim().toLowerCase() !== "websocket") {
      return Response.json(
        { error: "upgrade_required", message: "SSE is disabled; upgrade to WebSocket" },
        { status: 426, headers: { Upgrade: "websocket" } }
      );
    }

    const authErr = await this.verifyOwner(request, mailboxId, new Uint8Array(0));
    if (authErr) return authErr;

    const url = new URL(request.url);
    const supportsNotifications = url.searchParams.get("notification_ack") === "1";
    const supportsInline = url.searchParams.get("inline") === "1";
    const subscriptionId = supportsInline ? bytesToHex(crypto.getRandomValues(new Uint8Array(16))) : "";
    let afterId = 0;
    const rawLastId = (request.headers.get("Last-Event-ID") ?? url.searchParams.get("last_event_id") ?? "").trim();
    if (/^\d+$/.test(rawLastId) && Number.isSafeInteger(Number(rawLastId))) {
      afterId = Number.parseInt(rawLastId, 10);
    }

    const backlogRows =
      afterId > 0
        ? this.ctx.storage.sql
            .exec<EventRow>("SELECT id, event, payload_json FROM events WHERE id > ? ORDER BY id ASC", afterId)
            .toArray()
        : [];

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const tags = subscriptionId ? [subscriptionId] : [];
    this.ctx.acceptWebSocket(server, tags);
    server.serializeAttachment({
      ...(subscriptionId ? { subId: subscriptionId } : {}),
      inline: supportsInline,
      notifications: supportsNotifications,
    } satisfies WsAttachment);

    for (const row of backlogRows) {
      const parsed = JSON.parse(row.payload_json) as Omit<RelayEvent, "id">;
      const ev: RelayEvent = { id: String(row.id), ...parsed };
      this.sendWsFrame(server, wsFrame(ev));
    }

    if (supportsNotifications) {
      const pending = this.pendingNotifications(Date.now());
      for (const notification of pending) {
        this.sendWsFrame(server, wsFrame(this.notificationEvent(notification)));
      }
      console.info({ relay_step: "notification_reoffer", notification_count: pending.length });
      await this.scheduleNextAlarm();
    }

    const headers: Record<string, string> = {
      [INLINE_CAP_HEADER]: String(MAX_INLINE_CIPHERTEXT_BYTES),
      [DIRECT_CAP_HEADER]: String(MAX_DIRECT_CIPHERTEXT_BYTES),
    };
    if (subscriptionId) {
      headers[INLINE_SUB_HEADER] = subscriptionId;
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers,
    });
  }

  override async webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): Promise<void> {
    // "ping" -> "pong" is handled automatically by setWebSocketAutoResponse without waking the DO.
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string, _wasClean: boolean): Promise<void> {
    const att = ws.deserializeAttachment() as WsAttachment | null;
    try {
      const safeCode = code === 1000 || (code >= 3000 && code <= 4999) ? code : 1000;
      ws.close(safeCode, reason);
    } catch {
      // Already closed.
    }
    if (att?.notifications && this.notificationWebSockets().length === 0) {
      await this.scheduleNextAlarm();
    }
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    const att = ws.deserializeAttachment() as WsAttachment | null;
    try {
      ws.close(1011, "websocket_error");
    } catch {
      // Already closed.
    }
    if (att?.notifications && this.notificationWebSockets().length === 0) {
      await this.scheduleNextAlarm();
    }
  }
}

function wsFrame(event: RelayEvent): string {
  return JSON.stringify({
    ...(event.id !== undefined ? { id: event.id } : {}),
    event: event.event,
    data: event,
  });
}

function parseChunkIndex(raw: string): number | null {
  if (!/^\d+$/.test(raw)) return null;
  const idx = Number.parseInt(raw, 10);
  if (idx < 0 || idx >= MAX_CHUNKS) return null;
  return idx;
}

async function readLimited(body: ReadableStream<Uint8Array> | null, limit: number): Promise<Uint8Array | null> {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function jsonErr(status: number, code: string): Response {
  return Response.json({ error: code }, { status });
}
