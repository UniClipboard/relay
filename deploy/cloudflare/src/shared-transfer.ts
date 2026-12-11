// SPDX-License-Identifier: AGPL-3.0-only

import { base64UrlDecode, type Envelope, validMailboxId } from "./crypto";

export const SHARED_ENVELOPE_VERSION = 2;
export const SHARED_VERSION_HEADER = "X-Unic-Relay-Shared-Version";
export const SHARED_CANCEL_HEADER = "X-Unic-Relay-Shared-Cancel";
export const MAX_SHARED_RECIPIENTS = 8;

export function sharedObjectScope(mailboxId: string): string {
  return `shared:${mailboxId}`;
}

export interface SharedDelivery {
  mailbox_id: string;
  delivery_token: string;
  envelope: Envelope;
}

export type SharedBatchRow = {
  transfer_id: string;
  manifest_hash: string;
  anchor_sender_hash: string;
  account_id: string;
  expires_at_ms: number;
  exclusion_json: string | null;
  published: number;
};

export type SharedRejection =
  | "forbidden"
  | "payload_too_large"
  | "mailbox_full"
  | "already_exists"
  | "expired"
  | "excluded";

export type SharedDeliveryRow = {
  mailbox_id: string;
  recipient_id: string;
  token_hash: string;
  envelope_json: string;
  outcome: number;
  rejection_reason: SharedRejection | null;
  released: number;
};

export function validSharedDelivery(delivery: SharedDelivery): boolean {
  if (!delivery || typeof delivery !== "object" ||
      typeof delivery.mailbox_id !== "string" || !validMailboxId(delivery.mailbox_id) ||
      typeof delivery.delivery_token !== "string" ||
      delivery.delivery_token.length < 16 || delivery.delivery_token.length > 256) return false;
  const env = delivery.envelope;
  return Boolean(env && typeof env.transfer_id === "string" && typeof env.sender_id === "string" &&
    typeof env.recipient_id === "string" && /^[a-z2-7]{26}$/.test(env.sender_id) &&
    /^[a-z2-7]{26}$/.test(env.recipient_id) &&
    env.sender_id !== env.recipient_id &&
    Number.isSafeInteger(env.created_ms) && Number.isSafeInteger(env.expires_ms) &&
    env.created_ms > 0 && env.created_ms < env.expires_ms &&
    hasEncodedLength(env.eph_pub, 32) && hasEncodedLength(env.wrapped_cek, 48) && hasEncodedLength(env.sig, 64));
}

export function sharedEnvelope(env: Envelope): Envelope {
  return {
    v: env.v,
    transfer_id: env.transfer_id,
    sender_id: env.sender_id,
    recipient_id: env.recipient_id,
    created_ms: env.created_ms,
    expires_ms: env.expires_ms,
    chunk_size: env.chunk_size,
    total_chunks: env.total_chunks,
    total_ciphertext_bytes: env.total_ciphertext_bytes,
    eph_pub: env.eph_pub,
    wrapped_cek: env.wrapped_cek,
    chunk_hashes: env.chunk_hashes,
    sig: env.sig,
  };
}

export function sameSharedPayload(a: Envelope, b: Envelope): boolean {
  return a.transfer_id === b.transfer_id && a.sender_id === b.sender_id &&
    a.created_ms === b.created_ms && a.expires_ms === b.expires_ms &&
    a.chunk_size === b.chunk_size && a.total_chunks === b.total_chunks &&
    a.total_ciphertext_bytes === b.total_ciphertext_bytes &&
    a.chunk_hashes.every((hash, index) => hash === b.chunk_hashes[index]);
}

function hasEncodedLength(input: string, length: number): boolean {
  return typeof input === "string" && base64UrlDecode(input)?.length === length;
}
