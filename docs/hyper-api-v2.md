# Hyper Relay API v2 — Direct-to-S3 Object Storage Contract

This document defines the Direct-to-S3 Relay HTTP API implemented by both Go `hyper-relay` (`cmd/hyper-relay`) and the Cloudflare Worker (`deploy/cloudflare`).

## Go Hyper event transport

The standalone Go Hyper process accepts both WebSocket and legacy SSE on the signed mailbox events route (`Cache-Control: no-store`). A WebSocket client sends text `ping` and receives text `pong`. Event text frames carry `{id,event,data}`, where `data` contains the existing mailbox event fields. Both transports use the same live event source and bounded `Last-Event-ID` replay, advertise `X-Unic-Relay-Inline-Max-Bytes: 65536` and `X-Unic-Relay-Direct-Max-Bytes: 2097168`, support `?inline=1` with `X-Unic-Relay-Subscription-ID` and `DELETE .../events`, and deliver transient live `inline_chunk_b64` and `download_grant` fields (omitted from replay history).

## Design Goal

For ordinary transfers, clients upload and download AES-256-GCM ciphertext chunks directly against S3-compatible object storage (Tencent COS, Cloudflare R2, AWS S3, Aliyun OSS, MinIO, Backblaze B2) using short-lived AWS SigV4 presigned URLs. For eligible online short-text transfers (`<= 64 KiB` single chunk with active `?inline=1` Owner-Auth subscribers and no legacy subscribers), both Go `hyper-relay` and the Cloudflare Worker support the zero-S3 [Online Short-Text E2EE Inline Path](#online-short-text-e2ee-inline-path). For single-chunk transfers up to `2 MiB + 16 B`, both also support the [Single-RTT Direct Upload Path](#single-rtt-direct-upload-path) and optional live `download_grant` on `chunk_ready`. The official Cloudflare Worker also accepts authenticated ciphertext uploads when a sender cannot use direct storage. The relay handles authentication, quota, transfer expiry, event streaming, commit verification, and object cleanup.

## Cryptography & Admission

Unchanged from Hybrid Relay Contract 0035 (`vectors/hybrid-relay-v1.json`):

- Optional shared instance key: `X-Unic-Relay-Key` (SHA-256 constant-time digest comparison).
- Optional Ed25519 allowlist: `RELAY_ALLOWED_PUBKEYS`.
- Mailbox Owner Auth: `X-Unic-PubKey`, `X-Unic-Timestamp` (or `X-Unic-TS`), `X-Unic-Nonce` (120s anti-replay), `X-Unic-Sig` (±60s skew).
- Sender Auth: `Authorization: Bearer <delivery_token>` (server stores only `SHA-256(delivery_token)`).
- End-to-end encryption: Clients continue encrypting chunks with AES-256-GCM and verifying `SHA-256(C[i]) == envelope.chunk_hashes[i]` on download.

## Self-hosted retention

Go Hyper and standalone Cloudflare Workers include `X-Unic-Relay-TTL` on `GET` and `HEAD /healthz` and on `/v1/relay/mailboxes/*` responses. The value is the smaller of the effective default and maximum lifetimes in whole seconds. Standalone Workers read `HYPER_DEFAULT_TTL_SEC` and `HYPER_MAX_TTL_SEC` (600 and 1800 by default). The official origin, managed nodes and Workers using Cloud verification omit this header. The sender signs the expiry. The server still enforces its maximum and deletes transfers on consumption or expiry. This header does not extend presigned URL lifetimes.

## Endpoints

| Method & Path | Auth | Description |
|---|---|---|
| `GET /healthz` | None | Returns `{"status":"ok","service":"hyper-relay","storage":"s3-direct"}` |
| `POST /v1/relay/mailboxes/{mailbox_id}/reserved-transfers` | `Bearer <token>` and an account `X-Unic-Relay-Key` | Create a [single-chunk transfer with releasable quota](#releasable-quota-cloudflare-worker). |
| `PUT /v1/relay/mailboxes/{mailbox_id}/senders/{token_hash}` | Owner Auth | Register/update sender delivery token hash and optional `max_bytes` (`204`) |
| `DELETE /v1/relay/mailboxes/{mailbox_id}/senders/{token_hash}` | Owner Auth | Revoke sender delivery token hash (`204`) |
| `POST /v1/relay/mailboxes/{mailbox_id}/transfers` | `Bearer <token>` | Create transfer (unified for 1-chunk and multi-chunk transfers). Accepts `Envelope` JSON (`upload_mode: "presigned"`, inline `upload_urls` for up to 16 chunks), `application/vnd.unic.relay-inline-v1` (`EncodeSingleFrame`: `u32_be(len(env_json)) || env_json || ct0` for single-chunk `<= 64 KiB` ciphertext), or `application/vnd.unic.relay-direct-v1` (`EncodeSingleFrame` for single-chunk `<= 2 MiB + 16 B` ciphertext). [Inline frames](#online-short-text-e2ee-inline-path) can return `inline`, negotiated `direct` (Worker only) or `presigned`. For direct frames, the relay uploads `ct0` directly to object storage, commits chunk `0`, emits `transfer_announced` + `chunk_ready`, and returns `upload_mode: "direct"` (downgrading in the same RTT to `upload_mode: "presigned"` on transient storage errors). |
| `POST /v1/relay/mailboxes/{mailbox_id}/transfers/{transfer_id}/chunks/{index}/upload-url` | `Bearer <token>` | Issue or refresh a short-lived SigV4 presigned `PUT` URL for chunk `index`. Returns `{method: "PUT", url, expires_at_ms}` (`409` on inline transfers). |
| `POST /v1/relay/mailboxes/{mailbox_id}/transfers/{transfer_id}/chunks/{index}/commit` | `Bearer <token>` | Confirm upload of chunk `index`. Server verifies existence and byte size via S3 `HeadObject` (rejecting and deleting oversized chunks with `413`), sets bit `index`, emits SSE `chunk_ready`, and returns `204` (`409` on inline transfers). The Worker snapshots the committed object and returns `204` for a repeated commit of the same object version. |
| `GET /v1/relay/mailboxes/{mailbox_id}/events` | Owner Auth | SSE stream (`Last-Event-ID` replay + `: keepalive` heartbeats) delivering `transfer_announced` and `chunk_ready`. Optional `?inline=1` signals receiver support for transient `inline_chunk_b64` on live `transfer_announced` frames and returns a per-connection 128-bit hex ID in response header `X-Unic-Relay-Subscription-ID`. |
| `DELETE /v1/relay/mailboxes/{mailbox_id}/events` | Owner Auth (covers path + JSON body) | Gracefully unsubscribe a single inline SSE connection by JSON body `{"subscription_id":"<id>"}`. Closes only the matching active stream in that mailbox and clears its timer (`204` idempotent for unknown/already-closed IDs; `400` invalid body/ID; `401`/`403` unauthorized). |
| `POST /v1/relay/mailboxes/{mailbox_id}/notifications/{notification_id}/ack` | Owner Auth | Acknowledge an availability notification with an empty body (`204`, including duplicate and unknown IDs). Cloudflare Worker only. |
| `GET /v1/relay/mailboxes/{mailbox_id}/transfers` | Owner Auth | List active non-expired transfers with `envelope` and `available_bitmap` (metadata only; does not inline ciphertext). |
| `GET /v1/relay/mailboxes/{mailbox_id}/transfers/{transfer_id}/chunks/{index}` | Owner Auth | Issue a short-lived SigV4 presigned `GET` URL (`{method: "GET", url, expires_at_ms, size}`), or for an inline transfer chunk `0` when `Accept: application/octet-stream` is explicitly requested, return `200 application/octet-stream` (`Cache-Control: no-store`) directly from `inline_chunks` (`406 not_acceptable` if `application/octet-stream` is omitted). |
| `POST /v1/relay/mailboxes/{mailbox_id}/transfers/{transfer_id}/ack` | Owner Auth | Mark transfer consumed and immediately clean up chunk objects in S3/COS/R2 (`204`); pure-inline transfers delete `inline_chunks` with zero S3 `DeleteObject` calls. |
| `DELETE /v1/relay/mailboxes/{mailbox_id}/transfers/{transfer_id}` | Owner Auth or `Bearer <token>` | Cancel/abort transfer and immediately clean up chunk objects (`204`); pure-inline transfers delete `inline_chunks` with zero S3 `DeleteObject` calls. |

## Releasable Quota (Cloudflare Worker)

Use `reserved-transfers` for Phase 1 bounded P2P and Relay hedging. Send the
existing signed envelope as `application/json`. It must declare one chunk,
at most 2 MiB of plaintext plus its 16-byte GCM tag, and a future absolute
`expires_ms` within the configured maximum transfer lifetime. Existing
credential, sender, mailbox and transfer limits still apply. The response uses
the ordinary presigned create schema, with an upload URL for chunk zero. The
PUT grant signs the exact ciphertext `Content-Length`. Use the existing
`/transfers/{transfer_id}` routes for grant refresh, fallback PUT, commit,
download, ACK and DELETE.

This route is available on a registered official Worker and on a Worker with
active local quota authority. It requires a valid account credential.
Unregistered Cloud-authoritative Workers return `404`. Paused single-owner
authority returns `503 quota_handoff_in_progress` with `Retry-After: 5`.
Registered nodes in drain return `503 relay_draining` for new creates.
An accepted create immediately reduces the available Relay balance by the
full ciphertext size. A staged PUT does not count as billable use. The
mailbox records billable use when it publishes the committed ciphertext.
DELETE, ACK or expiry release a hold if they win before commit. After
commit, these operations retain the debit. If the account ledger is
unavailable after the mailbox records a terminal decision, DELETE or ACK may
return `503 quota_unavailable`. Retry the same request. The mailbox retries
the recorded decision in the background.

For a detached sender cancellation, use the existing DELETE route with
`X-Unic-Relay-Reservation-Cancel: 1`. Authenticate with an account Relay
credential and the registered delivery token. The Worker echoes the header on
successful explicit cancellation:

- `202` records a cancellation for an unknown reservation. No quota has
  been released. A later reserved create with the same mailbox, sender, and
  transfer ID returns `409 reservation_cancelled`.
- `204` confirms an existing reservation has reached its terminal accounting
  outcome. Its committed bytes remain charged. The ordinary DELETE route
  remains idempotent for unknown IDs and does not record a pre-cancel.

A repeated pre-cancel returns `202` without extending its lifetime. The
record expires after the maximum transfer lifetime and applies only to that
sender. The Worker limits live records to 128 per sender and 4,096 per
mailbox. A new pre-cancel at the limit returns `429 reservation_cancel_limit`.
An explicit reservation cancellation leaves legacy transfers untouched.

The Worker removes staged and committed objects on a terminal decision. It
also schedules a second cleanup of the staging key after the transfer
deadline, with a one-minute grace period for outstanding PUTs. Use the
bucket lifecycle rule for abandoned writes that outlast this grace period.

A successful same-envelope create retry by the same account and sender can
return the same transfer with refreshed grants while the transfer is active.
A conflicting retry, a change of create endpoint, or a replay of a retained
terminal transfer returns `409`. An expired envelope is rejected. The
legacy create endpoint continues to debit managed quota at create time.

The account ledger checks current-month used bytes plus holds from that
month. Cloud usage shows settled debits and can lag the Relay balance.
The billing month and admission path are fixed when a reservation is accepted.
Registered official nodes deliver both charges and releases to Cloud through
their original lease or synchronous reservation. Single-owner authority
rollback remains paused until outstanding holds resolve and final debits settle.

## Official Relay Upload Fallback

At the global Relay origin and registered official Relay origins, the
Cloudflare Worker includes an optional `"relay_upload_fallback": true` field in a successful create response. A missing field or a value other than `true` means the client uses direct uploads. The response keeps `"upload_mode": "presigned"` and the existing upload grants.

1. Try the presigned PUT first. If the storage transport reports `address_blocked` and the transfer advertises support, make one fallback attempt before abort cleanup. Use the trusted official HTTPS origin that admitted the transfer.
2. Send `PUT /v1/relay/mailboxes/{mailbox_id}/transfers/{transfer_id}/chunks/{index}/upload` using the authenticated Relay transport and its redirect policy. Send the usual `X-Unic-Relay-Key`, the transfer's `Authorization: Bearer <delivery_token>`, and the original encrypted chunk as the raw `application/octet-stream` body. The client constructs the path locally.
3. On `204`, call the existing commit operation. The upload stages the object in the transfer's persisted storage profile. Commit snapshots the object, updates the bitmap, and publishes `chunk_ready`. Receivers download the snapshot using presigned GET and perform their existing ciphertext verification.

The Worker validates sender ownership, transfer lifetime, chunk index, size, and the ciphertext SHA-256 from the envelope. Staged and committed bytes share the original transfer budget. The Worker stages each fallback attempt at a private key outside the sender's presigned PUT grants. Commit uses that validated object as the snapshot. A repeated upload of an already staged or committed chunk returns `204` without rewriting the object or reserving more Cloud quota.

The Worker reserves each request's maximum body size against a per-mailbox budget of four maximum-size ciphertext chunks until the upload settles. Cancellation, ACK, and expiry invalidate the transfer before object cleanup. If object storage does not confirm a PUT's outcome, the Worker retries cleanup from a record that survives transfer removal. It checks for late writes for up to 24 hours. Bucket lifecycle rules cover writes that outlast this window.

| Status | Error | Meaning |
|---|---|---|
| `400` | `invalid_body`, `invalid_chunk_index`, `invalid_transfer_id`, `size_mismatch`, `chunk_hash_mismatch` | Invalid data or path. |
| `401` / `403` | `unauthorized` / `forbidden` | Missing Relay or sender credentials, rejected sender, or wrong transfer owner. |
| `404` / `410` | `not_found` / `gone` | Wrong origin, missing transfer, or expired or removed transfer. |
| `405` | `method_not_allowed` | The upload requires PUT. |
| `409` | `upload_in_progress` | A fallback upload or commit already holds this chunk. |
| `413` | `chunk_too_large`, `payload_too_large` | The chunk or combined staged and committed bytes exceed the transfer budget. |
| `429` | `rate_limited`, `upload_busy` | The Worker rate limit or the per-mailbox upload budget denied the request. Follow `Retry-After`. |
| `502` / `503` | `storage_error` / `s3_not_configured`, `auth_unavailable` | Storage write, storage configuration, or authentication service error. |

Keep server errors and client diagnostics categorical. The Go Relay and self-hosted Worker origins use the presigned contract.

## Optional Live Download Grant

When Go `hyper-relay` or the Cloudflare Worker commits index `0` of a single-chunk transfer (either via `POST .../commit` or via `application/vnd.unic.relay-direct-v1`), its live owner-authenticated `chunk_ready` event may include `download_grant`. The grant uses the chunk download endpoint's response format with `method: "GET"`, a presigned `url`, optional `headers`, a positive `expires_at_ms`, and the exact committed ciphertext `size`. Both paths sign the committed object key using the same presign TTL limits.

Event streams are served with `Cache-Control: no-store`. Stored events and `Last-Event-ID` replay omit the grant. If signing fails, the relay sends the ordinary `chunk_ready` event and the operation still succeeds (`204` for `/commit`, `200` for `direct`). Clients can ignore the optional field. Use the authenticated chunk download endpoint for multi-chunk transfers, catch-up, and any missing or unusable grant.

## Availability Notifications (Cloudflare Worker)

Opt in with a signed `GET /v1/relay/mailboxes/{mailbox_id}/events?notification_ack=1`. Sign the request path and query together. The first committed availability for each transfer creates a mailbox-scoped `notification_id` (32 lowercase hexadecimal characters) in the same transaction as the chunk state. The Worker immediately sends the live `chunk_ready` event. For opted-in streams, that frame includes the notification ID and the signed transfer envelope in addition to the standard fields and any live download grant. The envelope and bitmap let a receiver admit the transfer when it missed `transfer_announced`.

An opted-in receiver validates the envelope and accepts the receive operation before sending the notification acknowledgment. It sends the acknowledgment again for a previously accepted notification and lets download proceed independently. The notification acknowledgment stops retransmission. Send the existing transfer acknowledgment after successful receive commit to release the transfer and its objects.

With an opted-in stream connected, the Worker targets the first retry one second after publication, then doubles the interval up to 30 seconds. Alarm scheduling can add runtime delay. Transfer receipt, cancellation, or expiration removes the notification. Pending notifications survive Worker resets. On subscription, the Worker reoffers all pending downloadable transfers with a `chunk_ready` frame containing the same `notification_id`, `transfer_id`, `envelope`, current `available_bitmap`, and `expires_at_ms`. Retry and reconnect reoffer frames omit the SSE `id:` line, JSON `id`, `chunk_index`, and `download_grant`.

Use `Last-Event-ID` for ordinary event replay. A later event ID leaves earlier pending notifications eligible for redelivery. Subscribe before reconciling against the owner transfer list to cover replay gaps and transfers committed before this extension. Renew the stream after a bounded age even while heartbeats continue. Older receivers keep the same events and download path. Older servers can serve the stream without notification IDs, so upgraded receivers use the ordinary event and reconciliation paths on those servers.

The Worker reports publication, retry intervals, reconnect reoffer counts, acknowledgment, and transfer receipt through redacted diagnostics. Local fault-injection acceptance uses `npm --prefix deploy/cloudflare test -- -t "notification acknowledgment"`.

## Single-RTT Direct Upload Path

Both Go `hyper-relay` and the Cloudflare Worker advertise `X-Unic-Relay-Direct-Max-Bytes: 2097168` (`2 MiB + 16 B` GCM tag) on `/healthz`, `/events` (WebSocket upgrades and SSE), and `/v1/relay/mailboxes/*` responses. This path merges transfer creation, object upload, and chunk commit into a single HTTP round-trip for single-chunk transfers up to `2 MiB` plaintext (typically images and medium files), while keeping receivers 100% compatible with the standard presigned download flow.

1. **Request Wire Format**: Send `POST /v1/relay/mailboxes/{mailbox_id}/transfers` with `Authorization: Bearer <delivery_token>`, `Content-Type: application/vnd.unic.relay-direct-v1`, and the same `EncodeSingleFrame(envelope, ct0)` binary frame (`u32_be(len(env_json)) || env_json || ct0`) used by the inline path.
2. **Pre-Quota Validation & Memory Budget**: Before committing or reserving quota, the relay checks the per-mailbox in-flight upload budget (`4 * 2097168` bytes by default; `429 upload_busy` with `Retry-After: 1` when saturated) and rejects malformed frames (`400 invalid_direct_frame`), oversized ciphertexts (`413 payload_too_large` above `2097168` bytes), `total_chunks !== 1` (`400 invalid_chunk_count`), length mismatches (`400 size_mismatch`), and `SHA-256(ct0) !== envelope.chunk_hashes[0]` (`400 chunk_hash_mismatch`).
3. **Direct Upload, Atomic Commit & Receiver Compatibility**:
   - **Go `hyper-relay`**: Uploads `ct0` directly to object storage via SigV4 `PutObject`, commits the transfer and chunk `0` under lock (deleting the uploaded object immediately if commit fails due to duplicate transfer, full mailbox, or revoked sender), emits `transfer_announced` (`available_bitmap: "AQ"`) and `chunk_ready` (`chunk_index: 0`, `available_bitmap: "AQ"`, with optional live `download_grant`), and returns `200` with `{"transfer_id", "expires_at_ms", "max_chunk_bytes", "upload_mode": "direct"}` (no `upload_urls`).
   - **Cloudflare Worker**: The Edge Worker parses only the `4 + len(env_json)` frame header from the incoming request stream, validates the envelope, and immediately pipes the remaining ciphertext stream (`FixedLengthStream`) directly to a private object key (`.../chunks/0/direct/<uuid>`) using the native R2 binding on the official `global` profile (or streaming SigV4 `PUT` on `cn` / self-hosted profiles) while concurrently computing `SHA-256` via `crypto.DigestStream`. Ciphertext bytes never traverse `MailboxDurableObject`. Once the stream finishes and `SHA-256(ct0) == envelope.chunk_hashes[0]` is verified, the Edge Worker sends a single metadata-only finalize RPC (`X-Internal-Direct-Uploaded: 1`) to `MailboxDurableObject`, which reserves quota, commits chunk `0`, emits `transfer_announced` (`available_bitmap: "AQ"`) and `chunk_ready` (`chunk_index: 0`, `available_bitmap: "AQ"`, with `notification_id` included only for WebSocket receivers connected with `notification_ack=1` and a conditional live `download_grant` that may be absent—receivers must use the authenticated chunk download endpoint when no grant is present), and returns `200` with `{"transfer_id", "expires_at_ms", "max_chunk_bytes", "upload_mode": "direct"}` (no `upload_urls`; no follow-up `PUT` or `/commit` call). If `MailboxDurableObject` rejects finalize, the Edge Worker deletes the uploaded object immediately.
4. **Same-RTT Downgrade**: If the storage `PUT` fails transiently (5xx / `408` / `429` / network timeout), the relay cleans up the object if needed and downgrades in the same RTT to `upload_mode: "presigned"` with `upload_urls` (and `relay_upload_fallback: true` on official Cloudflare origins) so the sender can complete via standard presigned upload. Permanent 4xx storage rejections return `502 storage_error` without deducting quota.

## Online Short-Text E2EE Inline Path

Both Go `hyper-relay` and the Cloudflare Worker advertise the fixed capability header `X-Unic-Relay-Inline-Max-Bytes: 65536` (`64 KiB`) on `/healthz`, `/events` (WebSocket upgrades and SSE), and `/v1/relay/mailboxes/*` responses (while keeping `/healthz` JSON unchanged).

1. **Capability & Eligibility**: Clients restrict inline frames to pure `text/*` non-file single-chunk transfers (`<= 64 KiB` / `65536` bytes). Senders encode `EncodeSingleFrame(envelope, ct0)` (`u32_be(len(env_json)) || env_json || ct0`) with `Content-Type: application/vnd.unic.relay-inline-v1`.
2. **Pre-Commit Validation**: Before committing or deducting quota, the relay rejects malformed frames (`400 invalid_inline_frame`), oversized ciphertexts (`413 payload_too_large` above `64 KiB`), `total_chunks !== 1` (`400 invalid_chunk_count`), length mismatches (`400 size_mismatch`), and `SHA-256(ct0) !== envelope.chunk_hashes[0]` (`400 chunk_hash_mismatch`).
3. **Commit and fallback.** Both implementations cap mailbox inline ciphertext at 1 MiB. With active subscribers, all must support inline. Standalone Go requires a live subscriber and enforces `MaxGlobalInlineBytes` (default 64 MiB). The Worker also accepts offline delivery after the last authenticated owner WebSocket advertised `inline=1`. A legacy subscription clears this capability. Unsubscribe and normal closure stop live delivery but preserve catch-up. The original quota and TTL apply.
   - If inline storage is unavailable, senders can opt into a Worker-side object write with `X-Unic-Relay-Accept-Direct: 1` on the inline request. The Worker reuses the verified ciphertext and digest. On `upload_mode: "direct"` the sender checks the transfer ID and skips PUT and commit. Unknown or legacy receivers can use their usual presigned GET.
   - Without opt-in, with insufficient upload capacity, or on a transient write failure the Worker returns `presigned` with upload grants. Permanent storage errors fail the request. A matching pending retry reuses its reservation. Go retains its presigned downgrade.
   - For successful negotiated Direct writes, the existing Worker notification log includes `inline_fallback` (`receiver_unknown`, `legacy_subscriber`, `mailbox_full`, or `pending_retry`). No new event is emitted.
4. **Storage, Catch-Up & Cleanup**: Each Owner-Auth `?inline=1` event stream receives a random 128-bit lowercase hex `X-Unic-Relay-Subscription-ID`. On graceful suspend/shutdown (`SetRuntimeState(RuntimeSuspended)` / `Stop`), upgraded clients close the stream and issue one Owner-Auth `DELETE .../events` (`{"subscription_id":"<id>"}`) with a detached `500 ms` deadline (`+0` sending RTT), removing only that connection without disturbing concurrent reconnects or sibling devices (`204` idempotent for unknown/already-closed IDs). Inline commits store `ct0` transiently (in-memory on Go `hyper-relay`, SQLite `inline_chunks` on Cloudflare Worker), keep event history metadata-only (`available_bitmap: "AQ"`), and attach transient `inline_chunk_b64` (unpadded base64url) only to live `inline=1` `transfer_announced` frames. Catch-up after disconnect uses `GET .../transfers` (`available_bitmap` only) + `GET .../chunks/0` with `Accept: application/octet-stream` (`200 application/octet-stream`, `Cache-Control: no-store`); requests without `Accept: application/octet-stream` return `406 not_acceptable` (no lazy S3 write). `POST .../upload-url` and `POST .../commit` on inline chunks return `409 conflict`. `POST .../ack`, `DELETE`, and TTL expiry free inline storage with zero S3 `DeleteObject` calls for pure-inline transfers.
5. **Rollback**: Legacy clients do not emit inline frames or `?inline=1`; if a participant rolls back to a legacy binary after an inline commit, that pending item waits for an upgraded client or TTL expiration. Rolling back the server binary requires draining active inline transfers first.

## Client Security Requirements for Direct Object Storage

1. **Strip all relay credentials**: Never send `Authorization`, `X-Unic-Relay-Key`, or `X-Unic-*` headers when calling a presigned S3/COS/R2 URL.
2. **SSRF protection**: Enforce HTTPS (unless loopback test mode is explicitly enabled) and reject private/link-local IP addresses before dialing presigned URLs.
3. **Never log presigned URLs**: Presigned URLs contain temporary bearer signatures and must be treated as secrets.
4. **End-to-end verification**: Always verify `SHA-256(body) == envelope.chunk_hashes[index]` and AES-256-GCM AEAD authentication after downloading from object storage.
