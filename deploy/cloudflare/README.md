# Hyper Relay — Cloudflare Workers + Durable Objects (Direct to S3 / COS / R2)

Zero-knowledge **Hyper Relay** control plane running on Cloudflare Workers + SQLite Durable Objects (sharded by `mailbox_id`). Clients upload and download AES-256-GCM ciphertext chunks directly against configured S3-compatible object storage (Tencent Cloud COS, Cloudflare R2, AWS S3, Aliyun OSS, MinIO) via short-lived SigV4 presigned URLs. The official origin also supports authenticated fallback uploads.

## One-Click Deploy

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/UniClipboard/relay/tree/main/deploy/cloudflare)

## Manual Deployment (Wrangler CLI)

```sh
cd deploy/cloudflare
npm ci
```

### 1. Configure Your S3-Compatible Bucket

Edit top-level `vars` in `wrangler.jsonc` (or set them in the Cloudflare Dashboard):

**Example A — Tencent Cloud COS:**
```jsonc
"vars": {
  "S3_ENDPOINT": "https://cos.ap-guangzhou.myqcloud.com",
  "S3_REGION": "ap-guangzhou",
  "S3_BUCKET": "uniclipboard-relay-1250000000",
  "S3_FORCE_PATH_STYLE": "false",
  "S3_KEY_PREFIX": "mailboxes",
  "S3_PRESIGN_TTL_SEC": "300"
}
```

**Example B — Cloudflare R2 (Direct Presigned URLs):**
```jsonc
"vars": {
  "S3_ENDPOINT": "https://<ACCOUNT_ID>.r2.cloudflarestorage.com",
  "S3_REGION": "auto",
  "S3_BUCKET": "uniclipboard-hyper-chunks",
  "S3_FORCE_PATH_STYLE": "true",
  "S3_KEY_PREFIX": "mailboxes",
  "S3_PRESIGN_TTL_SEC": "300"
}
```

> **Bucket lifecycle** — Set an expiration rule for `mailboxes/` longer than transfer retention to clean up interrupted uploads. Use one day for the default ten minutes, or two days for 24-hour retention.

### Self-hosted retention

Upgrade all devices before setting retention above 30 minutes. Older receivers reject longer envelopes. Older senders continue to sign ten minutes.

Set `HYPER_DEFAULT_TTL_SEC` and `HYPER_MAX_TTL_SEC` under top-level `vars` in `wrangler.jsonc` or in the Worker dashboard. Both values use whole seconds and default to `600` and `1800` respectively. For one day, set both to `"86400"` and deploy the Worker. Keep `S3_PRESIGN_TTL_SEC` separate. It controls temporary URLs.

Check `curl --fail --head https://relay.example.com/healthz` against your deployment. The smaller duration appears as `X-Unic-Relay-TTL: 86400` on health and mailbox responses, including WebSocket upgrades. This applies to standalone Workers with or without a shared access key. The official origin, managed nodes and Cloud verification deployments omit the header.

### 2. Set Secrets & Deploy (Self-Hosted)

Never place credentials in `wrangler.jsonc` or git. Use Wrangler secrets:

```sh
npx wrangler secret put S3_ACCESS_KEY_ID
npx wrangler secret put S3_SECRET_ACCESS_KEY

# Optional: shared instance access key (X-Unic-Relay-Key)
npx wrangler secret put RELAY_ACCESS_KEY

npx wrangler deploy
```

## Official Production Hosting (`--env production`)

The `env.production` block in `wrangler.jsonc` configures a single unified global domain (`https://relay.uniclipboard.app`) with:

- **Cloud API Key Verification (`uc-cloud`)**
- **Per-Transfer Geo-Routed Dual S3 Storage** (`"global"` Cloudflare R2 + optional `"cn"` Tencent Cloud COS)
- **Worker-Level Rate Limiting** (`RATE_LIMITER`, 180 req/min keyed by Cloud `subject` or `CF-Connecting-IP`)
- **Relay Upload Fallback** on the official HTTPS origin. The Worker uses the existing S3 endpoint and credentials for the transfer's selected profile. See the [upload contract](../../docs/hyper-api-v2.md#official-relay-upload-fallback).

### Automatic Production Deployment

Every push to `main`, including a pull request merge, runs the Worker checks
and deploys the current `main` commit with `wrangler deploy --env production`.
The workflow records the commit SHA on the Worker version, checks the public
`/healthz` endpoint, and uploads its response as `relay-production-health`.

Before the first deployment, create the `production` environment under GitHub
**Settings → Environments**. Allow deployments from `main`. Add these
environment secrets:

- `CLOUDFLARE_ACCOUNT_ID` for the account that hosts `uniclipboard-hyper-relay`.
- `CLOUDFLARE_API_TOKEN` with edit access to the existing production Worker and
  Workers Routes write access scoped to `uniclipboard.app` for the custom domain.

Set the runtime secrets in Cloudflare as described under [Production Secrets &
Dry Run](#production-secrets--dry-run). To retry a failed deployment, rerun the
failed job for the current `main` commit in GitHub Actions.

### Cloud API Key Verification

When `CLOUD_VERIFY_URL` is configured, every `/v1/relay/*` request must include `X-Unic-Relay-Key`:

- `CLOUD_VERIFY_URL`: Cloud key-verification endpoint (e.g. `https://cloud.uniclipboard.app/api/relay/v2/keys/verify`)
- `CLOUD_VERIFY_SECRET` *(secret, required when `CLOUD_VERIFY_URL` is set; fails closed with HTTP `503` if missing)*: Bearer token sent to `CLOUD_VERIFY_URL`
- `CLOUD_VERIFY_CACHE_TTL_SEC` *(optional, default `60`)*: Positive verification cache TTL in seconds (negative decisions are cached for 10 seconds)
- `RELAY_ACCESS_KEY` *(optional secret)*: Static fallback key checked in constant time before calling Cloud

The Worker hashes the presented key locally with SHA-256 and sends
`{"key_hash":"<hex>"}` to `CLOUD_VERIFY_URL` for authentication. Per-key
`max_transfer_bytes` limits apply alongside server and sender caps.
For each new transfer authenticated with a Cloud key, the Worker also sends
a reservation containing its own request ID and the envelope's ciphertext byte
count. Cloud enforces the per-account 100 MiB UTC calendar-month quota. The
Worker returns `429 monthly_quota_exceeded` with `Retry-After` when Cloud denies
the reservation. Deploy the compatible Cloud verifier and its migration before
deploying this Worker.

The official production Worker uses the `CLOUD_VERIFY_SERVICE` HTTP service
binding to call `uc-cloud` for verification, reservations, leases and
settlements. Relay sets `Host` from the destination URL, including any
non-default port. This keeps same-origin middleware rewrites inside Cloud.
The binding preserves the URL path, credentials, payload, timeout and redirect
policy. Deployments without the binding continue to use HTTP. A failed bound
call never triggers an additional public fetch from Relay.

#### Registered Official Nodes

Set the Worker secret `RELAY_MANAGEMENT_KEY` to a generated key of at least 32
characters on a new official node. Set `RELAY_ORIGIN` to its canonical public
HTTPS origin. Add the origin and management key in Cloud administration.
Cloud calls `POST /_internal/registration` to provision the node ID, Cloud
origin, and node bearer credential. The Worker protects the persisted
credential with the management key. Keep that key with the node configuration.
Enable the registered node in Cloud after the handshake succeeds.

The existing global deployment sets `RELAY_ALLOW_LEGACY_BOOTSTRAP=true`.
Its canonical origin continues to use legacy Cloud admission until the first
confirmed lifecycle update. This requires the existing Cloud verification
URL and secret. Once a revision is recorded, the node follows its registered
state across Worker restarts and credential decryption failures.

The Worker rejects non-WebSocket `GET /events` requests with `426` before
looking up node state. On the canonical global origin with legacy bootstrap
configured, both admission paths require a relay key. A missing key on a
mailbox listing or WebSocket upgrade therefore returns `401` before the
lifecycle lookup, even if that node is disabled. Requests with a key still
check the current node state. Anonymous self-hosted deployments are unaffected.

Authentication alone does not start a quota lease. The first new transfer
reservation records account activity and schedules background acquisition.
A sender with no active grant reserves synchronously through Cloud.

Polling and repeated sender registration leave the stored mailbox ID and
sender limit untouched when their values match, even after object eviction.
Each verified owner request removes expired nonces before checking for
reuse and stores the new nonce for the full 120-second window. An idle
mailbox cleans up within 60 seconds of the last nonce expiry. Polls read
the scheduled alarm and reuse it when it falls within this window, even
after eviction. Earlier transfer, notification and accounting deadlines
still take precedence.

Cleanup of uncertain uploads keeps the initial check and the final deletion
deadline. After storage confirms that an object is absent, the mailbox groups
the next check with an existing alarm for object cleanup 14 to 15 minutes
away, or schedules it in 15 minutes. The guard deadline takes precedence.
A late write can therefore remain for up to 15 minutes before the next
scheduled check. The mailbox arms a one-minute recovery attempt before
contacting storage and only extends it on a confirmed miss. Errors and
in-flight writes keep the short retry. A miss costs an extra indexed update,
but avoids repeated probes throughout the 24-hour guard window. Each pass
still handles at most 32 keys.

The registered Worker uses the node bearer and `X-Relay-Node-Id` when authenticating
device credentials and manual keys against Cloud. Positive decisions expire
within the configured cache TTL, five minutes, or the credential expiry,
whichever comes first. Cloud reserves grants against the same monthly balance
as synchronous reservations. The account Durable Object journals the admission
path before charging a transfer. A failed response leaves that path and its
reservation ID intact for retry.

The Worker stops local admission when a lease expires. It settles against the
lease's original UTC month, and confirms the final usage only after terminal
decisions for all outstanding releasable reservations. Active accounts trigger a
renewal when usage and holds reach 70% of the grant. A transfer that does not fit
in an active lease uses one full synchronous reservation. A confirmed quota
denial returns `429 monthly_quota_exceeded`. An unavailable Cloud returns
`503 quota_unavailable` when local admission cannot proceed.

Receipt cleanup runs locally and schedules the next deadline even if a
cancellation arrived before the first reservation. Only due quota work needs
the node registry. If the registry cannot provide the node, the account keeps
its five-second recovery alarm and any pending acquisition ID.

The mailbox and lease account group nearby reservation receipt expirations
into one cleanup alarm. The last eligible receipt within 60 seconds of the
earliest one sets the cleanup time. A single receipt keeps its own deadline.
Transfer expiry, object deletion, notification retries and quota work retain
their original schedules. Unsettled holds never enter the cleanup batch.

For a rollback after receipt batching has run, keep the expiry check in
`publishSharedReceipt` on every recipient mailbox. An expired direct
reservation can remain until the next cleanup. Older code treats that row
as a live conflict and permanently excludes the recipient from the batch.
Restore the earlier scheduling code if necessary, while keeping the reader
that blocks only reservations with a zero or future expiry. Before rollout,
run `npm test -- test/api.test.ts -t 'shares one charged object.*reservation expiry'` with the
current tests against the rollback build. The `reservation expiry` case
must deliver to the expired reservation's recipient and reject the live one.

Move a node to **Draining** in Cloud before retiring it. This stops new transfers
and sender registrations. Existing upload, download, mailbox read, and receipt
requests continue to use that origin. Disable the node after its transfers and
pending accounting have drained. Keep the Worker and its Durable Object storage
available for any further settlement reconciliation.

Production continues to use Cloud's authoritative ledger in `mode = "cloud"`.
The current global deployment keeps its existing verification and reservation
flow until it is explicitly registered. A registered node uses on-demand
verification and leases from first use.

#### Local Credential Projection & Authority Handoff

To decouple the transfer request chain from synchronous `uc-cloud` calls with
single-owner quota authority handoff:

- `CLOUD_PROJECTION_SECRET` *(secret)*: Bearer secret required by
  `POST /_internal/projection` and `/_internal/authority/*` (`GET`, `prepare`,
  `drain`, `activate`) to manage `QuotaAuthorityDurableObject` (`AUTHORITY_DO`),
  `CredentialDurableObject` (`CREDENTIAL_DO`), and `AccountDurableObject`
  (`ACCOUNT_DO`).
- `AUTHORITY_DO` defaults to `mode = "cloud", auth_source = "cloud", authority_epoch = 0`
  (preserving legacy `uc-cloud` verification and reservation until Cloud
  executes an explicit authority handoff to `mode = "relay"`).
- During `mode = "paused"` (admin cutover or rollback), new official transfer
  creations return `503 quota_handoff_in_progress` with `Retry-After: 5`, while
  in-flight uploads, commits, downloads, SSE, and acknowledgments continue.
- During `mode = "relay"`, all foreground requests authenticate and reserve
  locally with zero calls to `uc-cloud`. Pending reservations settle
  asynchronously in the background via `POST /api/relay/v2/quota/settle` (or
  `CLOUD_SETTLE_URL` when set), using `CLOUD_VERIFY_SERVICE` and
  `CLOUD_VERIFY_SECRET`.
- `QUOTA_SETTLE_DELAY_MS` *(optional, default `1000`)*: Initial delay in
  milliseconds before `ACCOUNT_DO` runs its background settlement alarm.

The local-authority Worker also supports
[releasable reservations](../../docs/hyper-api-v2.md#releasable-quota-cloudflare-worker).
These holds count against Relay admission until commit, cancellation,
consumption, or expiry. Cloud receives only final debits. Authority rollback
returns `409 drain_incomplete` while holds or unsettled debits remain. Keep
the updated Worker running until these holds and the mailbox recovery work
have drained before rolling back the Worker binary.

### Geo-Routed Dual S3 Storage (`global` R2 + `cn` COS)

Requests from China (`request.cf.country === "CN"`) automatically route newly created transfers to the `"cn"` S3 profile when configured; all other requests route to `"global"`. Each transfer persists its `storage_profile` in Durable Object SQLite so chunk commits, cross-region downloads, ACK cleanup, and expired alarm sweeps always operate against the exact bucket where the transfer was created.

Optional `"cn"` profile non-secret vars:

| Variable | Description |
| --- | --- |
| `S3_CN_ENDPOINT` | China S3/COS API endpoint (e.g. `https://cos.ap-guangzhou.myqcloud.com`) |
| `S3_CN_PUBLIC_ENDPOINT` | Optional public endpoint for presigned client URLs |
| `S3_CN_REGION` | China S3/COS region (e.g. `ap-guangzhou`) |
| `S3_CN_BUCKET` | China S3/COS bucket name |
| `S3_CN_FORCE_PATH_STYLE` | `"false"` for COS virtual-host addressing, `"true"` for path-style |
| `S3_CN_KEY_PREFIX` | Optional object key prefix (defaults to `S3_KEY_PREFIX` or `"mailboxes"`) |
| `S3_CN_PRESIGN_TTL_SEC` | Optional presign TTL in seconds (defaults to `S3_PRESIGN_TTL_SEC` or `300`) |

`/healthz` reports `storage_profiles` (e.g. `["global"]` or `["global", "cn"]`) without exposing credentials or endpoints.

Worker logs record `relay_step` and `duration_ms` for Cloud verification, quota
and storage operations that take at least 250 ms. Storage exceptions also
emit a fixed `failure` category and, when available, `storage_status` even
on fast failures. A commit uses `storage_upload_head` and
`storage_snapshot_copy`. The latter checks the source ETag precondition
and requires a complete XML success document with a result ETag. A 200
response with an error document fails the commit.

See the [per-node monitoring runbook](../monitoring/README.md).
The [standalone Workerd node](../workerd/README.md) binds `S3_CN_SERVICE`
to its private Shanghai COS bucket. Only signed China backend requests use
this binding. Its client grants use COS global acceleration. Hosted Workers
continue to use their configured endpoints and normal outbound transport.

### Shared offline uploads

The Worker advertises `X-Unic-Relay-Shared-Version: 1` on `/healthz`.
A capable client can upload one encrypted payload for two to eight authorized
recipients on the same Relay origin. The shared create request supplies one
recipient-specific v2 envelope and delivery token per mailbox. The Worker
charges the sending account once and returns storage PUT grants for a single
payload. Raw delivery tokens stay out of persistent state.

The sender uses `POST /v1/relay/mailboxes/{anchor}/shared-transfers`, then
`POST .../{transfer_id}/chunks/{index}/commit` for each uploaded chunk.
`POST .../{transfer_id}/publish` checks authorization and admits each
recipient independently after all chunks are committed. Publish can exclude
recipients whose local send authorization changed while the upload was in
flight. If the anchor token has been revoked, other authorized recipients
can still receive the upload. An identical create or publish retry uses the
same batch, charge, and receipt state.

Recipients list, download, and acknowledge their own entries through the
existing mailbox endpoints. Notification-capable WebSocket subscriptions use
the normal notification retry and acknowledgment protocol. All authorized
recipients read the same immutable ciphertext objects. A transfer
acknowledgment, discard, or token revocation removes only that recipient's
entry. The shared payload is removed once all admitted
entries have ended, or when it expires. Each download still transfers a
separate copy over the network. Clients and Relays without the shared capability
use the existing per-recipient protocol.

Commit deletes the staging object after copying it to an immutable key.
A sender can still hold a valid PUT grant for that staging key. Even after
every recipient acknowledges the transfer, the mailbox checks the staging
key one minute after transfer expiry and guards against late writes for
another 24 hours. An isolated key that stays absent throughout this window
requires 96 probes and one final deletion. The guard does not retain the
committed payload.

### Production Secrets & Dry Run

Set production secrets via Wrangler (never commit them to `wrangler.jsonc`):

```sh
# Required for production R2 + Cloud API key verification
npx wrangler secret put S3_ACCESS_KEY_ID --env production
npx wrangler secret put S3_SECRET_ACCESS_KEY --env production
npx wrangler secret put CLOUD_VERIFY_SECRET --env production

# Optional: China Tencent Cloud COS credentials (pair with S3_CN_* vars)
npx wrangler secret put S3_CN_ACCESS_KEY_ID --env production
npx wrangler secret put S3_CN_SECRET_ACCESS_KEY --env production

# Validate configuration before deploying
npx wrangler deploy --dry-run --env production
```

## Testing

```sh
cd deploy/cloudflare
npm run cf-typegen
npm run typecheck
npm test
npm test -- test/official-lease-e2e.test.ts
```
