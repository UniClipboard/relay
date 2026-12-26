# UniClipboard Relay (v2)

Headless, zero-knowledge relay microservices for self-hosted and official Cloud-managed [UniClipboard](https://github.com/UniClipboard/UniClipboard) deployments.

No Web UI or management dashboard is included. **Hyper Relay** issues short-lived SigV4 presigned URLs so clients can upload and download AES-256-GCM ciphertext chunks directly against S3-compatible object storage (Tencent Cloud COS, Cloudflare R2, AWS S3, Aliyun OSS, MinIO, Backblaze B2). The official Cloudflare Worker also supports an authenticated upload fallback to the transfer's selected storage profile.

## Architecture Overview

| Service | Status | Responsibility |
|---|---|---|
| **Hyper Relay** (`cmd/hyper-relay`, `deploy/cloudflare`) | **Implemented** | Zero-knowledge E2EE control plane ([API v2 Direct-to-S3](docs/hyper-api-v2.md)). Handles Ed25519 Owner Auth + 120s nonce anti-replay, delivery token hashes, short-lived S3 SigV4 presigned `PUT`/`GET` URL issuance, `HeadObject` commit validation, WebSocket and legacy SSE with `Last-Event-ID` replay, and immediate `DeleteObject` cleanup on ACK/DELETE/TTL. |
| **P2P Relay** (`cmd/p2p-relay` and upstream `derper`) | **Implementation under acceptance** | Tailcat packet relay with a separate [node enrollment service](cmd/p2p-relay/README.md). Enrollment uses shared `internal/auth` policy. |

See [docs/architecture.md](docs/architecture.md) and [docs/hyper-api-v2.md](docs/hyper-api-v2.md) for full details.

---

## Supported Object Storage Providers (Standard S3 SigV4)

Configure any S3-compatible bucket (private bucket + recommended 1-day expiration lifecycle rule on prefix `mailboxes/`):

| Provider | `S3_ENDPOINT` | `S3_REGION` | `S3_FORCE_PATH_STYLE` |
|---|---|---|---|
| **Tencent Cloud COS** | `https://cos.<region>.myqcloud.com` | e.g. `ap-guangzhou` | `false` (`S3_BUCKET=<name>-<appid>`) |
| **Cloudflare R2** | `https://<account_id>.r2.cloudflarestorage.com` | `auto` | `true` |
| **AWS S3** | `https://s3.<region>.amazonaws.com` | e.g. `us-east-1` | `false` |
| **Aliyun OSS** | `https://oss-<region>.aliyuncs.com` | e.g. `oss-cn-hangzhou` | `false` |
| **MinIO / Self-Hosted S3** | `http://minio:9000` (+ `S3_PUBLIC_ENDPOINT`) | `us-east-1` | `true` |

---

## Option 1: Docker / Docker Compose (VPS / Tencent Cloud CVM / Lighthouse / NAS)

Because ciphertext bytes flow directly between devices and COS/S3/R2, even a minimal 1 vCPU / 1 Mbps VM can handle high-throughput transfers cleanly.

1. Copy `.env.example` and configure your S3/COS/R2 credentials and optional shared admission keys:

   ```sh
   cp .env.example .env
   ```

2. Start Hyper Relay:

   ```sh
   docker compose up -d --build
   curl --fail http://127.0.0.1:8080/healthz
   ```

   For the optional local S3 profile, build and load a MinIO image from [upstream source](https://github.com/minio/minio/releases/tag/RELEASE.2025-10-15T17-29-55Z). Set `MINIO_IMAGE` to the local tag, set the internal and public S3 endpoints, and add `--profile minio`.

3. Place a TLS-terminating reverse proxy (Caddy/Nginx) in front of `127.0.0.1:8080`. Set `HYPER_ORIGIN` to the public HTTPS URL. Forward WebSocket upgrades and disable SSE buffering on the mailbox events endpoint.

### Managed DERP Compose profiles

For the bundled direct-port layout, set `P2P_HTTP_HOSTNAME` and `P2P_DERP_HOSTNAME` to two DNS-only names that point to the host. Set a nonempty `RELAY_ACCESS_KEY`. The layout uses TCP 80 for HTTP-01, TCP 8443 for discovery and Hyper, TCP 443 for DERP, and UDP 3478 for STUN. Clients use `https://<P2P_HTTP_HOSTNAME>:8443` as their Relay URL.

For DERP alone, run:

```sh
docker compose -f docker-compose.derp.yml up -d --build
docker compose -f docker-compose.derp.yml exec admission /p2p-relay healthcheck
```

For Hyper and DERP together, configure the S3 settings above and run:

```sh
docker compose -f docker-compose.yml -f docker-compose.derp.yml \
  -f docker-compose.combined.yml up -d --build
```

Verify certificate issuance and a real client transfer on the target host before using the configuration. The [admission service guide](cmd/p2p-relay/README.md#runtime-configuration) lists the map and enrollment settings.

---

## Option 2: Cloudflare Workers + Durable Objects (Direct to COS / R2 / S3)

Deploy the Hyper Relay control plane globally on Cloudflare Workers + SQLite Durable Objects while pointing chunk traffic directly at **Cloudflare R2**, **Tencent Cloud COS**, **AWS S3**, or **Aliyun OSS** via S3 SigV4 presigned URLs.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/UniClipboard/relay/tree/main/deploy/cloudflare)

See [deploy/cloudflare/README.md](deploy/cloudflare/README.md) for Wrangler configuration (`S3_ENDPOINT`, `S3_BUCKET`, `wrangler secret put S3_ACCESS_KEY_ID`, `wrangler secret put S3_SECRET_ACCESS_KEY`) and bucket lifecycle setup.

---

## Option 3: Standalone Official HTTP Relay (Workerd + Tencent COS)

Run the official regional Relay as a single Compose service with local SQLite
Durable Objects. See the [standalone deployment guide](deploy/workerd/README.md)
for the image, reverse proxy, and managed China node deployment.

## Official Relay health monitoring

Use the [synthetic probe and alerting runbook](deploy/monitoring/README.md)
to verify inline delivery and signed object transfers on each official node.
The [China commit incident](docs/relay-34.md) explains how the storage path
can fail while `/healthz` stays green.

---

## Tencent Cloud Serverless Evaluation

Tencent Cloud serverless platforms (**EdgeOne Pages Functions**, **SCF**, **CloudBase Run**) lack a native Durable Objects equivalent for stateful per-mailbox coordination + long-lived SSE fan-out, so one-click Tencent Cloud serverless deployment is intentionally not supported. However, **Tencent Cloud COS** is a first-class direct storage target for both Go `hyper-relay` (on CVM/Lighthouse/TKE) and Cloudflare Workers! See [docs/tencent-cloud-evaluation.md](docs/tencent-cloud-evaluation.md).

---

## Verification

The [public Relay contract](api/relay/README.md) covers Go Hyper and standalone
Cloudflare Workers. Run `api/relay/run.sh` after installing the Worker dependencies.
The `relay-contract` check validates both servers against the same OpenAPI
schemas and compares live HTTP and WebSocket behavior.

```sh
# Go tests with race detector (includes vectors/hybrid-relay-v1.json & mock S3 round-trip)
go test -race ./...
go vet ./...

# Cloudflare Worker typegen, typecheck, and workerd Vitest tests
cd deploy/cloudflare
npm ci
npm run cf-typegen
npm run typecheck
npm test

# Container build
docker build -t uniclipboard-hyper-relay:local .
```

## v1 Archive

The legacy v1 relay (Rust `iroh-relay` adapter + Go gateway) is preserved on branch `archive/v1` and tag `v1-archive`.

## License

AGPL-3.0-only. See [LICENSE](LICENSE).

## Self-hosted transfer retention

For [Cloudflare Workers](deploy/cloudflare/README.md#self-hosted-retention), set `HYPER_DEFAULT_TTL_SEC` and `HYPER_MAX_TTL_SEC` to `86400` for one day.

For Go Hyper, set both `HYPER_DEFAULT_TTL` and `HYPER_MAX_TTL` to `24h` for one day. Go Hyper advertises the smaller value as `X-Unic-Relay-TTL: 86400` on `/healthz` and mailbox responses. Defaults are `10m` and `30m`. Updated senders use the advertised retention without applying a separate client limit. Older senders continue to request ten minutes.

Upgrade all devices before exceeding 30 minutes. Older receivers reject longer envelopes. Configure object storage to retain objects longer than the transfer lifetime. A consumption acknowledgment deletes the transfer early. Expired transfers are swept. Automatic catch-up retrieves the latest eligible item. Refresh manually to retrieve other unexpired items. Go Hyper keeps mailbox state in memory, so retention does not guarantee recovery after a restart.
