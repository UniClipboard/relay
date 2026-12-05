# UniClipboard Relay v2 Architecture

## Design Principles

1. **Headless Microservices Only**: No Web UI or admin dashboard.
2. **Direct-to-Object-Storage Data Plane**: Clients use short-lived SigV4 presigned URLs to transfer ciphertext chunks with S3-compatible storage (Tencent COS, Cloudflare R2, AWS S3, Aliyun OSS, MinIO). The official Cloudflare Worker can also upload an authenticated ciphertext chunk to the storage profile selected at transfer creation. Both upload paths use the same `HeadObject` commit checks, mailbox event updates, and object cleanup.
3. **Strict Separation of Relay Planes**:
   - **Hyper Relay (`cmd/hyper-relay`, `deploy/cloudflare`)**: Application-layer zero-knowledge E2EE control plane ([docs/hyper-api-v2.md](hyper-api-v2.md)).
   - **P2P Relay (`cmd/p2p-relay` and upstream `derper`)**: The enrollment service checks signed node registrations with shared `internal/auth`. The pinned upstream `derper` forwards Tailcat packets and checks the node public key at each new connection through a private callback.
4. **Zero-Knowledge Boundary**: Neither the relay server nor S3/COS/R2 ever sees device private keys, CEKs, clipboard plaintext, filenames, MIME types, or source app names.

## Repository Layout

```text
.
├── cmd/
│   ├── hyper-relay/         # Go Hyper relay control-plane entrypoint
│   └── p2p-relay/           # Independent DERP enrollment and admission service
├── internal/
│   ├── auth/                # Shared admission interface & SHA-256 digest static verifier
│   ├── relaycrypto/         # Wire-compatible E2EE crypto, Owner Auth, bitmaps
│   ├── s3store/             # Zero-dependency S3 SigV4 presigner + HeadObject/DeleteObject
│   ├── hyper/               # Direct-to-S3 Hyper HTTP API, WebSocket and SSE
│   └── admission/           # Expiring node registry and private DERP callback
├── deploy/
│   └── cloudflare/          # Cloudflare Workers + SQLite Durable Objects + S3 SigV4 presigner
├── vectors/
│   └── hybrid-relay-v1.json # Cross-language deterministic crypto vectors
├── Dockerfile               # Minimal non-root distroless image for hyper-relay
├── Dockerfile.derp          # Separate admission and pinned upstream derper targets
├── docker-compose.yml       # Standalone Hyper and the optional MinIO profile
├── docker-compose.derp.yml  # Admission, DERP and HTTPS ingress
├── docker-compose.combined.yml # Opt-in overlay for shared HTTPS ingress
└── .env.example             # Shared RELAY_* and S3/COS/R2/OSS configuration templates
```
