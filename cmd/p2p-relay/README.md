# DERP enrollment and admission

`p2p-relay` manages enrollment for a self-hosted DERP region. Upstream `derper` forwards packets and calls this service when a client authenticates a new connection. Start `derper` with `-verify-client-url-fail-open=false` and route its admission callback to the private listener.

## Listeners

The public API listener defaults to `:8081`. Serve the public API through the configured HTTPS origin. The API publishes the map and discovery document without requiring credentials.

| Method and path | Response |
| --- | --- |
| `GET /v1/relay/discovery` | Version `1` and a `managed_derp` object with `map_path`, `enrollment_path`, and `region_id`. |
| `GET /v1/p2p/derpmap.json` | A standard DERP map with one region. |
| `POST /v1/p2p/nodes` | An opaque `registration_id` and UTC `expires_at`. The request contains `node_key` in canonical `nodekey:` form and a `role` of `listener` or `dialer`. |
| `DELETE /v1/p2p/nodes/{id}` | An empty `204` response when the authenticated owner revokes a registration. |

Enrollment and revocation require the configured `X-Unic-Relay-Key` and Ed25519 Owner Auth over the exact request. Use `X-Unic-PubKey`, `X-Unic-Timestamp`, `X-Unic-Nonce`, and `X-Unic-Sig`. A retry uses a fresh nonce. A valid retry for the same owner, node key, and role keeps the registration ID and extends the expiry during the second half of its lifetime.

The callback listener defaults to `:8082`. Keep it private. `POST /admit` checks the node public key authenticated by `derper` against the active registry. Unknown, expired, revoked, and disallowed keys cannot establish a new connection. Both listeners supply `/healthz`. The `p2p-relay healthcheck` command probes both listeners.

## Runtime configuration

Set `P2P_ORIGIN` to the public HTTPS origin used to sign enrollment requests. Set `P2P_DERP_HOSTNAME` to the TLS host of `derper`. The map defaults to `P2P_DERP_REGION_ID=901`, `P2P_DERP_PORT=443`, and `P2P_STUN_PORT=3478`. Set `P2P_STUN_PORT=-1` if the region has no STUN service.

Set a shared `RELAY_ACCESS_KEY` or `RELAY_ACCESS_KEY_FILE`. The optional `RELAY_ALLOWED_PUBKEYS` limits which devices can enroll and use their registrations. The default enrollment lifetime is 24 hours. `P2P_REGISTRATION_TTL` accepts a duration from 1 second through 24 hours. At most 4,096 registrations may be active on one instance and 256 per owner. A 121-second replay window also limits signed mutations to 4,096 per instance and 256 per owner.

Reserve a private writable directory for one admission process at `P2P_STATE_DIR`, which defaults to `/var/lib/admission`. The directory keeps registrations and hashed nonces across restarts. Changing the access key or origin clears previous registrations on startup. Update the allowlist and restart the process to apply device access changes. A failed state write leaves admission unavailable until the process restarts with a writable registry.
