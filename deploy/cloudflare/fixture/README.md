# Local Relay HTTP fixture

This fixture runs the Relay Worker and its SQLite Durable Objects in local
workerd. It builds the checked-out Worker sources in memory. The object store
and the Cloud settlement receiver run locally. The storage fixture verifies
client SigV4 grants, including the signed content length, and implements HEAD,
copy, and deletion for the Worker. The Cloud fixture records positive
settlements idempotently by reservation ID and rejects verification calls.
No Cloudflare account or object bucket is needed.

## Start and smoke-test

From the Relay checkout, use Node 22.23.4, Go, and an OpenSSL version with
`req -addext` support. Install the locked dependencies with
`(cd deploy/cloudflare && npm ci --no-audit --no-fund)`.

```sh
fixture_dir=$(mktemp -d /tmp/unic-relay.XXXXXX)
node deploy/cloudflare/fixture/server.mjs "$fixture_dir" &
fixture_pid=$!
trap 'kill "$fixture_pid" 2>/dev/null; wait "$fixture_pid" 2>/dev/null; rm -rf "$fixture_dir"' EXIT
for i in $(seq 1 100); do
  test -f "$fixture_dir/ready.json" && break
  sleep 0.1
done
test -f "$fixture_dir/ready.json" || exit 1
go run ./deploy/cloudflare/fixture -late-cleanup "$fixture_dir/ready.json" > relay-fixture-result.json
```

The optional `-late-cleanup` case takes about 65 additional seconds. It
releases a blocked PUT after cancellation and observes the cleanup alarm
remove the late object. The smoke test writes balance and count evidence to
stdout. It verifies Owner Auth and its origin binding, missing access key
rejection, SSE delivery, staged PUT, cancellation, pre-cancellation, committed
download and accounting, real expiry, and a clean reset.

## Connect Go subprocesses

Read `ready.json`. It contains `relay_origin`, `storage_origin`, `tls_address`,
`ca_file`, `control_socket`, and `worker_bundle_sha256`. Wait for the file, then call `POST /reset` on the
Unix socket before starting each trial. The fixture uses one account per trial.
Both subprocesses can use the temporary credential returned by the reset.
Give it to subprocesses through private IPC or stdin. Keep it out of argv,
logs, and artifacts.

Keep the Relay base URL and Owner Auth origin exactly
`https://relay.uniclipboard.app`. Keep storage grants as issued to
`https://relay-storage.test`. For all three injected Go Relay clients
(`HTTPClient`, `SSEClient`, and `StorageClient`), configure a test-only
`http.Transport` with these rules:

- Use a fresh root pool containing only the PEM from `ca_file`. Keep TLS host
  verification on.
- Set `Proxy: nil`. In `DialContext`, permit exactly
  `relay.uniclipboard.app:443` and `relay-storage.test:443`. Dial the
  `127.0.0.1:<port>` value from `tls_address` for those hosts.
- Reject all other destinations and redirects. Keep the request URL, HTTP Host,
  and TLS SNI in their original form.
- Use a separate SSE client with no overall timeout. The transport can be
  shared with the other clients.

See `openFixture` in `smoke.go` for the dial and TLS implementation. Do not
install the test CA system-wide or modify DNS, trust stores, or production
configuration. No storage SSRF policy, account credential checks, or Owner
Auth checks need to be disabled.

The control protocol is HTTP over the private `control.sock`. A Go control
client can set `DialContext` to dial network `unix` at that path and request
`http://fixture/state`. The Unix socket and ready file live in the fixture
directory with mode 0700. Workerd and the TLS bridge listen only on loopback.
The Worker outbound binding allows only the local storage handler. The fixture
disables Miniflare telemetry and CF metadata lookup.

| Method and path | Request | Result |
| --- | --- | --- |
| `POST /reset` | `{"quota_bytes":70}` (integer 1 to 1 GiB) | Fresh runtime and ledger. Returns `generation`, `quota_bytes`, and `access_key` once. Prior credentials, objects, charges, subscriptions and barrier state are discarded. |
| `GET /state` | Empty | Local `month_start_ms`, `quota_bytes`, `used_bytes`, `held_bytes`, `available_bytes`, reservation counts, object counts, barrier counters, and Cloud settlement counters and entries. |
| `POST /put/arm` | Empty | Arms a one-shot barrier. Returns 409 if already armed or waiting. |
| `POST /put/release` | Empty | Lets the waiting PUT store its buffered ciphertext and return. Returns 409 if no PUT is waiting. |

Poll `put.waiting` before triggering the competing P2P result. The barrier
blocks a staged PUT after validating the grant and reading the ciphertext.
It does not block HEAD, snapshot copy, or DELETE. Releasing after the client
disconnects can still create a late object. Reset discards a waiting PUT and
starts with a new object store. Poll `objects.total`, `held_bytes`, and
`cloud.settled_bytes` to verify cleanup and final accounting.

For a detached reservation cancellation, send the existing authenticated
`DELETE /v1/relay/mailboxes/{mailbox_id}/transfers/{id}` with
`X-Unic-Relay-Reservation-Cancel: 1`. A matching response header identifies a
Worker that handled the explicit operation. A `202` records a pre-cancel
without releasing a hold. A `204` confirms the existing reservation reached
its terminal accounting outcome. A late create by that sender receives
`409 reservation_cancelled`. A bare `204` from a legacy Worker does not
confirm a pre-cancel or quota release.
