# China Relay commit failures on 2026-12-23

[Issue 34](https://github.com/UniClipboard/relay/issues/34) reported successful
client PUTs followed by six failed commits between 00:58 and 01:06 in
Asia/Shanghai. Five responses had `storage_error`. The first response body
was unavailable. Inline transfers and `/healthz` continued to work.

## Finding

The managed node uses `S3_CN_REGION=ap-shanghai` and the regional endpoint
`https://cos.ap-shanghai.myqcloud.com`. The bucket hostname resolved to
private addresses on this host, as expected for same-region COS access.
The deployed Worker used the public-only network for all outgoing requests.
Clients used COS global acceleration for their signed PUTs. Workerd used the
regional endpoint for HEAD, conditional copy and DELETE. The network
policy blocked HEAD before COS could respond. The Worker returned 502 and
never reached the copy. The same restriction could block staged cleanup.

The running container identified revision
`72fc114e3dc23bd4b83cabbe84e9f3891622ab75` and image digest
`sha256:30e92b14b288d82bf8ca7731d0463f36732e347ea10efc0ec61c77368640e503`.
The [subsequent run](https://github.com/UniClipboard/relay/actions/runs/49839513860)
timed out pulling the China image. The intervening deployment changes did
not change Worker source. The original time window had no per-operation
storage responses. The diagnosis comes from reproducing the failure on
that host with the deployed runtime and matching Worker source.

## Private backend fix

The [standalone configuration](../deploy/workerd/relay.capnp) gives the Worker
an HTTPS `ExternalServer` binding named `S3_CN_SERVICE`. Its only target is
`<bucket>.cos.ap-shanghai.myqcloud.com:443`. The [entrypoint](../deploy/workerd/start.sh)
checks the two endpoints, virtual-host addressing, the signing region and
the bucket label before passing this target to Workerd. Startup rejects
missing answers and any answer outside the allowed set. This set includes
private and shared IPv4 addresses and the Shanghai COS service address
`169.254.0.47`. During deployment, both the regional and bucket hostnames
resolved to this address on `sha` and passed TLS hostname verification.
The original guard in #35 rejected this address. All other link-local
addresses remain blocked. DNS must continue to resolve privately at runtime.
The binding uses the hostname for SNI and certificate verification.

The S3 client uses the binding for signed backend operations on the China
profile, including server uploads, metadata reads, conditional copies and
deletes. It never retries these calls through acceleration. Client PUT and
GET grants still use `cos.accelerate.myqcloud.com`. Both paths retain the
`ap-shanghai` signing scope. Ordinary fetches remain public-only. The hosted
Worker and R2 do not require this standalone binding.

## Earlier controlled COS diagnosis

An ephemeral process used a private SQLite store, synthetic credentials,
the original network policy and one random storage prefix. It had no
published ports or production state mount. Only the test objects were
addressed. The running service and its configuration stayed unchanged.

| Isolated trial | Evidence |
| --- | --- |
| Regional backend, accelerated grants | Health 200, PUT 200, HEAD denied by the network, no copy, commit `502 storage_error`. Reproduced twice. |
| Same diagnostic bundle, only `S3_CN_ENDPOINT` changed to the acceleration endpoint | HEAD 200, length 16,400 and ETag present. Conditional copy 200 with a success document and ETag. Commit 204, byte-identical GET, ACK 204. |
| Cleanup | The accelerated endpoint confirmed and removed the staged objects from the failed trials. Final HEAD returned 404. |

The diagnostic matrix used acceleration on both paths in a separate local
Relay process on that host. This experiment established that COS accepted
the signed operations. It preceded the private binding implementation.
A 4 KiB preflight and all five transfers passed. Each object chunk had
PUT 200, commit 204, GET 200 and a successful integrity check. The receiver
verified all plaintext bytes before ACK.

| Synthetic payload | Plaintext bytes | Object chunks | ACK |
| --- | ---: | ---: | ---: |
| Inline text | 128 | 0 | 204 |
| PNG | 16,582 | 1 | 204 |
| PNG | 1,050,134 | 1 | 204 |
| File | 32,768 | 1 | 204 |
| File | 5,242,880 | 5 | 204 |

The matrix uploaded 6,342,492 ciphertext bytes. Independent HEAD requests
confirmed all 16 staged and committed keys were absent without extra deletes.
The cumulative conservative upload reservation was 6,473,824 bytes under
the 10 MiB cap, including two harness starts that did not upload data.
The diagnostic Worker bundle SHA-256 was
`991dd7e782627bccf301cb7e17f2988ca1ce8aa9802102e714481ddfcda16d49`.

## Isolated private network acceptance

The [packaged image test](../deploy/workerd/README.md#isolated-storage-acceptance)
ran the same five samples on Linux amd64 and arm64 images. Both used Worker
bundle SHA-256
`641c6c3ea943866e6081d1bb30c004f71ad8f786f01d70069affa3af2e74e6f5`.
An internal Docker network resolved the Shanghai bucket to the private
HTTPS fixture. The fixture checked SNI, Host, the Shanghai signing scope,
SigV4 signatures and the source ETag precondition. It accepted client
requests only on the accelerated hostname through loopback.

| Check per image | Result |
| --- | --- |
| Client on acceleration | 8 PUTs, 8 successful GETs, 8 GETs returning 404 after ACK |
| Backend on private Shanghai hostname | 8 HEADs, 8 conditional copies, 16 DELETEs |
| Delivery | 8 successful commits, 5 plaintext checks, 5 ACKs, zero remaining objects |
| Rebuild the deployed revision `72fc114` locally | Health 200, PUT 200, zero backend connections, commit 502, owner chunk GET 404 |
| Remove only the service binding | PUT 200, zero backend connections, commit 502, no download grant |
| Present a trusted certificate missing the regional hostname | TLS handshake rejected, zero backend requests, commit 502, no download grant |
| Invalid startup settings | Public DNS, mixed DNS, invalid bucket, wrong region, accelerated backend, regional client grants and path style rejected |

Each negative control used a fresh in-memory store. Its single staged
object disappeared with the fixture. Two Compose upgrades per architecture
replaced the local rebuild of `72fc114` with the candidate. Both retained
registration on the same SQLite volume and rejected transfers after the
node was disabled. The tests used an unused private subnet and removed
it after each run.

The upgrade checks exposed two packaging and test issues. A checkout with
mode `0600` on `relay.capnp` prevented the unprivileged process from reading
the file. The image now sets mode `0444` on this static configuration.
Credentials stay outside the image. One Compose port lookup failed the
loopback check. Eight subsequent inspections each found a single loopback
mapping. The smoke test now inspects the exact running container and
requires a single loopback mapping before sending any requests.

The two-node drill verified the stricter metadata and XML checks, quota
and monitoring with isolated storage. No live COS requests used the new
private binding. Production Cloud admission, live R2, real client routing,
external on-call delivery and production deployment remain unverified.

## Storage triage

1. Confirm the running revision and selected profile. Compare both endpoint
   settings privately. Resolve the bucket hostnames from the same network
   as Workerd. Record only public or private address classes.
2. Check `storage_upload_head`. A transport failure with no storage status
   indicates a DNS, policy, TLS, timeout or connection problem. A storage
   403 requires checking the signing region and permissions. Missing
   size or ETag yields `invalid_metadata`. Keep the upload available for
   retry. A genuine size mismatch still follows normal rejection policy.
3. Check `storage_snapshot_copy`. A 412 can indicate a replacement between
   HEAD and conditional copy. Preserve `x-amz-copy-source-if-match` and
   the private snapshot. A 200 with `invalid_copy_result` requires checking
   the provider response classification. The parser accepts a complete
   `CopyObjectResult` with a result ETag, rejects embedded errors and
   limits the response to 64 KiB. Keep raw XML and headers out of logs.
4. Check ACK cleanup, cancellation and lifecycle coverage. The original
   DELETE path used the same unreachable endpoint. Inspect aggregate
   lifecycle and deletion metrics. Never blanket-delete a mailbox prefix.

The HTTP 200 error-body case is a separate regression risk. A local
`Error` document with a success marker inside a comment previously passed
the substring check and yielded a grant for a nonexistent object. The
drill now expects 502 and a 404 on the owner chunk route. It also injects
failed HEAD and copy requests, incomplete metadata, truncated and oversized
XML, and corrupted downloads. Corruption must prevent ACK.

## Managed host migration

**Warning** Deploy only in an approved window. Drain the affected node
before an image rollback to a version without the private binding.

1. Preserve the existing Shanghai settings. The managed host already uses
   the [expected endpoints](../deploy/workerd/relay.env.example). Check
   the effective configuration privately. Keep the key prefix, registration,
   namespace keys, SQLite mount and bucket access policy unchanged.

   ```dotenv
   S3_CN_ENDPOINT=https://cos.ap-shanghai.myqcloud.com
   S3_CN_PUBLIC_ENDPOINT=https://cos.accelerate.myqcloud.com
   S3_CN_REGION=ap-shanghai
   S3_CN_FORCE_PATH_STYLE=false
   ```

2. Confirm the same-region resolver returns private addresses from inside
   the container network. Confirm the bucket allows accelerated client grants.
   Keep the environment file root-owned with mode `0600` or `0400`. Retain
   the previous image and a consistent private backup of the state.
3. Pause concurrent deployments. Install the reviewed
   [managed deployment guard](../deploy/workerd/deploy-sha.sh) under the
   existing host lock. Release the lock before invoking the managed
   deployment. Recreate the service with the new image. The existing
   regional endpoint alone cannot grant private network access.
4. Confirm the image digest and `cn` profile on both health routes. Run
   the [approved live matrices](../deploy/monitoring/README.md#alert-response)
   on both nodes. Verify eight commits, receiver integrity, ACK, cleanup
   and fresh successful scrapes before declaring recovery.
5. For an image regression, follow the [rollback procedure](../deploy/workerd/README.md#upgrade-and-rollback).
   The previous image may report healthy while its HEAD and DELETE calls
   still fail. Keep the node drained until the full transfer check passes.
   Preserve the public-only policy for ordinary outbound requests.

## Alert drill

The [isolated drill](../deploy/monitoring/README.md#isolated-drill) sends
standard Alertmanager webhooks only to an authenticated loopback receiver.
It keeps the global profile healthy and checks the China `/healthz` response
during each fault.

Two fast drills passed, including one with the Go race detector.
Both profiles completed eight commits, five integrity checks and five ACKs.
Both ended with zero objects and zero held bytes. All seven storage
failures left the chunk unavailable. The corruption trial detected an integrity failure and
cancelled without ACK. Both quota fixtures retried a commit after a HEAD
without a size. The retry used the same staged object and settled once.
Both also verified a streamed upload through the server with one backend
PUT, no client PUT, one settlement and zero remaining objects. An alarm
cleaned up a late client upload after cancellation.

The following receipt times are UTC on 2026-12-23. This run used the actual
five-minute scrape interval, rule windows, evaluation interval and notification
timers. Each notification time is the first matching webhook arrival. The
health route returned 200 during all three injections. The global probe
passed throughout.

| China fault or rule | Injected | Firing | Cleared | Resolved |
| --- | --- | --- | --- | --- |
| HTTP 200 copy error, commit 502 ratio | 16:13:54 | 16:22:05 | 16:28:12 | 16:52:05 |
| Same fault, consecutive failures | 16:13:54 | 16:24:05 | 16:28:12 | 16:32:05 |
| Slow snapshot copy | 16:32:07 | 16:43:05 | 16:43:06 | 16:47:05 |
| Probe process stopped | 16:52:06 | 17:06:05 | 17:06:07 | 17:08:05 |

The measured commit duration rose from 8 ms to 4.52 seconds and recovered
to 11 ms. The 30-minute ratios peaked at 75%. They fell to 16.7% when the
ratio alert cleared. The group included the active ratio alert when the
consecutive failure alert fired and again when it resolved. No duplicate
webhook arrived across two full group intervals of stable failure.
Grouping by severity kept the latency warning separate from both pages.
The probe outage produced one firing notification and one recovery.
Both nodes finished with zero stored objects and zero held bytes.
