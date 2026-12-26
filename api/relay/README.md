# Public Relay contract

[OpenAPI 3.1](openapi.yaml) defines the common self-hosted HTTP surface and
the JSON event frames referenced by the WebSocket upgrade. The API document
revision, URL prefix and envelope version evolve independently. The
[scenario catalog](scenarios.yaml) lists deployment-specific routes and
the behaviors exercised by the [shared driver](../../deploy/cloudflare/fixture/contract/run.mjs).
The [protocol guide](../../docs/hyper-api-v2.md) defines binary framing and
admission. The existing [vectors](../../vectors/hybrid-relay-v1.json) remain
the signing and encoding reference.

## Change a public operation

1. Update the schema and catalog. Default to both standalone providers.
   Document any intentional extension, its selection rule and the fallback
   when absent. A new optional field still needs a producer test. Never make
   a required field optional to accommodate a failing provider.
2. Add a positive and negative observation to the shared HTTP scenario.
   Keep provider-specific launch and storage wiring in the lab. Use the
   same assertions for common behavior. For an extension also verify the
   unsupported path or the absence of its capability. Keep official quota,
   managed nodes and upload fallback in the Worker integration suite.
3. Update both implementations. Run the commands below and review the
   generated endpoint table. Attach the redacted evidence to the check.
   Never include credentials, signed URLs, owner headers or ciphertext.
4. Keep the previous interface available for incompatible changes. Version
   incompatible operations explicitly and review client negotiation before
   rollout. The contract checker compares the target branch to the candidate,
   including named schemas, response guarantees and event variants. Its
   structural check is conservative. It can require review even for equivalent
   rewrites. It cannot prove semantic compatibility with all released clients.

## Replay

Use the Go version in go.mod, Node 22.23.4 or a compatible Node 22 release,
npm and uv. From the repository root run the following commands.

```sh
(cd deploy/cloudflare && npm ci)
uv run --python 3.13 api/relay/check.py --write
api/relay/run.sh --base "$(git merge-base origin/main HEAD)"
```

Omit `--write` to check the table without changing it. Omit `--base`
for a standalone source snapshot. A commit before the introduction of
this contract has no machine-readable compatibility baseline.

The runner builds Go Hyper, bundles the Worker and starts fresh loopback
servers with isolated object storage for each provider, admission policy
and lifetime. It uses SQLite Durable Objects in local workerd and the
existing SigV4 storage fixture. No cloud account or real bucket is required.
A real owner signs requests. The synthetic envelope fields are opaque to
the relay. Client signature verification belongs to the client suite.

The gate requires successful execution of every operation on both providers.
Validate each response against the spec before comparing operation, status,
error and upload-mode traces. Check dynamic values against the local fixture.
The test deliberately removes headers, changes TTL units, removes an event
field and injects replay data to prove these regressions fail validation.
It exercises a short real expiry and checks longer lifetimes numerically.
Do not infer a multi-day soak from the long-duration cases.

The source inventory recognizes the current literal route guards in
`internal/hyper/server.go`, `src/index.ts` and `src/mailbox-do.ts` under
`deploy/cloudflare`. Update the extractor when changing dispatcher syntax.
It complements live coverage and cannot discover arbitrary dynamic routing.
The extension catalog records Worker-only routes relative to the mailbox.
An extension on a common route can instead use a header or query parameter.
The public schema describes the common profile. It does not describe private
management APIs or every Worker-only payload.

## CI and releases

The required GitHub Actions check is `relay-contract`. It checks the PR
merge preview, including provider suites and the container smoke test.
The Worker deployment jobs depend on this check. Container publishing runs
the same contract action for the revision it builds, including tags.
The workflow uploads the schema, catalog and a report under
`.artifacts/contract/report.json`. The report contains only revision and
input hashes, fixture policy, operation IDs, statuses and safe outcomes.
Override `RELAY_REPORT` for independent local runs. A missing provider,
missing operation, stale table or mismatched trace fails the check.
