# Official Relay probes and on-call alerts

Run this stack on a monitoring host independent of both Relay nodes. Choose
egress outside mainland China so the global Worker selects R2. The China
origin always uses COS. The probe rejects other storage domains, private
destinations, redirects and proxies. It never reads a system clipboard.

## What runs

Prometheus schedules one GET every five minutes on each loopback path.
`/probe/cn` checks `relay.unic.z2blog.com`. `/probe/global` checks
`relay.uniclipboard.app`. Each node has its own ephemeral sender and receiver.
Each round registers a fresh delivery grant, checks the two paths below and
revokes the grant. If revocation fails, the process retains only the sender
digest. The next round retries the idempotent DELETE before registering
another sender. A failed retry stops that round after the health and
identity checks. A restart discards the ephemeral mailbox identity and
its pending digest. A failed health check still runs the transfers.

1. Subscribe as the owner over WebSocket. Send 128 B of synthetic text.
   Require inline delivery and the original transfer ID.
2. Send a 4 KiB synthetic object. Require a signed PUT, commit, owner listing
   with the availability bit, a new download grant and a direct GET.
3. For each transfer, verify the envelope, chunk hashes, authenticated
   decryption and every plaintext byte before ACK. Check that the chunk
   route returns `404 not_found` after ACK. Reuse the signed GET to require
   a storage 404 for the deleted snapshot. Cancel failed transfers. A
   storage error on commit must leave the chunk unavailable.

The probe sends 4,256 ciphertext bytes per healthy round. Each node runs
288 rounds per day, about 36.24 MiB per 31 days. Budget for storage API
calls, accelerated transfer, egress, and Relay quota. A round has a
60-second deadline plus bounded cleanup. The scrape timeout is 90 seconds.
The process rejects concurrent scrapes and enforces a four-minute minimum
between starts per node. Use one scheduler per probe instance. Never
schedule the larger acceptance matrix.

Use separate synthetic Cloud accounts with Relay scope, a small monthly
quota (for example, 64 MiB each) and a transfer limit above 5 MiB plus
authentication tags for matrix runs. Do not use customer, management or
bucket credentials. Envelopes expire after two minutes. Keep the private
bucket lifecycle rule for abandoned objects, including stale staged PUTs.
Target a one-day expiration consistent with the Relay's maximum TTL.

## Isolated drill

Use Go from `go.mod`, Node 22, OpenSSL with `req -addext`, Python 3.10+,
Prometheus and Alertmanager on `PATH`. The validated releases were
Prometheus 3.17.0 and Alertmanager 0.35.1. Use their matching CLI tools.
Run from the repository root.

```sh
(cd deploy/cloudflare && npm ci --no-audit --no-fund)
promtool check config deploy/monitoring/prometheus.yml
amtool check-config deploy/monitoring/alertmanager.yml
umask 077
python3 e2e/relay-monitor/run.py > relay-drill.json
```

The drill uses two [private TLS fixtures](../cloudflare/fixture/README.md)
with the real Worker and SQLite Durable Objects. It remaps only approved
hosts to loopback and trusts a temporary CA. The storage, account, quota
and notification services are local. The China fixture verifies the Shanghai
backend binding and the accelerated client grants separately. Run the
[packaged image test](../workerd/README.md#isolated-storage-acceptance)
to check private DNS, TLS and the Workerd network policy.
No production files or accounts are
required. The default mode shortens intervals while keeping error thresholds,
minimum counts and the four-second latency limit. Add `--production-timing`
for the full five-minute cadence. Allow over an hour for that run.

The JSON includes bundle and configuration hashes, matrix results, injected
faults, object and quota checks, UTC action times and filtered webhook
receipts. Require exit zero. The receiver authenticates each POST, checks
that addresses are absent from labels, and records only the node, flow,
stage, rule, state and receive time. A group update can include another
alert that remains active. The drill rejects repeated delivery while the
group is unchanged. See the [incident record](../../docs/relay-34.md).

## Install on an approved monitoring host

**Warning** Starting Prometheus schedules paid live transfers. Starting
Alertmanager with a real receiver enables external notifications. Complete
the local drill and obtain the corresponding deployment approval first.

1. Use a private Linux host with a synchronized clock and systemd. Build
   the probe on the target architecture. Use an empty directory or a
   dedicated Prometheus instance to keep existing scrape jobs intact.

   ```sh
   go build -trimpath -o /usr/local/bin/relay-probe ./cmd/relay-probe
   install -d -m 0755 /etc/relay-monitor
   install -m 0644 deploy/monitoring/*.yml /etc/relay-monitor/
   install -m 0644 deploy/monitoring/relay-probe.service /etc/systemd/system/
   systemd-analyze verify /etc/systemd/system/relay-probe.service
   ```

2. Provision four files from the secret manager. Use mode `0400` or `0600`
   and a single value per file. Never put a value on the command line.

   | File under `/etc/relay-monitor/` | Owner | Value |
   | --- | --- | --- |
   | `cn`, `global` | root | Dedicated Cloud access key for each node |
   | `oncall-url` | Alertmanager user | Approved HTTPS receiver for standard Alertmanager webhooks. Keep secrets out of the URL. |
   | `oncall-bearer` | Alertmanager user | Receiver bearer credential |

3. Check the installed files with `promtool check config` and
   `amtool check-config`. Set the following arguments on the dedicated,
   supervised services. Give each service its own writable data directory.
   Use loopback for the advertised URLs to keep hostnames out of notifications.
   Disable request tracing and access logs. Limit service log retention to
   seven days. Prometheus keeps seven days of samples. Alertmanager keeps
   five days of notification history.

   ```sh
   alertmanager --config.file=/etc/relay-monitor/alertmanager.yml \
     --web.listen-address=127.0.0.1:9093 --web.external-url=http://localhost:9093 \
     --cluster.listen-address= --storage.path=/var/lib/relay-alertmanager --data.retention=120h

   prometheus --config.file=/etc/relay-monitor/prometheus.yml \
     --web.listen-address=127.0.0.1:9090 --web.external-url=http://localhost:9090 \
     --storage.tsdb.path=/var/lib/relay-prometheus
   ```

4. Run `systemctl daemon-reload` and `systemctl enable --now relay-probe`.
   Start Alertmanager and then Prometheus. Check `up{job="relay-probe"}`
   and `min by (node) (relay_probe_success)` for both nodes. Expect two
   values of 1 in each query. Restart the probe after rotating its
   credentials. Monitor the monitoring host independently. An outage of
   Prometheus or Alertmanager itself can prevent delivery.

## Alert response

Prometheus evaluates the rules every 30 seconds. Ratios describe **attempted
synthetic stages** on each node. A skipped stage contributes no sample.
Alertmanager groups by node, flow, stage and severity. It waits 30 seconds for a
new group, sends changes every two minutes, repeats unchanged incidents
after four hours and sends recovery notifications.

| Rule | Trigger | First check |
| --- | --- | --- |
| `RelayProbeFailed` | At least two attempts in 11 minutes and no success | Identify the first failing stage in `relay_probe_success`. |
| `RelayProbeErrorRatio` | At least three attempts in 30 minutes and either ratio at least 20% | Compare `relay_probe:http_502_ratio` and `relay_probe:storage_error_ratio`. The window can outlast a successful retry. |
| `RelayProbeSlow` | At least two samples in 11 minutes, all over four seconds | Inspect `relay_probe_duration_seconds` for the same node and stage. |
| `RelayProbeMissing` | No completed round in six minutes, sustained for another eight minutes | Check the service, scrape target and timeout. The rule covers a removed target. |

1. Compare `cn` with `global` and `inline` with `object`. A successful
   `/healthz` proves only that the handler and profile are present. A
   successful scrape can still report failed transfers.
2. For `identity`, check file ownership and systemd credential loading.
   For `register` or `create`, check clock, registration, Cloud scope and
   quota. For `subscribe`, check reverse-proxy WebSocket upgrades.
3. For `put`, check the storage profile, egress and signing region. For
   `commit`, inspect only `relay_step`, `failure`, `storage_status` and
   `duration_ms`. Follow the [storage checks](../../docs/relay-34.md#storage-triage).
4. For `receive`, `grant` or `get`, check grant availability and storage
   reads. For `integrity`, preserve the failure state without capturing
   data. For `ack`, `cleanup`, `snapshot_cleanup` or `cancel`, check delete
   permissions, expiry and lifecycle coverage. For `revoke` or `revoke_retry`,
   check owner authentication and connectivity before restarting the probe.
5. Confirm fresh successful transfers on both nodes and the corresponding
   resolved notifications. Keep account identifiers, addresses, headers,
   object keys, signed URLs and plaintext out of tickets and logs.

For an approved one-off live verification, run as a user with read access
to only the probe credentials. Each matrix requests about 6.05 MiB of
ciphertext. Review the quota before running either command.

```sh
umask 077
export CREDENTIALS_DIRECTORY=/etc/relay-monitor
/usr/local/bin/relay-probe -matrix cn > relay-cn.json
/usr/local/bin/relay-probe -matrix global > relay-global.json
```

For rollback, remove this job and its rules from the dedicated scheduler.
Stop the probe after the active round finishes. Revoke the two synthetic
credentials, remove their private files and check the final cleanup signals.
Keep the receiver available until pending recovery notifications have drained.
