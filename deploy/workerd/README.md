# Standalone official HTTP Relay for China

This Compose project runs the official Relay Worker on standalone Workerd with
Tencent Cloud COS. It defines one service named `relay` in the
`unic-relay-cn` project. Cloud provisions the node and grants its quota leases.
The host reverse proxy provides HTTPS and WebSocket upgrades.

## Build and start

Use Linux `amd64` or `arm64`, Docker with BuildKit, and Docker Compose v2.21 or
later. The Dockerfile pins the builder and runtime base images by digest. It
installs esbuild `0.28.2` and Workerd `1.20261123.1` from the Worker npm lockfile.
The standalone compatibility date matches the running China node. The build
context allows the npm manifests, Worker source, and runtime configuration.
The first layer above Debian contains Workerd and the public CA bundle from
the pinned Node runtime. The last layer contains the Worker bundle, Workerd
configuration and startup script. Each stage normalizes file and directory
modification times before copying its output into the image. The commit label
is image metadata. A Worker-only change can reuse the runtime layer even
after a cold build. Upgrading the runtime or base image may require a full
pull. The build needs no Cloudflare account, COS credentials, or local Workerd
binary.

Build from a clean checkout at the intended release commit:

```sh
docker build -f deploy/workerd/Dockerfile \
  --build-arg SOURCE_REVISION="$(git rev-parse HEAD)" \
  -t unic-relay-cn-workerd:local deploy
```

On a new host, copy `compose.yaml` into the deployment directory. Keep the
directory private to the administrator and keep the Compose file under
administrator ownership. For example, run these commands as root in the
Relay checkout:

```sh
install -d -m 0750 /opt/unic-relay-cn /opt/unic-relay-cn/state
install -m 0644 deploy/workerd/compose.yaml /opt/unic-relay-cn/compose.yaml
install -d -m 0700 -o 65532 -g 65532 /opt/unic-relay-cn/state/workerd
install -m 0600 deploy/workerd/relay.env.example /opt/unic-relay-cn/relay.env
```

Fill in `relay.env` on the host with the management key and the scoped COS
credentials. Keep the file root-owned with mode `0600` or `0400`. The COS bucket
must be private and support PUT, HEAD, copy, GET, and delete on the configured
prefix. Set a lifecycle rule for old objects on that prefix. Enable COS
acceleration on the bucket for client transfers.

| Setting | Managed Shanghai node |
| --- | --- |
| `S3_CN_ENDPOINT` | `https://cos.ap-shanghai.myqcloud.com` for HEAD, conditional copy, server uploads and DELETE |
| `S3_CN_PUBLIC_ENDPOINT` | `https://cos.accelerate.myqcloud.com` for client PUT and GET grants |
| `S3_CN_REGION` | `ap-shanghai` for both signatures |
| `S3_CN_FORCE_PATH_STYLE` | `false` to address the bucket by virtual host |

The [entrypoint](start.sh) validates the bucket name including its application
ID. It checks the regional bucket hostname from inside the container. Startup
accepts private and shared IPv4 answers (RFC 1918 and RFC 6598) and the
Shanghai COS service address `169.254.0.47` observed on `sha`. Any other
link-local address, any public answer or an empty result stops startup.
Use the same-region Tencent resolver.
Keep that resolver in place throughout the deployment. This check runs at
startup. Workerd uses the hostname for DNS and TLS, without pinning an IP.

The [Workerd configuration](relay.capnp) gives `S3_CN_SERVICE` one HTTPS
destination, the Shanghai bucket on port 443. The request Host, TLS name
and signed host must match. Redirects are disabled. Ordinary `fetch`, including
Cloud calls, keeps the public-only network policy. Never add a blanket
private network allowance.

For existing installations, follow the [managed upgrade](../../docs/relay-34.md#managed-host-migration).
The managed deploy script checks the effective Compose endpoints before
pulling an image. Install the reviewed script on the host when updating it.

To use a published `linux/amd64` image, set `RELAY_CN_IMAGE` in the non-secret
Compose `.env` file to `ghcr.io/uniclipboard/relay-cn-workerd@sha256:<digest>`.
Use the digest from the release build output. With the locally built image,
Compose defaults to `unic-relay-cn-workerd:local`. A self-managed installation
can set `RELAY_CN_ORIGIN` or `RELAY_CN_PORT` in `.env` to match its reverse proxy.
The managed `sha` installation uses the defaults.

Start the project in one command:

```sh
cd /opt/unic-relay-cn
docker compose up -d
curl --fail --silent --show-error http://127.0.0.1:8348/healthz
```

Expect `storage_profiles` to equal `["cn"]`. Provision and enable the new node
from the Cloud control plane with the same public HTTPS origin and management
key. A new registration starts disabled until Cloud enables the node.

In 1Panel, use the existing `unic-relay-cn` Compose project at
`/opt/unic-relay-cn/compose.yaml`. Keep the project name and working directory
when performing Compose operations. They identify the running service and
resolve `relay.env`, `.env`, and `state/workerd`. Avoid concurrent manual Compose
operations while a managed deployment holds `.deploy.lock`.

## Reverse proxy

Point DNS to the TLS reverse proxy and use a valid certificate for the registered
origin. Bind Workerd to loopback through Compose and keep port 8348 private. In
1Panel/OpenResty, configure the public HTTPS site to proxy to
`http://127.0.0.1:8348`. Define this map in the `http` context:

```nginx
map $http_upgrade $relay_connection_upgrade {
    default upgrade;
    ''      close;
}
```

Use these directives in the site's `location /`:

```nginx
proxy_pass http://127.0.0.1:8348;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $relay_connection_upgrade;
proxy_buffering off;
proxy_read_timeout 300s;
client_max_body_size 32m;
access_log off;
```

Use `curl --fail --silent --show-error https://relay.unic.z2blog.com/healthz` on
the managed node to check the public route. The production deploy script also
checks it from `sha`. `/healthz` reports the configured profile. Use the
[independent Relay probes](../monitoring/README.md) to verify the full transfer.

## Isolated storage acceptance

Build the image above. Use Go from `go.mod`, Python 3.10+, Docker and OpenSSL
with `req -addext` support. Docker needs permission to set ownership on bind
mounts. Make the pinned Node builder image available in the local image
store. Run from the repository root.

```sh
umask 077
python3 deploy/workerd/smoke.py unic-relay-cn-workerd:local > relay-cn-smoke.json
python3 e2e/relay-monitor/standalone.py unic-relay-cn-workerd:local > relay-cn-storage.json
```

The first command starts a separate Compose project on a random loopback
port. It checks the exact image, account, endpoints and `cn` profile.
It then replaces the container against the same SQLite directory and
updates the registered node. Pass `--previous-image <local-image>` to
populate SQLite using an older image. GitHub Actions uploads this receipt
before publishing the image.

The second command uses an internal Docker network without published ports.
Pass `--subnet` with an unused private subnet if Docker has exhausted its
default pools. The test generates a temporary CA, a synthetic access key,
an in-memory COS service and a temporary SQLite store. It uses the packaged
Worker and the real probe. It verifies both hostnames, TLS SNI, signatures,
conditional copies, decryption, ACK and object deletion. Negative controls
remove the binding or present a certificate for the wrong hostname. Both
must fail commit without publishing a download. The test discards all local
state on exit. Keep the JSON receipts. Run the [two-node drill](../monitoring/README.md#isolated-drill)
to verify quota, fault handling and alerts separately.

## Enable GitHub Actions deployment to sha

For pull requests that affect the image, `verify-cn-image.yml` builds twice
without layer cache and changes the Worker source and revision between builds.
It compares compressed OCI layer digests, requires only the final layer to
change and checks that the changed layer stays under 1 MiB. It runs the Compose
and SQLite smoke test against the original image without publishing either one.

A push to `main` calls the China workflow after the existing Worker checks.
Buildx imports and exports intermediate stages in the `relay-cn-workerd-amd64`
GitHub Actions cache. A cache miss triggers a normal build. The China workflow
loads the standalone image into Docker, tests it and publishes that same image
to `ghcr.io/uniclipboard/relay-cn-workerd`. Publication and deployment have
separate jobs and credentials. The global Cloudflare deployment and Go container
publication have their own jobs.

1. Protect `main` from force pushes. Grant this repository Actions write
   access to the `relay-cn-workerd` GHCR package. The publish job uses its
   `GITHUB_TOKEN` with `packages: write`. Leave the repository variable
   `RELAY_CN_DEPLOY_ENABLED` unset for the first publication.
2. After the first publication, make the package public for anonymous pulls on
   `sha`. This keeps a registry credential off the host. If the organization
   requires a private package, provision a separate read-only package account
   and log Docker in as root on `sha` using a classic token with `read:packages`
   via standard input. Use a root-owned credential store. Verify that `sha` can
   pull the published digest and read `refs/heads/main` through the public
   GitHub REST API at `https://api.github.com/repos/UniClipboard/relay/git/ref/heads/main`.
3. On `sha`, install Docker Compose v2.21 or later, Bash, curl, jq,
   `flock`, `timeout`, OpenSSH, and sudo. The host script uses `api.github.com`, GHCR,
   and the public Relay HTTPS endpoint. Verify that the GitHub-hosted runner
   can reach the configured SSH address and port.
4. Prepare the Compose directory as described below. Install the reviewed
   script from this checkout with root ownership:

   ```sh
   install -o root -g root -m 0755 deploy/workerd/deploy-sha.sh /usr/local/sbin/unic-relay-cn-deploy
   ```

   Keep the script, deployment directory, and Compose file writable only by
   root. The deployment account does not need Docker group membership or a
   writable deployment directory.
5. Create a dedicated `relay-cn-deploy` SSH account and Ed25519 key. Permit
   public-key authentication for this account. Put the public key on a line
   in its `authorized_keys` with the following options. Use mode `0700` for
   `.ssh` and `0600` for `authorized_keys`.

   ```text
   restrict,command="/usr/bin/sudo -n -H /usr/local/sbin/unic-relay-cn-deploy" ssh-ed25519 <public-key>
   ```

   Install a root-owned `0440` sudoers entry with `visudo`. The final `""`
   restricts the command to zero arguments.

   ```sudoers
   relay-cn-deploy ALL=(root) NOPASSWD: /usr/local/sbin/unic-relay-cn-deploy ""
   ```
6. Create the `production-cn` GitHub Environment and limit deployments to
   `main`. Configure these environment variables and secrets:

   | Kind | Name | Value |
   | --- | --- | --- |
   | Variable | `RELAY_CN_SSH_HOST` | Runner-reachable hostname or IPv4 address for `sha` |
   | Variable | `RELAY_CN_SSH_PORT` | SSH port if it differs from `22` |
   | Secret | `RELAY_CN_SSH_KEY` | Private key for the dedicated forced command |
   | Secret | `RELAY_CN_SSH_KNOWN_HOSTS` | Host key verified from `sha` through a trusted channel. Use `[host]:port` for a nondefault port. |

   Keep the node management key, registration credential, and COS credentials
   on the host. The runner sends the source commit and image digest over SSH.
7. Set repository variable `RELAY_CN_DEPLOY_ENABLED` to `true`. The next
   successful `main` push publishes the image and deploys its digest. The
   production environment can apply its own reviewer policy.

## Adopt the existing sha node

Run these steps as root during the authorized migration window. Use
`/opt/unic-relay-cn`. Keep the existing `relay.env`, `state/workerd`, and reverse
proxy configuration in place. Preserve access to the current image and take a
consistent SQLite backup using the node's backup procedure before the first
upgrade. Keep backups private because registration data and mailbox state are
stored in SQLite.

Check that `relay.env` is root-owned and has mode `0600` or `0400`. Check that
`state/workerd` is owned by `65532:65532` and has mode `0700`. The container
mounts it at `/var/lib/unic-relay`. Workerd uses these namespace identities:

| State | Namespace key |
| --- | --- |
| Mailbox | `unic-relay-sha-v1-mailbox` |
| Quota lease account | `unic-relay-sha-v1-lease-account` |
| Node registration | `unic-relay-sha-v1-node-registration` |

Keep the namespace keys, mount path, public origin, and management key stable.
The node registration uses the management key to decrypt its stored credential.

Save the existing Compose file and pin the exact image of the running service
before installing the replacement Compose file. Run this in a Bash shell. If
`.env` already exists, review it before assigning it to the deployment script.

```sh
cd /opt/unic-relay-cn
umask 077
set -e
test ! -e .env
container=$(docker compose -p unic-relay-cn ps -q relay)
test -n "$container"
current_id=$(docker inspect --format '{{.Image}}' "$container")
rollback_image="unic-relay-cn-rollback:${current_id#sha256:}"
docker image tag "$current_id" "$rollback_image"
cp -p compose.yaml compose.before-managed.yaml
printf 'RELAY_CN_IMAGE=%s\n' "$rollback_image" > .env
```

Install the reviewed `compose.yaml` from this checkout at the same path. These
steps keep the existing service running. For a fresh managed host, install the
Compose file, `relay.env`, and the state directory before enabling the workflow.
Leave `.env` absent until its first successful deployment.

## Upgrade and rollback

The managed deployment serializes changes with a GitHub job queue and a host
`flock`. Under the host lock, it checks current `main` before pulling and again
before changing the service. Each check requests a fresh ref from the GitHub
REST API without credentials. A timeout, rate limit, unexpected response, or
commit mismatch stops deployment and leaves the running service in place.

Each pull of the published digest has a 600-second timeout. On a timeout or
ordinary pull failure, the host retries twice, waiting 10 seconds and then
20 seconds. It checks the current main commit again before each retry.
Cancellation and command execution errors stop the loop. Exhausting the
attempts leaves the running service and image selection unchanged. The China
deployment job allows 50 minutes including lock acquisition and rollback.

The script verifies the OCI source commit label, then
checks the running container's digest reference and image ID. It checks both
loopback and public health for exactly the `cn` profile before atomically
promoting `.env`. Pulling from GHCR by digest keeps registry tags out of the
runtime selection.

If Compose startup or health verification fails, the script restores the
previous image and verifies it. A failed first deployment removes the candidate
container and retains its state directory. The previous image reference stays
in `.env.previous`. Keep the previous image locally available and retain its
GHCR digest. For manual rollback, pause automated deployment, take the host
lock, and run in `/opt/unic-relay-cn`:

```sh
(
  set -eu
  exec 9>.deploy.lock
  flock 9
  docker compose --env-file .env.previous up -d --pull never relay
  curl --retry 5 --retry-all-errors --fail --silent --show-error \
    https://relay.unic.z2blog.com/healthz |
    jq -e '.status == "ok" and .storage_profiles == ["cn"]'
  next=$(mktemp .deploy-manual.XXXXXX)
  install -m 0600 .env.previous "$next"
  mv -f -- "$next" .env
)
```

Use the same persistent state for image rollback. Review any future change to
the SQLite schema for backward compatibility before shipping it. For an
interrupted host process, `.env` still selects the last verified image. Run
`docker compose up -d --pull never relay` under `.deploy.lock` to reapply that
selection. Keep the initial Compose backup for recovery from the migration.
For a standalone installation outside `sha`, update the digest in `.env`, pull
it, and run `docker compose up -d` in the original deployment directory.

Changes to the host script or Compose file are reviewed and installed by the
host administrator. The CI credential only selects a build from GHCR for
current `main`. This keeps arbitrary workflow commands and configuration
changes outside the SSH deployment interface.
