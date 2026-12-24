#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG
umask 077

fail() {
  echo "$*" >&2
  exit 1
}

# The forced SSH command accepts a single request on stdin and has no arguments.
[[ $EUID == 0 && $# == 0 ]] || fail 'Run through the installed privileged command.'
IFS= read -r -t 10 request || fail 'Missing deployment request.'
[[ $request =~ ^([a-f0-9]{40})\ (sha256:[a-f0-9]{64})$ ]] || fail 'Invalid deployment request.'
revision=${BASH_REMATCH[1]}
digest=${BASH_REMATCH[2]}
image="ghcr.io/uniclipboard/relay-cn-workerd@$digest"
project=unic-relay-cn

cd /opt/unic-relay-cn
exec 9>.deploy.lock
flock -w 180 9 || fail 'Another deployment holds the lock.'
[[ $(stat -c '%u:%a' relay.env) =~ ^0:(400|600)$ ]] || fail 'Check relay.env owner and mode.'
[[ $(stat -c '%u:%g:%a' state/workerd) == 65532:65532:700 ]] || fail 'Check SQLite directory owner and mode.'

require_current_main() {
  local main
  # Fetch a fresh ref for each check, including the one after the image pull.
  main=$(curl --disable --fail --silent --show-error --max-time 20 \
    --header 'Cache-Control: no-cache' --write-out '\n%{http_code}\n' \
    "https://api.github.com/repos/UniClipboard/relay/git/ref/heads/main?request=$(date +%s%N)" |
    jq -ers '
      select(length == 2 and .[1] == 200) | .[0] |
      select(.ref == "refs/heads/main" and .object.type == "commit") |
      .object.sha | select(type == "string" and length == 40)') ||
    fail 'Could not verify main through the GitHub API.'
  [[ $main == "$revision" ]] || fail 'This revision is no longer current on main.'
}

pull_image() {
  local attempt status delay
  for attempt in 1 2 3; do
    echo "Pulling China Relay image (attempt $attempt/3)."
    if timeout 600 docker pull "$image"; then
      return 0
    else
      status=$?
    fi
    if (( attempt == 3 || status >= 125 )); then
      echo "Image pull stopped (exit $status)." >&2
      return "$status"
    fi
    delay=$((10 * attempt))
    echo "Image pull failed (exit $status). Retrying in ${delay}s." >&2
    sleep "$delay"
    require_current_main
  done
}

compose() {
  RELAY_CN_IMAGE="$1" RELAY_CN_PORT=8348 RELAY_CN_ORIGIN=https://relay.unic.z2blog.com \
    timeout 90 docker compose --env-file /dev/null --project-name "$project" --file compose.yaml "${@:2}"
}

# Check the effective private backend and public grants without printing the environment.
compose "$image" config --format json 2>/dev/null |
  jq -e '.services.relay.environment |
    .S3_CN_ENDPOINT == "https://cos.ap-shanghai.myqcloud.com" and
    .S3_CN_PUBLIC_ENDPOINT == "https://cos.accelerate.myqcloud.com" and
    .S3_CN_REGION == "ap-shanghai" and
    (.S3_CN_BUCKET | length <= 63 and test("^[a-z0-9][a-z0-9-]*-[0-9]+$")) and
    .S3_CN_FORCE_PATH_STYLE == "false"' >/dev/null ||
  fail 'Check the Shanghai COS bucket, endpoints, region and virtual-host addressing in relay.env.'

relay_container() {
  docker ps "$@" --quiet --no-trunc \
    --filter "label=com.docker.compose.project=$project" \
    --filter label=com.docker.compose.service=relay \
    --filter label=com.docker.compose.oneoff=False
}

health() {
  local url=$1
  curl --fail --silent --noproxy '*' --max-time 5 --header 'Cache-Control: no-cache' \
    --write-out '\n%{http_code}\n' "$url" | jq -es '
    length == 2 and .[1] == 200 and (.[0] |
      .status == "ok" and .service == "hyper-relay" and .runtime == "cloudflare-workers" and
      .storage == "s3-direct" and .storage_profiles == ["cn"])' >/dev/null
}

verify_running() {
  local ref=$1 id=$2 container
  for _ in {1..12}; do
    container=$(relay_container) || return 1
    if [[ -n $container && $(docker inspect --format '{{.Config.Image}} {{.Image}}' "$container") == "$ref $id" ]] &&
      health http://127.0.0.1:8348/healthz && health https://relay.unic.z2blog.com/healthz; then
      return 0
    fi
    sleep 2
  done
  return 1
}

require_current_main
previous=''
previous_id=''
if [[ -f .env ]]; then
  baseline=$(< .env)
  [[ $baseline =~ ^RELAY_CN_IMAGE=(ghcr\.io/uniclipboard/relay-cn-workerd@sha256:[a-f0-9]{64}|unic-relay-cn-rollback:[a-f0-9]{64})$ ]] ||
    fail 'Check the managed .env image reference.'
  previous=${BASH_REMATCH[1]}
  previous_id=$(docker image inspect --format '{{.Id}}' "$previous") || fail 'Restore the previous image before deploying.'
else
  existing=$(relay_container --all)
  [[ -z $existing ]] || fail 'Record the current image in .env before the first managed deployment.'
fi

pull_image
image_info=$(docker image inspect --format '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
[[ $image_info =~ ^(sha256:[a-f0-9]{64})\ $revision$ ]] || fail 'The pulled image has an unexpected source revision.'
image_id=${BASH_REMATCH[1]}
next=$(mktemp .deploy-next.XXXXXX)
previous_file=''
armed=0

rollback() {
  local status=$?
  trap - EXIT
  trap '' HUP INT TERM
  if [[ $armed == 1 && -f $next ]]; then
    if [[ -n $previous ]]; then
      if compose "$previous" up -d --no-build --pull never relay >/dev/null 2>&1 &&
        verify_running "$previous" "$previous_id"; then
        echo "Restored $previous."
      else
        echo "Automatic rollback failed. Restore $previous on sha." >&2
      fi
    elif compose "$image" rm --stop --force relay >/dev/null 2>&1; then
      echo 'Removed the failed first deployment.'
    else
      echo 'Could not remove the failed first deployment.' >&2
    fi
  fi
  rm -f -- "$next"
  if [[ -n $previous_file ]]; then
    rm -f -- "$previous_file"
  fi
  exit "$status"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
printf 'RELAY_CN_IMAGE=%s\n' "$image" > "$next"

# Check again after pulling the image, inside the host lock and before changing the service.
require_current_main
armed=1
compose "$image" up -d --no-build --pull never relay >/dev/null 2>&1 || fail 'Compose failed to start the candidate.'
verify_running "$image" "$image_id" || fail 'Candidate image or China health check failed.'
if [[ -n $previous && $previous != "$image" ]]; then
  previous_file=$(mktemp .deploy-previous.XXXXXX)
  printf 'RELAY_CN_IMAGE=%s\n' "$previous" > "$previous_file"
  mv -f -- "$previous_file" .env.previous
fi
mv -f -- "$next" .env
printf 'Deployed revision %s at %s (%s).\n' "$revision" "$image" "$image_id"
