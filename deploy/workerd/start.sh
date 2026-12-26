#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -eu

# Only a single bucket DNS label may contribute to the external service address.
if ! awk 'BEGIN {
  bucket = ENVIRON["S3_CN_BUCKET"]
  exit !(length(bucket) <= 63 && bucket ~ /^[a-z0-9][a-z0-9-]*-[0-9]+$/)
}' ||
   [ "${S3_CN_ENDPOINT:-}" != https://cos.ap-shanghai.myqcloud.com ] ||
   [ "${S3_CN_PUBLIC_ENDPOINT:-}" != https://cos.accelerate.myqcloud.com ] ||
   [ "${S3_CN_REGION:-}" != ap-shanghai ] ||
   [ "${S3_CN_FORCE_PATH_STYLE:-}" != false ]; then
  echo 'Check the Shanghai COS bucket, endpoints, region and virtual-host addressing.' >&2
  exit 1
fi

host="$S3_CN_BUCKET.cos.ap-shanghai.myqcloud.com"
# Shanghai COS also uses a single link-local service address on Tencent Cloud.
# Check every answer and keep the DNS name for TLS.
if ! getent ahosts "$host" | awk '
  $2 == "STREAM" {
    seen = 1
    if ($1 == "169.254.0.47") next
    if (split($1, ip, /\./) != 4 || !(ip[1] == 10 ||
        (ip[1] == 172 && ip[2] >= 16 && ip[2] <= 31) ||
        (ip[1] == 192 && ip[2] == 168) ||
        (ip[1] == 100 && ip[2] >= 64 && ip[2] <= 127))) invalid = 1
  }
  END { exit !seen || invalid }
'; then
  echo 'Shanghai COS must resolve to private addresses on this host.' >&2
  exit 1
fi

export POSTHOG_API_KEY="${POSTHOG_API_KEY:-}"
export POSTHOG_HOST="${POSTHOG_HOST:-}"
export POSTHOG_FLUSH_INTERVAL_SEC="${POSTHOG_FLUSH_INTERVAL_SEC:-}"
export RELAY_NODE_ID="${RELAY_NODE_ID:-}"
export RELAY_REGION="${RELAY_REGION:-}"

exec /usr/local/bin/workerd serve --experimental \
  --external-addr "cos=$host:443" /app/relay.capnp
