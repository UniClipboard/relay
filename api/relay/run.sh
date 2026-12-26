#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(mktemp -d "${TMPDIR:-/tmp}/relay-contract.XXXXXX")
trap 'rm -f "$out/hyper-relay"; rmdir "$out"' EXIT
RELAY_REVISION=$(git rev-parse HEAD)
export RELAY_REVISION
export HYPER_BINARY="$out/hyper-relay"
export RELAY_REPORT="${RELAY_REPORT:-$PWD/.artifacts/contract/report.json}"
mkdir -p "$(dirname "$RELAY_REPORT")"
uv run --python 3.13 api/relay/check.py "$@"
go build -o "$HYPER_BINARY" ./cmd/hyper-relay
node --experimental-strip-types deploy/cloudflare/fixture/contract/run.mjs
