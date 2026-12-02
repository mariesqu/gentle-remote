#!/usr/bin/env bash
# Runs the UNMODIFIED pinned relay source (copied to work/cloud, diff-checked vs .upstream) in combined mode + SQLite.
# Usage: run-relay.sh [data-dir]   (env PORT, ORCA_PUBLIC_URL overrides)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-18080}"
export PORT
export ORCA_RELAY_PUBLIC_URL="${ORCA_RELAY_PUBLIC_URL:-http://127.0.0.1:$PORT}"
export ORCA_RELAY_CELL_URL="${ORCA_RELAY_CELL_URL:-$ORCA_RELAY_PUBLIC_URL}"
export ORCA_RELAY_AUTH_ISSUER="${SPIKE_ISSUER_ORIGIN:-http://127.0.0.1:18081}"
export ORCA_RELAY_JWKS_URL="$ORCA_RELAY_AUTH_ISSUER/jwks.json"
export ORCA_RELAY_ASSIGNMENT_SIGNING_KEY="spike-only-assignment-signing-key-0123456789abcdef"
export ORCA_RELAY_ADMIN_AUDIENCE="http://127.0.0.1:$PORT/v1/admin/dummy"
export ORCA_RELAY_DEPLOY_SERVICE_ACCOUNT="dummy@example.invalid"
export ORCA_RELAY_ADMIN_JWKS_URL="http://127.0.0.1:18081/jwks.json"
export ORCA_RELAY_DATA_DIR="${1:-$HERE/work/data}"
unset DATABASE_URL
mkdir -p "$ORCA_RELAY_DATA_DIR"
cd "$HERE/work/cloud/apps/relay"
exec node --import tsx src/index.ts
