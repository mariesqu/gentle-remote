#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
config=$(node ./typecheck-config.cjs)
# TypeScript reads this synthetic project from a pipe; no checkout paths are persisted.
./node_modules/.bin/tsc --noEmit --project <(echo "$config")
