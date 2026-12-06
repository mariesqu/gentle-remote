#!/usr/bin/env bash
# Test-only: install the harness dependencies, never into the Orca snapshot.
set -euo pipefail
harness=$(dirname -- "${BASH_SOURCE[0]}")/..
CI=true pnpm --dir "$harness" install --frozen-lockfile --ignore-scripts
