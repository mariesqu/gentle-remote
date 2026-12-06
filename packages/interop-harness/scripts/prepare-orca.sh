#!/usr/bin/env bash
# Test-only: install into an OS-temp snapshot, never into the pinned checkout.
set -euo pipefail
upstream=${GENTLE_REMOTE_ORCA_DIR:-/Users/mariesqu/GitLab/gentle-remote/spikes/.upstream/orca}
pin=8e2fc8760f659832fbe5e1d948526348839034f4
[[ $(git -C "$upstream" rev-parse HEAD) == "$pin" ]]
copy=$(mktemp -d "${TMPDIR:-/tmp}/gentle-interop-orca.XXXXXXXX")
echo "Orca scratch: $copy" >&2
git -C "$upstream" archive "$pin" | tar -xf - -C "$copy"
# Mobile is an independent workspace; shared imports use its locked dependencies too.
CI=true pnpm --dir "$copy/mobile" install --frozen-lockfile --ignore-scripts --store-dir "$copy/.pnpm-store" >&2
echo "$copy"
