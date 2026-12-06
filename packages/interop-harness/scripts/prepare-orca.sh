#!/usr/bin/env bash
# Test-only: install into an OS-temp snapshot, never into the pinned checkout.
set -euo pipefail
upstream=${GENTLE_REMOTE_ORCA_DIR:-}
if [[ -z $upstream ]]; then
    script_dir=$(dirname -- "${BASH_SOURCE[0]}")
    repo_root=$(git -C "$script_dir" rev-parse --show-toplevel)
    upstream="$repo_root/spikes/.upstream/orca"
    if [[ ! -d $upstream ]]; then
        common=$(git -C "$script_dir" rev-parse --path-format=absolute --git-common-dir)
        if main_worktree=$(git --git-dir="$common" config --get core.worktree); then
            # Git resolves relative core.worktree paths from the Git directory.
            [[ $main_worktree == /* ]] || main_worktree="$common/$main_worktree"
        else
            main_worktree=$(dirname -- "$common")
        fi
        upstream="$main_worktree/spikes/.upstream/orca"
    fi
fi
pin=8e2fc8760f659832fbe5e1d948526348839034f4
if [[ ! -d $upstream ]] || ! [[ $(git -C "$upstream" rev-parse HEAD) == "$pin" ]]; then
    echo "Pinned Orca checkout ($pin) not found at $upstream. Set GENTLE_REMOTE_ORCA_DIR to its path." >&2
    exit 1
fi
copy=$(mktemp -d "${TMPDIR:-/tmp}/gentle-interop-orca.XXXXXXXX")
trap 'rm -rf -- "$copy"' EXIT
echo "Orca scratch: $copy" >&2
git -C "$upstream" archive "$pin" | tar -xf - -C "$copy"
# Mobile is an independent workspace; shared imports use its locked dependencies too.
CI=true pnpm --dir "$copy/mobile" install --frozen-lockfile --ignore-scripts --store-dir "$copy/.pnpm-store" >&2
# Cleanup must never remove a path that has already been published.
trap - EXIT
echo "$copy"
