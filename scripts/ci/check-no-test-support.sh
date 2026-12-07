#!/usr/bin/env bash
# Check distributable workspace roots and their normal (not dev) dependency graphs.
set -euo pipefail
cd -- "$(dirname -- "$0")/../.."

metadata=$(cargo metadata --locked --no-deps --format-version 1)
packages=$(jq -er '.packages[] | select(any(.targets[]; any(.kind[]; . == "bin" or . == "lib"))) | .name' <<< "$metadata")
status=0
while IFS= read -r package; do
    graph=$(cargo tree --locked -p "$package" -e normal,features --prefix none --target all --format $'{p}\t{f}')
    offenders=$(awk -F '\t' '$2 ~ /(^|,)test-support(,|$)/ { print $1 }' <<< "$graph" | sort -u)
    if [[ -n "$offenders" ]]; then
        echo "$offenders" >&2;
        echo "$package: normal dependency graph enables test-support" >&2
        status=1
    fi
done <<< "$packages"

if ! awk '
    /^[[:space:]]*\[/ { release = ($0 ~ /^[[:space:]]*\[profile\.release\][[:space:]]*(#.*)?$/) }
    release && /^[[:space:]]*debug-assertions[[:space:]]*=[[:space:]]*false[[:space:]]*(#.*)?$/ { found = 1 }
    END { exit !found }
' Cargo.toml; then
    echo 'workspace: [profile.release] must set debug-assertions = false' >&2
    status=1
fi
exit "$status"
