#!/usr/bin/env bash
# Distributed binaries, built with their declared release features, contain no test-support
# in their normal dependency graph; the debug_assertions compile guard is a separate backstop.
# Check binary defaults (the shipped selection) and defaults plus all non-test/debug features.
# Library-only roots are checked with defaults.
set -euo pipefail
if (( $# > 1 )); then
    echo "Usage: $0 [workspace-directory]" >&2
    exit 2
fi
cd -- "${1:-$(dirname -- "$0")/../..}"

metadata=$(cargo metadata --locked --no-deps --format-version 1)
packages=$(jq -er '.packages[] | select(any(.targets[]; any(.kind[]; . == "bin" or . == "lib"))) | .name' <<< "$metadata")
status=0
check_graph() {
    local package=$1 selection=$2 graph offenders
    shift 2
    graph=$(cargo tree --locked -p "$package" -e normal,features --prefix none --target all --format $'{p}\t{f}' "$@")
    offenders=$(awk -F '\t' '$2 ~ /(^|,)test-support(,|$)/ { print $1 }' <<< "$graph" | sort -u)
    if [[ -n "$offenders" ]]; then
        echo "$offenders" >&2
        echo "$package ($selection): normal dependency graph enables test-support" >&2
        status=1
    fi
}
while IFS= read -r package; do
    check_graph "$package" defaults
    features=$(jq -r --arg package "$package" '
        .packages[] | select(.name == $package and any(.targets[].kind[]; . == "bin"))
        | .features | keys | map(select(test("^(default|cli-test-transport|test(-.*)?|debug(-.*)?)$") | not))
        | join(",")' <<< "$metadata")
    if [[ -n "$features" ]]; then
        check_graph "$package" "$features" --features "$features"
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
