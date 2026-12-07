#!/usr/bin/env bash
# Exercise the real Cargo resolver with no external dependencies or network access.
set -euo pipefail
checker=$(cd -- "$(dirname -- "$0")" && pwd)/check-no-test-support.sh
temp_root=$(cd -- "${TMPDIR:-/tmp}" && pwd)
workspace=$(mktemp -d "$temp_root/test-no-test-support.XXXXXXXX")
trap 'rm -rf -- "$workspace"' EXIT
export CARGO_NET_OFFLINE=true
cd -- "$workspace"
mkdir -p fixture-bin/src fixture-lib/src
cat > Cargo.toml <<'TOML'
[workspace]
members = ["fixture-bin", "fixture-lib"]
resolver = "3"

[profile.release]
debug-assertions = false
TOML
cat > fixture-lib/Cargo.toml <<'TOML'
[package]
name = "fixture-lib"
version = "0.0.0"
edition = "2024"

[features]
test-support = []
TOML
: > fixture-lib/src/lib.rs
printf '%s\n' 'fn main() {}' > fixture-bin/src/main.rs

write_bin_manifest() {
    cat > fixture-bin/Cargo.toml <<'TOML'
[package]
name = "fixture-bin"
version = "0.0.0"
edition = "2024"
TOML
    printf '\n[%s]\n%s\n' "$1" 'fixture-lib = { path = "../fixture-lib", features = ["test-support"] }' >> fixture-bin/Cargo.toml
}

write_bin_manifest dependencies
cargo generate-lockfile --offline
if output=$(bash "$checker" "$workspace" 2>&1); then
    echo 'FAIL: checker accepted fixture-bin with normal test-support' >&2
    exit 1
fi
if ! grep -Fx 'fixture-bin (defaults): normal dependency graph enables test-support' <<< "$output"; then
    echo "$output" >&2
    exit 1
fi

write_bin_manifest dev-dependencies
bash "$checker" "$workspace"
echo 'PASS: checker accepts fixture-bin with dev-only test-support'
