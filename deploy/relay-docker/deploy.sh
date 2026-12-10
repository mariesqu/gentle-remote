#!/usr/bin/env bash
set +x
set -euo pipefail
caller_dir=$PWD
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
fail() { echo "$*" >&2; exit 1; }
no_ports() {
    local result=0
    grep -Eq '^[[:space:]]*ports[[:space:]]*:' "$1" || result=$?
    [[ $result == 1 ]]
}
static_check() {
    local referenced documented
    bash -n deploy.sh && sh -n issuer-entrypoint.sh && no_ports compose.yaml && no_ports compose.mint.yaml || fail 'Static checks failed'
    # The mint override publishes one route; it must never name the JWKS.
    ! grep -qi jwks compose.mint.yaml || fail 'compose.mint.yaml must not route /jwks.json'
    grep -Fq '${RELAY_HOST:?set RELAY_HOST}' compose.yaml || fail 'Missing required hostname interpolation'
    # ISSUER_MINT_ENABLED is read from the settings file by this script, not interpolated by Compose.
    referenced=$({ grep -Eo '\$\{[A-Za-z_][A-Za-z0-9_]*' compose.yaml compose.mint.yaml | cut -d: -f2- | cut -c3-; echo ISSUER_MINT_ENABLED; } | LC_ALL=C sort -u) ||
        fail 'Could not read Compose variables'
    documented=$(grep -E '^[A-Za-z_][A-Za-z0-9_]*=' relay-settings.example | cut -d= -f1 | LC_ALL=C sort) ||
        fail 'Could not read settings template variables'
    diff -u <(echo "$referenced") <(echo "$documented") >&2 ||
        fail 'Compose variables and settings template do not match (including duplicates)'
    echo 'PASS: script syntax, no ports key, and exact Compose/settings variable match (offline)'
}
if [[ ${1:-} == --check && $# == 1 ]]; then
    static_check
    exit 0
fi
usage() { fail "Usage: bash $0 --settings <path> [deploy|rollback|--check] | --check"; }
[[ ${1:-} == --settings && ( $# == 2 || $# == 3 ) && -n ${2:-} ]] || usage
operation=${3-deploy}
case $operation in deploy|rollback|--check) ;; *) usage ;; esac
settings_file=$2
[[ $settings_file == /* ]] || settings_file=$caller_dir/$settings_file
[[ -f $settings_file && ! -L $settings_file ]] || fail 'Settings path must be a regular file, not a symlink'
repo=$(git rev-parse --show-toplevel)
repo=$(cd -- "$repo" && pwd -P)
mode_owner() { stat -c '%a:%u' "$1" 2>/dev/null || stat -f '%Lp:%u' "$1" 2>/dev/null; }
config_dir=$(dirname -- "$settings_file")
[[ ! -L $config_dir ]] || fail 'State directory must not be a symlink'
config_dir=$(cd -- "$config_dir" && pwd -P)
[[ $config_dir != "$repo" && $config_dir != "$repo/"* ]] || fail 'Keep the settings file outside the source tree'
[[ $(mode_owner "$config_dir") == "700:$(id -u)" ]] || fail 'State directory must be owned by the caller and mode 700'
settings_file=$config_dir/$(basename -- "$settings_file")
[[ $(mode_owner "$settings_file") == "600:$(id -u)" ]] || fail 'Settings file must be owned by the caller and mode 600'
# The settings file is not shell-sourceable, so read the one switch that selects an override the way
# Compose reads an env file: the last assignment wins; quotes, whitespace, a CR and a trailing
# ` # comment` (whitespace before the `#`) are not part of the value. Absent means false.
mint_setting() {
    local line value=false
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        [[ $line =~ ^[[:space:]]*ISSUER_MINT_ENABLED[[:space:]]*=(.*)$ ]] || continue
        value=${BASH_REMATCH[1]}
        value=${value#"${value%%[![:space:]]*}"}
        case $value in
            \"*) value=${value#\"}; value=${value%%\"*} ;;
            \'*) value=${value#\'}; value=${value%%\'*} ;;
            # Unquoted: a `#` starts a comment only after whitespace, so `true#x` stays literal.
            *) value=${value%%[[:space:]]#*}; value=${value%"${value##*[![:space:]]}"} ;;
        esac
    done <"$1"
    printf '%s' "$value"
}
case $(mint_setting "$settings_file") in
    true) mint_enabled=true ;;
    false) mint_enabled=false ;;
    *) fail 'ISSUER_MINT_ENABLED must be exactly true or false (lowercase)' ;;
esac
if [[ $operation == --check ]]; then
    static_check
    exit 0
fi
for tool in docker jq dig ss flock sha256sum curl; do command -v "$tool" >/dev/null || fail "Missing $tool"; done
umask 077
export BUILD_TAG=local
compose=(docker compose --env-file "$settings_file" -f compose.yaml)
if [[ $mint_enabled == true ]]; then compose+=(-f compose.mint.yaml); fi
load_checkout() {
config=$("${compose[@]}" config --format json)
model() { printf '%s' "$config" | jq "$@"; }
model -e 'all(.services[]; ((.ports // []) | length == 0) and .network_mode != "host")' >/dev/null ||
    fail 'Rendered services cannot publish ports or use host networking'
# Inspect effective Compose settings, not shell-sourceable input. Never print the resolved model.
origin=$(model -er '.services.issuer.environment.ISSUER_ORIGIN')
host=${origin#https://}
network=$(model -er '.networks.traefik.name')
project=$(model -er '.name')
[[ $host =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])?$ ]] || fail 'RELAY_HOST must be a bare lowercase DNS name'
key=$(model -er '.services.relay.environment.ORCA_RELAY_ASSIGNMENT_SIGNING_KEY')
[[ $key =~ ^[a-f0-9]{64}$ ]] || fail 'Assignment key must be 64 lowercase hex digits'
vars=$("${compose[@]}" config --environment)
value() {
    local lines=$'\n'$vars$'\n' field=$'\n'$1=
    if [[ $lines == *"$field"* ]]; then
        lines=${lines#*"$field"}
        printf '%s\n' "${lines%%$'\n'*}"
    else
        echo
    fi
}
resolver=$(value TRAEFIK_CERTRESOLVER)
settings=$(printf '%s\0' "$origin" "$network" "$project" "${resolver:-letsencrypt}" "$key" | sha256sum)
settings=${settings%% *}
unset config key
[[ ${saved:-$settings} == "$settings" ]] || fail 'Deployment settings changed; restore the original settings before continuing'
}
state="$config_dir/.relay.release"
for path in "$state" "$state.lock" "$state.next"; do
    [[ ! -L $path && ( ! -e $path || -f $path ) ]] || fail 'Release state paths must be regular files, not symlinks'
done
exec 9>>"$state.lock"
flock -n 9 || fail 'Another deployment is running'
deploy_preflight() {
    local expected_ips proxied a aaaa resolved
    docker network inspect "$network" >/dev/null || fail 'Traefik network does not exist'
    read -r -a expected_ips < <(value VPS_PUBLIC_IPS)
    proxied=$(value DNS_PROXIED)
    a=$(dig +time=3 +tries=1 +short "$host" A)
    aaaa=$(dig +time=3 +tries=1 +short "$host" AAAA)
    resolved=$(printf '%s\n' "$a" "$aaaa" |
        grep -E '^[0-9]+(\.[0-9]+){3}$|^[[:xdigit:]:]+:[[:xdigit:]:]+$' | sort -u) || fail 'No public DNS addresses returned'
    [[ -n $resolved ]] || fail 'No public DNS addresses returned'
    case ${proxied:-false} in
        true) echo 'WARNING: proxied DNS; verify the actual origin IPs in the DNS provider console' >&2 ;;
        false)
            [[ ${#expected_ips[@]} -gt 0 && $resolved == "$(printf '%s\n' "${expected_ips[@]}" | sort -u)" ]] ||
                fail 'DNS does not match VPS_PUBLIC_IPS (check both A and AAAA)'
            ;;
        *) fail 'DNS_PROXIED must be true or false' ;;
    esac
}

listeners() { ss -H -lntu | awk '$5 ~ /^(0\.0\.0\.0|\[::\]|\*):/ { print $1, $5 }' | sort -u; }
before=$(listeners)
exposure() {
    local after added
    after=$(listeners) || return 1
    added=$(comm -13 <(echo "$before") <(echo "$after"))
    [[ -z $added ]] || { echo "New wildcard listeners: $added" >&2; return 1; }
    echo 'PASS: no new wildcard TCP or UDP listeners'
}
verify() {
    local path
    for path in health ready; do
        curl -qfsS --max-time 8 --retry 6 --retry-all-errors --retry-max-time 60 "$origin/$path" |
            jq -e '.ok == true and .degraded != true' >/dev/null || return 1
    done
    verify_jwks || return 1
    echo 'PASS: public health/readiness and authenticated internal issuer JWKS'
}
verify_jwks() {
    local expected actual
    expected=$("${compose[@]}" run --rm --no-deps -T issuer thumbprints) || return 1
    actual=$("${compose[@]}" exec -T relay node --input-type=module -e '
        import {createHash} from "node:crypto";
        const r = await fetch(process.env.ORCA_RELAY_JWKS_URL, {signal: AbortSignal.timeout(5000), redirect: "error"});
        if (!r.ok) process.exit(1);
        const {keys} = await r.json();
        if (!Array.isArray(keys) || !keys.length) process.exit(1);
        const ids = keys.map(j => {
            const {crv,kty,x,y,kid,alg,use} = j;
            if (Object.keys(j).sort().join() !== "alg,crv,kid,kty,use,x,y" ||
                crv !== "P-256" || kty !== "EC" || alg !== "ES256" || use !== "sig" ||
                ![x,y].every(v => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v))) process.exit(1);
            const id = createHash("sha256").update(JSON.stringify({crv,kty,x,y})).digest("base64url");
            if (kid !== id) process.exit(1);
            return id;
        });
        console.log(ids.sort().join("\n"));
    ') || return 1
    [[ -n $expected && $expected == "$actual" ]]
}

current=- previous=- pending=-
if [[ -f $state ]]; then
    read -r saved current previous pending <"$state"
    [[ $saved =~ ^[a-f0-9]{64}$ ]] || fail 'Invalid release settings identity'
    for tag in "$current" "$previous" "$pending"; do
        [[ $tag == - || $tag =~ ^[a-f0-9]{64}$ ]] || fail 'Invalid release state'
    done
fi
save() { printf '%s %s %s %s\n' "$settings" "$1" "$2" "$3" >"$state.next" && mv -- "$state.next" "$state"; }
use_snapshot() {
    local snapshot="$state.$1.json"
    [[ -f $snapshot && ! -L $snapshot && $(mode_owner "$snapshot") == "600:$(id -u)" ]] ||
        fail 'Release Compose snapshot is missing or insecure; no recovery attempted'
    compose=(docker compose --project-directory "$PWD" --env-file "$settings_file" -f "$snapshot")
}
snapshot_missing() { [[ ! -e $state.$1.json && ! -L $state.$1.json ]]; }
write_snapshot() {
    local snapshot="$state.$BUILD_TAG.json"
    [[ ! -L $snapshot && ( ! -e $snapshot || -f $snapshot ) ]] || fail 'Invalid release Compose snapshot path'
    # Re-escape literal dollars: Compose interpolates values again when loading a rendered model.
    "${compose[@]}" config --format json | jq 'walk(if type == "string" then gsub("[$]"; "$$") else . end)' >"$state.next"
    mv -- "$state.next" "$snapshot"
}
if [[ $operation == rollback ]]; then
    [[ $pending != - || $current != - ]] || fail 'No switch to roll back'
    target=$previous
    if [[ $pending != - ]]; then target=$current; fi
    snapshot_tag=$target
    if [[ $target == - ]]; then
        snapshot_tag=$pending
        if [[ $pending == - ]]; then snapshot_tag=$current; fi
    fi
    if snapshot_missing "$snapshot_tag"; then
        echo 'WARNING: Release Compose snapshot missing; attempting recovery with recorded image tags and the current Compose definition.' >&2
        export BUILD_TAG=$snapshot_tag
        load_checkout
    else
        use_snapshot "$snapshot_tag"
        settings=$saved
    fi
    # Record the rollback in flight so interruption does not erase the recovery target.
    if [[ $pending == - ]]; then save "$target" - "$current"; fi
    if [[ $target == - ]]; then
        "${compose[@]}" down # Leave named volumes and images intact.
    else
        "${compose[@]}" up -d --no-build --pull never --remove-orphans --wait --wait-timeout 90
        verify_jwks || fail 'Rollback internal JWKS verification failed'
    fi
    exposure
    if [[ $pending != - ]]; then save "$current" "$previous" -; else save "$target" - -; fi
    exit 0
fi
[[ $pending == - ]] || fail 'Interrupted or failed switch; run rollback before another deployment'
load_checkout
deploy_preflight
unset vars
context=$(mktemp -d)
switch_started=false
trap 'if $switch_started; then echo "Switch started; if it did not pass, run rollback." >&2; fi; rm -rf -- "$context"' EXIT
# Stage once: hash the same Git-visible files the issuer can consume, never ignored crate files.
(cd "$repo"; {
    git ls-files -z --cached --others --exclude-standard -- Cargo.toml Cargo.lock crates
    printf '%s\0' deploy/relay-docker/{compose.yaml,compose.mint.yaml,deploy.sh,*Dockerfile,*Dockerfile.dockerignore,issuer-entrypoint.sh}
} | sort -zu | tar -cf - --no-recursion --null -T -) | tar -xf - -C "$context"
# The mint switch selects which Compose files make the release, so it is part of its identity: flipping
# it with identical files must switch releases (and snapshots). Only `true` is mixed in, so a release
# with minting off keeps the identity it had before the switch existed.
digest=$(cd "$context";
    [[ -z $(find . ! -type d ! -type f -print -quit) ]] || fail 'Build inputs must be regular files'
    { find . -type f -print0 | sort -z | xargs -0 sha256sum; if [[ $mint_enabled == true ]]; then echo 'ISSUER_MINT_ENABLED=true'; fi; } | sha256sum)
export BUILD_TAG=${digest%% *}
if [[ $BUILD_TAG == "$current" ]]; then
    verify && exposure || exit 1
    if snapshot_missing "$current"; then write_snapshot; fi
    exit 0
fi
# Build before recording a switch; an unsuccessful build cannot change the live release.
ISSUER_BUILD_CONTEXT=$context "${compose[@]}" build
write_snapshot
use_snapshot "$BUILD_TAG"
save "$current" "$previous" "$BUILD_TAG"
switch_started=true
"${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 90
verify && exposure || fail 'Activation verification failed'
save "$BUILD_TAG" "$current" -
switch_started=false
