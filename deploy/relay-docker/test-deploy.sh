#!/usr/bin/env bash
set -euo pipefail
case ${0##*/} in
    docker)
        echo "$*" >>"$calls"
        case "$*" in
            'network inspect '*) ;;
            *' config --format json')
                if grep -Fxq '[' compose.yaml; then exit 65; fi
                interval=$(awk '/interval:/ {print $2; exit}' compose.yaml)
                jq -n --arg origin "https://${TEST_HOST:-relay.example.invalid}" --arg interval "$interval" --arg tag "$BUILD_TAG" '
                    {name:"test-relay",networks:{traefik:{name:"test-network"}},services:{
                    issuer:{image:("fixture-issuer:"+$tag),environment:{ISSUER_ORIGIN:$origin},healthcheck:{interval:$interval}},
                    relay:{environment:{ORCA_RELAY_ASSIGNMENT_SIGNING_KEY:("0"*64)}}}}' ;;
            *' config --environment') echo 'VPS_PUBLIC_IPS=192.0.2.1' ;;
            *' build')
                if grep -Fq '${ISSUER_BUILD_CONTEXT:-.}' compose.yaml &&
                    [[ -f ${ISSUER_BUILD_CONTEXT:-../..}/crates/visible.rs && ! -e ${ISSUER_BUILD_CONTEXT:-../..}/crates/ignored.rs ]]; then
                    echo filtered-context >>"$calls"
                fi ;;
            *' up -d '*)
                while [[ $1 != -f ]]; do shift; done
                if [[ $2 == *.json ]]; then
                    interval=$(jq -er '.services.issuer.healthcheck.interval' "$2")
                    image=$(jq -er '.services.issuer.image' "$2")
                else
                    interval=$(awk '/interval:/ {print $2; exit}' "$2")
                    image="fixture-issuer:$BUILD_TAG"
                fi
                echo "up interval=$interval image=$image" >>"$calls"
                [[ $interval != "${TEST_FAIL_HEALTH:-never}" ]] || exit 12
                exit "${TEST_UP_STATUS:-0}" ;;
            *' down') ;;
            *' thumbprints'|*' exec -T relay node '*) echo fixture-kid ;;
            *) exit 99 ;;
        esac
        exit 0 ;;
    dig) echo dns >>"$calls"; if [[ ${TEST_EMPTY_DNS:-0} == 0 && ${*: -1} == A ]]; then echo '192.0.2.1'; fi; exit 0 ;;
    curl) echo curl >>"$calls"; echo "{\"ok\":${TEST_PUBLIC_OK:-true}}"; exit 0 ;;
    flock|ss) exit 0 ;;
    gentle-remote-issuer) echo "issuer $*" >>"$calls"; exit 0 ;;
esac

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root/bin" "$root/checkout/deploy/relay-docker"
cp "$src/"{compose.yaml,compose.mint.yaml,deploy.sh,issuer-entrypoint.sh,relay-settings.example,*Dockerfile,*Dockerfile.dockerignore} "$root/checkout/deploy/relay-docker/"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
git init -q "$root/checkout"
cp "$0" "$root/bin/stub"
chmod +x "$root/bin/stub"
for tool in docker dig ss curl flock gentle-remote-issuer; do ln -s stub "$root/bin/$tool"; done
export PATH="$root/bin:$PATH" calls="$root/calls"
cd "$root/checkout/deploy/relay-docker"
run() { rc=0; bash deploy.sh --settings "$settings" "$@" >"$root/out" 2>"$root/err" || rc=$?; }
setup() { mkdir -m "$2" "$root/$1"; settings="$root/$1/settings"; install -m 600 relay-settings.example "$settings"; : >"$calls"; }
report() { if [[ $1 == pass ]]; then echo "PASS: $2"; else echo "FAIL: $2"; failures=$((failures + 1)); fi; }
failures=0

setup shared 0770
run deploy
if [[ $rc == 1 && ! -s $calls ]] && grep -q 'mode 700' "$root/err"; then report pass 'reject group-writable state directory'; else report fail 'reject group-writable state directory'; fi
setup private 0700
ln -s "$root/private" "$root/link"
settings="$root/link/settings"
run deploy
if [[ $rc == 1 && ! -s $calls ]] && grep -q 'State directory must not be a symlink' "$root/err"; then report pass 'reject symlinked state directory'; else report fail 'reject symlinked state directory'; fi
setup linked-lock 0700
echo sentinel >"$root/target"
ln -s "$root/target" "$root/linked-lock/.relay.release.lock"
run deploy
if [[ $rc == 1 && $(<"$root/target") == sentinel ]] && grep -q 'Release state paths must be regular files' "$root/err"; then report pass 'reject a symlinked lock without touching its target'; else report fail 'reject a symlinked lock without touching its target'; fi

mkdir -p ../../crates
echo 'crates/ignored.rs' >>../../.git/info/exclude
touch ../../crates/{visible,ignored}.rs
setup activation 0700
run deploy
if [[ $rc == 0 ]] && grep -qx filtered-context "$calls"; then report pass 'issuer build excludes ignored crate files'; else report fail 'issuer build excludes ignored crate files'; fi
if [[ $rc == 0 && -f $root/activation/.relay.release.lock && ! -e $root/shared/.relay.release.lock ]]; then report pass 'lock only in private state directory'; else report fail 'lock only in private state directory'; fi
if [[ $(grep -c ' build$' "$calls") == 1 ]] && grep -q ' up -d --no-build --pull never ' "$calls"; then report pass 'activation builds once and never pulls on up'; else report fail 'activation builds once and never pulls on up'; fi
echo sentinel >"$root/activation/.relay.release.lock"
awk '{sub(/interval: 5s/, "interval: 6s"); print}' "$src/compose.yaml" >compose.yaml
: >"$calls"
run deploy
if [[ $rc == 0 ]] && grep -q ' build$' "$calls"; then report pass 'accept compose-only changes'; else report fail 'accept compose-only changes'; fi
if [[ $(<"$root/activation/.relay.release.lock") == sentinel ]]; then report pass 'lock open does not truncate'; else report fail 'lock open does not truncate'; fi
: >"$calls"
TEST_HOST=other.example.invalid run deploy
if [[ $rc == 1 ]] && grep -q 'Deployment settings changed' "$root/err" && ! grep -Eq ' build$| up -d |^dns$' "$calls"; then report pass 'reject changed host before deploy'; else report fail 'reject changed host before deploy'; fi

# Minting is an opt-in override: default mode never publishes the issuer.
# The stub cannot render a Compose merge, so the issuer service is read from exactly the files that
# deploy.sh passed to `config`, in order (what Compose would merge), not from the source tree.
rendered_issuer() {
    local words i
    read -r -a words <<<"$(grep ' config --format json$' "$calls" | head -1)"
    for ((i = 0; i < ${#words[@]}; i++)); do
        if [[ ${words[i]} == -f ]]; then awk '/^  issuer:/ {f=1; next} /^  [a-z]/ {f=0} f' "${words[i + 1]}"; fi
    done
}
# name, settings line ('-' removes it), expected: on | off | fail
mint_case() {
    local issuer
    setup "mint-$1" 0700
    awk -v l="$2" '/^ISSUER_MINT_ENABLED=/ { if (l != "-") printf "%s\n", l; next } { print }' relay-settings.example >"$settings"
    run deploy
    issuer=$(rendered_issuer)
    case $3 in
        on) [[ $rc == 0 ]] && grep -q ' -f compose.yaml -f compose.mint.yaml config --format json$' "$calls" &&
            [[ $(grep -c '^    networks:' <<<"$issuer") == 2 ]] && grep -Fq 'networks: [private, traefik]' <<<"$issuer" &&
            grep -Fq -- '-mint.rule=Host(' <<<"$issuer" &&
            grep -Fq -- '-mint.middlewares=${ROUTER_PREFIX:-gentle-relay}-mint-inflight,${ROUTER_PREFIX:-gentle-relay}-mint-rate"' <<<"$issuer" &&
            grep -Fq -- '-mint-inflight.inflightreq.amount=10"' <<<"$issuer" &&
            grep -Fq -- '-mint-rate.ratelimit.average=10"' <<<"$issuer" &&
            grep -Fq -- '-mint-rate.ratelimit.burst=20"' <<<"$issuer" ;;
        off) [[ $rc == 0 ]] && ! grep -q 'compose.mint.yaml' "$calls" &&
            [[ $(grep '^    networks:' <<<"$issuer") == '    networks: [private]' ]] &&
            ! grep -q 'traefik.http' <<<"$issuer" && grep -Fq 'traefik.enable=false' <<<"$issuer" ;;
        fail) [[ $rc == 1 && ! -s $calls ]] && grep -q 'ISSUER_MINT_ENABLED must be exactly true or false' "$root/err" ;;
    esac && report pass "minting $1" || report fail "minting $1 (exit $rc)"
}
mint_case default-false ISSUER_MINT_ENABLED=false off
mint_case absent - off
mint_case plain ISSUER_MINT_ENABLED=true on
mint_case quoted 'ISSUER_MINT_ENABLED="true"  # note' on
mint_case single-quoted "ISSUER_MINT_ENABLED='true'" on
mint_case crlf $'ISSUER_MINT_ENABLED=true\r' on
mint_case spaced 'ISSUER_MINT_ENABLED = true # note' on
mint_case quoted-false 'ISSUER_MINT_ENABLED="false"' off
mint_case hash-no-space 'ISSUER_MINT_ENABLED=true#x' fail
mint_case hash-after-space 'ISSUER_MINT_ENABLED=true # c' on
mint_case hash-tab $'ISSUER_MINT_ENABLED=true\t# c' on
mint_case spaces-around-equals 'ISSUER_MINT_ENABLED  =  false  # c' off
mint_case capitalised ISSUER_MINT_ENABLED=True fail
mint_case yes ISSUER_MINT_ENABLED=yes fail
mint_case empty ISSUER_MINT_ENABLED= fail
rules=$(grep -h 'traefik.http.routers.*\.rule=' "$src/compose.yaml" "$src/compose.mint.yaml")
mint_rules=$(grep -c 'issuer/mint' <<<"$rules" || true)
if ! grep -qi jwks <<<"$rules" && [[ $mint_rules == 1 ]]; then report pass 'no Traefik rule routes jwks and one rule routes the mint path'
else report fail 'no Traefik rule routes jwks and one rule routes the mint path'; fi
if grep -Fq 'Host(`${RELAY_HOST:?set RELAY_HOST}`) && Path(`/v1/issuer/mint`)' "$src/compose.mint.yaml" && grep -q 'loadbalancer.server.port=18081' "$src/compose.mint.yaml"; then
    report pass 'mint router matches the host and the exact path on port 18081'
else report fail 'mint router matches the host and the exact path on port 18081'; fi

# The switch is part of the release identity: flipping it with identical files must switch releases.
set_mint() { awk -v l="ISSUER_MINT_ENABLED=$1" '/^ISSUER_MINT_ENABLED=/ {print l; next} {print}' relay-settings.example >"$settings"; }
activated() { grep -q ' up -d ' "$calls"; }
setup flip-on 0700
set_mint false
run deploy
[[ $rc == 0 ]] || { echo 'Failed to deploy the disabled release'; exit 1; }
: >"$calls"
run deploy
if [[ $rc == 0 ]] && ! activated && ! grep -q ' build$' "$calls"; then report pass 'unchanged mint switch is a no-op'; else report fail 'unchanged mint switch is a no-op'; fi
set_mint true
: >"$calls"
run deploy
if [[ $rc == 0 ]] && activated && grep -q ' -f compose.yaml -f compose.mint.yaml config --format json$' "$calls" &&
    grep -q ' -f compose.yaml -f compose.mint.yaml build$' "$calls" && grep -q -- '-mint.rule=' <<<"$(rendered_issuer)"; then
    report pass 'false to true activates a release with the override'
else report fail "false to true activates a release with the override (exit $rc)"; fi
: >"$calls"
run deploy
if [[ $rc == 0 ]] && ! activated; then report pass 'enabled and unchanged is a no-op'; else report fail 'enabled and unchanged is a no-op'; fi
set_mint false
: >"$calls"
run deploy
if [[ $rc == 0 ]] && activated && ! grep -q 'compose.mint.yaml' "$calls" && ! grep -q -- '-mint.rule=' <<<"$(rendered_issuer)"; then
    report pass 'true to false activates a release without the override or the route'
else report fail "true to false activates a release without the override or the route (exit $rc)"; fi

setup flip-rollback 0700
set_mint false
run deploy
[[ $rc == 0 ]] || { echo 'Failed to deploy the disabled release'; exit 1; }
disabled_up=$(grep '^up interval=' "$calls" | tail -1)
disabled_tag=${disabled_up##*:}
set_mint true
run deploy
[[ $rc == 0 ]] || { echo 'Failed to deploy the enabled release'; exit 1; }
: >"$calls"
run rollback
read -r _ rolled_to _ <"$root/flip-rollback/.relay.release"
if [[ $rc == 0 && $rolled_to == "$disabled_tag" ]] && grep -Fxq "$disabled_up" "$calls" && ! grep -q 'compose.mint.yaml' "$calls"; then
    report pass 'rollback after enabling returns to the disabled release'
else report fail "rollback after enabling returns to the disabled release (exit $rc)"; fi

setup recovery 0700
TEST_UP_STATUS=12 run deploy
if [[ $rc != 12 ]]; then echo "Failed to establish interrupted first install (exit $rc)" >&2; exit 1; fi
: >"$calls"
TEST_EMPTY_DNS=1 run rollback
if [[ $rc == 0 ]] && grep -q ' down$' "$calls" && ! grep -Eq 'network inspect|^dns$|^curl$|--volumes| down .* -v' "$calls"; then report pass 'rollback without DNS leaves volumes'; else report fail 'rollback without DNS leaves volumes'; fi

setup snapshot 0700
cp "$src/compose.yaml" compose.yaml
run deploy
[[ $rc == 0 ]] || { echo 'Failed to establish first verified release'; exit 1; }
verified_up=$(grep '^up interval=5s image=fixture-issuer:' "$calls")
legacy_tag=${verified_up##*:}
setup backfill 0700
cp "$root/snapshot/.relay.release" "$root/backfill/"
backfilled="$root/backfill/.relay.release.$legacy_tag.json"
TEST_PUBLIC_OK=false run deploy
if [[ $rc == 1 && ! -e $backfilled ]]; then report pass 'failed health check does not backfill'; else report fail 'failed health check does not backfill'; fi
run deploy
if [[ $rc == 0 && -f $backfilled ]] && jq -e --arg tag "$legacy_tag" '.services.issuer.image == ("fixture-issuer:"+$tag)' "$backfilled" >/dev/null && ! grep -Eq ' build$| up -d ' "$calls"; then
    report pass 'unchanged verified release backfills its missing snapshot without rebuilding'
else
    report fail "unchanged verified release backfills its missing snapshot without rebuilding (exit $rc)"
fi
settings="$root/snapshot/settings"
awk '{sub(/interval: 5s/, "interval: 6s"); print}' "$src/compose.yaml" >compose.yaml
TEST_FAIL_HEALTH=6s run deploy
[[ $rc == 12 ]] || { echo 'Candidate did not fail its new healthcheck'; exit 1; }
: >"$calls"
echo '[' >compose.yaml
TEST_EMPTY_DNS=1 TEST_FAIL_HEALTH=6s run rollback
if [[ $rc == 0 ]] && grep -Fxq "$verified_up" "$calls" && ! grep -Eq ' config |interval=6s|^dns$|^curl$' "$calls"; then
    report pass 'verified snapshot rolls back despite malformed checkout Compose'
else
    report fail "verified snapshot rolls back despite malformed checkout Compose (exit $rc)"
fi
awk '{sub(/interval: 5s/, "interval: 6s"); print}' "$src/compose.yaml" >compose.yaml

setup legacy 0700
cp "$root/backfill/.relay.release" "$root/legacy/"
TEST_UP_STATUS=12 run deploy
[[ $rc == 12 ]] || { echo 'Legacy upgrade did not reach failing activation'; exit 1; }
: >"$calls"
TEST_EMPTY_DNS=1 run rollback
if [[ $rc == 0 ]] && grep -Fxq "up interval=6s image=fixture-issuer:$legacy_tag" "$calls" && grep -q 'WARNING:.*missing.*current Compose definition' "$root/err" && ! grep -Eq '^dns$|^curl$' "$calls"; then
    report pass 'legacy rollback warns and attempts recovery with the recorded tag'
else
    report fail "legacy rollback warns and attempts recovery with the recorded tag (exit $rc)"
fi

: >"$calls"
rc=0
GENTLE_REMOTE_ISSUER_KEY_FILE="$root/key" ISSUER_ORIGIN=https://relay.example.invalid \
    sh issuer-entrypoint.sh serve --bind 127.0.0.1:18081 >"$root/out" 2>"$root/err" || rc=$?
if [[ $rc == 1 && ! -s $calls && ! -s $root/out ]] && grep -q 'serve takes no arguments' "$root/err"; then report pass 'issuer rejects conflicting bind'; else report fail 'issuer rejects conflicting bind'; fi
echo '{"issuer":"https://relay.example.invalid","keys":[{"kid":"fixture-kid"}]}' >"$root/key"
rc=0
GENTLE_REMOTE_ISSUER_KEY_FILE="$root/key" ISSUER_ORIGIN=https://relay.example.invalid \
    sh issuer-entrypoint.sh serve >"$root/out" 2>"$root/err" || rc=$?
if [[ $rc == 0 && $(<"$calls") == 'issuer serve --bind 0.0.0.0:18081' ]]; then report pass 'issuer still serves on the fixed bind'; else report fail 'issuer still serves on the fixed bind'; fi
for extra in --help unexpected; do
    rc=0
    GENTLE_REMOTE_ISSUER_KEY_FILE="$root/key" sh issuer-entrypoint.sh thumbprints "$extra" >"$root/out" 2>"$root/err" || rc=$?
    if [[ $rc == 1 && ! -s $root/out ]] && grep -q 'thumbprints takes no arguments' "$root/err"; then
        report pass "thumbprints rejects $extra without printing IDs"
    else
        report fail "thumbprints rejects $extra without printing IDs (exit $rc)"
    fi
done
rc=0
GENTLE_REMOTE_ISSUER_KEY_FILE="$root/key" sh issuer-entrypoint.sh thumbprints >"$root/out" 2>"$root/err" || rc=$?
if [[ $rc == 0 && $(<"$root/out") == fixture-kid && ! -s $root/err ]]; then report pass 'thumbprints still reports IDs with no extra arguments'; else report fail 'thumbprints still reports IDs with no extra arguments'; fi
# Checkout file modes (for example a umask 077 clone) must not decide what the non-root user can run.
if grep -qx 'COPY --chmod=0555 deploy/relay-docker/issuer-entrypoint.sh /usr/local/bin/' issuer.Dockerfile &&
    grep -qx 'COPY --chmod=0555 --from=build /src/target/release/gentle-remote-issuer /usr/local/bin/' issuer.Dockerfile; then
    report pass 'issuer image sets executable modes independent of the checkout umask'
else report fail 'issuer image sets executable modes independent of the checkout umask'; fi
[[ $failures == 0 ]]
