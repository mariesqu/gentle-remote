#!/usr/bin/env bash
set -euo pipefail

if [[ $# == 0 ]]; then
    failed=0
    for test in upgrade first-install symlink rejected unchanged readiness issuer; do bash "$0" "$test" || failed=1; done
    exit "$failed"
fi

root=$(mktemp -d "${TMPDIR:-/tmp}/gentle-relay-test.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT
# shellcheck source=deploy/relay/install.sh
source "$(dirname "$0")/install.sh"
base=$root/releases
etc=$root/etc
host=relay.example.test
issuer=$root/issuer
mkdir -p "$base/old" "$base/new" "$etc" "$root/stage/release" "$root/stage/release/node" "$root/stage/release/orca"
echo "https://$host" > "$etc/origin"
echo fixture > "$issuer"
for fixture in "$base/old" "$base/new"; do echo "admin off" > "$fixture/Caddyfile"; done

# Shim Linux-specific flags and all privileged or network operations.
ln() { command ln -sfn "$2" "$3"; }
readlink() { command readlink "$2"; }
mv() { command mv -f "$2" "$3"; }
chown() { :; }
install() { if [[ $4 == "$root/"* ]]; then cp "$3" "$4"; else [[ $4 == /etc/* ]]; fi; }
caddy() { [[ ${reject_config:-0} == 0 ]] && grep -Fq "$host" "$5"; }
systemctl() {
    case "$1" in
        stop) touch "$root/stopped"; echo disabled > "$root/services"; [[ ${interrupt:-0} != 1 ]] || exit 71 ;;
        enable) echo enabled > "$root/services" ;;
        restart) touch "$root/restarted"; [[ ${fail_restart:-0} != 1 ]] || exit 72 ;;
        show) echo 42 ;;
        disable) echo disabled > "$root/services" ;;
    esac
}
curl() {
    local payload='health stub'
    [[ ${fail_health:-0} != 1 ]] || return 73
    case "${*: -1}" in
        http://127.0.0.1:18081/jwks.json) cat "$root/jwks"; return ;;
        */ready) payload='{"ok":true}'; if [[ ${ready_test:-0} == 1 && ! -e $root/degraded ]]; then
            touch "$root/degraded"; payload='{"ok":true,"degraded":true}'
        fi ;;
    esac
    [[ $(cat "$root/services") == enabled && $(command readlink "$base/current") == "${expected_current:-$release}" ]] && echo "$payload"
}
jq() { if [[ $1 == -e && $2 != *degraded* ]]; then grep -qx 'health stub'; else command jq "$@"; fi; }
ss() { echo "LISTEN 0 128 127.0.0.1:18081 0.0.0.0:* users:((\"pid=42,\",pid=${listener_pid:-42},fd=8))"; }
ps() { echo "${listener_uid:-100}"; }
id() { echo 100; }
sleep() { :; }
if [[ $1 != issuer ]]; then issuer_matches() { :; }; fi

case "$1" in
    upgrade)
        ln -sfnT "$base/old" "$base/current"
        release=$base/new
        (interrupt=1; switch_release) && die 'stop interruption was not triggered' || [[ $? == 71 ]]
        expected_current=$base/old rollback_release
        [[ $(command readlink "$base/current") == "$base/old" && $(cat "$root/services") == enabled ]] || die 'upgrade: rollback did not restore original release and health'
        ;;
    first-install)
        release=$base/old
        (fail_restart=1; switch_release) && die 'first activation failure was not triggered' || [[ $? == 72 ]]
        rollback_release
        release=$base/new
        switch_release
        rollback_release
        [[ $(cat "$root/services") == disabled && ! -e "$base/current" && ! -L "$base/current" ]] || die 'first-install: rollback left services or active marker behind'
        ;;
    symlink)
        stage=$root/stage release=$base/new-bundle
        echo sentinel > "$root/protected"
        for name in Caddyfile relay.env; do ln -sfnT "$root/protected" "$stage/release/$name"; done
        package_release
        [[ $(cat "$root/protected") == sentinel && ! -L "$release/Caddyfile" && ! -L "$release/relay.env" ]] || die 'symlink: rendering followed a planted link'
        ;;
    rejected)
        ln -sfnT "$base/new" "$base/current"
        echo "$base/old" > "$base/previous"
        echo enabled > "$root/services"
        stage=$root/stage release=$base/rejected
        set +e
        output=$(set -e; reject_config=1 package_release 2>&1)
        status=$?
        set -e
        [[ $status == 1 ]] || die 'candidate should have failed validation'
        [[ $output == *'Do not roll back'* ]] || die 'rejected: no instruction to leave the healthy release online'
        [[ ! -e $release && ! -e $root/stopped && $(cat "$base/previous") == "$base/old" ]] &&
            ! compgen -G "$base/.release.*" >/dev/null || die 'rejected: candidate or history changed'
        expected_current=$base/new health
        ;;
    unchanged)
        release=$base/new
        echo "$base/old" > "$base/previous"
        switch_release
        unlink "$root/restarted"
        set +e
        (set -e; fail_health=1 fail_restart=1 switch_release)
        status=$?
        set -e
        [[ $status == 1 && ! -e $root/restarted && ! -e $root/stopped && $(cat "$base/previous") == "$base/old" ]] || die 'unchanged: health failure reached activation or changed history'
        health
        ;;
    readiness)
        release=$base/new
        ln -sfnT "$release" "$base/current"
        echo enabled > "$root/services"
        set +e
        output=$(set -e; ready_test=1 health)
        status=$?
        set -e
        [[ $status == 0 && $output == PASS:* && -e $root/degraded ]] || die 'readiness: degraded JSON was not retried'
        ;;
    issuer)
        keys=$root/keys.json
        x=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA y=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA
        kid=$(printf '%s' "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"$x\",\"y\":\"$y\"}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
        echo "{\"keys\":[{\"kid\":\"$kid\",\"retire_after\":null}]}" > "$keys"
        echo "{\"keys\":[{\"kid\":\"$kid\",\"x\":\"$x\",\"y\":\"$y\",\"kty\":\"EC\",\"crv\":\"P-256\",\"alg\":\"ES256\",\"use\":\"sig\"}]}" > "$root/jwks"
        issuer_matches 2 || die 'issuer: trusted fixture rejected'
        if listener_uid=101 issuer_matches 2; then die 'issuer: accepted wrong listener owner'; fi
        if listener_pid=43 issuer_matches 2; then die 'issuer: accepted PID text in process name'; fi
        command jq --arg x "$y" '.keys[0].x = $x' "$root/jwks" > "$root/mismatch"
        command mv "$root/mismatch" "$root/jwks"
        if issuer_matches 2; then die 'issuer: accepted different coordinates with copied kid'; fi
        ;;
    *) die 'unknown test' ;;
esac
echo "PASS: $1"
