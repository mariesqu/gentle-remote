#!/usr/bin/env bash
set -euo pipefail

if [[ $# == 0 ]]; then
    failed=0
    for test in upgrade first-install symlink rejected; do bash "$0" "$test" || failed=1; done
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
        restart) [[ ${fail_restart:-0} != 1 ]] || exit 72 ;;
        disable) echo disabled > "$root/services" ;;
    esac
}
curl() { [[ $(cat "$root/services") == enabled && $(command readlink "$base/current") == "${expected_current:-$release}" ]] && echo 'health stub'; }
jq() { grep -qx 'health stub'; }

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
    *) die 'unknown test' ;;
esac
echo "PASS: $1"
