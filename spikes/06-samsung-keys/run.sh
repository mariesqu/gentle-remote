#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
adb=$(command -v adb || echo "$sdk/platform-tools/adb")
fail() { echo "$1" >&2; exit 1; }
allow=false
if [ "${1:-}" = --allow-emulator ]; then allow=true; shift; fi
[ "$#" -eq 0 ] || fail 'Usage: run.sh [--allow-emulator]'
limit=${GENTLE_PROBE_DEADLINE:-60}
[[ "$limit" =~ ^([1-9]|[1-5][0-9]|60)$ ]] || fail 'Probe deadline must be 1–60 seconds.'
for tool in jq perl; do command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool."; done
[ -x "$adb" ] || fail 'Missing prerequisite: adb.'

bounded_adb() { perl -e 'alarm shift; exec @ARGV or exit 127' "$1" "$adb" "${@:2}"; } 2>/dev/null
refuse() { fail 'Expected exactly one authorized physical Android device.'; }
devices=$(bounded_adb 5 devices) || fail 'Could not list Android devices.'
count=0
while read -r id state _; do
    [ -n "$id" ] || continue
    count=$((count + 1))
    [ "$count" -eq 1 ] && [ "$state" = device ] || refuse
    serial=$id
done < <(echo "$devices" | tail -n +2)
[ "$count" -eq 1 ] || refuse
device() { bounded_adb "$1" -s "$serial" "${@:2}"; }
if ! $allow; then
    [[ "$serial" != emulator-* ]] || refuse
    qemu=$(device 5 shell getprop ro.kernel.qemu) || fail 'Could not identify Android device type.'
    case "${qemu//$'\r'/}" in ''|0) ;; *) refuse ;; esac
fi
package=dev.gentleremote.keyprobe
installed=false
cleanup() {
    local status=$?
    if $installed && ! device 5 uninstall "$package" >/dev/null; then
        echo 'Could not uninstall Gentle Key Probe; remove it from Settings > Apps.' >&2
        [ "$status" -ne 0 ] || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

bash build.sh
device 30 install -r build/probe.apk >/dev/null || fail 'Could not install Gentle Key Probe.'
installed=true
deadline=$((SECONDS + limit))
timed_out() { fail 'Timed out launching or collecting Gentle Key Probe.'; }
remaining() {
    local left=$((deadline - SECONDS))
    [ "$left" -gt 0 ] || return 142
    device "$left" "$@"
}
failed_step() {
    if [ "$1" -eq 142 ] || [ "$SECONDS" -ge "$deadline" ]; then timed_out; fi
    fail "$2"
}
# Scope log reads to this new process and to entries on or after this launch.
since=$(remaining shell "date '+%m-%d %H:%M:%S.000'") || failed_step "$?" 'Could not read Android device time.'
remaining shell am start -W -S -n "$package/.ProbeActivity" >/dev/null || failed_step "$?" 'Could not launch Gentle Key Probe.'

while [ "$SECONDS" -lt "$deadline" ]; do
    pid=$(remaining shell pidof "$package") || { [ "$?" -ne 142 ] || timed_out; pid=; }
    pid=${pid//$'\r'/}
    if [[ "$pid" =~ ^[0-9]+$ ]]; then
        lines=$(remaining logcat -d -T "${since//$'\r'/}" --pid="$pid" -v raw -s GentleKeyProbe:I) ||
            failed_step "$?" 'Could not read Gentle Key Probe logs.'
        # Re-serialize only the exact schema. No raw logcat or invalid payload goes to evidence.
        if json=$(echo "$lines" | jq -Rcse '
            def level: . == "unknown" or . == "software" or . == "tee" or . == "strongbox";
            def boolean: type == "boolean";
            def version: type == "number" and . >= 0 and floor == .;
            def safe_text: type == "string" and length <= 256 and (explode | all(. >= 32 and . != 127));
            def signing: (.generated | boolean) and (.nonExportable | boolean) and (.signs | boolean) and (.level | level);
            split("\n") | map(select(startswith("{"))) | if length == 1 then .[0] | fromjson else empty end
            | select(keys == ["aes256Gcm","android","ed25519","hardwareKeystoreVersion","model","p256","securityPatch","strongBoxFeature"])
            | select((.model | safe_text) and (.android | safe_text) and (.securityPatch | safe_text)
                and (.strongBoxFeature | boolean) and (.hardwareKeystoreVersion | version))
            | select(.ed25519 | keys == ["generated","level","nonExportable","signs"] and signing)
            | select(.aes256Gcm | keys == ["level","roundTrip"] and (.level | level) and (.roundTrip | boolean))
            | select(.p256 | keys == ["attestation","generated","level","nonExportable","perUseAuth","signs"]
                and signing and (.perUseAuth | boolean)
                and (.attestation | keys == ["chainLength","rootSubject"] and (.chainLength | version) and (.rootSubject | safe_text)))
        ' 2>/dev/null); then
            umask 077
            mkdir -p evidence
            evidence=$(mktemp evidence/result-XXXXXXXX)
            echo "$json" > "$evidence"
            echo "$json"
            echo "Redacted JSON saved to spikes/06-samsung-keys/$evidence"
            exit 0
        fi
    fi
    sleep 1
done
timed_out
