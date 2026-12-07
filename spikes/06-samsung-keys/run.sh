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

adb_exec() { perl -e 'alarm shift; exec @ARGV or exit 127' "$1" "$adb" "${@:2}"; }
bounded_adb() { adb_exec "$@"; } 2>/dev/null
refuse() { fail 'Expected exactly one authorized USB Android device.'; }
select_device() {
    local devices id state usb qemu selected= count=0
    devices=$(bounded_adb 5 devices -l) || fail 'Could not list Android devices.'
    while read -r id state _; do
        [ -n "$id" ] || continue
        count=$((count + 1))
        [ "$count" -eq 1 ] && [ "$state" = device ] || refuse
        selected=$id
    done < <(echo "$devices" | tail -n +2)
    [ "$count" -eq 1 ] || refuse
    [ "$#" -eq 0 ] || [ "$selected" = "$1" ] || refuse
    if [[ "$selected" == emulator-* ]]; then
        $allow || refuse
    else
        # The libusb backend may omit the usb: field in devices -l.
        usb=$(bounded_adb 5 -d get-serialno) || refuse
        [ "${usb//$'\r'/}" = "$selected" ] || refuse
    fi
    qemu=$(bounded_adb 5 -s "$selected" shell getprop ro.kernel.qemu) || fail 'Could not identify Android device type.'
    qemu=${qemu//$'\r'/}
    if [[ "$selected" == emulator-* ]]; then
        [ "$qemu" = 1 ] || refuse
    else
        case "$qemu" in ''|0) ;; *) refuse ;; esac
    fi
    echo "$selected"
}
serial=$(select_device) || exit 1
device() { bounded_adb "$1" -s "$serial" "${@:2}"; }
package=dev.gentleremote.keyprobe
install_state=none
cleanup() {
    local status=$? result
    if [ "$install_state" = pending ]; then
        echo 'Check Settings > Apps for "Gentle Key Probe" and remove it only if you recognise it as this run’s.' >&2
    elif [ "$install_state" = confirmed ]; then
        if ! result=$(device 5 uninstall --user "$user" "$package") || [ "${result//$'\r'/}" != Success ]; then
            echo 'Could not confirm cleanup. Check Settings > Apps for "Gentle Key Probe" and uninstall it.' >&2
            [ "$status" -ne 0 ] || status=1
        fi
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

bash build.sh
select_device "$serial" >/dev/null
# Measure the Keystore of the user in the foreground, and touch only that user's package.
user=$(device 5 shell am get-current-user) || fail 'Could not determine the active Android user.'
user=${user//$'\r'/}
[[ "$user" =~ ^[0-9]+$ ]] || fail 'Could not determine the active Android user.'
already_installed() { fail "An app with the probe's package name is already installed for this user. Stop here and tell the verifier; do not remove it unless you know it is a leftover Gentle Key Probe."; }
# A remote status marker distinguishes an absent package from a failed adb call.
path_result=$(device 5 shell "pm path --user $user $package 2>&1; echo pm-exit:\$?") || fail 'Could not confirm Gentle Key Probe is absent.'
[[ "$path_result" != package:* ]] || already_installed
[ "${path_result//$'\r'/}" = pm-exit:1 ] || fail 'Could not confirm Gentle Key Probe is absent.'
install_status=0
# Absence alone does not establish ownership when another runner races us.
install_state=pending
# -R explicitly disables Package Manager replacement; keep raw diagnostics private.
install_result=$(adb_exec 30 -s "$serial" install -R --user "$user" build/probe.apk 2>&1) || install_status=$?
case "$install_result" in *INSTALL_FAILED_ALREADY_EXISTS*|*INSTALL_FAILED_UPDATE_INCOMPATIBLE*)
    install_state=none; already_installed ;; esac
[ "$install_status" -eq 0 ] && [[ $'\n'"${install_result//$'\r'/}"$'\n' == *$'\nSuccess\n'* ]] ||
    fail 'Could not install Gentle Key Probe.'
install_state=confirmed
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
remaining shell am start --user "$user" -W -S -n "$package/.ProbeActivity" >/dev/null || failed_step "$?" 'Could not launch Gentle Key Probe.'

while [ "$SECONDS" -lt "$deadline" ]; do
    reply=$(remaining shell ps -A -o UID,PID,NAME) || {
        [ "$?" -ne 142 ] || timed_out
        fail 'Lost the connection to the phone while waiting for Gentle Key Probe.'
    }
    pid=
    while read -r uid candidate name; do
        [[ "$name" == "$package" && "$uid" =~ ^[0-9]{1,10}$ && "$candidate" =~ ^[0-9]+$ ]] || continue
        # Android's per-user UID range is 100000.
        [ "$((10#$uid / 100000))" = "$user" ] || continue
        if [ -n "$pid" ]; then pid=; break; fi
        pid=$candidate
    done < <(echo "${reply//$'\r'/}")
    if [[ "$pid" =~ ^[0-9]+$ ]]; then
        lines=$(remaining logcat -d -T "${since//$'\r'/}" --pid="$pid" -v raw -s GentleKeyProbe:I) ||
            failed_step "$?" 'Could not read Gentle Key Probe logs.'
        # Re-serialize only the exact schema. No raw logcat or invalid payload goes to evidence.
        if json=$(echo "$lines" | jq -Rcse '
            def level: . == "unknown" or . == "software" or . == "tee" or . == "strongbox";
            def boolean: type == "boolean";
            def status: . == "supported" or . == "unsupported" or . == "failed";
            def version: type == "number" and . >= 0 and floor == .;
            def safe_text: type == "string" and length <= 256 and (explode | all(. >= 32 and . != 127));
            def signing: (.generated | boolean) and (.nonExportable | boolean) and (.signs | boolean) and (.level | level) and (.status | status);
            split("\n") | map(select(startswith("{"))) | if length == 1 then .[0] | fromjson else empty end
            | select(keys == ["aes256Gcm","android","ed25519","hardwareKeystoreVersion","model","p256","securityPatch","strongBoxFeature"])
            | select((.model | safe_text) and (.android | safe_text) and (.securityPatch | safe_text)
                and (.strongBoxFeature | boolean) and (.hardwareKeystoreVersion | version))
            | select(.ed25519 | keys == ["generated","level","nonExportable","signs","status"] and signing)
            | select(.aes256Gcm | keys == ["level","roundTrip","status"] and (.level | level) and (.roundTrip | boolean) and (.status | status))
            | select(.p256 | keys == ["attestation","generated","level","nonExportable","perUseAuth","signs","status"]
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
