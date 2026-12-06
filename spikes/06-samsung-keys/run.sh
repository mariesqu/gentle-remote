#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
adb="$sdk/platform-tools/adb"
command -v jq >/dev/null || { echo 'Missing prerequisite: jq.' >&2; exit 1; }
[ -x "$adb" ] || { echo "Missing prerequisite: $adb." >&2; exit 1; }

devices=$("$adb" devices)
serials=()
while read -r id state _; do
    if [ "$state" = device ]; then serials+=("$id"); fi
done < <(echo "$devices")
# Bash 3.2 with nounset treats an empty array as unset.
if [ "${serials[1]+present}" ] || [ -z "${serials[0]+present}" ]; then
    echo 'Expected exactly one authorized Android device. Disconnect other devices/emulators and check the USB debugging prompt.' >&2
    exit 1
fi
serial=${serials[0]}
device() { "$adb" -s "$serial" "$@"; }
package=dev.gentleremote.keyprobe
installed=false
cleanup() {
    local status=$?
    if $installed && ! device uninstall "$package" >&2; then
        echo 'Could not uninstall Gentle Key Probe; remove it from Settings > Apps.' >&2
        [ "$status" -ne 0 ] || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

bash build.sh
device install -r build/probe.apk
installed=true
# Scope log reads to this new process and to entries on or after this launch.
since=$(device shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
device shell am start -W -S -n "$package/.ProbeActivity"

deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if pid=$(device shell pidof "$package" | tr -d '\r') && [[ "$pid" =~ ^[0-9]+$ ]]; then
        lines=$(device logcat -d -T "$since" --pid="$pid" -v raw -s GentleKeyProbe:I)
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
echo 'No valid redacted GentleKeyProbe result within 60 seconds. Stop and report this message.' >&2
exit 1
