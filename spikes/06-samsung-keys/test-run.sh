#!/bin/bash
set -eu
serial=PRIVATE_TEST_SERIAL
fixture='{"model":"fixture","android":"14","securityPatch":"2024-01-01","strongBoxFeature":false,"hardwareKeystoreVersion":300,"ed25519":{"generated":false,"level":"unknown","nonExportable":false,"signs":false},"aes256Gcm":{"level":"software","roundTrip":true},"p256":{"generated":false,"level":"unknown","nonExportable":false,"signs":false,"perUseAuth":false,"attestation":{"chainLength":0,"rootSubject":""}}}'
if [ "${0##*/}" = aapt2 ]; then
    echo "Tool failed under $ANDROID_HOME" >&2
    exit 7
fi
if [ "${0##*/}" = adb ]; then
    echo "$*" >> "$calls"
    case "$*" in
        devices*) echo 'List of devices attached'; echo "$rows" ;;
        *getprop*) echo "$qemu" ;;
        *install\ -r*) case "$scenario" in install-error|install-interrupted) echo "Install failed on $serial" >&2; exit 1 ;; esac ;;
        *uninstall*) [ "$scenario" != install-interrupted ] || { echo "Disconnected: $serial" >&2; exit 1; }; echo Success ;;
        *date*) echo '01-01 00:00:00.000' ;;
        *'am start'*) if [ "$scenario" = launch-stall ]; then echo "$serial" >&2; exec sleep 5; fi ;;
        *pidof*) echo 123 ;;
        *logcat*)
            case "$scenario" in
                stall) if [ "$(grep -c logcat "$calls")" = 1 ]; then echo "$serial" >&2; exec sleep 5; fi ;;
                extra-field) echo "{\"identifier\":\"$serial\",${fixture#\{}"; exit ;;
                duplicate) echo "$fixture" ;;
            esac
            echo "$fixture" ;;
    esac
    exit 0
fi
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/platform-tools"
cp "$(dirname "$0")/run.sh" "$scratch/run.sh"
cp "$0" "$scratch/platform-tools/adb"
chmod +x "$scratch/platform-tools/adb"
export ANDROID_HOME="$scratch" PATH="$scratch/platform-tools:$PATH" calls="$scratch/calls" GENTLE_PROBE_DEADLINE=3
bash() { [ "$*" = build.sh ]; }
export -f bash
failed=0
run() {
    export scenario=$1 rows=$2 qemu=$3
    : > "$calls"
    shift 3
    local rc=0 start=$SECONDS output home="$scratch/$scenario"
    mkdir "$home"
    cp "$scratch/run.sh" "$home/run.sh"
    output=$(/bin/bash "$home/run.sh" "$@" 2>&1) || rc=$?
    local evidence=("$home"/evidence/result-*)
    case "$scenario" in
        real|opt-in)
            [ "$rc" = 0 ] && grep -q 'install -r' "$calls" && grep -q 'uninstall' "$calls" &&
                [ "${#evidence[@]}" = 1 ] && [ -f "${evidence[0]}" ] && [ "$(< "${evidence[0]}")" = "$fixture" ] &&
                [[ "$output" == "$fixture"$'\nRedacted JSON saved to '* ]] &&
                { [ "$scenario" = opt-in ] || { [ "$(head -n 1 "$calls")" = 'devices -l' ] && ! tail -n +2 "$calls" | grep -qv '^-d '; }; } ;;
        ambiguous|emulator|property|wireless|wireless-ip) [ "$rc" = 1 ] && ! grep -q 'install -r' "$calls" && [[ "$output" == 'Expected exactly one authorized USB Android device.' ]] ;;
        extra-field|duplicate) [ "$rc" = 1 ] && [ ! -e "${evidence[0]}" ] && grep -q 'uninstall' "$calls" && [[ "$output" == 'Timed out launching or collecting Gentle Key Probe.' ]] ;;
        stall|launch-stall) [ "$rc" = 1 ] && [ "$((SECONDS - start))" -le 4 ] && grep -q 'uninstall' "$calls" && [[ "$output" == 'Timed out launching or collecting Gentle Key Probe.' ]] ;;
        install-error) [ "$rc" = 1 ] && grep -q 'uninstall' "$calls" && [[ "$output" == 'Could not install Gentle Key Probe.' ]] ;;
        install-interrupted) [ "$rc" = 1 ] && grep -q 'uninstall' "$calls" && [[ "$output" == $'Could not install Gentle Key Probe.\nCould not confirm cleanup. Check Settings > Apps for "Gentle Key Probe" and uninstall it.' ]] ;;
    esac && [[ "$output" != *"$serial"* ]] && { echo "PASS $scenario"; return; }
    echo "FAIL $scenario (exit $rc, $((SECONDS - start))s): $output"; failed=1
}
usb="$serial device usb:1-1 product:test transport_id:1"
run ambiguous "$serial unauthorized usb:1-1"$'\nemulator-5554 device' 0
run real "$usb" 0
run emulator 'emulator-5554 device' 0
run opt-in 'emulator-5554 device' 1 --allow-emulator
run property "$usb" 1
run wireless 'adb-TEST.local device product:test transport_id:2' 0
run wireless-ip '192.0.2.1:5555 device product:test transport_id:2' 0
run stall "$usb" 0
run launch-stall "$usb" 0
run install-error "$usb" 0
run install-interrupted "$usb" 0
run extra-field "$usb" 0
run duplicate "$usb" 0
cp "$(dirname "$0")/build.sh" "$scratch/build.sh"
fake_sdk="$scratch/Users/test-account/sdk"
fake_jdk="$scratch/Users/test-account/jdk"
rc=0
output=$(ANDROID_HOME="$fake_sdk" /bin/bash "$scratch/build.sh" 2>&1) || rc=$?
if [ "$rc" = 1 ] && [ "$output" = 'Missing prerequisite: Android platform 35 (android.jar).' ]; then
    echo 'PASS build-missing-component'
else
    echo "FAIL build-missing-component (exit $rc): $output"; failed=1
fi
bt="$fake_sdk/build-tools/35.0.0"
mkdir -p "$fake_sdk/platforms/android-35" "$bt" "$fake_jdk/bin"
: > "$fake_sdk/platforms/android-35/android.jar"
for stub in "$bt/"{aapt2,d8,zipalign,apksigner} "$fake_jdk/bin/"{javac,keytool}; do
    cp "$0" "$stub"
    chmod +x "$stub"
done
rc=0
output=$(ANDROID_HOME="$fake_sdk" JAVA_HOME="$fake_jdk" /bin/bash "$scratch/build.sh" 2>&1) || rc=$?
if [ "$rc" = 7 ] && [ "$output" = 'Build failed. See local log: spikes/06-samsung-keys/build/build.log (do not share raw logs).' ] &&
    grep -Fxq "Tool failed under $fake_sdk" "$scratch/build/build.log"; then
    echo 'PASS build-local-diagnostics'
else
    echo "FAIL build-local-diagnostics (exit $rc): $output"; failed=1
fi
exit "$failed"
