#!/bin/bash
set -eu
serial=PRIVATE_TEST_SERIAL
fixture='{"model":"fixture","android":"14","securityPatch":"2024-01-01","strongBoxFeature":false,"hardwareKeystoreVersion":300,"ed25519":{"generated":false,"level":"unknown","nonExportable":false,"signs":false},"aes256Gcm":{"level":"software","roundTrip":true},"p256":{"generated":false,"level":"unknown","nonExportable":false,"signs":false,"perUseAuth":false,"attestation":{"chainLength":0,"rootSubject":""}}}'
if [ "${0##*/}" = aapt2 ]; then
    echo "Tool failed under $ANDROID_HOME" >&2
    exit 7
fi
if [ "${0##*/}" = build.sh ]; then
    echo build >> "$calls"
    mkdir build && : > build/probe.apk; exit
fi
if [ "${0##*/}" = adb ]; then
    echo "$*" >> "$calls"
    case "$*" in
        devices*)
            echo 'List of devices attached'
            if [ "$scenario" = switched ] && [ "$(grep -c '^devices ' "$calls")" -gt 1 ]; then
                echo 'REPLACEMENT_SERIAL device usb:1-2 transport_id:2'
            else echo "$rows"; fi ;;
        '-d get-serialno') case "$scenario" in
            wireless*) echo "No USB device: $serial" >&2; exit 1 ;;
            usb-mismatch) echo REPLACEMENT_SERIAL ;;
            *) echo "${rows%% *}" ;;
        esac ;;
        *getprop*) echo "$qemu" ;;
        *'pm path'*) case "$scenario" in
            installed) echo 'package:/data/app/probe/base.apk'; echo pm-exit:0 ;;
            path-error) echo "Disconnected: $serial" >&2; exit 1 ;;
            *) echo pm-exit:1 ;;
        esac ;;
        *' install '*) [ -f "${!#}" ] || exit 9; case "$scenario" in
            install-error|install-interrupted) echo "Install failed on $serial" >&2; exit 1 ;;
            install-race) echo 'Failure [INSTALL_FAILED_ALREADY_EXISTS]' >&2; exit 1 ;;
            install-signal) kill -TERM "$(< "$scratch/runner.pid")"; sleep 1 ;;
        esac ;;
        *uninstall*) [ "$scenario" != install-interrupted ] || { echo "Disconnected: $serial" >&2; exit 1; }; echo Success ;;
        *get-current-user*) if [ "$scenario" = secondary-user ]; then echo 10; else echo 0; fi ;;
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
export scratch ANDROID_HOME="$scratch" PATH="$scratch/platform-tools:$PATH" calls="$scratch/calls" GENTLE_PROBE_DEADLINE=3
failed=0
run() {
    export scenario=$1 rows=$2 qemu=$3
    : > "$calls"
    shift 3
    local rc=0 start=$SECONDS output home="$scratch/$scenario"
    mkdir "$home"
    cp "$scratch/run.sh" "$home/run.sh"
    cp "$0" "$home/build.sh"
    /bin/bash "$home/run.sh" "$@" > "$home/out" 2>&1 &
    echo "$!" > "$scratch/runner.pid"
    wait "$!" || rc=$?
    output=$(< "$home/out")
    local evidence=("$home"/evidence/result-*) trace target=${rows%% *}
    trace=$(< "$calls")
    local pinned="-s $target" install=' install ' launch=' shell am start ' log=' logcat ' uninstall=' uninstall '
    local refusal='Expected exactly one authorized USB Android device.' timeout='Timed out launching or collecting Gentle Key Probe.'
    case "$scenario" in
        real|libusb|opt-in)
            [ "$rc" = 0 ] && [[ "$trace" == *$'\nbuild\n'*"$pinned shell pm path --user 0 "*"$pinned install -R --user 0 "*"$pinned${launch}--user 0 "*"$pinned$log"*"$pinned${uninstall}--user 0 "* ]] &&
                [ "${#evidence[@]}" = 1 ] && [ -f "${evidence[0]}" ] && [ "$(< "${evidence[0]}")" = "$fixture" ] &&
                [[ "$output" == "$fixture"$'\nRedacted JSON saved to '* ]] &&
                { [ "$scenario" = opt-in ] || [ "$(grep -Fxc -- '-d get-serialno' "$calls")" = 2 ]; } &&
                ! grep '^-' "$calls" | grep -Fvx -- '-d get-serialno' | grep -qv -- "^$pinned " ;;
        wireless*|usb-mismatch)
            [ "$rc" = 1 ] && [[ "$trace" == $'devices -l\n-d get-serialno' && "$output" == "$refusal" ]] ;;
        ambiguous|emulator|property|fake-emulator)
            [ "$rc" = 1 ] && [[ "$trace" == 'devices -l'* && "$trace" != *$'\nbuild'* && "$output" == "$refusal" ]] &&
                { [ "$scenario" != property ] || [[ "$trace" == *'getprop ro.kernel.qemu' ]]; } ;;
        switched) [ "$rc" = 1 ] && [[ "$trace" == *$'\nbuild\ndevices -l' && "$output" == "$refusal" ]] ;;
        installed|path-error|install-race)
            [ "$rc" = 1 ] && [[ "$trace" == *"$pinned shell pm path "* && "$trace" != *"$uninstall"* ]] &&
                case "$scenario" in
                    installed) [[ "$trace" != *"$install"* && "$output" == 'Gentle Key Probe is already installed. Remove it in Settings > Apps first.' ]] ;;
                    path-error) [[ "$trace" != *"$install"* && "$output" == 'Could not confirm Gentle Key Probe is absent.' ]] ;;
                    install-race) [[ "$trace" == *"$install"* && "$output" == 'Gentle Key Probe is already installed. Remove it in Settings > Apps first.' ]] ;;
                esac ;;
        extra-field|duplicate)
            [ "$rc" = 1 ] && [ ! -e "${evidence[0]}" ] &&
                [[ "$trace" == *"$install"*"$launch"*"$log"*"$uninstall"* && "$output" == "$timeout" ]] ;;
        stall|launch-stall)
            [ "$rc" = 1 ] && [ "$((SECONDS - start))" -le 4 ] &&
                [[ "$trace" == *"$install"*"$launch"*"$uninstall"* && "$output" == "$timeout" ]] &&
                { [ "$scenario" = launch-stall ] || [[ "$trace" == *"$log"*"$uninstall"* ]]; } ;;
        install-error) [ "$rc" = 1 ] && [[ "$trace" == *"$install"*"$uninstall"* && "$output" == 'Could not install Gentle Key Probe.' ]] ;;
        secondary-user) [ "$rc" = 0 ] && [[ "$trace" == *"pm path --user 10 "*"install -R --user 10 "*"am start --user 10 "*"uninstall --user 10 "* && "$trace" != *'--user 0 '* ]] ;;
        install-signal) [ "$rc" = 143 ] && [[ "$trace" == *"$pinned$install"*"$pinned$uninstall"* && "$trace" != *"$launch"* ]] ;;
        install-interrupted) [ "$rc" = 1 ] && [[ "$trace" == *"$install"*"$uninstall"* && "$output" == $'Could not install Gentle Key Probe.\nCould not confirm cleanup. Check Settings > Apps for "Gentle Key Probe" and uninstall it.' ]] ;;
    esac && [[ "$output" != *"$serial"* ]] && { echo "PASS $scenario"; return; }
    echo "FAIL $scenario (exit $rc, $((SECONDS - start))s): $output"; failed=1
}
usb="$serial device usb:1-1 product:test transport_id:1"
run ambiguous "$serial unauthorized usb:1-1"$'\nemulator-5554 device' 0
run real "$usb" 0
run libusb "$serial device product:test transport_id:1" 0
run usb-mismatch "$usb" 0
run switched "$usb" 0
run emulator 'emulator-5554 device' 0
run opt-in 'emulator-5554 device' 1 --allow-emulator
run property "$usb" 1
run wireless 'adb-TEST.local device product:test transport_id:2' 0
run wireless-ip '192.0.2.1:5555 device product:test transport_id:2' 0
run wireless-opt 'adb-TEST.local device product:test transport_id:2' 0 --allow-emulator
run wireless-ip-opt '192.0.2.1:5555 device product:test transport_id:2' 0 --allow-emulator
run fake-emulator 'emulator-5554 device' 0 --allow-emulator
run installed "$usb" 0
run path-error "$usb" 0
run install-race "$usb" 0
run stall "$usb" 0
run launch-stall "$usb" 0
run install-error "$usb" 0
run install-interrupted "$usb" 0
run install-signal "$usb" 0
run secondary-user "$usb" 0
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
output=$(ANDROID_HOME="$fake_sdk" JAVA_HOME="$fake_jdk" /bin/bash "$scratch/build.sh" --help 2>&1) || rc=$?
if [ "$rc" = 1 ] && [ "$output" = 'Usage: build.sh' ] && [ ! -e "$scratch/build" ]; then
    echo 'PASS build-arguments'
else
    echo "FAIL build-arguments (exit $rc): $output"; failed=1
fi
mkdir "$scratch/build-diagnostics"
cp "$scratch/build.sh" "$scratch/build-diagnostics/build.sh"
rc=0
output=$(ANDROID_HOME="$fake_sdk" JAVA_HOME="$fake_jdk" /bin/bash "$scratch/build-diagnostics/build.sh" 2>&1) || rc=$?
if [ "$rc" = 7 ] && [ "$output" = 'Build failed. See local log: spikes/06-samsung-keys/build/build.log (do not share raw logs).' ] &&
    grep -Fxq "Tool failed under $fake_sdk" "$scratch/build-diagnostics/build/build.log"; then
    echo 'PASS build-local-diagnostics'
else
    echo "FAIL build-local-diagnostics (exit $rc): $output"; failed=1
fi
exit "$failed"
