#!/bin/bash
# Verifies the Keystore self-check and the debug policy probe on emulators, asserting the
# unlock-flag readback against the OS version reported by the image itself
# (ro.build.version.sdk_full), not against the module under test.
#   36.1 and later: readable=true  unlockedDeviceRequired=false
#   earlier:        readable=false unlockedDeviceRequired=null
# Usage: bash scripts/verify-keystore-policy.sh <avd> [<avd> ...]   (after assembleDebug)
# Uses adb -e so an attached phone is never touched. Requires ANDROID_HOME.
set -u
[ $# -gt 0 ] || { echo "usage: $0 <avd> [<avd> ...]" >&2; exit 2; }
: "${ANDROID_HOME:?set ANDROID_HOME}"
export EXPO_NO_TELEMETRY=1 CI=1
ADB=$ANDROID_HOME/platform-tools/adb
A() { "$ADB" -e "$@"; }
cd "$(dirname "$0")/.." || exit 1
APK=android/app/build/outputs/apk/debug/app-debug.apk
[ -f "$APK" ] || { echo "missing $APK; run assembleDebug first" >&2; exit 2; }
metro=""; emu=""; failed=0
stop_emu() { A emu kill >/dev/null 2>&1; sleep 4; [ -n "$emu" ] && kill "$emu" 2>/dev/null; emu=""; }
cleanup() { [ -n "$metro" ] && kill "$metro" 2>/dev/null; stop_emu; }
trap cleanup EXIT
npx expo start --dev-client --port 8081 --localhost >/dev/null 2>&1 & metro=$!
for avd in "$@"; do
  "$ANDROID_HOME/emulator/emulator" -avd "$avd" -no-window -no-audio -no-snapshot -no-boot-anim >/dev/null 2>&1 & emu=$!
  for _ in $(seq 1 120); do [ "$(A shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break; sleep 2; done
  full=$(A shell getprop ro.build.version.sdk_full | tr -d '\r')
  sdk=$(A shell getprop ro.build.version.sdk | tr -d '\r')
  [ -n "$full" ] || full="$sdk.0"
  major=${full%%.*}; minor=${full#*.}
  if [ "$major" -gt 36 ] || { [ "$major" -eq 36 ] && [ "$minor" -ge 1 ]; }; then
    want='readable=true unlockedDeviceRequired=false'
  else
    want='readable=false unlockedDeviceRequired=null'
  fi
  A install -r "$APK" >/dev/null && A reverse tcp:8081 tcp:8081 >/dev/null
  for _ in $(seq 1 60); do curl -sf http://localhost:8081/status >/dev/null && break; sleep 2; done
  A logcat -c
  A shell am start -a android.intent.action.VIEW \
    -d "gentle-mobile://expo-development-client/?url=http%3A%2F%2F127.0.0.1%3A8081" dev.gentleremote.mobile >/dev/null
  for _ in $(seq 1 60); do [ "$(A logcat -d -s ReactNativeJS:* | grep -c 'GentleKeystore self-check')" -ge 3 ] && break; sleep 2; done
  log=$(A logcat -d -s ReactNativeJS:* | grep -oE 'GentleKeystore self-check.*')
  crash=$(A logcat -d -b crash | grep -cE 'FATAL|NoSuchField')
  if grep -q "connection-policy: $want api=" <<<"$log" && grep -q 'connection-policy: PASS(policy-probe)' <<<"$log" &&
     [ "$crash" = 0 ]; then
    echo "PASS $avd (sdk_full $full): $want"
  else
    echo "FAIL $avd (sdk_full $full): expected $want, crash lines $crash"; echo "$log"; failed=1
  fi
  stop_emu
done
exit $failed
