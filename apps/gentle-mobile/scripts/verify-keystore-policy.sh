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
# Each AVD is launched on a dedicated port, and every adb call is pinned to that serial, so a
# device or emulator that was already connected is never targeted or shut down.
PORT=5580
SERIAL=emulator-$PORT
A() { "$ADB" -s "$SERIAL" "$@"; }
cd "$(dirname "$0")/.." || exit 1
APK=android/app/build/outputs/apk/debug/app-debug.apk
[ -f "$APK" ] || { echo "missing $APK; run assembleDebug first" >&2; exit 2; }
metro=""; emu=""; failed=0
# Only processes this run started are ever signalled. The emulator is stopped through its own
# process: if that process is gone (for example another emulator held the port and this launch
# exited), nothing is sent to the serial, which may belong to someone else.
stop_emu() {
  [ -n "$emu" ] || return 0
  if kill -0 "$emu" 2>/dev/null; then kill "$emu" 2>/dev/null; sleep 4; kill -9 "$emu" 2>/dev/null; fi
  wait "$emu" 2>/dev/null; emu=""
}
# Stop the dev server tree this run started (npx spawns nested children), never port listeners.
kill_tree() { local child; for child in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$child"; done; kill "$1" 2>/dev/null; }
cleanup() { [ -n "$metro" ] && kill_tree "$metro"; stop_emu; }
trap cleanup EXIT
# A dedicated port keeps this run on its own bundler; lsof must work to prove the port is free.
METRO_PORT=8097
command -v lsof >/dev/null || { echo 'lsof is required' >&2; exit 2; }
if lsof -ti tcp:$METRO_PORT -sTCP:LISTEN >/dev/null 2>&1; then echo "port $METRO_PORT is already in use" >&2; exit 2; fi
npx expo start --dev-client --port $METRO_PORT --localhost >/dev/null 2>&1 & metro=$!
ready=0
for _ in $(seq 1 60); do
  kill -0 "$metro" 2>/dev/null || break
  curl -sf http://localhost:$METRO_PORT/status >/dev/null && { ready=1; break; }
  sleep 2
done
[ "$ready" = 1 ] || { echo 'this run'"'"'s bundler did not start' >&2; exit 2; }
metro_alive() { kill -0 "$metro" 2>/dev/null; }
fail() { echo "FAIL $avd: $1"; failed=1; stop_emu; }
for avd in "$@"; do
  if "$ADB" devices | grep -q "^$SERIAL[[:space:]]"; then echo "FAIL $avd: $SERIAL already in use"; failed=1; continue; fi
  "$ANDROID_HOME/emulator/emulator" -avd "$avd" -port "$PORT" -no-window -no-audio -no-snapshot -no-boot-anim >/dev/null 2>&1 & emu=$!
  booted=0
  for _ in $(seq 1 120); do
    kill -0 "$emu" 2>/dev/null || break
    [ "$(A shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { booted=1; break; }
    sleep 2
  done
  [ "$booted" = 1 ] || { fail 'emulator did not boot'; continue; }
  name=$(A emu avd name 2>/dev/null | head -1 | tr -d '\r')
  [ "$name" = "$avd" ] || { fail "serial $SERIAL runs '$name', not the requested AVD"; continue; }
  sdk=$(A shell getprop ro.build.version.sdk) || { fail 'could not read ro.build.version.sdk'; continue; }
  sdk=$(tr -d '\r' <<<"$sdk")
  full=$(A shell getprop ro.build.version.sdk_full) || { fail 'could not read ro.build.version.sdk_full'; continue; }
  full=$(tr -d '\r' <<<"$full")
  # A failed adb read fails the run above. An image that reads successfully but reports no
  # sdk_full predates the property (36.1 images define it), so it is treated as minor 0.
  [ -n "$full" ] || full="$sdk.0"
  # Only a well-formed version whose major matches the separately read SDK selects an expectation.
  [[ "$sdk" =~ ^[0-9]+$ && "$full" =~ ^[0-9]+\.[0-9]+$ && "${full%%.*}" = "$sdk" ]] ||
    { fail "unexpected OS version (sdk '$sdk', sdk_full '$full')"; continue; }
  major=${full%%.*}; minor=${full#*.}
  if [ "$major" -gt 36 ] || { [ "$major" -eq 36 ] && [ "$minor" -ge 1 ]; }; then
    want='readable=true unlockedDeviceRequired=false'
  else
    want='readable=false unlockedDeviceRequired=null'
  fi
  [ "$(A install -r "$APK" 2>&1 | tail -1 | tr -d '\r')" = Success ] || { fail 'APK install failed'; continue; }
  metro_alive || { fail 'this run'"'"'s bundler exited'; continue; }
  A reverse tcp:$METRO_PORT tcp:$METRO_PORT >/dev/null || { fail 'adb reverse failed'; continue; }
  A shell am force-stop dev.gentleremote.mobile || { fail 'could not stop a previous app run'; continue; }
  # Logs are not cleared; reads are limited to this launch's process and to lines after this time.
  since=$(A shell date +%s) || { fail 'could not read the device time'; continue; }
  since="$(tr -d '\r' <<<"$since").000"
  [[ "$since" =~ ^[0-9]+\.000$ ]] || { fail 'unexpected device time'; continue; }
  A shell am start -W -a android.intent.action.VIEW \
    -d "gentle-mobile://expo-development-client/?url=http%3A%2F%2F127.0.0.1%3A$METRO_PORT" dev.gentleremote.mobile \
    >/dev/null || { fail 'could not launch the app'; continue; }
  # Only this launch's process counts: logs and crashes are read for its pid.
  pid=$(A shell pidof dev.gentleremote.mobile | tr -d '\r')
  [[ "$pid" =~ ^[0-9]+$ ]] || { fail 'app process not found after launch'; continue; }
  # Wait for the approval profile's terminal line; it is logged after the connection checks.
  for _ in $(seq 1 60); do A logcat -d -T "$since" --pid="$pid" -s ReactNativeJS:* | grep -q 'GentleKeystore self-check approval: ' && break; sleep 2; done
  log=$(A logcat -d -T "$since" --pid="$pid" -s ReactNativeJS:* | grep -oE 'GentleKeystore self-check.*')
  # Java crashes land in the crash buffer; native ones log "Fatal signal" (main buffer, libc).
  crashlog=$(A logcat -d -T "$since" -b crash,main --pid="$pid") || { fail 'could not read the crash and main buffers'; continue; }
  crash=$(grep -ciE 'FATAL EXCEPTION|Fatal signal|NoSuchFieldError' <<<"$crashlog")
  # A fresh AVD has no lock screen, so the approval key must be refused for that reason.
  if grep -q 'connection: ERR_SOFTWARE_ONLY' <<<"$log" && grep -q "connection-policy: $want api=" <<<"$log" &&
     grep -q 'connection-policy: PASS(policy-probe)' <<<"$log" && grep -q 'approval: ERR_NO_SECURE_LOCK' <<<"$log" &&
     [ "$crash" = 0 ]; then
    echo "PASS $avd (sdk_full $full): $want"
  else
    echo "FAIL $avd (sdk_full $full): expected $want, crash lines $crash"; echo "$log"; failed=1
  fi
  stop_emu
done
exit $failed
