#!/bin/bash
# Verifies the Keystore self-check and the debug policy probe on emulators, asserting the
# unlock-flag readback against the OS version reported by the image itself
# (ro.build.version.sdk_full), not against the module under test.
#   36.1 and later: readable=true  unlockedDeviceRequired=false
#   earlier:        readable=false unlockedDeviceRequired=null
# Usage: bash scripts/verify-keystore-policy.sh <avd> [<avd> ...]   (after assembleDebug)
# Pins adb to the launched emulator's serial. Requires ANDROID_HOME.
expect_for() {
  local major full=$4
  if [ "$1" != 0 ]; then echo 'FAIL:could not read ro.build.version.sdk'; return; fi
  if [ "$3" != 0 ]; then echo 'FAIL:could not read ro.build.version.sdk_full'; return; fi
  if ! [[ "$2" =~ ^[0-9]+$ ]]; then echo 'FAIL:unexpected OS version'; return; fi
  major=${2#"${2%%[!0]*}"}; major=${major:-0}
  if [ -n "$full" ] && ! [[ "$full" =~ ^0*$major\.[0-9]+$ ]]; then
    echo 'FAIL:unexpected OS version'
  elif (( ${#major} > 2 || 10#$major > 36 )); then
    echo 'true/false'
  elif [ "$major" = 36 ] && [ -z "$full" ]; then
    echo 'UNVERIFIABLE'
  elif [ "$major" = 36 ] && [[ "${full#*.}" == *[1-9]* ]]; then
    echo 'true/false'
  else
    echo 'false/null'
  fi
}

check_sequence() {
  local actual expected
  expected=$(printf '%s\n' 'connection: ERR_SOFTWARE_ONLY' \
    "connection-policy: readable=${1%/*} unlockedDeviceRequired=${1#*/} api=$2" \
    'connection-policy: PASS(policy-probe)' 'approval: ERR_NO_SECURE_LOCK')
  # Read without stripping trailing blank lines; a NUL is not valid input either.
  if IFS= read -r -d '' actual; then return 1; fi
  [ "$actual" = "$expected"$'\n' ]
}

launch_if_free() {
  local adb=$1 serial=$2 avd=$3 inventory
  shift 3
  inventory=$("$adb" devices) || { echo "FAIL $avd: adb devices failed"; return 2; }
  if grep -q "^$serial[[:space:]]" < <(printf '%s\n' "$inventory"); then
    echo "FAIL $avd: $serial already in use"
    return 1
  fi
  "$@"
}

[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0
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
start_emulator() {
  "$ANDROID_HOME/emulator/emulator" -avd "$1" -port "$PORT" -no-window -no-audio -no-snapshot -no-boot-anim >/dev/null 2>&1 & emu=$!
}
for avd in "$@"; do
  launch_if_free "$ADB" "$SERIAL" "$avd" start_emulator "$avd" || {
    [ "$?" != 2 ] || exit 1
    failed=1; continue
  }
  booted=0
  for _ in $(seq 1 120); do
    kill -0 "$emu" 2>/dev/null || break
    [ "$(A shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { booted=1; break; }
    sleep 2
  done
  [ "$booted" = 1 ] || { fail 'emulator did not boot'; continue; }
  name=$(A emu avd name 2>/dev/null | head -1 | tr -d '\r')
  [ "$name" = "$avd" ] || { fail "serial $SERIAL runs '$name', not the requested AVD"; continue; }
  sdk=$(A shell getprop ro.build.version.sdk); sdk_rc=$?
  full=$(A shell getprop ro.build.version.sdk_full); full_rc=$?
  sdk=${sdk%$'\r'}; full=${full%$'\r'}
  pair=$(expect_for "$sdk_rc" "$sdk" "$full_rc" "$full")
  case "$pair" in
    FAIL:*) fail "${pair#FAIL:}"; continue ;;
    UNVERIFIABLE) fail "sdk $sdk (minor unknown): unverifiable: cannot distinguish 36.0 from 36.1"; continue ;;
  esac
  version="sdk $sdk (minor unknown)"
  [ -z "$full" ] || version="sdk_full $full"
  want="readable=${pair%/*} unlockedDeviceRequired=${pair#*/}"
  [ "$(A install -r "$APK" 2>&1 | tail -1 | tr -d '\r')" = Success ] || { fail 'APK install failed'; continue; }
  metro_alive || { fail 'this run'"'"'s bundler exited'; continue; }
  A reverse tcp:$METRO_PORT tcp:$METRO_PORT >/dev/null || { fail 'adb reverse failed'; continue; }
  A shell am force-stop dev.gentleremote.mobile || { fail 'could not stop a previous app run'; continue; }
  # Logs are not cleared; reads are limited to this launch's process and to lines after this time.
  since=$(A shell date +%s) || { fail 'could not read the device time'; continue; }
  since="${since%$'\r'}.000"
  [[ "$since" =~ ^[0-9]+\.000$ ]] || { fail 'unexpected device time'; continue; }
  A shell am start -W -a android.intent.action.VIEW \
    -d "gentle-mobile://expo-development-client/?url=http%3A%2F%2F127.0.0.1%3A$METRO_PORT" dev.gentleremote.mobile \
    >/dev/null || { fail 'could not launch the app'; continue; }
  # Only this launch's process counts: logs and crashes are read for its pid.
  pid=$(A shell pidof dev.gentleremote.mobile) || { fail 'app process not found after launch'; continue; }
  pid=${pid%$'\r'}
  [[ "$pid" =~ ^[0-9]+$ ]] || { fail 'app process not found after launch'; continue; }
  js_log() { A logcat -d -T "$since" --pid="$pid" -v raw -s 'ReactNativeJS:*'; }
  ready=0
  for _ in $(seq 1 60); do
    snapshot=$(js_log) || { fail 'could not read the readiness log'; continue 2; }
    if grep -q '^GentleKeystore self-check approval: ' < <(printf '%s\n' "$snapshot"); then ready=1; break; fi
    sleep 2
  done
  [ "$ready" = 1 ] || { fail 'approval readiness timed out'; continue; }
  current=$(A shell pidof dev.gentleremote.mobile) || { fail 'launch PID no longer alive'; continue; }
  [ "${current%$'\r'}" = "$pid" ] || { fail 'launch PID changed'; continue; }
  # Freeze the observation window before reading either final snapshot.
  A shell am force-stop dev.gentleremote.mobile || { fail 'could not end the observation window'; continue; }
  snapshot=$(js_log) || { fail 'could not read the final self-check log'; continue; }
  # Java crashes land in the crash buffer; native ones log "Fatal signal" (main buffer, libc).
  crashlog=$(A logcat -d -T "$since" -b crash,main --pid="$pid") || { fail 'could not read the crash and main buffers'; continue; }
  log=$(printf '%s\n' "$snapshot" | grep -E '^GentleKeystore self-check( |$)')
  crash=$(grep -ciE 'FATAL EXCEPTION|Fatal signal|NoSuchFieldError' < <(printf '%s\n' "$crashlog"))
  if printf '%s\n' "$log" | cut -d ' ' -f 3- | check_sequence "$pair" "$sdk" && [ "$crash" = 0 ]; then
    echo "PASS $avd ($version): $want"
  else
    echo "FAIL $avd ($version): expected $want at api=$sdk in order, crash lines $crash"; echo "$log"; failed=1
  fi
  stop_emu
done
exit $failed
