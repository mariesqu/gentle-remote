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

run_bounded() {
  local deadline=$((SECONDS + $1)) pid
  [ "$1" -gt 0 ] || return 124
  shift
  "$@" & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      kill -KILL "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      return 124
    fi
    sleep 0.1
  done
  wait "$pid"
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

verifier_init() {
  : "${ANDROID_HOME:?set ANDROID_HOME}"
  export EXPO_NO_TELEMETRY=1 CI=1
  ADB=$ANDROID_HOME/platform-tools/adb
  PORT=5580
  SERIAL=emulator-$PORT
  METRO_PORT=8097
  metro=""; emu=""; failed=0
}

A() { run_bounded 30 "$ADB" -s "$SERIAL" "$@"; }
start_metro() {
  command -v lsof >/dev/null || { echo 'lsof is required' >&2; exit 2; }
  if lsof -ti tcp:$METRO_PORT -sTCP:LISTEN >/dev/null 2>&1; then echo "port $METRO_PORT is already in use" >&2; exit 2; fi
  npx expo start --dev-client --port $METRO_PORT --localhost >/dev/null 2>&1 & metro=$!
  local deadline=$((SECONDS + 120))
  while [ "$SECONDS" -lt "$deadline" ] && kill -0 "$metro" 2>/dev/null; do
    run_bounded "$((deadline - SECONDS))" curl -sf "http://localhost:$METRO_PORT/status" >/dev/null && return
    sleep 1
  done
  echo "this run's bundler did not start" >&2; exit 2
}

fail() { echo "FAIL $avd: $1"; failed=1; stop_emu; }
timed_out() { echo "FAIL $avd: timed out"; exit 1; }
start_emulator() {
  "$ANDROID_HOME/emulator/emulator" -avd "$1" -port "$PORT" -no-window -no-audio -no-snapshot -no-boot-anim >/dev/null 2>&1 & emu=$!
}

boot_avd() {
  local deadline=$((SECONDS + 240)) boot
  while [ "$SECONDS" -lt "$deadline" ]; do
    kill -0 "$emu" 2>/dev/null || return 1
    if boot=$(run_bounded "$((deadline - SECONDS))" "$ADB" -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null); then
      [ "${boot%$'\r'}" = 1 ] && return 0
    else
      [ "$?" != 124 ] || timed_out
    fi
    sleep 1
  done
  timed_out
}

js_log() { run_bounded "$1" "$ADB" -s "$SERIAL" logcat -d -T "$since" --pid="$pid" -v raw -s 'ReactNativeJS:*'; }
await_self_check() {
  local deadline=$((SECONDS + 120))
  while [ "$SECONDS" -lt "$deadline" ]; do
    snapshot=$(js_log "$((deadline - SECONDS))") || {
      [ "$?" != 124 ] || timed_out
      return 1
    }
    if grep -q "$1" < <(printf '%s\n' "$snapshot"); then return 0; fi
    sleep 1
  done
  timed_out
}

verify_avds() {
  local mode=$1; shift
  start_metro
  for avd in "$@"; do
    launch_if_free "$ADB" "$SERIAL" "$avd" start_emulator "$avd" || {
      [ "$?" != 2 ] || exit 1
      failed=1; continue
    }
    boot_avd || { fail 'emulator did not boot'; continue; }
    name=$(A emu avd name 2>/dev/null) || { [ "$?" != 124 ] || timed_out; fail 'could not read the AVD name'; continue; }
    name=${name%%$'\n'*}; name=${name%$'\r'}
    [ "$name" = "$avd" ] || { fail "serial $SERIAL runs '$name', not the requested AVD"; continue; }
    sdk=$(A shell getprop ro.build.version.sdk); sdk_rc=$?
    [ "$sdk_rc" != 124 ] || timed_out
    if [ "$mode" = refusal ]; then
      [ "$sdk_rc" = 0 ] && [ "${sdk%$'\r'}" = 34 ] || { fail 'release refusal requires an API 34 AVD'; continue; }
    else
      full=$(A shell getprop ro.build.version.sdk_full); full_rc=$?
      [ "$full_rc" != 124 ] || timed_out
      sdk=${sdk%$'\r'}; full=${full%$'\r'}
      pair=$(expect_for "$sdk_rc" "$sdk" "$full_rc" "$full")
      case "$pair" in
        FAIL:*) fail "${pair#FAIL:}"; continue ;;
        UNVERIFIABLE) fail "sdk $sdk (minor unknown): unverifiable: cannot distinguish 36.0 from 36.1"; continue ;;
      esac
      version="sdk $sdk (minor unknown)"
      [ -z "$full" ] || version="sdk_full $full"
      want="readable=${pair%/*} unlockedDeviceRequired=${pair#*/}"
    fi
    install=$(A install -r "$APK" 2>&1) || { [ "$?" != 124 ] || timed_out; fail 'APK install failed'; continue; }
    install=${install##*$'\n'}
    [ "${install%$'\r'}" = Success ] || { fail 'APK install failed'; continue; }
    kill -0 "$metro" 2>/dev/null || { fail 'this run'"'"'s bundler exited'; continue; }
    A reverse tcp:$METRO_PORT tcp:$METRO_PORT >/dev/null || { [ "$?" != 124 ] || timed_out; fail 'adb reverse failed'; continue; }
    A shell am force-stop dev.gentleremote.mobile || { [ "$?" != 124 ] || timed_out; fail 'could not stop a previous app run'; continue; }
    # Logs are not cleared; reads are limited to this launch's process and to lines after this time.
    since=$(A shell date +%s) || { [ "$?" != 124 ] || timed_out; fail 'could not read the device time'; continue; }
    since="${since%$'\r'}.000"
    [[ "$since" =~ ^[0-9]+\.000$ ]] || { fail 'unexpected device time'; continue; }
    A shell am start -W -a android.intent.action.VIEW \
      -d "gentle-mobile://expo-development-client/?url=http%3A%2F%2F127.0.0.1%3A$METRO_PORT" dev.gentleremote.mobile \
      >/dev/null || { [ "$?" != 124 ] || timed_out; fail 'could not launch the app'; continue; }
    # Only this launch's process counts: logs and crashes are read for its pid.
    pid=$(A shell pidof dev.gentleremote.mobile) || { [ "$?" != 124 ] || timed_out; fail 'app process not found after launch'; continue; }
    pid=${pid%$'\r'}
    [[ "$pid" =~ ^[0-9]+$ ]] || { fail 'app process not found after launch'; continue; }
    readiness='^GentleKeystore self-check approval: '
    if [ "$mode" = refusal ]; then readiness='^GentleKeystore self-check non-debuggable: '; fi
    await_self_check "$readiness" || { fail 'could not read the readiness log'; continue; }
    current=$(A shell pidof dev.gentleremote.mobile) || { [ "$?" != 124 ] || timed_out; fail 'launch PID no longer alive'; continue; }
    [ "${current%$'\r'}" = "$pid" ] || { fail 'launch PID changed'; continue; }
    # Freeze the observation window before reading either final snapshot.
    A shell am force-stop dev.gentleremote.mobile || { [ "$?" != 124 ] || timed_out; fail 'could not end the observation window'; continue; }
    snapshot=$(js_log 30) || { [ "$?" != 124 ] || timed_out; fail 'could not read the final self-check log'; continue; }
    # Java crashes land in the crash buffer; native ones log "Fatal signal" (main buffer, libc).
    crashlog=$(A logcat -d -T "$since" -b crash,main --pid="$pid") || { [ "$?" != 124 ] || timed_out; fail 'could not read the crash and main buffers'; continue; }
    log=$(printf '%s\n' "$snapshot" | grep -E '^GentleKeystore self-check( |$)')
    crash=$(grep -ciE 'FATAL EXCEPTION|Fatal signal|NoSuchFieldError' < <(printf '%s\n' "$crashlog"))
    if [ "$mode" = refusal ]; then
      expected='GentleKeystore self-check non-debuggable: ERR_UNSUPPORTED x4'
      if [ "$log" = "$expected" ] && [ "$crash" = 0 ]; then
        echo "$log"
      else
        fail 'expected exactly one non-debuggable refusal line and no crash'; echo "$log"; continue
      fi
    elif printf '%s\n' "$log" | cut -d ' ' -f 3- | check_sequence "$pair" "$sdk" && [ "$crash" = 0 ]; then
      echo "PASS $avd ($version): $want"
    else
      echo "FAIL $avd ($version): expected $want at api=$sdk in order, crash lines $crash"; echo "$log"; failed=1
    fi
    stop_emu
  done
  return "$failed"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -u
  [ $# -gt 0 ] || { echo "usage: $0 <avd> [<avd> ...]" >&2; exit 2; }
  cd "$(dirname "$0")/.." || exit 1
  APK=android/app/build/outputs/apk/debug/app-debug.apk
  [ -f "$APK" ] || { echo "missing $APK; run assembleDebug first" >&2; exit 2; }
  verifier_init
  trap cleanup EXIT
  verify_avds policy "$@"
fi
