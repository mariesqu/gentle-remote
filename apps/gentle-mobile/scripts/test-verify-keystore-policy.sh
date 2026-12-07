#!/bin/bash
set -eu
source "$(dirname "${BASH_SOURCE[0]}")/verify-keystore-policy.sh"

total=0
failed=0
result() {
  total=$((total + 1))
  if [ "$2" != "$3" ]; then
    echo "FAIL $1: expected '$2', got '$3'"
    failed=$((failed + 1))
  fi
}

versions=(
  'empty SDK 34|0|34|0||false/null'
  'empty SDK 36|0|36|0||UNVERIFIABLE'
  'empty SDK 37|0|37|0||true/false'
  '36.0|0|36|0|36.0|false/null'
  '36.1|0|36|0|36.1|true/false'
  '35.0|0|35|0|35.0|false/null'
  '37.0|0|37|0|37.0|true/false'
  'malformed full|0|36|0|36.x|FAIL:unexpected OS version'
  'major mismatch|0|36|0|35.1|FAIL:unexpected OS version'
  'non-integer SDK|0|x|0||FAIL:unexpected OS version'
  'failed SDK read|1|34|0||FAIL:could not read ro.build.version.sdk'
  'failed full read|0|34|1||FAIL:could not read ro.build.version.sdk_full'
)
for row in "${versions[@]}"; do
  IFS='|' read -r label sdk_rc sdk full_rc full expected < <(echo "$row")
  actual=$(expect_for "$sdk_rc" "$sdk" "$full_rc" "$full" 2>&1)
  result "expect_for $label" "$expected" "$actual"
done

connection='connection: ERR_SOFTWARE_ONLY'
readback='connection-policy: readable=true unlockedDeviceRequired=false api=36'
probe='connection-policy: PASS(policy-probe)'
approval='approval: ERR_NO_SECURE_LOCK'
clean=("$connection" "$readback" "$probe" "$approval")
sequence() {
  local label=$1 expected=$2 rc=0 output
  shift 2
  output=$(check_sequence true/false 36 2>&1 < <(printf '%s\n' "$@")) || rc=$?
  result "check_sequence $label" "$expected:" "$rc:$output"
}
sequence clean 0 "${clean[@]}"
sequence missing 1 "$connection" "$probe" "$approval"
sequence reordered 1 "$connection" "$probe" "$readback" "$approval"
sequence duplicated 1 "$connection" "$readback" "$probe" "$probe" "$approval"
sequence conflicting 1 "$connection" "${readback/Required=false/Required=true}" "$probe" "$approval"
sequence wrong-api 1 "$connection" "${readback/api=36/api=37}" "$probe" "$approval"
sequence twice 1 "${clean[@]}" "${clean[@]}"
sequence unrelated 1 "${clean[@]}" 'unexpected self-check message'

adb_failed() { return 7; }
adb_busy() { printf 'List of devices attached\nemulator-5580\tdevice\n'; }
adb_free() { echo 'List of devices attached'; }
stub_launch() { echo 'LAUNCHED'; }
inventory() {
  local rc=0 out
  out=$(launch_if_free "$1" emulator-5580 fixture stub_launch) || rc=$?
  result "$1" "$2" "$rc:$out"
}
inventory adb_failed '2:FAIL fixture: adb devices failed'
inventory adb_busy '1:FAIL fixture: emulator-5580 already in use'
inventory adb_free '0:LAUNCHED'

bounded() {
  local rc=0 start=$SECONDS output
  output=$(run_bounded 1 "$@" 2>&1) || rc=$?
  result "$1 exit" "$expected:" "$rc:$output"
  if [ "$expected" = 124 ]; then
    result 'stalled command bounded' yes "$([ "$((SECONDS - start))" -lt 3 ] && echo yes || echo no)"
  fi
}
expected=124 bounded sleep 3
expected=7 bounded bash -c 'exit 7'

echo "$((total - failed))/$total fixtures passed"
[ "$failed" = 0 ]
