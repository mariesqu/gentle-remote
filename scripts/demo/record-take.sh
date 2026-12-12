#!/usr/bin/env bash
# Record one take: the Mac's Gentle Shell window (screencapture) and the phone (adb screenrecord)
# together while Maestro drives the phone through demo-flow.yaml.
#
# Usage: record-take.sh <x> <y> <w> <h>   (the Mac window rectangle, in points)
#
# Environment:
#   MAESTRO          Maestro CLI (default: `maestro` on PATH)
#   ANDROID_SERIAL   phone serial; when unset, `adb -d` picks the only USB device
#   DEMO_FLOW        flow file (default: demo-flow.yaml next to this script)
#   MAC_SECONDS      Mac recording length (default 150)
#   PHONE_SECONDS    phone recording limit (default 170; adb caps one file at 180)
#   OUT              output directory (default: video/out next to this script, git-ignored)
# Outputs in $OUT: mac3.mov, phone3.mp4, sync3.txt. Start the two recordings, then run the flow.
set -uo pipefail

[[ $# -eq 4 ]] || { echo "usage: $0 <x> <y> <w> <h>" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAESTRO="${MAESTRO:-maestro}"
DEMO_FLOW="${DEMO_FLOW:-$HERE/demo-flow.yaml}"
OUT="${OUT:-$HERE/video/out}"
MAC_SECONDS="${MAC_SECONDS:-150}"
PHONE_SECONDS="${PHONE_SECONDS:-170}"
RECT="$1,$2,$3,$4"
if [[ -n "${ANDROID_SERIAL:-}" ]]; then ADB=(adb -s "$ANDROID_SERIAL"); else ADB=(adb -d); fi
export MAESTRO_CLI_NO_ANALYTICS=1

mkdir -p "$OUT"
rm -f "$OUT/mac3.mov" "$OUT/phone3.mp4" "$OUT/sync3.txt"
"${ADB[@]}" shell rm -f /sdcard/gr-demo3.mp4
screencapture -v -V "$MAC_SECONDS" -R"$RECT" -x "$OUT/mac3.mov" & MAC=$!
echo "mac_start $(date +%s)" >> "$OUT/sync3.txt"
"${ADB[@]}" shell screenrecord --bit-rate 12000000 --time-limit "$PHONE_SECONDS" /sdcard/gr-demo3.mp4 & PH=$!
echo "phone_start $(date +%s)" >> "$OUT/sync3.txt"
sleep 3
MAESTRO_ARGS=()
[[ -n "${ANDROID_SERIAL:-}" ]] && MAESTRO_ARGS+=(--device "$ANDROID_SERIAL")
"$MAESTRO" ${MAESTRO_ARGS[@]+"${MAESTRO_ARGS[@]}"} test "$DEMO_FLOW" 2>&1 | tail -6
sleep 6
"${ADB[@]}" shell pkill -INT screenrecord; wait "$PH"
kill -INT "$MAC" 2>/dev/null; wait "$MAC"
sleep 2
"${ADB[@]}" pull /sdcard/gr-demo3.mp4 "$OUT/phone3.mp4" 2>&1 | tail -1
ls -la "$OUT/mac3.mov" "$OUT/phone3.mp4"; cat "$OUT/sync3.txt"
