#!/usr/bin/env bash
# Usage: run-bio.sh <p256|ed25519> <out-file>
# Needs the human: wakes the screen, launches the app, waits <=120 s for a BiometricPrompt result.
# Records "not performed" if no result arrives. Always force-stops the app afterwards.
set -uo pipefail
KEY="${1:-p256}"; OUT="${2:-/dev/stdout}"
PKG=com.gentleremote.spike5
adb shell input keyevent KEYCODE_WAKEUP
adb shell am start -S -n $PKG/.MainActivity --es cmd clear >/dev/null; sleep 2
echo ">>> HUMAN ACTION NEEDED (120 s): unlock the phone (PIN), then ENTER YOUR DEVICE PIN (or touch the fingerprint sensor if one is enrolled) in the 'Gentle Remote spike 5' prompt. Key=$KEY"
adb shell input keyevent KEYCODE_WAKEUP
adb shell am start -S -n $PKG/.MainActivity --es cmd signbio --es key "$KEY" >/dev/null
for i in $(seq 1 60); do
  sleep 2
  if adb exec-out run-as $PKG cat files/evidence.log | grep -q "CMD_DONE signbio"; then break; fi
done
adb exec-out run-as $PKG cat files/evidence.log > "$OUT"
if ! grep -q "BIO_RESULT" "$OUT"; then
  echo "BIO_RESULT NOT_PERFORMED (no human action within 120 s)" | tee -a "$OUT"
fi
adb shell am force-stop $PKG
cat "$OUT" | cut -c1-400
