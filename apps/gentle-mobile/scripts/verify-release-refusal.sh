#!/bin/bash
set -u
cd "$(dirname "$0")/.." || exit 1
source scripts/verify-keystore-policy.sh
[ "$#" -le 1 ] || { echo "usage: $0 [api-34-avd]" >&2; exit 2; }
verifier_init
scratch=$(mktemp -d) || exit 1
trap 'cleanup; rm -rf -- "$scratch"' EXIT
cp scripts/nondebuggable.init.gradle "$scratch/nondebuggable.init.gradle" || exit 1
(
  cd android &&
    ./gradlew --init-script "$scratch/nondebuggable.init.gradle" \
      "-Dgentle.refusal.buildDir=$scratch/app-build" :app:assembleDebug
) || exit 1
APK=$scratch/app-build/outputs/apk/debug/app-debug.apk
[ -f "$APK" ] || { echo 'missing non-debuggable APK' >&2; exit 1; }
verify_avds refusal "${1:-gentle-mobile-api34}"
