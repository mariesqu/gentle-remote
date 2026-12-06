#!/bin/bash
set -euo pipefail
[ "$#" -eq 0 ] || { echo 'Usage: build.sh' >&2; exit 1; }
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
jdk=${JAVA_HOME:-/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home}
bt="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-35/android.jar"
missing() { echo "Missing prerequisite: $1." >&2; exit 1; }
[ -f "$jar" ] || missing 'Android platform 35 (android.jar)'
for tool in aapt2 d8 zipalign apksigner; do
    [ -x "$bt/$tool" ] || missing "Android Build Tools 35.0.0 ($tool)"
done
for tool in javac keytool; do
    [ -x "$jdk/bin/$tool" ] || missing "JDK 17 ($tool)"
done
export JAVA_HOME="$jdk"
export PATH="$jdk/bin:$PATH"
umask 077
mkdir -p build 2>/dev/null || { echo 'Could not create the local build directory.' >&2; exit 1; }
exec 3>&2
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "Build failed. See local log: spikes/06-samsung-keys/build/build.log (do not share raw logs)." >&3; fi' EXIT
exec 2>/dev/null >build/build.log 2>&1
mkdir -p build/classes build/dex
"$bt/aapt2" link --manifest AndroidManifest.xml -I "$jar" --min-sdk-version 34 --target-sdk-version 34 -o build/base.apk
javac --release 8 -cp "$jar" -d build/classes ProbeActivity.java KeyStatus.java
"$bt/d8" --lib "$jar" --min-api 34 --output build/dex build/classes/dev/gentleremote/keyprobe/*.class
(cd build/dex && zip -q -j ../base.apk classes.dex)
"$bt/zipalign" -f 4 build/base.apk build/aligned.apk
if [ ! -f build/spike-signing.p12 ]; then
    # Public disposable APK-signing credential, not a key under test.
    keytool -genkeypair -keystore build/spike-signing.p12 -storepass throwaway \
        -alias spike -keyalg EC -groupname secp256r1 -validity 365 -dname 'CN=Throwaway Key Probe'
fi
"$bt/apksigner" sign --ks build/spike-signing.p12 --ks-pass pass:throwaway --out build/probe.apk build/aligned.apk
"$bt/apksigner" verify build/probe.apk
