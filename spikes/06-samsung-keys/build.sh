#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
jdk=${JAVA_HOME:-/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home}
bt="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-35/android.jar"
for required in "$jar" "$bt/aapt2" "$bt/d8" "$bt/zipalign" "$bt/apksigner" "$jdk/bin/javac"; do
    [ -f "$required" ] || { echo "Missing prerequisite: $required (nothing installed)." >&2; exit 1; }
done
export JAVA_HOME="$jdk"
export PATH="$jdk/bin:$PATH"
mkdir -p build/classes build/dex
"$bt/aapt2" link --manifest AndroidManifest.xml -I "$jar" --min-sdk-version 34 --target-sdk-version 34 -o build/base.apk
javac --release 8 -cp "$jar" -d build/classes ProbeActivity.java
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
