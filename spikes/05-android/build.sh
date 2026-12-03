#!/usr/bin/env bash
# Plain-SDK build (no Gradle, none installed): aapt2 + javac + d8 + zipalign + apksigner. Output: build/spike5.apk
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export JAVA_HOME="$(brew --prefix openjdk@17)/libexec/openjdk.jdk/Contents/Home"
export PATH="$JAVA_HOME/bin:$PATH"
SDK=/opt/homebrew/share/android-commandlinetools
BT=$SDK/build-tools/35.0.0
AJ=$SDK/platforms/android-35/android.jar
B="$HERE/build"
mkdir -p "$B/classes" "$B/dex"
"$BT/aapt2" link --manifest "$HERE/app/AndroidManifest.xml" -I "$AJ" --min-sdk-version 30 --target-sdk-version 33 -o "$B/base.apk"
javac -source 8 -target 8 -Xlint:-options -cp "$AJ" -d "$B/classes" "$HERE"/app/src/com/gentleremote/spike5/*.java
"$BT/d8" --lib "$AJ" --min-api 30 --output "$B/dex" "$B"/classes/com/gentleremote/spike5/*.class
cp "$B/base.apk" "$B/unsigned.apk"
(cd "$B/dex" && zip -q -j "$B/unsigned.apk" classes.dex)
"$BT/zipalign" -f -p 4 "$B/unsigned.apk" "$B/aligned.apk"
[ -f "$B/debug.keystore" ] || keytool -genkeypair -keystore "$B/debug.keystore" -storepass spike5spike5 -keypass spike5spike5 \
  -alias spike5 -keyalg EC -groupname secp256r1 -validity 3650 -dname "CN=spike5 throwaway" >/dev/null 2>&1
"$BT/apksigner" sign --ks "$B/debug.keystore" --ks-pass pass:spike5spike5 --key-pass pass:spike5spike5 --out "$B/spike5.apk" "$B/aligned.apk"
"$BT/apksigner" verify "$B/spike5.apk" && echo "built $B/spike5.apk"
