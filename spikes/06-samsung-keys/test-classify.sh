#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
jdk=${JAVA_HOME:-/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
"$jdk/bin/javac" --release 8 -classpath "$scratch" -d "$scratch" \
    KeyStatus.java tests/KeyStoreException.java tests/StrongBoxUnavailableException.java tests/KeyStatusTest.java
"$jdk/bin/java" -cp "$scratch" dev.gentleremote.keyprobe.KeyStatusTest
