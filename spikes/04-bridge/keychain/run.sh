#!/bin/bash
# THROWAWAY experiment driver (spike 04, T6b). Run from anywhere:
#   bash spikes/04-bridge/keychain/run.sh
# Uses ONLY a scratch keychain created under ./scratch and always passed by path.
# The user's login/default keychain and search list are never modified (the list is printed before and after).
. "$HOME/.cargo/env"
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$HERE/scratch"
KC="$S/gr-spike.keychain-db"
B="$S/bin"
SVC=gentle-remote-registry-hmac
ACCT=spike
mkdir -p "$B"

log() { printf '\n### %s\n' "$*"; }
# run with a wall-clock limit (macOS has no timeout(1)); prints exit code, 124 = still waiting (a prompt was likely shown)
limited() {
  local secs="$1"; shift
  "$@" & local pid=$!
  ( sleep "$secs"; kill -9 "$pid" 2>/dev/null ) & local killer=$!
  wait "$pid" 2>/dev/null; local rc=$?
  kill "$killer" 2>/dev/null; wait "$killer" 2>/dev/null
  [ "$rc" = 137 ] && rc=124
  echo "[exit $rc]"
}
build() { # build <id> <dest>
  (cd "$HERE" && KC_BUILD_ID="$1" cargo build -q 2>&1) && cp "$HERE/target/debug/kc" "$2"
}
cdhash() { codesign -dvvv "$1" 2>&1 | grep -E '^(CDHash|Identifier|Signature|TeamIdentifier)=' | tr '\n' ' '; echo; }
dr() { codesign -d -r- "$1" 2>&1 | grep -E 'designated' ; }

log "0. keychain search list BEFORE (user domain)"
security list-keychains -d user
BEFORE="$(security list-keychains -d user)"

log "1. build (build-id 1) and ad-hoc sign"
build 1 "$B/kc-a" && codesign -f -s - -i com.gentle-remote.spike "$B/kc-a"
cdhash "$B/kc-a"; dr "$B/kc-a"

log "2. scratch keychain"
security create-keychain -p dummy "$KC"
security set-keychain-settings "$KC"   # no auto-lock
security unlock-keychain -p dummy "$KC"
[ "$(security list-keychains -d user)" = "$BEFORE" ] && echo "search list unchanged" || echo "SEARCH LIST CHANGED"

log "3. signed binary creates the item with an ACL trusting only itself"
limited 20 "$B/kc-a" create "$KC" "$SVC" "$ACCT"
log "3b. ACL as recorded (dump-keychain -a; no secret is decrypted)"
security dump-keychain -a "$KC" 2>&1 | grep -E 'svce|acct|entry|authorizations|applications|description|^ +[0-9]+: ' | head -40

log "4. same signed binary reads, interaction disabled"
"$B/kc-a" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "5. 'security' CLI reads the secret (8s limit; 124 = blocked on a prompt)"
limited 8 security find-generic-password -s "$SVC" -a "$ACCT" -w "$KC"

log "6. identical bytes copied to another path (same cdhash), interaction disabled"
cp "$B/kc-a" "$B/kc-copy"; cdhash "$B/kc-copy"
"$B/kc-copy" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "7. same binary re-signed ad-hoc with another identifier"
cp "$B/kc-a" "$B/kc-other"; codesign -f -s - -i com.other.tool "$B/kc-other"; cdhash "$B/kc-other"
"$B/kc-other" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "8. signature removed (unsigned)"
cp "$B/kc-a" "$B/kc-unsigned"; codesign --remove-signature "$B/kc-unsigned"; codesign -dv "$B/kc-unsigned" 2>&1 | head -2
"$B/kc-unsigned" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "9. rebuild unchanged source (touch + cargo build, id 1) at the trusted path, ad-hoc sign"
cp "$B/kc-a" "$B/kc-a.orig"
touch "$HERE/src/main.rs"; build 1 "$B/kc-a" && codesign -f -s - -i com.gentle-remote.spike "$B/kc-a"
cdhash "$B/kc-a.orig"; cdhash "$B/kc-a"
"$B/kc-a" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "10. rebuild with changed code (build-id 2) at the trusted path, ad-hoc sign"
build 2 "$B/kc-a" && codesign -f -s - -i com.gentle-remote.spike "$B/kc-a"
cdhash "$B/kc-a"; "$B/kc-a" id
"$B/kc-a" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"
log "10b. the original (build-id 1) binary still reads"
"$B/kc-a.orig" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "11. stable signing identity: self-signed code-signing certificate generated inside the scratch keychain"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$S/signer.material" -out "$S/signer.crt" -days 2 -subj "/CN=gr-spike-signer" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" 2>&1 | tail -1
openssl pkcs12 -export -legacy -macalg sha1 -inkey "$S/signer.material" -in "$S/signer.crt" -out "$S/s.p12" -passout pass:dummy 2>&1 | tail -1
security import "$S/s.p12" -k "$KC" -P dummy -T /usr/bin/codesign 2>&1
security set-key-partition-list -S apple-tool:,apple: -s -k dummy "$KC" >/dev/null 2>&1
echo "identities in scratch keychain only:"; security find-identity -p codesigning "$KC" 2>&1 | head -5
build 1 "$B/kc-s" && codesign --keychain "$KC" -f -s gr-spike-signer -i com.gentle-remote.spike "$B/kc-s"
cdhash "$B/kc-s"; dr "$B/kc-s"

SVC2=gentle-remote-registry-hmac-signed
if security find-identity -p codesigning "$KC" 2>&1 | grep -q 'gr-spike-signer'; then
  log "12. signed with the stable identity: create, read"
  limited 20 "$B/kc-s" create "$KC" "$SVC2" "$ACCT"
  "$B/kc-s" read "$KC" "$SVC2" "$ACCT"; echo "[exit $?]"

  log "13. REBUILD (build-id 2) signed with the same identity at the same path"
  build 2 "$B/kc-s" && codesign --keychain "$KC" -f -s gr-spike-signer -i com.gentle-remote.spike "$B/kc-s"
  cdhash "$B/kc-s"; "$B/kc-s" id
  "$B/kc-s" read "$KC" "$SVC2" "$ACCT"; echo "[exit $?]"

  log "14. same identity, different identifier (another tool from the same signer)"
  cp "$B/kc-s" "$B/kc-s-other"; codesign --keychain "$KC" -f -s gr-spike-signer -i com.other.tool "$B/kc-s-other"
  "$B/kc-s-other" read "$KC" "$SVC2" "$ACCT"; echo "[exit $?]"

  log "15. same identifier, ad-hoc signed (an attacker re-using the identifier)"
  cp "$B/kc-s" "$B/kc-s-adhoc"; codesign -f -s - -i com.gentle-remote.spike "$B/kc-s-adhoc"
  "$B/kc-s-adhoc" read "$KC" "$SVC2" "$ACCT"; echo "[exit $?]"
else
  log "12-15 SKIPPED: no usable code-signing identity in the scratch keychain"
fi

log "16. cleanup: delete the scratch keychain"
security delete-keychain "$KC"; echo "[exit $?]"
ls "$S"
security list-keychains -d user
[ "$(security list-keychains -d user)" = "$BEFORE" ] && echo "search list unchanged" || echo "SEARCH LIST CHANGED"
