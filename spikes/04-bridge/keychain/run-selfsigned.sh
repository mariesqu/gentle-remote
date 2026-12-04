#!/bin/bash
# THROWAWAY experiment driver (spike 04, T6 follow-up, owner decision L7: self-signed local identity).
#   bash spikes/04-bridge/keychain/run-selfsigned.sh
# Uses ONLY scratch keychains under ./scratch, always passed by path. The user's login/default keychain and
# search list are never modified (printed before and after). Steps that may raise a prompt are time-limited.
. "$HOME/.cargo/env"
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$HERE/scratch"
KC="$S/gr-selfsigned.keychain-db"
B="$S/bin2"
SVC=gentle-remote-registry-hmac
ACCT=selfsigned
ID=com.gentle-remote.host
mkdir -p "$B"

log() { printf '\n### %s\n' "$*"; }
limited() { # limited <secs> cmd... ; exit 124 = still waiting (a prompt was likely shown)
  local secs="$1"; shift
  "$@" & local pid=$!
  ( sleep "$secs"; kill -9 "$pid" 2>/dev/null ) & local killer=$!
  wait "$pid" 2>/dev/null; local rc=$?
  kill "$killer" 2>/dev/null; wait "$killer" 2>/dev/null
  [ "$rc" = 137 ] && rc=124
  echo "[exit $rc]"
}
build() { (cd "$HERE" && KC_BUILD_ID="$1" cargo build -q 2>&1) && cp "$HERE/target/debug/kc" "$2"; }
cdhash() { codesign -dvvv "$1" 2>&1 | grep -E '^(CDHash|Identifier|Signature|TeamIdentifier)=' | tr '\n' ' '; echo; }
dr() { codesign -d -r- "$1" 2>&1 | grep -E 'designated'; }
# mkcert <name> <import-flags: "T" = trust codesign + partition list apple-tool:,apple:, "N" = no ACL relaxation>
mkcert() {
  local n="$1" mode="$2"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$S/$n.material" -out "$S/$n.crt" -days 30 -subj "/CN=$n" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" >/dev/null 2>&1
  openssl pkcs12 -export -legacy -macalg sha1 -inkey "$S/$n.material" -in "$S/$n.crt" -out "$S/$n.p12" -passout pass:dummy >/dev/null 2>&1
  if [ "$mode" = T ]; then
    security import "$S/$n.p12" -k "$KC" -P dummy -T /usr/bin/codesign 2>&1 | tail -1
    security set-key-partition-list -S apple-tool:,apple: -s -k dummy "$KC" >/dev/null 2>&1
  else
    security import "$S/$n.p12" -k "$KC" -P dummy 2>&1 | tail -1
  fi
}
sign() { # sign <identity> <file> [identifier]
  codesign --keychain "$KC" -f -s "$1" -i "${3:-$ID}" "$2" 2>&1 | tail -1
}

log "0. search list BEFORE"
security list-keychains -d user
BEFORE="$(security list-keychains -d user)"

log "1. scratch keychain + certificate A (self-signed code signing, key usable by codesign)"
security create-keychain -p dummy "$KC"
security set-keychain-settings "$KC"
security unlock-keychain -p dummy "$KC"
mkcert gr-local-A T
security find-identity -p codesigning "$KC" 2>&1 | head -4
echo "A sha1:"; openssl x509 -in "$S/gr-local-A.crt" -noout -fingerprint -sha1

log "2. build (id 1), sign with A, create the registry item bound to A's requirement"
build 1 "$B/gr-a"; sign gr-local-A "$B/gr-a"
cdhash "$B/gr-a"; dr "$B/gr-a"
limited 20 "$B/gr-a" create "$KC" "$SVC" "$ACCT"
log "2b. ACL recorded (no secret decrypted)"
security dump-keychain -a "$KC" 2>&1 | grep -E 'svce|applications|description' | head -12

log "3. (1a) A-signed binary reads, interaction disabled"
"$B/gr-a" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"
log "3b. (1b) REBUILD (id 2, new cdhash) re-signed with A at the same path"
build 2 "$B/gr-a"; sign gr-local-A "$B/gr-a"; cdhash "$B/gr-a"; "$B/gr-a" id
"$B/gr-a" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"
log "3c. (1c) rebuild of UNCHANGED source (touch), re-signed with A, at the same path"
touch "$HERE/src/main.rs"; build 2 "$B/gr-a"; sign gr-local-A "$B/gr-a"; cdhash "$B/gr-a"
"$B/gr-a" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"
log "3d. A-signed copy at a different path (same identity, same identifier)"
cp "$B/gr-a" "$B/gr-a-copy"; "$B/gr-a-copy" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "4. (2) certificate B, impostor with the SAME identifier"
mkcert gr-local-B T
build 3 "$B/imp-b"; sign gr-local-B "$B/imp-b"; cdhash "$B/imp-b"; dr "$B/imp-b"
limited 8 "$B/imp-b" read "$KC" "$SVC" "$ACCT"
log "4b. B-signed impostor placed AT THE TRUSTED PATH (replace the legit binary file)"
cp "$B/gr-a" "$B/gr-a.legit"; cp "$B/imp-b" "$B/gr-a"
limited 8 "$B/gr-a" read "$KC" "$SVC" "$ACCT"
cp "$B/gr-a.legit" "$B/gr-a"
log "4c. legit restored"
"$B/gr-a" read "$KC" "$SVC" "$ACCT"; echo "[exit $?]"

log "5. (3) ad-hoc impostor with the same identifier"
build 4 "$B/imp-adhoc"; codesign -f -s - -i "$ID" "$B/imp-adhoc" 2>&1 | tail -1; cdhash "$B/imp-adhoc"
limited 8 "$B/imp-adhoc" read "$KC" "$SVC" "$ACCT"
log "5b. ad-hoc impostor placed at the trusted path"
cp "$B/imp-adhoc" "$B/gr-a"; limited 8 "$B/gr-a" read "$KC" "$SVC" "$ACCT"; cp "$B/gr-a.legit" "$B/gr-a"

log "6. (4) residual risk: attacker uses A's PRIVATE KEY (A's key ACL: codesign trusted + apple-tool partition, as set by setup)"
build 5 "$B/imp-viaA"; limited 15 codesign --keychain "$KC" -f -s gr-local-A -i "$ID" "$B/imp-viaA"
cdhash "$B/imp-viaA"
limited 8 "$B/imp-viaA" read "$KC" "$SVC" "$ACCT"
log "6b. same, but the signing is done by a non-codesign process: security cms -S (uses the key)"
echo hello > "$S/msg.txt"
limited 15 security cms -S -N gr-local-A -k "$KC" -i "$S/msg.txt" -o "$S/msg.cms"
ls -l "$S/msg.cms" 2>&1 | awk '{print "cms output bytes:", $5}'
log "6c. key ACL as recorded for A's private key"
security dump-keychain -a "$KC" 2>&1 | grep -E -A12 'class: 0x00000010' | grep -E 'applications|authorizations|description|partition|^ +[0-9]+:' | head -12

log "7. restrictive key ACL: certificate C imported WITHOUT -T codesign and without the apple-tool partition"
mkcert gr-local-C N
security find-identity -p codesigning "$KC" 2>&1 | grep gr-local-C | head -1
build 6 "$B/imp-viaC"
limited 10 codesign --keychain "$KC" -f -s gr-local-C -i "$ID" "$B/imp-viaC"
log "7b. security cms with C"
limited 10 security cms -S -N gr-local-C -k "$KC" -i "$S/msg.txt" -o "$S/msg-c.cms"
log "7c. key C ACL as recorded"
security dump-keychain -a "$KC" 2>&1 | grep -E -B2 -A14 'gr-local-C' | grep -E 'labl|applications|authorizations|partition' | head -10

log "8. cleanup: delete the scratch keychain"
security delete-keychain "$KC"; echo "[exit $?]"
ls "$S"
security list-keychains -d user
[ "$(security list-keychains -d user)" = "$BEFORE" ] && echo "search list unchanged" || echo "SEARCH LIST CHANGED"
