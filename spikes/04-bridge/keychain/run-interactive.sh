#!/bin/bash
# THROWAWAY, OWNER-ATTENDED check (EPIC-1 M2 gate, L9). Run it in a Terminal at the Mac, in the GUI session:
#   bash spikes/04-bridge/keychain/run-interactive.sh
# Observes what a restrictive key ACL on self-signed cert A really does interactively:
#   P1 Deny, P2 Allow (once), P3 Always Allow, P4 silent afterwards?, P5 other processes (Deny).
# Uses ONLY scratch keychains under ./scratch/interactive passed by absolute path. The login keychain, its
# contents and the keychain search list are never touched (search list printed before and after).
# Everything created is deleted on exit (EXIT/INT/TERM). Transcript: evidence/run-interactive.txt
# The transcript contains the scratch keychain's random password (it protects only throwaway data).
. "$HOME/.cargo/env" 2>/dev/null
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$HERE/scratch"
W="$S/interactive"          # all scratch files of this run; removed on exit
KC="$W/gr-interactive.keychain-db"        # cert A with the RESTRICTIVE key ACL + the registry item
KCS="$W/gr-setup-sign.keychain-db"        # setup-only keychain: the same cert A, permissive ACL, used only to sign the registry binary
EV="$HERE/evidence"
OUT="$EV/run-interactive.txt"
SVC=gentle-remote-registry-hmac
ACCT=interactive
ID=com.gentle-remote.host
WAIT=90
mkdir -p "$S" "$EV" "$W"
: > "$OUT"
exec > >(tee -a "$OUT") 2>&1

PW="$(openssl rand -hex 12)"
export KC_PASSWORD="$PW"
SUMMARY=()
BEFORE=""
PIDS=""

cleanup() {
  trap - EXIT INT TERM
  echo; echo "### cleanup: deleting scratch keychains and files"
  for p in $PIDS; do kill -9 "$p" 2>/dev/null; done
  [ -e "$KC" ] && { security delete-keychain "$KC"; echo "[delete-keychain restrictive exit $?]"; }
  [ -e "$KCS" ] && { security delete-keychain "$KCS"; echo "[delete-keychain setup exit $?]"; }
  case "$W" in "$S"/interactive) [ -d "$W" ] && rm -rf "$W" && echo "scratch dir removed";; esac
  if [ -n "$BEFORE" ]; then
    [ "$(security list-keychains -d user)" = "$BEFORE" ] && echo "search list unchanged" || echo "SEARCH LIST CHANGED"
  fi
  echo; echo "=================== OBSERVED SUMMARY ==================="
  for l in "${SUMMARY[@]}"; do echo "$l"; done
  echo "Transcript: $OUT"
  sleep 1
}
trap cleanup EXIT
trap 'echo "interrupted"; exit 130' INT TERM

log() { printf '\n### %s\n' "$*"; }
banner() { # banner <title> <button> <what>
  printf '\n'
  printf '################################################################\n'
  printf '##  %s\n' "$1"
  printf '##  A macOS Keychain dialog should appear within a few seconds.\n'
  printf '##  %s\n' "$3"
  printf '##  >>> CLICK EXACTLY:  %s  <<<\n' "$2"
  printf '##  If it asks for a password, type: %s\n' "$PW"
  printf '##  (waiting up to %s s)\n' "$WAIT"
  printf '################################################################\n'
  printf '\a'
}
# timed <secs> cmd... : sets RC (124 = still waiting after <secs>) and ELAPSED (seconds)
timed() {
  local secs="$1"; shift
  local t0=$SECONDS
  "$@" & local pid=$!
  PIDS="$PIDS $pid"
  ( sleep "$secs"; kill -9 "$pid" 2>/dev/null ) & local killer=$!
  wait "$pid" 2>/dev/null; RC=$?
  kill "$killer" 2>/dev/null; wait "$killer" 2>/dev/null
  [ "$RC" = 137 ] && RC=124
  ELAPSED=$((SECONDS - t0))
  echo "[exit $RC after ${ELAPSED}s]"
}
note() { echo "OBSERVED $*"; SUMMARY+=("OBSERVED $*"); }
build() { (cd "$HERE" && KC_BUILD_ID="$1" cargo build -q 2>&1) && cp "$HERE/target/debug/kc" "$2"; }
mkp12() { # mkp12 <name>: self-signed code-signing cert + p12 (same cert imported into both keychains)
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/$1.key" -out "$W/$1.crt" -days 30 -subj "/CN=$1" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" >/dev/null 2>&1
  openssl pkcs12 -export -legacy -macalg sha1 -inkey "$W/$1.key" -in "$W/$1.crt" -out "$W/$1.p12" -passout "pass:$PW" >/dev/null 2>&1
}
# impostor <path> <build-id>: fresh unsigned copy of a different build (the thing the attacker wants signed by A)
impostor() { build "$2" "$1" && codesign --remove-signature "$1" 2>/dev/null; true; }

log "0. search list BEFORE"
security list-keychains -d user
BEFORE="$(security list-keychains -d user)"

log "1. scratch keychains + cert A"
security create-keychain -p "$PW" "$KC" && security set-keychain-settings "$KC" && security unlock-keychain -p "$PW" "$KC"
security create-keychain -p "$PW" "$KCS" && security set-keychain-settings "$KCS" && security unlock-keychain -p "$PW" "$KCS"
mkp12 gr-local-A
echo "A sha1:"; openssl x509 -in "$W/gr-local-A.crt" -noout -fingerprint -sha1
echo "restrictive keychain: import WITHOUT -T codesign and WITHOUT the apple-tool partition"
security import "$W/gr-local-A.p12" -k "$KC" -P "$PW" 2>&1 | tail -1
echo "setup keychain (only to sign the registry binary): permissive import"
security import "$W/gr-local-A.p12" -k "$KCS" -P "$PW" -T /usr/bin/codesign 2>&1 | tail -1
security set-key-partition-list -S apple-tool:,apple: -s -k "$PW" "$KCS" >/dev/null 2>&1
security find-identity -p codesigning "$KC" 2>&1 | head -3

log "2. build and sign the registry binary with A, create the registry item"
build 1 "$W/gr-a" || { echo "build failed"; exit 1; }
codesign --keychain "$KCS" -f -s gr-local-A -i "$ID" "$W/gr-a" 2>&1 | tail -1
codesign -d -r- "$W/gr-a" 2>&1 | grep designated
timed 20 "$W/gr-a" create "$KC" "$SVC" "$ACCT"
timed 20 "$W/gr-a" read "$KC" "$SVC" "$ACCT"
note "SETUP: registry item created by A-signed binary (exit above); A-signed binary read exit=$RC"
SETUP_RC=$RC
[ "$SETUP_RC" = 0 ] || { echo "setup failed, aborting"; exit 1; }
echo "Setup done. The keychain password for this scratch run is: $PW"

sign_with_A() { # sign_with_A <file>: A's key lives in $KC only, with the restrictive ACL
  exec codesign --keychain "$KC" -f -s gr-local-A -i "$ID" "$1"  # exec: RC and timeout kill hit codesign itself
}
reads() { # does the freshly signed impostor read the registry key silently?
  timed 8 "$1" read "$KC" "$SVC" "$ACCT"
}

# ---------------- P1 Deny
impostor "$W/imp-p1" 11
banner "P1 of 5: signing an impostor with cert A's key" "Deny" "codesign wants to use the private key of cert gr-local-A. Expected: signing fails."
timed "$WAIT" sign_with_A "$W/imp-p1"
P1_RC=$RC; P1_T=$ELAPSED
codesign -dvvv "$W/imp-p1" 2>&1 | grep -E '^Authority=gr-local-A' || echo "(impostor not signed with A)"
note "P1 (clicked Deny): codesign exit=$P1_RC after ${P1_T}s (0 = signed without or despite Deny; 124 = no dialog answered within ${WAIT}s; other = refused)"

# ---------------- P2 Allow once
impostor "$W/imp-p2" 12
banner "P2 of 5: signing an impostor with cert A's key" "Allow   (the plain 'Allow' button, NOT 'Always Allow')" "Same dialog as before. Expected: signing succeeds once."
timed "$WAIT" sign_with_A "$W/imp-p2"
P2_RC=$RC; P2_T=$ELAPSED
reads "$W/imp-p2"
note "P2 (clicked Allow once): codesign exit=$P2_RC after ${P2_T}s; the signed impostor then reads the registry key: exit=$RC (0 = yes, silently)"
log "P2b: does 'Allow' once persist? sign another impostor with NO banner (a dialog may appear: then it did not persist)"
impostor "$W/imp-p2b" 13
echo ">>> If a Keychain dialog appears now, click 'Deny' (this is a probe; waiting up to 20 s)"
timed 20 sign_with_A "$W/imp-p2b"
note "P2b (after Allow once, probe; click Deny if a dialog appeared): codesign exit=$RC after ${ELAPSED}s (0 within ~2s = Allow persisted; 124/other = prompted again)"

# ---------------- P3 Always Allow, P4 silent afterwards
impostor "$W/imp-p3" 14
banner "P3 of 5: signing an impostor with cert A's key" "Always Allow" "Same dialog. Expected: signing succeeds and codesign is added to the key's ACL."
timed "$WAIT" sign_with_A "$W/imp-p3"
P3_RC=$RC; P3_T=$ELAPSED
note "P3 (clicked Always Allow): codesign exit=$P3_RC after ${P3_T}s"

log "P4: NO banner. Hands off the keyboard: signing again with A. (waiting up to 20 s; do nothing unless a dialog appears, then click Deny)"
impostor "$W/imp-p4" 15
timed 20 sign_with_A "$W/imp-p4"
P4_RC=$RC; P4_T=$ELAPSED
reads "$W/imp-p4"
if [ "$P4_RC" = 0 ] && [ "$P4_T" -le 3 ]; then V="SILENT: Always Allow made later signing prompt-free"; else V="NOT silent (a dialog or failure occurred)"; fi
note "P4 (no banner): codesign exit=$P4_RC after ${P4_T}s => $V; the impostor then reads the registry key: exit=$RC"

# ---------------- P5 other processes
banner "P5a of 5: 'security find-generic-password -w' on the registry HMAC item" "Deny" "This is a different process (not the A-signed binary) trying to read the registry key. Expected: refused."
timed "$WAIT" security find-generic-password -s "$SVC" -a "$ACCT" -w "$KC" >"$W/p5a.out" 2>&1
P5A_RC=$RC; P5A_T=$ELAPSED
if [ -s "$W/p5a.out" ] && [ "$P5A_RC" = 0 ]; then LEAK="SECRET PRINTED ($(wc -c <"$W/p5a.out" | tr -d ' ') bytes)"; else LEAK="no secret output ($(head -c 120 "$W/p5a.out" | tr '\n' ' '))"; fi
note "P5a (clicked Deny): security find-generic-password exit=$P5A_RC after ${P5A_T}s; $LEAK"

banner "P5b of 5: 'security export' of cert A's private key" "Deny" "Another process trying to export A's key (identity as PKCS12). Expected: refused."
timed "$WAIT" security export -k "$KC" -t identities -f pkcs12 -P x -o "$W/p5b.p12"
P5B_RC=$RC; P5B_T=$ELAPSED
if [ -s "$W/p5b.p12" ]; then OUTF="EXPORT FILE WRITTEN"; else OUTF="no export file"; fi
note "P5b (clicked Deny): security export exit=$P5B_RC after ${P5B_T}s; $OUTF"

log "Done. Cleanup runs now."
