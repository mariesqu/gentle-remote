#!/bin/bash
# THROWAWAY experiment driver, EPIC-1 M2 gate "non-extractable key experiment" (Design A and B).
#   bash spikes/04-bridge/keychain/run-gate.sh auto       # no human needed; every step that could show a dialog is cut at 10 s
#   bash spikes/04-bridge/keychain/run-gate.sh attended   # OWNER-ATTENDED: needs you at the Mac, MOUSE ONLY, NEVER press Enter
# Uses ONLY scratch files under ./scratch/gate. Scratch keychains are always passed by absolute path; the login keychain
# and the keychain search list are never touched (search list printed before and after), and nothing here targets the
# default keychain. Scratch keychains are deleted with `security delete-keychain` on exit; the scratch directory is
# removed only when GATE_RM=1 (the owner may set it).
# Evidence: the transcript is written to a temp file and moved to evidence/run-gate-<mode>.txt ONLY when the run completes
# (a failed run never overwrites a committed transcript). The scratch keychain password goes to the terminal only (fd 4),
# never into the transcript; $HOME is shown as ~ in the transcript.
. "$HOME/.cargo/env" 2>/dev/null
MODE="${1:-auto}"
case "$MODE" in auto|attended) ;; *) echo "usage: run-gate.sh auto|attended (got '$MODE')" >&2; exit 2;; esac
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$HERE/scratch/gate"; B="$W/bin"; EV="$HERE/evidence"
ID=com.gentle-remote.host
KC="$W/gate.keychain-db"; RKC="$W/reg.keychain-db"
PW="$(openssl rand -hex 8)"; export KC_PASSWORD="$PW"
UIDN="$(id -u)"
mkdir -p "$W" "$B" "$EV"
OUT="$EV/run-gate-$MODE.txt"
TMPT="$(mktemp "${TMPDIR:-/tmp}/run-gate-$MODE.XXXXXX")" || exit 1
DONE=0
exec 3>&1 4>&2   # fd 3/4 = the real terminal; fd 4 also carries the password (never recorded)
exec > >(tee >(sed -l -e "s#$HOME#~#g" -e "s#$PW#<scratch-password-redacted>#g" >> "$TMPT")) 2>&1
SUMMARY=()
BEFORE="$(security list-keychains -d user)"

log() { printf '\n### %s\n' "$*"; }
note() { echo "OBSERVED $*"; SUMMARY+=("OBSERVED $*"); }

# --- dialog helpers (SecurityAgent / coreautha) of OUR user. We only ever touch the ones that appeared after mark(). ---
helper_pids() { ps -axo pid=,uid=,comm= | awk -v u="$UIDN" '$2==u && (index($3,"SecurityAgent.bundle") || index($3,"coreautha.bundle")) {print $1}'; }
mark() { BASE=" $(helper_pids | tr '\n' ' ')"; }   # baseline taken before each step
new_pids() { local p; for p in $(helper_pids); do case "$BASE" in *" $p "*) ;; *) echo "$p";; esac; done; }
agents() { local p n; for p in $(new_pids); do n="$(ps -p "$p" -o comm= 2>/dev/null | sed 's#.*/##')"; printf '%s %s;' "$p" "$n"; done; }
reap() { # end the helpers THIS step started, then wait until none of them remain; pre-existing helpers are never killed
  local n i
  n="$(new_pids | tr '\n' ' ')"
  if [ -n "$n" ]; then
    echo "[reap: helper(s) started by this step still present: $n; killing only these]"
    [ "$MODE" = attended ] && note "STALE dialog helper(s) found after step (pids $n): killed before the next step"
  fi
  for i in 1 2 3 4 5 6 7 8 9 10; do
    n="$(new_pids | tr '\n' ' ')"; [ -z "$n" ] && break
    kill -9 $n 2>/dev/null; sleep 2
  done
  n="$(new_pids | tr '\n' ' ')"; [ -n "$n" ] && echo "WARNING: step helper(s) still present after reap: $n"
  return 0
}
# lim <secs> cmd... : RC (124 = still waiting after <secs>), ELAPSED; DIALOG = new dialog helper seen at the end
lim() {
  local secs="$1"; shift; local t0=$SECONDS
  mark
  "$@" & local pid=$!
  ( sleep "$secs"; DLG="$(agents)"; echo "$DLG" > "$W/dlg"; kill -9 "$pid" 2>/dev/null ) & local k=$!
  wait "$pid" 2>/dev/null; RC=$?; pkill -P "$k" 2>/dev/null; kill "$k" 2>/dev/null; wait "$k" 2>/dev/null
  [ "$RC" = 137 ] && RC=124
  ELAPSED=$((SECONDS - t0)); DIALOG=""; [ "$RC" = 124 ] && DIALOG="$(cat "$W/dlg" 2>/dev/null)"
  echo "[exit $RC after ${ELAPSED}s; dialog-helper-at-timeout='${DIALOG}']"
}
keyacl() { # keyacl <label>: the FULL access section (all entries, application lists) of the private-key item with that label
  security dump-keychain -a "$KC" 2>&1 | awk -v L="=\"$1\"" '
    function flush() { if (hit && sign) printf "%s", acc; hit=0; sign=0; acc=""; ina=0 }
    /^keychain:/ { flush() }
    index($0, L) { hit=1 }
    /^data:/ { ina=0 }
    /^access:/ { ina=1 }
    ina { acc = acc $0 "\n"; if ($0 ~ /authorizations.*sign/) sign=1 }
    END { flush() }'
}
cleanup() {
  trap - EXIT INT TERM
  log "cleanup"
  reap
  for k in "$KC" "$RKC"; do [ -e "$k" ] && { security delete-keychain "$k"; echo "[delete-keychain $(basename "$k") exit $?]"; }; done
  [ "$GATE_RM" = 1 ] && case "$W" in "$HERE"/scratch/gate) rm -rf "$W"; echo "scratch dir removed";; esac
  [ "$(security list-keychains -d user)" = "$BEFORE" ] && echo "search list unchanged" || echo "SEARCH LIST CHANGED"
  echo; echo "=================== OBSERVED SUMMARY ($MODE) ==================="; for l in "${SUMMARY[@]}"; do echo "$l"; done
  echo "Transcript: $OUT"
  exec 1>&3 2>&4; sleep 2   # let tee/sed drain, then publish the transcript only if the run completed
  if [ "$DONE" = 1 ]; then mv "$TMPT" "$OUT" && chmod 644 "$OUT"; echo "transcript written: $OUT" >&2
  else echo "run did NOT complete: partial transcript at $TMPT; $OUT left untouched" >&2; fi
}
trap cleanup EXIT; trap 'echo interrupted; exit 130' INT TERM

banner() { # banner <title> <button> <what>
  printf '\n################################################################\n##  %s\n##  A macOS dialog should appear within a few seconds.\n##  %s\n' "$1" "$3"
  printf '##  >>> CLICK WITH THE MOUSE:  %s  <<<   (NEVER press Enter or Return)\n' "$2"
  printf '##  If a password field is shown: the scratch keychain password is on the terminal only (not recorded).\n##  (waiting up to 60 s)\n'
  printf '################################################################\n\a'
  printf '##  [terminal only] scratch keychain password: %s\n' "$PW" >&4
}

mark
[ -n "$(helper_pids)" ] && echo "pre-existing dialog helper(s) at start (left alone, never killed): $(helper_pids | tr '\n' ' ')"
log "0. search list BEFORE"; security list-keychains -d user
for k in "$KC" "$RKC"; do [ -e "$k" ] && { echo "leftover scratch keychain from an earlier run: deleting $k"; security delete-keychain "$k"; }; done
log "1. build + prepare binaries (ad-hoc signed, identifier $ID)"
(cd "$HERE" && cargo build -q --offline 2>&1) || { echo "cargo build failed"; exit 1; }
swiftc -O "$HERE/swift/se.swift" -o "$B/se-a" 2>&1 | head -5
cp "$HERE/target/debug/nx" "$B/nx-a"; cp "$HERE/target/debug/nx" "$B/nx-imp"; cp "$HERE/target/debug/kc" "$B/kc-plain"; cp "$B/se-a" "$B/se-imp"
for f in nx-a kc-plain se-a; do codesign -f -s - -i "$ID" "$B/$f" 2>&1 | tail -1; done
codesign -f -s - -i com.other.impostor "$B/se-imp" 2>&1 | tail -1
codesign -f -s - -i com.other.impostor "$B/nx-imp" 2>&1 | tail -1   # other identifier => other cdhash (a byte-identical ad-hoc copy would match the cdhash ACL)
security create-keychain -p "$PW" "$KC" && security set-keychain-settings "$KC" && security unlock-keychain -p "$PW" "$KC"
cp "$B/nx-a" "$B/nx-codesign"; codesign -f -s - -i "$ID" "$B/nx-codesign" 2>&1 | tail -1

if [ "$MODE" = auto ]; then
log "A1. host binary generates a NON-extractable P-256 key + self-signed code-signing cert over it (key A, ACL = nx-a only)"
timeout 10 "$B/nx-a" a-gen "$KC" gr-gate-A "$W/A.crt"; echo "[exit $?]"
echo "cert (openssl):"; openssl x509 -inform der -in "$W/A.crt" -noout -subject -issuer -dates -ext keyUsage,extendedKeyUsage 2>&1 | head -8
log "A1c. identity formed?"; security find-identity -p codesigning "$KC"
log "A1d. FULL ACL of the private key A (security dump-keychain -a, no decrypt): every entry with its application list"
keyacl gr-gate-A
log "A2. can security export take key A?"
for t in identities privKeys all; do
  timeout 10 security export -k "$KC" -t $t -f pkcs12 -P pw -o "$W/exp-$t.bin"; echo "[export -t $t pkcs12 exit $?] file: $(ls "$W/exp-$t.bin" 2>&1 | sed 's#.*/##')"
done
timeout 10 security export -k "$KC" -t privKeys -f openssl -o "$W/exp-ossl.bin"; echo "[export -t privKeys openssl exit $?]"
note "A2: security export identities/privKeys/all => see exits above (expected 1 = 'The contents of this item cannot be retrieved')"

log "A3a. key A (ACL = nx-a only): who can sign with it? (user interaction disabled for nx; codesign limited to 10 s)"
echo hello > "$W/msg.txt"
timeout 10 "$B/nx-a" a-sign "$KC" gr-gate-A "$W/msg.txt"; echo "[creator nx-a exit $?]"
timeout 10 "$B/nx-imp" a-sign "$KC" gr-gate-A "$W/msg.txt"; echo "[nx-imp: same code, ad-hoc, OTHER identifier (other cdhash) exit $?]"
cp "$B/nx-a" "$B/nx-a-copy"; timeout 10 "$B/nx-a-copy" a-sign "$KC" gr-gate-A "$W/msg.txt"; echo "[byte-identical copy of nx-a at another path exit $?]"
cp "$HERE/target/debug/kc" "$B/imp1"
lim 10 codesign --keychain "$KC" -f -s gr-gate-A -i "$ID" "$B/imp1"
note "A3a: codesign impostor with key A (ACL lacks codesign): exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}'"
reap

log "A3b. key A3 = same, but the host binary ALSO puts /usr/bin/codesign on the key ACL at creation (NX_TRUST)"
NX_TRUST=/usr/bin/codesign timeout 10 "$B/nx-codesign" a-gen "$KC" gr-gate-A3 "$W/A3.crt" | cut -c1-200; echo "[exit ${PIPESTATUS[0]}]"
keyacl gr-gate-A3
timeout 10 security export -k "$KC" -t identities -f pkcs12 -P pw -o "$W/exp-a3.bin"; echo "[export (all identities incl. A3) exit $?]"
cp "$HERE/target/debug/kc" "$B/reg-legit"; codesign --keychain "$KC" -f -s gr-gate-A3 -i "$ID" "$B/reg-legit" 2>&1 | tail -1
security create-keychain -p "$PW" "$RKC"
"$B/reg-legit" create "$RKC" gr-reg acct; echo "[legit creates registry item exit $?]"
cp "$HERE/target/debug/kc" "$B/imp3"
lim 10 codesign --keychain "$KC" -f -s gr-gate-A3 -i "$ID" "$B/imp3"
note "A3b: codesign impostor with A3 (codesign on ACL): exit=$RC after ${ELAPSED}s (0 = silent, no dialog)"
reap
codesign -d -r- "$B/imp3" 2>&1 | grep designated
"$B/imp3" read "$RKC" gr-reg acct; note "A3b: impostor signed by codesign with A3 reads the registry key: exit=$? (0 = silent success)"
cp "$HERE/target/debug/kc" "$B/imp-adhoc"; codesign -f -s - -i "$ID" "$B/imp-adhoc" 2>&1 | tail -1
"$B/imp-adhoc" read "$RKC" gr-reg acct; note "A3b control: ad-hoc impostor, same identifier: exit=$? (1 = denied)"

log "A3c. attempt: codesign entry that requires the keychain passphrase (SecACLCreateWithSimpleContents, selector=RequirePassphrase)"
NX_CODESIGN_PW=1 timeout 10 "$B/nx-codesign" a-gen "$KC" gr-gate-A4 "$W/A4.crt" | cut -c1-200; echo "[exit ${PIPESTATUS[0]}]"
keyacl gr-gate-A4
cp "$HERE/target/debug/kc" "$B/imp4"
lim 10 codesign --keychain "$KC" -f -s gr-gate-A4 -i "$ID" "$B/imp4"
note "A3c: codesign with the 'require passphrase' ACL entry: exit=$RC after ${ELAPSED}s (0 = flag NOT honoured, silent)"
reap

log "B1. Secure Enclave key from an ad-hoc signed Rust binary (SecKeyCreateRandomKey, tokenID SecureEnclave; non-permanent only, never a keychain item)"
for m in none pku pku-up; do echo "== mode $m"; timeout 10 "$B/nx-a" b-gen $m 2>&1 | cut -c1-260; echo "[exit ${PIPESTATUS[0]}]"; done
log "B1b. Rust: create + sign + verify (public key only)"
for m in none pku; do echo "== mode $m"; timeout 10 "$B/nx-a" b-sign $m 2>&1 | cut -c1-200; echo "[exit ${PIPESTATUS[0]}]"; done
echo "== mode pku-up (userPresence), Rust, interaction allowed, 10 s"
NX_INTERACTIVE=1 lim 10 "$B/nx-a" b-sign pku-up
note "B2 (Rust SecKey, userPresence): sign exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}' (124 = blocked waiting for user presence, no silent signature)"
reap
log "B1c. Swift/CryptoKit: SE key whose wrapped blob the app stores in a 0600 file (no keychain item)"
timeout 10 "$B/se-a" gen "$W/se.blob" "$W/se.pub"; echo "[gen exit $?]"; ls -l "$W/se.blob" | awk '{print $1, $5" bytes"}'
log "B2. signing from the blob: interaction disabled -> deterministic error; with UI -> blocks waiting for presence"
timeout 10 "$B/se-a" sign "$W/se.blob" "$W/se.sig"; echo "[legit binary, no UI exit $?]"
lim 10 "$B/se-a" sign "$W/se.blob" "$W/se.sig" ui
note "B2 (CryptoKit): sign with UI exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}' (124 = waiting for presence)"
reap
log "B3. a different binary (other identifier) given the same blob"
timeout 10 "$B/se-imp" sign "$W/se.blob" "$W/se.sig2"; echo "[impostor, no UI exit $?]"
lim 10 "$B/se-imp" sign "$W/se.blob" "$W/se.sig2" ui
note "B3: impostor binary with blob and UI: exit=$RC after ${ELAPSED}s (124 = same presence wait, no silent signature); ls sig2: $(ls "$W/se.sig2" 2>&1 | sed 's#.*/##')"
reap
fi

if [ "$MODE" = attended ]; then
echo "OWNER-ATTENDED run. Mouse only. NEVER press Enter or Return. Each step waits up to 60 s, then moves on."
echo "Scratch keychain password (only if a dialog asks): shown on the terminal only, not recorded."
printf 'Scratch keychain password (terminal only): %s\n' "$PW" >&4
timeout 10 "$B/nx-a" a-gen "$KC" gr-gate-A "$W/A.crt" | cut -c1-200
keyacl gr-gate-A
step_sign() { # step_sign <id> <button> <what>: codesign an impostor with key A (restrictive ACL)
  banner "$1: codesign impostor with key A (ACL = host binary only)" "$2" "$3"
  cp "$HERE/target/debug/kc" "$B/imp-$1"
  lim 60 codesign --keychain "$KC" -f -s gr-gate-A -i "$ID" "$B/imp-$1"
  note "$1 ($2): codesign exit=$RC after ${ELAPSED}s"
  reap
}
step_sign A1 "Deny" "Expected: signing fails."
step_sign A2 "Allow (NOT Always Allow)" "Does one click let codesign sign with the non-extractable key A?"
step_sign A3 "Always Allow" "Does Always Allow add codesign for good?"
log "A4 (no banner, hands off): sign again; if a dialog appears click Deny"
cp "$HERE/target/debug/kc" "$B/imp-A4"; lim 20 codesign --keychain "$KC" -f -s gr-gate-A -i "$ID" "$B/imp-A4"; note "A4: codesign after A2/A3: exit=$RC after ${ELAPSED}s (0 and fast = silent now)"
reap
banner "A5: other-identifier impostor (com.other.impostor) build of our tool uses key A through the Security API (not codesign)" "Deny" "Expected: refused."
NX_INTERACTIVE=1 lim 60 "$B/nx-imp" a-sign "$KC" gr-gate-A "$W/A.crt"; note "A5 (Deny): other-identifier impostor (com.other.impostor) SecKeyCreateSignature exit=$RC"
reap
log "A6: security export of key A, with prompts allowed (it may show a dialog: click Deny)"
lim 30 security export -k "$KC" -t identities -f pkcs12 -P pw -o "$W/exp-att.bin"; note "A6: export exit=$RC (1 = refused regardless of dialog, no file)"
reap
log "A7: key A4 (codesign entry requires the keychain passphrase), created by the host binary"
NX_CODESIGN_PW=1 timeout 10 "$B/nx-codesign" a-gen "$KC" gr-gate-A4 "$W/A4.crt" | cut -c1-200
keyacl gr-gate-A4
step4() { banner "$1: codesign impostor with key A4" "$2" "$3"; cp "$HERE/target/debug/kc" "$B/imp-$1"; lim 60 codesign --keychain "$KC" -f -s gr-gate-A4 -i "$ID" "$B/imp-$1"; note "$1 ($2): codesign exit=$RC after ${ELAPSED}s"; reap; }
step4 A7a "Deny" "Expected: signing fails."
step4 A7b "Allow (type the scratch password shown on the terminal in the field first, then click the button)" "Does a typed password let codesign sign?"
log "A7c (no banner, hands off): sign again; if a dialog appears click Deny"
cp "$HERE/target/debug/kc" "$B/imp-A7c"; lim 20 codesign --keychain "$KC" -f -s gr-gate-A4 -i "$ID" "$B/imp-A7c"; note "A7c: codesign after A7b: exit=$RC after ${ELAPSED}s (0 and fast = silent now)"
reap
timeout 10 "$B/se-a" gen "$W/se.blob" "$W/se.pub"
bsign() { # bsign <id> <button> <binary>
  banner "$1: Secure Enclave key, user presence" "$2" "System presence prompt (Touch ID or password), requested by $3."
  rm -f "$W/se.sig" 2>/dev/null; mark; "$B/$3" sign "$W/se.blob" "$W/se.sig" ui & local p=$!
  ( sleep 60; kill -9 $p 2>/dev/null ) & local k=$!; wait $p 2>/dev/null; RC=$?; pkill -P "$k" 2>/dev/null; kill $k 2>/dev/null
  note "$1 ($2): $3 sign exit=$RC, signature file: $(ls "$W/se.sig" 2>&1 | sed 's#.*/##')"
  reap
}
bsign B1 "Cancel" se-a
bsign B2 "authenticate with Touch ID, or enter your Mac password and click OK" se-a
[ -s "$W/se.sig" ] && { "$B/se-a" verify "$W/se.pub" "$W/se.sig"; note "B2 verification with public key only (no prompt): $("$B/se-a" verify "$W/se.pub" "$W/se.sig" | tail -1)"; }
bsign B3 "Cancel" se-imp
[ -s "$W/se.sig" ] && "$B/se-a" verify "$W/se.pub" "$W/se.sig"
fi
DONE=1
