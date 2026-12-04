#!/bin/bash
# THROWAWAY experiment driver, EPIC-1 M2 gate "registry anchor" (C1 keychain anchor, C2 presence-bound chain, C3 fingerprint pin).
#   bash spikes/04-bridge/keychain/run-anchor.sh auto       # no human needed; every step that could show a dialog is cut at 10 s
#   bash spikes/04-bridge/keychain/run-anchor.sh attended   # OWNER-ATTENDED: three Touch ID/password approvals + one Cancel, MOUSE ONLY, NEVER Enter
# Uses ONLY scratch files under ./scratch/anchor and scratch file keychains passed by absolute path. The login/default
# keychain and the search list are never touched (list printed before and after). Scratch keychains are deleted with
# `security delete-keychain` on exit; the scratch dir is removed only when ANCHOR_RM=1 (the owner may set it).
# The transcript is written to a temp file and moved to evidence/run-anchor-<mode>.txt ONLY when the run completes;
# the scratch keychain password goes to the terminal only (fd 4); $HOME is shown as ~.
# Code: swift/anchor.swift. Logic tests use test keys WITHOUT userPresence (ANCHOR_PRESENCE=0) because an unattended run cannot
# press Touch ID; presence itself is shown by the P0 steps (auto) and by the attended steps.
MODE="${1:-auto}"
case "$MODE" in auto|attended) ;; *) echo "usage: run-anchor.sh auto|attended (got '$MODE')" >&2; exit 2;; esac
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$HERE/scratch/anchor"; B="$W/bin"; EV="$HERE/evidence"
ID=com.gentle-remote.host
AKC="$W/anchor-adhoc.keychain-db"; SKC="$W/anchor-ss.keychain-db"
PW="$(openssl rand -hex 8)"; export KC_PASSWORD="$PW"
UIDN="$(id -u)"
mkdir -p "$W" "$B" "$EV"
OUT="$EV/run-anchor-$MODE.txt"
TMPT="$(mktemp "${TMPDIR:-/tmp}/run-anchor-$MODE.XXXXXX")" || exit 1
DONE=0
exec 3>&1 4>&2
exec > >(tee >(sed -l -e "s#$HOME#~#g" -e "s#$PW#<scratch-password-redacted>#g" >> "$TMPT")) 2>&1
SUMMARY=()
BEFORE="$(security list-keychains -d user)"
log() { printf '\n### %s\n' "$*"; }
note() { echo "OBSERVED $*"; SUMMARY+=("OBSERVED $*"); }
ex() { # ex <name> <expected rc> <actual rc>
  if [ "$2" = "$3" ]; then note "$1: rc=$3 (expected $2) PASS"; else note "$1: rc=$3 (expected $2) MISMATCH"; fi
}

# --- dialog helpers of OUR user; only helpers that appeared after mark() are ever touched (same as run-gate.sh) ---
helper_pids() { ps -axo pid=,uid=,comm= | awk -v u="$UIDN" '$2==u && (index($3,"SecurityAgent.bundle") || index($3,"coreautha.bundle")) {print $1}'; }
mark() { BASE=" $(helper_pids | tr '\n' ' ')"; }
new_pids() { local p; for p in $(helper_pids); do case "$BASE" in *" $p "*) ;; *) echo "$p";; esac; done; }
agents() { local p n; for p in $(new_pids); do n="$(ps -p "$p" -o comm= 2>/dev/null | sed 's#.*/##')"; printf '%s %s;' "$p" "$n"; done; }
reap() {
  local n i
  n="$(new_pids | tr '\n' ' ')"
  if [ -n "$n" ]; then echo "[reap: helper(s) started by this step still present: $n; killing only these]"
    [ "$MODE" = attended ] && note "STALE dialog helper(s) after step (pids $n): killed before the next step"; fi
  for i in 1 2 3 4 5 6 7 8 9 10; do n="$(new_pids | tr '\n' ' ')"; [ -z "$n" ] && break; kill -9 $n 2>/dev/null; sleep 2; done
  n="$(new_pids | tr '\n' ' ')"; [ -n "$n" ] && echo "WARNING: step helper(s) still present after reap: $n"
  return 0
}
lim() { # lim <secs> cmd... : RC (124 = still waiting after <secs>), ELAPSED, DIALOG
  local secs="$1"; shift; local t0=$SECONDS
  mark
  "$@" & local pid=$!
  ( sleep "$secs"; DLG="$(agents)"; echo "$DLG" > "$W/dlg"; kill -9 "$pid" 2>/dev/null ) & local k=$!
  wait "$pid" 2>/dev/null; RC=$?; pkill -P "$k" 2>/dev/null; kill "$k" 2>/dev/null; wait "$k" 2>/dev/null
  [ "$RC" = 137 ] && RC=124
  ELAPSED=$((SECONDS - t0)); DIALOG=""; [ "$RC" = 124 ] && DIALOG="$(cat "$W/dlg" 2>/dev/null)"
  echo "[exit $RC after ${ELAPSED}s; dialog-helper-at-timeout='${DIALOG}']"
}
cleanup() {
  trap - EXIT INT TERM
  log "cleanup"
  reap
  for k in "$AKC" "$SKC"; do [ -e "$k" ] && { security delete-keychain "$k"; echo "[delete-keychain $(basename "$k") exit $?]"; }; done
  [ "$ANCHOR_RM" = 1 ] && case "$W" in "$HERE"/scratch/anchor) rm -rf "$W"; echo "scratch dir removed";; esac
  [ "$(security list-keychains -d user)" = "$BEFORE" ] && echo "search list unchanged" || echo "SEARCH LIST CHANGED"
  echo; echo "=================== OBSERVED SUMMARY ($MODE) ==================="; for l in "${SUMMARY[@]}"; do echo "$l"; done
  echo "Transcript: $OUT"
  exec 1>&3 2>&4; sleep 2
  if [ "$DONE" = 1 ]; then mv "$TMPT" "$OUT" && chmod 644 "$OUT"; echo "transcript written: $OUT" >&2
  else echo "run did NOT complete: partial transcript at $TMPT; $OUT left untouched" >&2; fi
}
trap cleanup EXIT; trap 'echo interrupted; exit 130' INT TERM

banner() { # banner <title> <button> <what>
  printf '\n################################################################\n##  %s\n##  A macOS dialog (Touch ID / password) should appear within a few seconds.\n##  %s\n' "$1" "$3"
  printf '##  >>> USE THE MOUSE / TOUCH ID:  %s  <<<   (NEVER press Enter or Return)\n' "$2"
  printf '##  If a password field is shown for the Mac login, type your Mac password; the scratch keychain password is on the terminal only.\n##  (waiting up to 60 s)\n'
  printf '################################################################\n\a'
  printf '##  [terminal only] scratch keychain password: %s\n' "$PW" >&4
}

mark
[ -n "$(helper_pids)" ] && echo "pre-existing dialog helper(s) at start (left alone, never killed): $(helper_pids | tr '\n' ' ')"
log "0. search list BEFORE"; security list-keychains -d user
for k in "$AKC" "$SKC"; do [ -e "$k" ] && { echo "leftover scratch keychain from an earlier run: deleting $k"; security delete-keychain "$k"; }; done
log "1. build + signed variants"
swiftc -O -suppress-warnings "$HERE/swift/anchor.swift" -o "$B/anchor-host" 2>&1 | head -5
cp "$B/anchor-host" "$B/anchor-imp"; cp "$B/anchor-host" "$B/anchor-ss"; cp "$B/anchor-host" "$B/anchor-ssB"
codesign -f -s - -i "$ID" "$B/anchor-host" 2>&1 | tail -1                       # ad-hoc, ACL = cdhash
codesign -f -s - -i com.other.impostor "$B/anchor-imp" 2>&1 | tail -1          # ad-hoc, other identifier
HOST="$B/anchor-host"
security create-keychain -p "$PW" "$AKC" && security set-keychain-settings "$AKC" && security unlock-keychain -p "$PW" "$AKC"
security create-keychain -p "$PW" "$SKC" && security set-keychain-settings "$SKC" && security unlock-keychain -p "$PW" "$SKC"
mkcert() { # mkcert <name>: self-signed code-signing identity, key usable by codesign (as in run-selfsigned.sh)
  local n="$1"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/$n.material" -out "$W/$n.crt" -days 30 -subj "/CN=$n" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" >/dev/null 2>&1
  openssl pkcs12 -export -legacy -macalg sha1 -inkey "$W/$n.material" -in "$W/$n.crt" -out "$W/$n.p12" -passout pass:dummy >/dev/null 2>&1
  security import "$W/$n.p12" -k "$SKC" -P dummy -T /usr/bin/codesign 2>&1 | tail -1
  security set-key-partition-list -S apple-tool:,apple: -s -k "$PW" "$SKC" >/dev/null 2>&1
}
mkcert gr-anchor-A; mkcert gr-anchor-B
codesign --keychain "$SKC" -f -s gr-anchor-A -i "$ID" "$B/anchor-ss" 2>&1 | tail -1     # self-signed cert A, host identifier
codesign --keychain "$SKC" -f -s gr-anchor-B -i "$ID" "$B/anchor-ssB" 2>&1 | tail -1    # cert B, SAME identifier (impostor)
for f in anchor-host anchor-imp anchor-ss anchor-ssB; do echo "$f: $(codesign -d -r- "$B/$f" 2>&1 | grep designated | sed 's/H"\(........\)[0-9a-f]*"/H"\1.."/')"; done

itemacl() { # itemacl <svc> <kc>: access section of the generic-password item (no secret decrypted)
  security dump-keychain -a "$2" 2>&1 | awk -v L="=\"$1\"" '
    function flush() { if (hit) printf "%s", acc; hit=0; acc=""; ina=0 }
    /^keychain:/ { flush() }
    index($0, L) { hit=1 }
    /^data:/ { ina=0 }
    /^access:/ { ina=1 }
    ina { acc = acc $0 "\n" }
    END { flush() }' | grep -E 'description|applications|entry|authorizations|path|requirement' | head -24
}

# =====================================================================================================================
c1() { # c1 <label> <host binary> <attacker binary> <keychain>
  local L="$1" H="$2" I="$3" K="$4" S="c1-$1" A=anchor
  log "C1[$L]. anchor = generic-password item in a scratch file keychain, ACL = host binary only"
  "$H" kc-put "$K" "$S" "$A" "anchor-value-dummy-v1"; echo "[host kc-put exit $?]"
  echo "ACL as recorded (dump-keychain -a, no decrypt):"; itemacl "$S" "$K"
  "$H" kc-get "$K" "$S" "$A"; rc=$?; ex "C1[$L] host reads silently (interaction disabled)" 0 $rc
  "$I" kc-get "$K" "$S" "$A"; rc=$?; ex "C1[$L] attacker binary ($I) reads silently" 11 $rc
  log "C1[$L] security find-generic-password -w (10 s; 124 = blocked on a dialog)"
  lim 10 sh -c "exec security find-generic-password -s '$S' -a '$A' -w '$K' >/dev/null"
  note "C1[$L] security find-generic-password -w: exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}' (124 = needs a human, 0 fast = silent read)"
  reap
  log "C1[$L] attacker tries to replace in place: security add-generic-password -U (10 s)"
  lim 10 security add-generic-password -U -s "$S" -a "$A" -w "attacker-value" "$K"
  note "C1[$L] security add-generic-password -U on the host item: exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}'"
  reap
  "$H" kc-get "$K" "$S" "$A"
  log "C1[$L] attacker creates an item with the same service/account without deleting"
  "$I" kc-put "$K" "$S" "$A" "attacker-value"; rc=$?; note "C1[$L] attacker kc-put over an existing item: exit=$rc (1 = duplicate refused)"
  log "C1[$L] DELETE: security delete-generic-password (10 s)"
  lim 10 security delete-generic-password -s "$S" -a "$A" "$K"
  note "C1[$L] security delete-generic-password: exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}'"
  reap
  "$H" kc-get "$K" "$S" "$A"; rc=$?
  if [ $rc = 0 ] || [ $rc = 11 ]; then
    log "C1[$L] item still there; DELETE by the attacker binary through the API (10 s)"
    lim 10 "$I" kc-del "$K" "$S" "$A"; note "C1[$L] attacker binary kc-del: exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}'"; reap
    "$H" kc-get "$K" "$S" "$A"; rc=$?
  fi
  echo "after delete attempts the host sees exit $rc (10 = NOT FOUND, distinguishable from 11 = DENIED)"
  note "C1[$L] host read after delete attempts: exit=$rc (10 = item absent: host can fail closed on 'missing')"
  if [ $rc != 10 ]; then log "C1[$L] item survived the delete attempts; the delete steps above show why"; return; fi
  log "C1[$L] ATTACKER recreates the anchor with ITS OWN ACL (attacker binary only)"
  "$I" kc-put "$K" "$S" "$A" "attacker-value"; echo "[attacker kc-put exit $?]"
  "$H" kc-get "$K" "$S" "$A"; rc=$?; ex "C1[$L] host reading an attacker-only-ACL item (11 = denied -> fail closed)" 11 $rc
  "$I" kc-del "$K" "$S" "$A"; echo "[attacker removes its own item exit $?]"
  log "C1[$L] ATTACKER recreates the anchor with an ACL naming the attacker AND the host binary (any process can name any path)"
  ANCHOR_TRUST="$H" "$I" kc-put "$K" "$S" "$A" "attacker-value"; echo "[attacker kc-put exit $?]"
  echo "ACL:"; itemacl "$S" "$K"
  "$H" kc-get "$K" "$S" "$A"; rc=$?
  note "C1[$L] host reading an item whose ACL names attacker+host: exit=$rc (0 = anchor replaced silently, host cannot tell)"
  "$I" kc-del "$K" "$S" "$A"
}

if [ "$MODE" = auto ]; then
c1 adhoc "$B/anchor-host" "$B/anchor-imp" "$AKC"
c1 selfsigned "$B/anchor-ss" "$B/anchor-ssB" "$SKC"
fi

# =====================================================================================================================
R="$W/run-$$"; ST="$R/state-victim"; AT="$R/state-attacker"; BK="$R/bk"; mkdir -p "$BK"
V() { "$HOST" verify "$ST" "$AKC" "$@"; }
ANCHOR_ITEM() { "$HOST" kc-get "$AKC" gentle-remote-registry-anchor se-pubkey; }

if [ "$MODE" = auto ]; then
log "P0. registry write needs presence: a USERPRESENCE key (the production flag), setup attempted with interaction disabled"
unset ANCHOR_PRESENCE
ANCHOR_TEST_CONFIRM=1 "$HOST" setup "$ST" "$AKC" ""; rc=$?; ex "P0 setup (genesis signature) with a userPresence key, no UI" 20 $rc
[ -e "$ST/registry.txt" ] && note "P0 registry file WRITTEN despite refusal (BAD)" || note "P0 no registry file written after the refused signature"
ANCHOR_ITEM; rc=$?; ex "P0 no anchor written after the refused signature" 10 $rc
log "P0b. same with the system prompt allowed (ANCHOR_UI=1), cut at 10 s"
ANCHOR_UI=1 ANCHOR_TEST_CONFIRM=1 lim 10 "$HOST" setup "$ST" "$AKC" ""
note "P0b setup with presence prompt allowed: exit=$RC after ${ELAPSED}s dialog-helper='${DIALOG}' (124 = waiting for a human, no signature, nothing written)"
reap
[ -e "$ST/registry.txt" ] && note "P0b registry file WRITTEN (BAD)" || note "P0b no registry file written while waiting"
ANCHOR_ITEM; rc=$?; ex "P0b no anchor written" 10 $rc
log "P0c. terminal confirmation: no controlling terminal (setsid), piped input is not accepted"
printf '%s\n' "00000000" | ANCHOR_PRESENCE=0 perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' "$HOST" setup "$ST" "$AKC" ""; rc=$?; ex "P0c setup confirmation via pipe, no tty" 9 $rc
[ -e "$ST/registry.txt" ] && note "P0c registry written without a terminal (BAD)" || note "P0c nothing written without terminal confirmation"

export ANCHOR_PRESENCE=0 ANCHOR_TEST_CONFIRM=1
log "T1. setup (TEST key without presence; confirmation auto-given in test mode)"
"$HOST" setup "$ST" "$AKC" ""; ex "T1 setup" 0 $?
FP="$("$HOST" verify "$ST" "$AKC" | sed -n 's/^FINGERPRINT \(.*\) counter.*/\1/p' | tr -d ' ')"
echo "operator's saved fingerprint (C3 pin): $FP"
V "$FP"; ex "T2 verify with correct pin" 0 $?
V; ex "T2b verify" 0 $?
recdig() { { echo gr-registry-record-v1; sed -n "$(( $2 * 6 - 2 )),$(( $2 * 6 + 2 ))p" "$1"; } | shasum -a 256 | cut -d' ' -f1; }   # recdig <registry file> <n>: head digest of record n
log "T3. registry change: signed by the CURRENT key, counter+1, anchor advanced"
"$HOST" change "$ST" "$AKC" "phoneA"; ex "T3 change" 0 $?
V "$FP"; ex "T3b old pin (head digest of counter 1) after a change: operator re-pins the head" 6 $?
FP="$(V | sed -n 's/^FINGERPRINT \(.*\) counter.*/\1/p' | tr -d ' ')"; V "$FP"; ex "T3c verify after change with the re-pinned head digest" 0 $?
cp "$ST/registry.txt" "$BK/reg-c2.txt"; cp "$ST/se.blob" "$BK/se-c2.blob"
log "T4. attacker edits the device list in registry.txt (adds a device) without a signature"
sed 's/^devices=.*/devices=phoneA,attackerPhone/' "$BK/reg-c2.txt" > "$ST/registry.txt"
V "$FP"; ex "T4 tampered device list" 7 $?
cp "$BK/reg-c2.txt" "$ST/registry.txt"
log "T5. rollback: attacker restores an older registry (counter 1)"
awk '/^record/{n++} n<=1' "$BK/reg-c2.txt" | sed 's/^devices=.*/devices=/' > "$ST/registry.txt"
V "$FP"; ex "T5 rollback to counter 1" 8 $?
cp "$BK/reg-c2.txt" "$ST/registry.txt"
V "$FP"; ex "T5b restored" 0 $?

log "T6. ATTACKER builds a complete registry of their own (own SE key, silent because it has no presence flag) and swaps registry + blob"
AKC2="$W/anchor-attacker.keychain-db"; security create-keychain -p "$PW" "$AKC2" && security unlock-keychain -p "$PW" "$AKC2"
"$B/anchor-imp" setup "$AT" "$AKC2" "attackerPhone"; ex "T6 attacker's own setup (no prompt, silent)" 0 $?
cp "$AT/registry.txt" "$ST/registry.txt"; cp "$AT/se.blob" "$ST/se.blob"
V "$FP"; ex "T6a swap registry + blob only, attacker chain at counter 1 (anchor untouched): refused as rollback" 8 $?
"$B/anchor-imp" change "$AT" "$AKC2" "attackerPhone,x"; ex "T6b attacker advances its own chain to counter 2 (silent)" 0 $?
security delete-keychain "$AKC2"; echo "[attacker scratch keychain deleted exit $?]"
cp "$AT/registry.txt" "$ST/registry.txt"
V "$FP"; ex "T6c swap registry + blob, attacker chain at counter 2 (anchor untouched): key does not match the anchor" 6 $?
log "T6d. SPLICE (review R1-001): attacker genesis + record 2 signed by its own silent key A, record 2 rotates to the VICTIM pubkey with attacker devices; victim anchor intact"
AKC3="$W/anchor-forge.keychain-db"; security create-keychain -p "$PW" "$AKC3" && security unlock-keychain -p "$PW" "$AKC3"
"$B/anchor-imp" setup "$R/state-splice" "$AKC3" "attackerPhone"; ex "T6d attacker setup" 0 $?
VPUB="$(sed -n 's/^new_pubkey=//p' "$BK/reg-c2.txt" | tail -1)"
"$B/anchor-imp" forge-rotate "$R/state-splice" "$VPUB"; ex "T6d splice record appended" 0 $?
security delete-keychain "$AKC3"
cp "$R/state-splice/registry.txt" "$ST/registry.txt"
V "$FP"; ex "T6d spliced chain ending in the victim pubkey + attacker devices (anchor counter 2, pin = victim head): anchored-record mismatch" 6 $?
cp "$AT/registry.txt" "$ST/registry.txt"

log "T7. + attacker deletes the anchor item first"
security delete-generic-password -s gentle-remote-registry-anchor -a se-pubkey "$AKC" >/dev/null 2>&1; echo "[security delete-generic-password exit $?]"
"$B/anchor-imp" kc-del "$AKC" gentle-remote-registry-anchor se-pubkey; echo "[attacker kc-del exit $?]"
V "$FP"; ex "T7 forged registry, anchor deleted (host must fail closed on missing anchor)" 4 $?
log "T8. + attacker creates a fresh anchor with its own ACL (attacker binary only)"
"$B/anchor-imp" kc-put "$AKC" gentle-remote-registry-anchor se-pubkey "v2 head=$(printf attacker | shasum -a 256 | cut -d" " -f1) counter=1"; echo "[exit $?]"
V "$FP"; ex "T8 attacker-only anchor ACL" 5 $?
"$B/anchor-imp" kc-del "$AKC" gentle-remote-registry-anchor se-pubkey
log "T9. ATTACKER does a full rogue setup: own anchor value (own key hash) with an ACL naming the host binary too, own registry, own blob"
AFP="$(recdig "$AT/registry.txt" 1)"
echo "attacker genesis record digest: $AFP"
ANCHOR_TRUST="$HOST" "$B/anchor-imp" kc-put "$AKC" gentle-remote-registry-anchor se-pubkey "v2 head=$AFP counter=1"; echo "[attacker kc-put exit $?]"
V; rc=$?; note "T9 host start-up with attacker anchor (ACL names host) + attacker registry, NO operator pin: exit=$rc (0 = ACCEPTED: C1+C2 alone cannot stop a full rogue re-setup)"
V "$FP"; ex "T9b same, but the operator's pinned fingerprint from setup (C3)" 6 $?
log "T10. restore the victim state"
"$B/anchor-imp" kc-del "$AKC" gentle-remote-registry-anchor se-pubkey
cp "$BK/reg-c2.txt" "$ST/registry.txt"; cp "$BK/se-c2.blob" "$ST/se.blob"
"$HOST" kc-put "$AKC" gentle-remote-registry-anchor se-pubkey "v2 head=$FP counter=2"; echo "[host re-creates its anchor exit $?]"
V "$FP"; ex "T10 restored state verifies" 0 $?

log "T11. key replacement needs the OLD key's signature: attacker appends a record whose new_pubkey is its own key, signed by its own key"
mkdir -p "$R/forge"; cp "$BK/reg-c2.txt" "$R/forge/registry.txt"; cp "$AT/se.blob" "$R/forge/se.blob"
"$HOST" forge-rotate "$R/forge"; echo "[exit $?]"
cp "$ST/registry.txt" "$BK/reg-good.txt"; cp "$R/forge/registry.txt" "$ST/registry.txt"
V "$FP"; ex "T11 forged rotation (signed by the new key, not the old)" 7 $?
cp "$BK/reg-good.txt" "$ST/registry.txt"
log "T12. a legitimate rotation (old key signs the record carrying the new key) and the anchor/pin consequences"
"$HOST" rotate "$ST" "$AKC"; ex "T12 rotate" 0 $?
V; ex "T12b verify after rotation" 0 $?
V "$FP"; ex "T12c old operator pin after a rotation (operator must re-pin; this is the operator cost)" 6 $?
log "T12d. stale anchor after a rotation: anchor still at the pre-rotation key/counter, chain proves the step"
cp "$ST/registry.txt" "$BK/reg-rot.txt"; cp "$ST/se.blob" "$BK/se-rot.blob"
ANCHOR_REPLACE=1 "$HOST" kc-put "$AKC" gentle-remote-registry-anchor se-pubkey "v2 head=$FP counter=2"
V; ex "T12d host accepts (old key anchored at counter 2, rotation chain signed by it) and advances the anchor" 0 $?

log "T13. WIPE EVERYTHING (registry, blob, anchor): host must report 'no registry' and fail closed"
mkdir -p "$R/graveyard"
mv "$ST/registry.txt" "$R/graveyard/registry.txt.$$"; mv "$ST/se.blob" "$R/graveyard/se.blob.$$"
V; ex "T13a registry gone, anchor still there" 3 $?
security delete-generic-password -s gentle-remote-registry-anchor -a se-pubkey "$AKC" >/dev/null 2>&1
"$B/anchor-imp" kc-del "$AKC" gentle-remote-registry-anchor se-pubkey >/dev/null 2>&1
ANCHOR_ITEM; echo "[anchor item state exit $?; 10 = absent]"
V; ex "T13b registry + blob + anchor all gone: no registry, all devices unpaired, fail closed" 3 $?
log "T14. re-pairing from nothing needs the terminal confirmation + presence again (production flags, no tty/no UI)"
unset ANCHOR_PRESENCE ANCHOR_TEST_CONFIRM
printf '%s\n' "00000000" | perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' "$HOST" setup "$ST" "$AKC" ""; ex "T14 re-setup without a terminal" 9 $?
ANCHOR_TEST_CONFIRM=1 "$HOST" setup "$ST" "$AKC" ""; ex "T14b re-setup with a presence key and no human" 20 $?
fi

# =====================================================================================================================
if [ "$MODE" = attended ]; then
echo "OWNER-ATTENDED run: 3 approvals (Touch ID or Mac password) and 1 Cancel. Mouse only. NEVER press Enter or Return. Each step waits up to 60 s."
printf 'Scratch keychain password (only if a keychain dialog asks): %s\n' "$PW" >&4
unset ANCHOR_PRESENCE
export ANCHOR_UI=1 ANCHOR_TEST_CONFIRM=1   # terminal confirmation is auto-given: typing it needs Enter (see RESULT.md)
step() { # step <id> <button> <what> <cmd...>
  banner "$1" "$2" "$3"; shift 3
  lim 60 "$@"; reap
}
step "AT1: setup, genesis record signed by a NEW Secure Enclave key with userPresence" "authenticate (Touch ID or Mac password)" "Creates the registry key + anchor." "$HOST" setup "$ST" "$AKC" ""
note "AT1 setup (authenticate): exit=$RC after ${ELAPSED}s"
if [ "$RC" = 0 ]; then
FP="$("$HOST" verify "$ST" "$AKC" | sed -n 's/^FINGERPRINT \(.*\) counter.*/\1/p' | tr -d ' ')"
ANCHOR_UI=0 V "$FP"; ex "AT1b verify (no prompt, public key only) with the pinned fingerprint" 0 $?
step "AT2: registry change (add device phoneA), signed by the CURRENT key" "authenticate (Touch ID or Mac password)" "The prompt cannot show what is being signed." "$HOST" change "$ST" "$AKC" phoneA
note "AT2 change (authenticate): exit=$RC after ${ELAPSED}s"
cp "$ST/registry.txt" "$BK/reg-at2.txt"
step "AT3: attacker-style change request (add attackerPhone) that the owner REFUSES" "Cancel" "Expected: no signature, registry unchanged." "$HOST" change "$ST" "$AKC" "phoneA,attackerPhone"
note "AT3 change (Cancel): exit=$RC (20 = refused, no signature)"
cmp -s "$ST/registry.txt" "$BK/reg-at2.txt" && note "AT3 registry unchanged after Cancel" || note "AT3 registry CHANGED after Cancel (BAD)"
step "AT4: rotation: the OLD key signs the record that carries the NEW key" "authenticate (Touch ID or Mac password)" "Only one prompt: creating the new key needs none." "$HOST" rotate "$ST" "$AKC"
note "AT4 rotate (authenticate): exit=$RC after ${ELAPSED}s"
ANCHOR_UI=0 V; ex "AT5 verify after rotation (no prompt)" 0 $?
ANCHOR_UI=0 V "$FP"; ex "AT5b old pinned fingerprint after rotation" 6 $?
ANCHOR_UI=0 "$HOST" forge-rotate "$ST"; rc=$?; ex "AT6 a same-user process with the key BLOB tries to sign a rotation with no human (no UI)" 20 $rc
fi
fi
DONE=1
case "${SUMMARY[*]}" in *MISMATCH*) echo "RESULT: MISMATCH present: run FAILED"; exit 1;; esac
