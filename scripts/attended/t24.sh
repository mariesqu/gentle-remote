#!/usr/bin/env bash
set -uo pipefail
trap ':' INT
umask 077
cd -- "$(dirname -- "$0")/../.." || exit 1

if [[ $# -ne 0 && ( $# -ne 1 || ${1:-} != --self-check ) ]]; then
    echo 'Usage: bash scripts/attended/t24.sh [--self-check]' >&2
    exit 2
fi
mode=${1:-}

manifest=$PWD/Cargo.toml
runner() {
    cargo run --quiet --offline --manifest-path "$manifest" -p gentle-remote-attended-run --example gentle-remote-attended-run -- "$@"
}

flags=()
[[ $mode != --self-check ]] || flags=(--test-signer)

step() { runner --dir "$victim" ${flags[@]+"${flags[@]}"} "$@"; }
summary=()
failed=0
observe() {
    local id=$1 title=$2
    shift 2
    if (( failed )); then
        summary+=("$id SKIPPED")
        return
    fi
    echo
    echo "=== $id $title ==="
    if "$@"; then
        summary+=("$id PASS")
    else
        summary+=("$id FAIL")
        failed=1
    fi
}

refuse_change() {
    local before after rc=0
    local cancel=()
    [[ $mode != --self-check ]] || cancel=(--cancel-prompt)
    before=$(shasum -a 256 "$victim/registry.bin") || return 1
    echo "SHA-256 before: ${before%% *}"
    cp -- "$victim/registry.bin" "$state/before.bin" || return 1
    step ${cancel[@]+"${cancel[@]}"} pair phoneB || rc=$?
    echo "Pair exit: $rc"
    after=$(shasum -a 256 "$victim/registry.bin") || return 1
    echo "SHA-256 after:  ${after%% *}"
    [[ $rc == 20 || ( -z $mode && $rc == 130 ) ]] &&
        cmp -s "$state/before.bin" "$victim/registry.bin"
}

refuse_rotation() {
    local expected=$1 output rc=0
    shift
    cp -- "$victim/registry.bin" "$state/before.bin" || return 1
    output=$(step "$@" rotate) || rc=$?
    echo "Refused rotation exit: $rc (expected $expected)"
    [[ $rc == "$expected" && -z $output && ! -e $victim/next-key.bin ]] &&
        cmp -s "$state/before.bin" "$victim/registry.bin"
}

rotate_check() {
    local before rotated after prefix='Fingerprint: '
    before=$(step start-check) || return 1
    if [[ $mode == --self-check ]]; then
        refuse_rotation 23 --test-generation 1 &&
            refuse_rotation 20 --cancel-prompt || return 1
    fi
    rotated=$(step rotate) || return 1
    after=$(step start-check) || return 1
    echo "$rotated"
    echo "$after"
    [[ $before == "$prefix"?* && $rotated == "$prefix"?* && $after == "$prefix"?* &&
        ${before#"$prefix"} != "${after#"$prefix"}" &&
        ${rotated#"$prefix"} == "${after#"$prefix"}" ]] && step pin-check phoneA-pin
}

refuse_old_passphrase() {
    local output rc=0
    cp -- "$victim/registry.bin" "$state/before.bin" || return 1
    output=$(step revoke phoneA) || rc=$?
    echo "Old-passphrase revoke exit: $rc"
    [[ $rc == 23 && -z $output ]] &&
        cmp -s "$state/before.bin" "$victim/registry.bin"
}

re_pair() {
    if [[ $mode == --self-check ]]; then
        (cd -- "$state" && victim=host step --test-generation 1 revoke phoneA) &&
            step --test-generation 1 pair phoneA
    else
        step revoke phoneA && step pair phoneA
    fi
}

rogue_setup() {
    local rc=0
    # Genesis alone is shorter than the pin. Extend the rogue chain to the same
    # counter so the check exercises KeyLineage/Fork, not PinAhead.
    runner --dir "$rogue" --test-signer setup &&
        runner --dir "$rogue" --test-signer pair roguePhone &&
        cp -- "$rogue/registry.bin" "$victim/registry.bin" || return 1
    step pin-check phoneA-pin || rc=$?
    [[ $rc == 21 ]]
}

wipe_check() {
    local rc=0
    step wipe || return 1
    step start-check || rc=$?
    [[ $rc == 22 && ! -e $victim/registry.bin && ! -e $victim/host-key.bin ]]
}

cleanup() {
    if [[ ${KEEP:-} == 1 ]]; then
        echo "Kept state: $state"
    else
        # Only recurse into the private directory this invocation created.
        find -P "$state" -depth -delete || exit 1
        echo "Removed state: $state"
    fi
}

ceremony() {
    # Catch rather than ignore INT so foreground signers still receive it.
    trap ':' INT
    state=$(mktemp -d "${TMPDIR:-/tmp}/gentle-t24-XXXXXXXX") || return 1
    trap cleanup EXIT
    victim=$state/host
    rogue=$state/rogue
    mkdir -- "$victim" "$rogue" || return 1

    echo "State: $state"
    observe AT1 'Setup: type a new passphrase twice; press Return after each entry.' step setup
    observe AT2 'Pair phoneA: type the current passphrase and press Return.' step pair phoneA
    observe AT2b 'Save phoneA-pin (no prompt).' step pin-save phoneA-pin
    observe AT3 'Refuse phoneB: press Ctrl-C at the passphrase prompt.' refuse_change
    observe AT4 'Rotate: type the old passphrase, then a new one twice. Start and pin checks need no input.' rotate_check
    if [[ $mode == --self-check ]]; then
        observe AT5a 'Refuse the old passphrase without changing the registry.' refuse_old_passphrase
    fi
    observe AT5 'Revoke and re-pair phoneA: enter the new passphrase for each change.' re_pair
    observe AT6 'Swap in an unrelated registry; the original pin must refuse it (no prompt).' rogue_setup
    observe AT7 'Wipe registry and key; start must fail closed (no prompt).' wipe_check
    echo
    echo OBSERVED
    for result in "${summary[@]}"; do echo "$result"; done
    exit "$failed"
}

evidence="${T24_EVIDENCE_DIR:-scripts/attended/evidence}/t24-$(date -u +%Y%m%dT%H%M%SZ)-$$.txt"
(set -o noclobber; : > "$evidence") || exit 1
{ echo "Evidence: $evidence"; ceremony; } 2>&1 | tee -ia "$evidence"
