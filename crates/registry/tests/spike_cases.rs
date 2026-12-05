//! Verifier-level mirrors of the registry spike cases `spike-T*`
//! (spikes/04-bridge/keychain/RESULT.md, "Registry anchor (gate)" and its C2/C3 sections).
//! Software P-256 keys; signatures are low-S like a writer's. The anchor is a head digest passed
//! in as a value, so "re-load" means running `verify_anchored` again on the edited records.

use gentle_remote_registry::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

fn sk(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

/// Signed record; `signer` signs, `key` goes in the key field, `devices` stands for the list.
fn rec(counter: u64, prev: [u8; 32], devices: u8, key: &SigningKey, signer: &SigningKey) -> Record {
    let devices = [devices; 32];
    let vk = *key.verifying_key();
    let sig: Signature = signer.sign(&signed_prefix(counter, &prev, &devices, &vk));
    Record {
        counter,
        prev,
        devices,
        key: vk,
        signature: sig.normalize_s().to_bytes().into(),
    }
}

/// `n` ordinary changes, all by `k`, device list byte `base + i`.
fn chain_of(k: &SigningKey, base: u8, n: u64) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for i in 1..=n {
        let prev = out.last().map_or([0; 32], Record::digest);
        out.push(rec(i, prev, base + i as u8, k, k));
    }
    out
}

fn head_digest(c: &[Record]) -> [u8; 32] {
    c.last().unwrap().digest()
}

/// The victim's registry (key 1, three records) and its anchor.
fn victim() -> (Vec<Record>, [u8; 32]) {
    let c = chain_of(&sk(1), 0, 3);
    let a = head_digest(&c);
    (c, a)
}

/// spike-T4 (RESULT.md "Registry anchor (gate)", T4): the device list is edited without a
/// signature. The edited head fails its signature, and a fresh unsigned record is refused too.
#[test]
fn spike_t4_unsigned_device_list_edit_is_refused() {
    let (mut c, anchor) = victim();
    c[2].devices[0] ^= 1;
    assert_eq!(
        verify_anchored(&c, &anchor),
        Err(RegistryError::BadSignature { index: 2 })
    );
    // An appended record whose signature is garbage (an attacker without the key).
    let (mut c, _) = victim();
    let mut forged = rec(4, head_digest(&c), 9, &sk(1), &sk(1));
    forged.signature = [0x11; 64];
    c.push(forged);
    assert!(matches!(
        verify_chain(&c),
        Err(RegistryError::BadSignature { index: 3 } | RegistryError::HighS { index: 3 })
    ));
}

/// spike-T5 (RESULT.md T5): rollback to an older valid chain against the current anchor.
#[test]
fn spike_t5_rollback_to_older_valid_registry_is_refused() {
    let (c, anchor) = victim();
    assert!(verify_chain(&c[..2]).is_ok(), "the older chain is valid");
    assert_eq!(
        verify_anchored(&c[..2], &anchor),
        Err(RegistryError::AnchorMismatch)
    );
}

/// spike-T6a/T6c (RESULT.md T6a/T6c): a complete registry under the attacker's own key swapped
/// in, anchor untouched; refused at a lower counter and at the same counter.
#[test]
fn spike_t6a_t6c_swapped_registry_and_key_is_refused() {
    let (_, anchor) = victim();
    let attacker = sk(7);
    for n in [2, 3] {
        let swapped = chain_of(&attacker, 100, n);
        assert!(
            verify_chain(&swapped).is_ok(),
            "attacker chain is self-valid"
        );
        assert_eq!(
            verify_anchored(&swapped, &anchor),
            Err(RegistryError::AnchorMismatch),
            "attacker chain of {n} records"
        );
    }
}

/// spike-T6d (RESULT.md "Review finding R1-001", the splice forgery): the attacker's own chain
/// ends in a rotation whose key is the victim's public key. Every record verifies under the
/// previous key, and the victim's key matches, yet the victim's anchor (head digest) and pin
/// stay intact and must refuse it.
#[test]
fn spike_t6d_splice_forgery_with_victim_anchor_and_pin_is_refused() {
    let (victim_chain, anchor) = victim();
    let (a, v) = (sk(7), sk(1));
    let g = rec(1, [0; 32], 50, &a, &a);
    let r2 = rec(2, g.digest(), 51, &a, &a);
    let r3 = rec(3, r2.digest(), 52, &a, &a);
    let splice = rec(4, r3.digest(), 53, &v, &a); // rotation to the victim's key, attacker devices
    let spliced = vec![g, r2, r3, splice];

    let head = verify_chain(&spliced).expect("the splice is a valid chain by itself");
    assert_eq!(
        head.key(),
        &victim_chain[2].key,
        "the head key is the victim's"
    );
    assert_eq!(
        verify_anchored(&spliced, &anchor),
        Err(RegistryError::AnchorMismatch)
    );
    // The victim's pin (counter 3, anchored digest, victim key) does not accept it either.
    let pin = VerifiedHead::from_pinned(3, anchor, *sk(1).verifying_key());
    assert!(verify_extension(&pin, &spliced[3..]).is_err());
    assert!(verify_extension(&pin, &spliced).is_err());
}

// spike-T7 (deleted anchor): not applicable at verifier level: the anchor is a value the caller
// passes in, so "registry without anchor" is a caller/host load decision (exit 4), not a
// verifier result.

// spike-T8 (foreign anchor, attacker-only ACL): the ACL part is not applicable at verifier
// level: Keychain access control has no verifier meaning. The content part (an anchor that is
// not this chain's head) is covered by the next test.

/// spike-T8, content part: an anchor belonging to another chain is refused.
#[test]
fn spike_t8_foreign_anchor_value_is_refused() {
    let (c, _) = victim();
    let foreign = head_digest(&chain_of(&sk(7), 100, 3));
    assert_eq!(
        verify_anchored(&c, &foreign),
        Err(RegistryError::AnchorMismatch)
    );
}

/// spike-T11 (RESULT.md T11): key replacement, a record carrying the attacker's key signed by
/// the attacker's key, without the old key's signature, is refused as a wrong signer.
#[test]
fn spike_t11_key_replacement_without_old_key_signature_is_refused() {
    let (mut c, _) = victim();
    let attacker = sk(7);
    let r = rec(4, head_digest(&c), 9, &attacker, &attacker);
    c.push(r);
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::WrongSigner { index: 3 })
    );
}

/// spike-T12 (RESULT.md T12, T12d): a legitimate rotation (old key signs the new key) is
/// accepted and the head digest advances; the old anchor/pin no longer matches (re-pin needed),
/// and a stale pin is still extended by the chain from its key.
#[test]
fn spike_t12_legitimate_rotation_advances_the_anchor() {
    let (mut c, old_anchor) = victim();
    let pin = verify_chain(&c).unwrap();
    let (old, new) = (sk(1), sk(2));
    let rot = rec(4, head_digest(&c), 10, &new, &old);
    c.push(rot);
    let head = verify_anchored(&c, &head_digest(&c)).expect("rotation accepted");
    assert_eq!((head.counter(), *head.key()), (4, *new.verifying_key()));
    assert_ne!(head.digest(), &old_anchor);
    assert_eq!(
        verify_anchored(&c, &old_anchor),
        Err(RegistryError::AnchorMismatch),
        "old anchor/pin mismatches after rotation"
    );
    // T12d: the stale pin extends through the rotation and a change by the new key.
    let next = rec(5, head_digest(&c), 11, &new, &new);
    let tail = [c[3].clone(), next];
    let adv = verify_extension(&pin, &tail).unwrap();
    assert_eq!(adv.counter(), 5);
}

// spike-T14 re-pairing, T9b: writer/presence cases, listed under S12 but not in T11's scope.

/// spike-T13 (RESULT.md T13): everything wiped, no records: fails closed (nothing verifies, so
/// every device is unpaired), also against a present anchor (T13a).
#[test]
fn spike_t13_full_wipe_fails_closed() {
    let (_, anchor) = victim();
    assert_eq!(verify_chain(&[]), Err(RegistryError::Empty));
    assert_eq!(verify_anchored(&[], &anchor), Err(RegistryError::Empty));
}

/// S13: a registry edited after start is caught on the next load with no restart. The host
/// loaded it clean; the file is then edited; the same call on the next load refuses it.
#[test]
fn edited_registry_is_refused_on_next_load_without_restart() {
    let (c, anchor) = victim();
    assert!(verify_anchored(&c, &anchor).is_ok(), "clean at start");
    let mut edited = c.clone();
    edited[1].devices[3] ^= 1;
    assert!(
        verify_anchored(&edited, &anchor).is_err(),
        "edited, next load"
    );
    // Re-signed by a key that is not the signer: still refused.
    edited[1] = rec(2, c[0].digest(), 77, &sk(7), &sk(7));
    assert!(verify_anchored(&edited, &anchor).is_err());
    // Truncated by one record at the next load: refused too.
    assert!(verify_anchored(&c[..2], &anchor).is_err());
    assert!(verify_anchored(&c, &anchor).is_ok(), "original still loads");
}

/// S13: rollback, an older but valid chain against the current anchor.
#[test]
fn rollback_against_current_anchor_is_refused() {
    let c = chain_of(&sk(1), 0, 4);
    let current = head_digest(&c);
    for n in 1..4 {
        assert_eq!(
            verify_anchored(&c[..n], &current),
            Err(RegistryError::AnchorMismatch),
            "rollback to {n} records"
        );
    }
    assert!(verify_anchored(&c, &current).is_ok());
}

/// S13: a replaced anchor, the true chain against an anchor swapped for another value.
#[test]
fn replaced_anchor_is_refused() {
    let (c, anchor) = victim();
    let mut replaced = anchor;
    replaced[0] ^= 1;
    assert_eq!(
        verify_anchored(&c, &replaced),
        Err(RegistryError::AnchorMismatch)
    );
    assert_eq!(
        verify_anchored(&c, &[0; 32]),
        Err(RegistryError::AnchorMismatch)
    );
    assert!(verify_anchored(&c, &anchor).is_ok());
}
