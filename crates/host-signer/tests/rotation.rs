//! Rotation proof of possession of the new key.

use gentle_remote_host_signer::{
    ROTATION_POP_TAG, RotationError, Signer, SoftwareSigner, prove_rotation, rotation_challenge,
    verify_rotation_pop,
};

fn keys() -> (SoftwareSigner, SoftwareSigner) {
    (
        SoftwareSigner::from_secret_bytes(&[1; 32]).unwrap(),
        SoftwareSigner::from_secret_bytes(&[2; 32]).unwrap(),
    )
}

#[test]
fn challenge_layout_binds_domain_old_new_and_counter() {
    let (old, new) = keys();
    let c = rotation_challenge(&old.public_key(), &new.public_key(), 0x0102030405060708);
    assert_eq!(c.len(), ROTATION_POP_TAG.len() + 65 + 65 + 8);
    assert_eq!(
        &c[..ROTATION_POP_TAG.len()],
        b"gentle-remote/v1/rotation-pop"
    );
    let rest = &c[ROTATION_POP_TAG.len()..];
    assert_eq!(&rest[..65], &old.public_key());
    assert_eq!(&rest[65..130], &new.public_key());
    assert_eq!(&rest[130..], &[1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn good_proof_verifies() {
    let (old, new) = keys();
    let sig = prove_rotation(&new, &old.public_key(), 5).unwrap();
    verify_rotation_pop(&old.public_key(), &new.public_key(), 5, &sig).unwrap();
}

#[test]
fn proof_by_the_old_key_is_refused() {
    let (old, new) = keys();
    let sig = prove_rotation(&old, &old.public_key(), 5).unwrap();
    assert_eq!(
        verify_rotation_pop(&old.public_key(), &new.public_key(), 5, &sig),
        Err(RotationError::BadProof)
    );
}

#[test]
fn proof_for_another_new_key_is_refused() {
    let (old, new) = keys();
    let other = SoftwareSigner::from_secret_bytes(&[3; 32]).unwrap();
    let sig = prove_rotation(&other, &old.public_key(), 5).unwrap();
    assert_eq!(
        verify_rotation_pop(&old.public_key(), &new.public_key(), 5, &sig),
        Err(RotationError::BadProof)
    );
}

#[test]
fn proof_bound_to_another_new_key_cannot_be_replayed_for_it() {
    // new signs a challenge naming `other` as the new key: not a proof for `new`.
    let (old, new) = keys();
    let other = SoftwareSigner::from_secret_bytes(&[3; 32]).unwrap();
    let msg = rotation_challenge(&old.public_key(), &other.public_key(), 5);
    let sig = new.sign(&msg).unwrap();
    assert!(verify_rotation_pop(&old.public_key(), &other.public_key(), 5, &sig).is_err());
    assert!(verify_rotation_pop(&old.public_key(), &new.public_key(), 5, &sig).is_err());
}

#[test]
fn wrong_counter_is_refused() {
    let (old, new) = keys();
    let sig = prove_rotation(&new, &old.public_key(), 5).unwrap();
    for c in [4, 6, 0, u64::MAX] {
        assert_eq!(
            verify_rotation_pop(&old.public_key(), &new.public_key(), c, &sig),
            Err(RotationError::BadProof),
            "counter {c}"
        );
    }
}

#[test]
fn wrong_old_key_is_refused() {
    let (old, new) = keys();
    let other = SoftwareSigner::from_secret_bytes(&[3; 32]).unwrap();
    let sig = prove_rotation(&new, &old.public_key(), 5).unwrap();
    assert_eq!(
        verify_rotation_pop(&other.public_key(), &new.public_key(), 5, &sig),
        Err(RotationError::BadProof)
    );
}

#[test]
fn wrong_domain_is_refused() {
    let (old, new) = keys();
    let mut msg = rotation_challenge(&old.public_key(), &new.public_key(), 5);
    // Same fields, registry-record domain instead of the rotation one.
    msg[..ROTATION_POP_TAG.len()]
        .copy_from_slice(&b"gentle-remote/v1/registry-recorX"[..ROTATION_POP_TAG.len()]);
    let sig = new.sign(&msg).unwrap();
    assert_eq!(
        verify_rotation_pop(&old.public_key(), &new.public_key(), 5, &sig),
        Err(RotationError::BadProof)
    );
}

#[test]
fn high_s_and_garbage_proofs_are_refused() {
    let (old, new) = keys();
    let sig = prove_rotation(&new, &old.public_key(), 5).unwrap();
    let parsed = p256::ecdsa::Signature::from_slice(&sig).unwrap();
    let (r, s) = parsed.split_scalars();
    let high = p256::ecdsa::Signature::from_scalars(r, -*s)
        .unwrap()
        .to_bytes();
    let high: [u8; 64] = high.into();
    assert_eq!(
        verify_rotation_pop(&old.public_key(), &new.public_key(), 5, &high),
        Err(RotationError::BadProof)
    );
    assert_eq!(
        verify_rotation_pop(&old.public_key(), &new.public_key(), 5, &[0; 64]),
        Err(RotationError::BadProof)
    );
}

#[test]
fn invalid_old_key_point_with_a_valid_new_key_is_refused() {
    let (_, new) = keys();
    let mut bad = [0u8; 65];
    bad[0] = 0x04;
    assert_eq!(
        verify_rotation_pop(&bad, &new.public_key(), 5, &[1; 64]),
        Err(RotationError::BadKey)
    );
}

#[test]
fn invalid_new_key_point_is_refused() {
    let (old, _) = keys();
    let mut bad = [0u8; 65];
    bad[0] = 0x04;
    assert_eq!(
        verify_rotation_pop(&old.public_key(), &bad, 5, &[1; 64]),
        Err(RotationError::BadKey)
    );
}
