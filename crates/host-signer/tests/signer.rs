//! `Signer` output is accepted by the registry verifier; error shapes.

use gentle_remote_host_signer::{SignError, Signer, SoftwareSigner, der_to_raw_low_s};
use gentle_remote_registry::{Record, SIGNED_LEN, TAG, verify_chain};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

fn first_record(signer: &dyn Signer, devices: [u8; 32]) -> Record {
    let key = VerifyingKey::from_sec1_bytes(&signer.public_key()).unwrap();
    let mut rec = Record {
        counter: 1,
        prev: [0; 32],
        devices,
        key,
        signature: [0; 64],
    };
    let encoded = rec.encode();
    rec.signature = signer.sign(&encoded[..SIGNED_LEN]).unwrap();
    rec
}

#[test]
fn software_signature_is_accepted_by_the_registry_verifier() {
    let s = SoftwareSigner::generate();
    let rec = first_record(&s, [7; 32]);
    assert_eq!(&rec.encode()[..32], TAG);
    let head = verify_chain(&[rec]).expect("registry accepts the signer's output");
    assert_eq!(head.counter(), 1);
}

#[test]
fn signatures_are_always_low_s() {
    let s = SoftwareSigner::generate();
    for i in 0..64u8 {
        let raw = s.sign(&[i; 5]).unwrap();
        let sig = Signature::from_slice(&raw).unwrap();
        assert_eq!(sig.normalize_s(), sig, "high-S signature for message {i}");
    }
}

#[test]
fn public_key_is_uncompressed_and_stable() {
    let s = SoftwareSigner::from_secret_bytes(&[9; 32]).unwrap();
    let pk = s.public_key();
    assert_eq!(pk[0], 0x04);
    assert_eq!(pk, s.public_key());
    assert!(VerifyingKey::from_sec1_bytes(&pk).is_ok());
}

#[test]
fn zero_secret_is_refused() {
    assert!(matches!(
        SoftwareSigner::from_secret_bytes(&[0; 32]),
        Err(SignError::Malformed)
    ));
}

#[test]
fn der_signature_is_converted_to_raw_low_s() {
    let sk = SigningKey::from_slice(&[3; 32]).unwrap();
    let vk = VerifyingKey::from(&sk);
    for i in 0..32u8 {
        let msg = [i; 9];
        let sig: Signature = p256::ecdsa::signature::Signer::sign(&sk, &msg);
        // Feed the high-S twin as DER: the conversion must normalise it.
        let (r, s) = sig.split_scalars();
        let high = Signature::from_scalars(r, -*s).unwrap();
        let raw = der_to_raw_low_s(high.to_der().as_bytes()).unwrap();
        let out = Signature::from_slice(&raw).unwrap();
        assert_eq!(out.normalize_s(), out);
        p256::ecdsa::signature::Verifier::verify(&vk, &msg, &out).unwrap();
    }
}

#[test]
fn garbage_der_is_malformed() {
    assert!(matches!(
        der_to_raw_low_s(&[1, 2, 3]),
        Err(SignError::Malformed)
    ));
}

#[test]
fn error_variants_render_without_key_material() {
    assert_eq!(
        SignError::PresenceNotGiven.to_string(),
        "user presence not given"
    );
    assert_eq!(SignError::Cancelled.to_string(), "signing cancelled");
    assert_eq!(
        SignError::Unavailable("no enclave".into()).to_string(),
        "hardware signer unavailable: no enclave"
    );
    assert_eq!(
        SignError::Internal("key derivation failed").to_string(),
        "signing key unavailable: key derivation failed"
    );
    assert_eq!(
        SignError::WeakKdfParams.to_string(),
        "key file KDF parameters are outside the allowed range"
    );
    assert_eq!(
        SignError::UnsupportedKdfParams.to_string(),
        "unsupported key file KDF parameters for version 1"
    );
    let io = SignError::from(std::io::Error::other("disk"));
    assert!(matches!(io, SignError::Io(_)));
}
