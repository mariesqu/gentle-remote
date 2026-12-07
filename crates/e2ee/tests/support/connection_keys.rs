//! Fixture-only deterministic P-256 signing shared by the host tests.
use gentle_remote_e2ee::DeviceKey;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::EncodePublicKey;

pub fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

pub fn public_key(key: &SigningKey) -> DeviceKey {
    let spki = key.verifying_key().to_public_key_der().unwrap();
    DeviceKey::from_spki(spki.as_bytes()).unwrap()
}

pub fn proof(key: &SigningKey, hash: &[u8; 32]) -> Vec<u8> {
    let message = [
        b"gentle-remote/v1/device-proof-p256\0auth\0".as_slice(),
        hash,
    ]
    .concat();
    let signature: Signature = key.sign(&message);
    signature.normalize_s().to_der().as_bytes().to_vec()
}
