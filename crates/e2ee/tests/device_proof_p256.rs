use gentle_remote_e2ee::{
    DeviceKey, Error, Hello, Purpose, Ready, Transport, Zeroizing, authenticate_device,
    sign_device_proof, transcript,
};
use p256::ecdsa::{Signature, signature::Signer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[path = "support/connection_keys.rs"]
mod connection_keys;

fn reference() -> Value {
    let transcript = transcript(
        &Hello {
            client_public_key: [1; 32],
            client_nonce: [2; 32],
            transport: Transport::Direct,
        },
        &Ready {
            desktop_public_key: [3; 32],
            client_nonce: [2; 32],
            desktop_nonce: [4; 32],
            transport: Transport::Direct,
        },
    );
    let hash: [u8; 32] = Sha256::digest(&transcript).into();
    let prefix = b"gentle-remote/v1/device-proof-p256\0auth\0";
    let message = [prefix.as_slice(), &hash].concat();
    let key = connection_keys::signing_key(1);
    let spki = *connection_keys::public_key(&key).as_bytes();
    let signature = connection_keys::proof(&key, &hash);
    let sign = |prefix: &[u8]| {
        let sig: Signature = key.sign(&[prefix, &hash].concat());
        sig.normalize_s().to_der().as_bytes().to_vec()
    };
    let sig = Signature::from_der(&signature).unwrap();
    let (r, s) = sig.split_scalars();
    let high = Signature::from_scalars(r, -*s).unwrap();
    let mut trailing = signature.clone();
    trailing.push(0);
    let noncanonical = [&[0x30, 0x81][..], &signature[1..]].concat();
    let mut rebound = hash;
    rebound[0] ^= 1;
    let seed = Zeroizing::new([7; 32]);
    let ed_public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let mut off_curve = spki;
    off_curve[27..].fill(0);
    let mut wrong_algorithm = spki;
    wrong_algorithm[12] = 2; // Change id-ecPublicKey's final OID arc at the same encoded width.
    let mut spki_trailing = spki.to_vec();
    spki_trailing.push(0);
    // DER SPKI of the uncompressed secp256k1 generator; it is not a P-256 point.
    let wrong_curve = concat!(
        "3056301006072a8648ce3d020106052b8104000a03420004",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    );
    json!({
        "spki": hex::encode(spki), "transcript": hex::encode(transcript), "hash": hex::encode(hash),
        "message": hex::encode(message), "signature": hex::encode(&signature),
        "reject": {
            "wrong_purpose": {"signature": hex::encode(sign(b"gentle-remote/v1/device-proof-p256\0redeem\0"))},
            "wrong_domain": {"signature": hex::encode(sign(b"orca-device-proof/v1\0auth\0"))},
            "wrong_transcript": {"hash": hex::encode(rebound)},
            "wrong_key": {"spki": hex::encode(connection_keys::public_key(&connection_keys::signing_key(2)).as_bytes())},
            "high_s": {"signature": hex::encode(high.to_der().as_bytes())},
            "malformed_der": {"signature": "3006020100020100"},
            "noncanonical_der": {"signature": hex::encode(noncanonical)},
            "raw_signature": {"signature": hex::encode(sig.to_bytes())},
            "truncated_signature": {"signature": hex::encode(&signature[..signature.len() - 1])},
            "trailing_signature": {"signature": hex::encode(trailing)},
            "ed25519_legacy": {"spki": hex::encode(ed_public), "signature": hex::encode(sign_device_proof(&seed, Purpose::Auth, &hash))},
            "wrong_curve": {"spki": wrong_curve},
            "wrong_algorithm": {"spki": hex::encode(wrong_algorithm)},
            "off_curve": {"spki": hex::encode(off_curve)},
            "truncated_spki": {"spki": hex::encode(&spki[..spki.len() - 1])},
            "trailing_spki": {"spki": hex::encode(spki_trailing)}
        }
    })
}

#[test]
fn rejects_off_curve_point_in_canonical_p256_spki() {
    let vector: Value =
        serde_json::from_str(include_str!("../../../docs/vectors/device-proof-p256.json")).unwrap();
    let spki = hex::decode(
        vector["reject"]["off_curve"]["spki"]
            .as_str()
            .expect("off-curve vector is missing"),
    )
    .unwrap();
    let valid_spki = hex::decode(vector["spki"].as_str().unwrap()).unwrap();
    // The 27-byte header includes the uncompressed point marker. Only X and Y differ.
    assert_eq!(spki.len(), valid_spki.len());
    assert!(spki[..27] == valid_spki[..27]);
    assert!(spki[27..] == [0; 64]);
    assert_eq!(DeviceKey::from_spki(&spki), Err(Error::BadDeviceProof));
}

#[test]
fn pinned_rfc6979_vectors() {
    let vector: Value =
        serde_json::from_str(include_str!("../../../docs/vectors/device-proof-p256.json")).unwrap();
    assert!(vector == reference(), "deterministic vector changed");
    let bytes = |case: &Value, name: &str| {
        hex::decode(
            case[name]
                .as_str()
                .or_else(|| vector[name].as_str())
                .unwrap(),
        )
        .unwrap()
    };
    let base = Value::Null;
    let spki = bytes(&base, "spki");
    let hash = bytes(&base, "hash").try_into().unwrap();
    let key = authenticate_device(&hash, &spki, &bytes(&base, "signature")).unwrap();
    assert!(key.as_bytes().as_slice() == spki);
    let unexpected: Vec<_> = vector["reject"]
        .as_object()
        .unwrap()
        .iter()
        .filter_map(|(name, case)| {
            let result = authenticate_device(
                &bytes(case, "hash").try_into().unwrap(),
                &bytes(case, "spki"),
                &bytes(case, "signature"),
            );
            (result != Err(Error::BadDeviceProof)).then_some(name)
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "unexpected proof results: {unexpected:?}"
    );
}

// Probe from the independent T33a verification: scalar boundaries and the
// compressed SEC1 encoding of the fixture point must both be refused.
#[test]
fn rejects_scalar_boundaries_and_compressed_form_of_the_same_key() {
    let vector: Value =
        serde_json::from_str(include_str!("../../../docs/vectors/device-proof-p256.json")).unwrap();
    let bytes = |field: &str| hex::decode(vector[field].as_str().unwrap()).unwrap();
    let hash: [u8; 32] = bytes("hash").try_into().unwrap();
    let spki = bytes("spki");
    let proof = bytes("signature");
    assert!(authenticate_device(&hash, &spki, &proof).is_ok());

    let order = concat!(
        "ffffffff00000000ffffffffffffffff",
        "bce6faada7179e84f3b9cac2fc632551"
    );
    for encoded in [
        "3006020100020101".to_owned(),      // r = 0
        "3006020101020100".to_owned(),      // s = 0
        "3006020180020101".to_owned(),      // negative r
        "300702020001020101".to_owned(),    // redundant padding
        format!("3026022100{order}020101"), // r = n
        format!("3026020101022100{order}"), // s = n
    ] {
        assert_eq!(
            authenticate_device(&hash, &spki, &hex::decode(&encoded).unwrap()),
            Err(Error::BadDeviceProof),
            "unexpected result for {encoded}"
        );
    }

    let mut compressed =
        hex::decode("3039301306072a8648ce3d020106082a8648ce3d030107032200").unwrap();
    compressed.push(2 | (spki[90] & 1));
    compressed.extend_from_slice(&spki[27..59]);
    assert_eq!(
        DeviceKey::from_spki(&compressed),
        Err(Error::BadDeviceProof)
    );
    assert_eq!(
        authenticate_device(&hash, &compressed, &proof),
        Err(Error::BadDeviceProof)
    );
}
