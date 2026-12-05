//! ECDSA signature algorithm versus issuer curve: X.509 allows any hash with any curve, so
//! ecdsa-with-SHA256 and ecdsa-with-SHA384 are both accepted over both P-256 and P-384 keys.
//! rcgen only pairs P-256 with SHA-256 and P-384 with SHA-384, so the certificate is re-signed
//! by hand: the signature algorithm OID is patched in the TBS and the outer structure, the
//! TBS is hashed with the named digest and signed with a `SigningKey` of the issuer's curve.

use der::Decode;
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};
use sha2::{Digest, Sha256, Sha384};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use super::*;

/// DER of OBJECT IDENTIFIER 1.2.840.10045.4.3 up to the last arc (2 = SHA-256, 3 = SHA-384).
const ECDSA_OID_PREFIX: [u8; 9] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03];

#[derive(Clone, Copy, Debug)]
enum Curve {
    P256,
    P384,
}

#[derive(Clone, Copy, Debug)]
enum Hash {
    Sha256,
    Sha384,
}

enum Key {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap());
    } else {
        out.extend([0x82, u8::try_from(n >> 8).unwrap(), (n & 0xFF) as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// A key of `curve`, a self-signed certificate of it (the TBS to re-sign) and its SPKI.
fn issuer(curve: Curve) -> (Key, Vec<u8>, SubjectPublicKeyInfoOwned) {
    use p256::pkcs8::DecodePrivateKey;
    let alg = match curve {
        Curve::P256 => &PKCS_ECDSA_P256_SHA256,
        Curve::P384 => &PKCS_ECDSA_P384_SHA384,
    };
    let kp = KeyPair::generate_for(alg).unwrap();
    let pkcs8 = kp.serialize_der();
    let key = match curve {
        Curve::P256 => Key::P256(p256::ecdsa::SigningKey::from_pkcs8_der(&pkcs8).unwrap()),
        Curve::P384 => Key::P384(p384::ecdsa::SigningKey::from_pkcs8_der(&pkcs8).unwrap()),
    };
    let cert = ca_params("issuer", 1, IsCa::ExplicitNoCa)
        .self_signed(&kp)
        .unwrap();
    let der = cert.der().to_vec();
    let spki = x509_cert::Certificate::from_der(&der)
        .unwrap()
        .tbs_certificate()
        .subject_public_key_info()
        .clone();
    (key, der, spki)
}

/// `base` with its signature algorithm replaced by ecdsa-with-`named`, re-signed with `key`
/// over the digest of `signed_with`.
fn resign(base: &[u8], key: &Key, named: Hash, signed_with: Hash) -> Vec<u8> {
    resign_split(base, key, named, named, signed_with)
}

/// Like [`resign`], but the TBS (inner) names `inner` and the outer structure names `outer`.
fn resign_split(base: &[u8], key: &Key, inner: Hash, outer: Hash, signed_with: Hash) -> Vec<u8> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let arc = |h: Hash| match h {
        Hash::Sha256 => 2,
        Hash::Sha384 => 3,
    };
    let last = arc(outer);
    let mut d = base.to_vec();
    let mut patched = 0;
    for i in 0..d.len() - ECDSA_OID_PREFIX.len() {
        if d[i..i + ECDSA_OID_PREFIX.len()] == ECDSA_OID_PREFIX {
            // The first occurrence is in the TBS, the second in the outer structure.
            d[i + ECDSA_OID_PREFIX.len()] = if patched == 0 { arc(inner) } else { last };
            patched += 1;
        }
    }
    assert_eq!(
        patched, 2,
        "the OID appears in the TBS and the outer structure"
    );
    let tbs = chain::raw_tbs(&d).unwrap().to_vec();
    let digest: Vec<u8> = match signed_with {
        Hash::Sha256 => Sha256::digest(&tbs).to_vec(),
        Hash::Sha384 => Sha384::digest(&tbs).to_vec(),
    };
    let sig = match key {
        Key::P256(k) => {
            let s: p256::ecdsa::Signature = k.sign_prehash(&digest).unwrap();
            s.to_der().as_bytes().to_vec()
        }
        Key::P384(k) => {
            let s: p384::ecdsa::Signature = k.sign_prehash(&digest).unwrap();
            s.to_der().as_bytes().to_vec()
        }
    };
    let alg = tlv(0x30, &[ECDSA_OID_PREFIX.as_slice(), &[last]].concat());
    let bits = tlv(0x03, &[vec![0], sig].concat());
    tlv(0x30, &[tbs, alg, bits].concat())
}

fn verifies(der: &[u8], spki: &SubjectPublicKeyInfoOwned) -> bool {
    let cert = x509_cert::Certificate::from_der(der).unwrap();
    chain::signed_by(&cert, der, spki)
}

const COMBINATIONS: [(Curve, Hash); 4] = [
    (Curve::P256, Hash::Sha256),
    (Curve::P256, Hash::Sha384),
    (Curve::P384, Hash::Sha256),
    (Curve::P384, Hash::Sha384),
];

#[test]
fn both_ecdsa_hashes_verify_over_both_curves() {
    for (curve, hash) in COMBINATIONS {
        let (key, base, spki) = issuer(curve);
        let der = resign(&base, &key, hash, hash);
        assert!(verifies(&der, &spki), "{curve:?} with {hash:?}");
    }
}

#[test]
fn a_signature_by_another_key_or_over_another_hash_is_rejected() {
    for (curve, hash) in COMBINATIONS {
        let (key, base, spki) = issuer(curve);
        let (_, _, other_spki) = issuer(curve);
        let der = resign(&base, &key, hash, hash);
        assert!(
            !verifies(&der, &other_spki),
            "{curve:?} with {hash:?}: other key"
        );
        // The certificate names the other hash than the one the signature was made over.
        let other = match hash {
            Hash::Sha256 => Hash::Sha384,
            Hash::Sha384 => Hash::Sha256,
        };
        let mut swapped = resign(&base, &key, other, other);
        let sig_at = swapped.len() - 1;
        swapped[sig_at] ^= 1;
        assert!(!verifies(&swapped, &spki), "{curve:?}: corrupted signature");
    }
}

/// The algorithm OID names one hash but the signature was made over the other hash of the TBS:
/// rejected (`signed_by` false is `Error::BadSignature` in the chain walk), for both issuer
/// curves and both directions. The matching control verifies.
#[test]
fn a_signature_over_the_other_hash_than_the_named_one_is_rejected() {
    for (curve, named) in COMBINATIONS {
        let (key, base, spki) = issuer(curve);
        let actual = match named {
            Hash::Sha256 => Hash::Sha384,
            Hash::Sha384 => Hash::Sha256,
        };
        let bad = resign(&base, &key, named, actual);
        assert!(
            !verifies(&bad, &spki),
            "{curve:?} names {named:?}, signed over {actual:?}"
        );
        let good = resign(&base, &key, named, named);
        assert!(verifies(&good, &spki), "{curve:?} control {named:?}");
    }
}

/// The algorithm in the TBS and the one in the outer structure must be the same (RFC 5280
/// 4.1.1.2). The signature is valid over the hash the OUTER names, so only the match check
/// can reject it.
#[test]
fn outer_and_inner_signature_algorithms_must_match() {
    for (curve, inner) in COMBINATIONS {
        let (key, base, spki) = issuer(curve);
        let outer = match inner {
            Hash::Sha256 => Hash::Sha384,
            Hash::Sha384 => Hash::Sha256,
        };
        let bad = resign_split(&base, &key, inner, outer, outer);
        assert!(
            !verifies(&bad, &spki),
            "{curve:?}: inner {inner:?}, outer {outer:?}"
        );
        let good = resign_split(&base, &key, inner, inner, inner);
        assert!(verifies(&good, &spki), "{curve:?} control {inner:?}");
    }
}

#[test]
fn unknown_curves_and_non_ec_keys_are_still_rejected() {
    use der::Any;
    for (curve, hash) in COMBINATIONS {
        let (key, base, spki) = issuer(curve);
        let der = resign(&base, &key, hash, hash);
        let secp256k1 = der::oid::ObjectIdentifier::new_unwrap("1.3.132.0.10");
        let mut unknown = spki.clone();
        unknown.algorithm.parameters = Some(Any::encode_from(&secp256k1).unwrap());
        assert!(!verifies(&der, &unknown), "{curve:?}: unknown curve");
        let mut rsa = spki.clone();
        rsa.algorithm.oid = der::oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
        assert!(!verifies(&der, &rsa), "{curve:?}: RSA key");
        // The curve the key is NOT on.
        let other = match curve {
            Curve::P256 => "1.3.132.0.34",
            Curve::P384 => "1.2.840.10045.3.1.7",
        };
        let mut wrong = spki;
        wrong.algorithm.parameters =
            Some(Any::encode_from(&der::oid::ObjectIdentifier::new_unwrap(other)).unwrap());
        assert!(!verifies(&der, &wrong), "{curve:?}: wrong curve");
    }
}
