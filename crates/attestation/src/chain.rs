//! X.509 chain validation to a pinned root and key attestation extension extraction.

use std::time::SystemTime;

use der::asn1::AnyRef;
use der::{Decode, DecodePem, Encode, SliceReader, Tag, Tagged};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::{Attested, Error, RevocationList};

pub(crate) const MAX_CHAIN: usize = 8;
/// Android key attestation extension (KeyDescription), <https://source.android.com/docs/security/features/keystore/attestation>.
const ATTESTATION_OID: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");
const ECDSA_SHA256: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const RSA_SHA256: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

/// A trusted root, parsed once at `Verifier` construction.
pub(crate) struct PinnedRoot {
    der: Vec<u8>,
    cert: Certificate,
}

impl PinnedRoot {
    pub(crate) fn new(der: Vec<u8>) -> Option<Self> {
        let cert = Certificate::from_der(&der).ok()?;
        Some(Self { der, cert })
    }
}

/// Decode a pinned PEM constant; a corrupt constant is a build defect, caught at construction.
pub(crate) fn pem_to_der(pem: &str) -> Vec<u8> {
    let cert = Certificate::from_pem(pem.as_bytes()).expect("pinned root PEM is valid");
    cert.to_der().expect("pinned root re-encodes")
}

/// Verify `cert`'s signature with `issuer`'s public key (ECDSA P-256/SHA-256, P-384/SHA-384, RSA PKCS#1 v1.5/SHA-256).
fn signed_by(cert: &Certificate, issuer: &SubjectPublicKeyInfoOwned) -> bool {
    let tbs = cert.tbs_certificate();
    let (Ok(msg), Some(sig)) = (tbs.to_der(), cert.signature().as_bytes()) else {
        return false;
    };
    let alg = cert.signature_algorithm().oid;
    if tbs.signature().oid != alg {
        return false;
    }
    let key = issuer.subject_public_key.raw_bytes();
    match alg {
        ECDSA_SHA256 => {
            use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let ok = || -> Option<()> {
                let k = VerifyingKey::from_sec1_bytes(key).ok()?;
                k.verify(&msg, &Signature::from_der(sig).ok()?).ok()
            };
            ok().is_some()
        }
        ECDSA_SHA384 => {
            use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let ok = || -> Option<()> {
                let k = VerifyingKey::from_sec1_bytes(key).ok()?;
                k.verify(&msg, &Signature::from_der(sig).ok()?).ok()
            };
            ok().is_some()
        }
        RSA_SHA256 => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;
            let ok = || -> Option<()> {
                let k = rsa::PublicKey::from_public_key_der(&issuer.to_der().ok()?).ok()?;
                let sig = Signature::try_from(sig).ok()?;
                VerifyingKey::<sha2::Sha256>::new(k).verify(&msg, &sig).ok()
            };
            ok().is_some()
        }
        _ => false,
    }
}

/// Check a certificate's own signature against its own key (used on the pinned roots).
#[cfg(test)]
pub(crate) fn self_signature_ok(der: &[u8]) -> Result<(), Error> {
    let c = Certificate::from_der(der).map_err(|_| Error::Parse(0))?;
    signed_by(&c, c.tbs_certificate().subject_public_key_info())
        .then_some(())
        .ok_or(Error::BadSignature(0))
}

fn is_valid_ca(cert: &Certificate, below: usize) -> bool {
    let tbs = cert.tbs_certificate();
    let bc = matches!(tbs.get_extension::<BasicConstraints>(),
        Ok(Some((_, b))) if b.ca && b.path_len_constraint.is_none_or(|p| usize::from(p) >= below));
    let ku = match tbs.get_extension::<KeyUsage>() {
        Ok(None) => true,
        Ok(Some((_, k))) => k.key_cert_sign(),
        Err(_) => false,
    };
    bc && ku
}

/// Validate `chain_der` (leaf first) against `roots` (DER) at `now`, and every serial against `list`.
pub(crate) fn verify(
    chain_der: &[Vec<u8>],
    roots: &[PinnedRoot],
    list: &RevocationList,
    now: SystemTime,
) -> Result<Attested, Error> {
    if chain_der.is_empty() || chain_der.len() > MAX_CHAIN {
        return Err(Error::BadChainLength);
    }
    let mut path = Vec::new();
    for (i, d) in chain_der.iter().enumerate() {
        path.push(Certificate::from_der(d).map_err(|_| Error::Parse(i))?);
    }
    // Anchor: the last certificate is a pinned root (exact bytes), or carries the subject and
    // public key of one (a re-issued or superseded root: replaced by the pinned root, whose own
    // validity then applies), or is issued and signed by one.
    let last = chain_der.len() - 1;
    let tbs_last = path[last].tbs_certificate();
    let same_root = |r: &&PinnedRoot| {
        let t = r.cert.tbs_certificate();
        t.subject() == tbs_last.subject()
            && t.subject_public_key_info() == tbs_last.subject_public_key_info()
    };
    if roots.iter().any(|r| r.der == chain_der[last]) {
        // Exactly a pinned root.
    } else if let (true, Some(root)) = (last > 0, roots.iter().find(same_root)) {
        path[last] = root.cert.clone();
    } else {
        let issued = |r: &&PinnedRoot| {
            r.cert.tbs_certificate().subject() == tbs_last.issuer()
                && signed_by(
                    &path[last],
                    r.cert.tbs_certificate().subject_public_key_info(),
                )
        };
        let root = roots.iter().find(issued).ok_or(Error::UntrustedRoot)?;
        path.push(root.cert.clone());
    }
    for (i, c) in path.iter().enumerate() {
        let tbs = c.tbs_certificate();
        let v = tbs.validity();
        if now < v.not_before.to_system_time() || now > v.not_after.to_system_time() {
            return Err(Error::NotValid(i));
        }
        if list.is_listed(tbs.serial_number().as_bytes()) {
            return Err(Error::Revoked(i));
        }
        if i > 0 && !is_valid_ca(c, i - 1) {
            return Err(Error::NotCa(i));
        }
    }
    for (i, pair) in path.windows(2).enumerate() {
        if pair[0].tbs_certificate().issuer() != pair[1].tbs_certificate().subject() {
            return Err(Error::IssuerMismatch(i));
        }
        if !signed_by(
            &pair[0],
            pair[1].tbs_certificate().subject_public_key_info(),
        ) {
            return Err(Error::BadSignature(i));
        }
    }
    let leaf = path[0].tbs_certificate();
    let extension = leaf
        .extensions()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == ATTESTATION_OID))
        .ok_or(Error::NoAttestation)?
        .extn_value
        .as_bytes()
        .to_vec();
    let leaf_spki_der = leaf
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Error::Parse(0))?;
    Ok(Attested {
        extension,
        leaf_spki_der,
    })
}

/// `attestationChallenge`, the fifth field of KeyDescription (version, attestationSecurityLevel,
/// keymasterVersion, keymasterSecurityLevel, attestationChallenge, ...); later fields are T19's.
pub(crate) fn attested_challenge(extension: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = |_| Error::NoAttestation;
    let seq = AnyRef::from_der(extension).map_err(bad)?;
    if seq.tag() != Tag::Sequence {
        return Err(Error::NoAttestation);
    }
    let mut r = SliceReader::new(seq.value()).map_err(bad)?;
    for tag in [
        Tag::Integer,
        Tag::Enumerated,
        Tag::Integer,
        Tag::Enumerated,
        Tag::OctetString,
    ] {
        let field = AnyRef::decode(&mut r).map_err(bad)?;
        if field.tag() != tag {
            return Err(Error::NoAttestation);
        }
        if tag == Tag::OctetString {
            return Ok(field.value().to_vec());
        }
    }
    Err(Error::NoAttestation)
}
