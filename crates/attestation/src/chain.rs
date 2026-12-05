//! X.509 chain validation to a pinned root and key attestation extension extraction.
//!
//! Follows Google's verification rules:
//! <https://developer.android.com/privacy-and-security/security-key-attestation>
//! (revocation by lowercase-hex serial, the factory-key validity exception, and which
//! attestation extension may be trusted).

use std::time::SystemTime;

use der::asn1::AnyRef;
use der::{Decode, DecodePem, Encode, Reader, SliceReader, Tag, Tagged};
use sha2::Digest;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::{Attested, Error, RevocationList};

pub(crate) const MAX_CHAIN: usize = 8;
type Oid = der::oid::ObjectIdentifier;
/// Android key attestation extension (KeyDescription), <https://source.android.com/docs/security/features/keystore/attestation>.
const ATTESTATION_OID: Oid = Oid::new_unwrap("1.3.6.1.4.1.11129.2.1.17");
/// Provisioning information extension, present only in Remote Key Provisioning (RKP) chains.
const PROVISIONING_OID: Oid = Oid::new_unwrap("1.3.6.1.4.1.11129.2.1.30");
const ECDSA_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
const RSA_SHA256: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
const CURVE_P256: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
const CURVE_P384: Oid = Oid::new_unwrap("1.3.132.0.34");
/// The only critical extensions this verifier processes (RFC 5280 4.2.1.3 and 4.2.1.9).
const UNDERSTOOD_CRITICAL: [Oid; 2] = [
    Oid::new_unwrap("2.5.29.19"), // basicConstraints
    Oid::new_unwrap("2.5.29.15"), // keyUsage
];

/// A trusted root, parsed once at `Verifier` construction.
pub(crate) struct PinnedRoot {
    der: Vec<u8>,
    cert: Certificate,
    /// The factory-key exception (Google: "Expired factory keys: still trustworthy"): chains
    /// that are not RKP and end at this root are not checked for validity periods. This follows
    /// Google's rule G2 verbatim (factory-provisioned keys that chain to the legacy root stay
    /// trusted past expiry), and RKP chains are recognised exactly as Google does: they carry the
    /// provisioning information extension (see `PROVISIONING_OID`), judged on the presented
    /// certificates, not on the root. Only the
    /// pinned RSA root (subject SERIALNUMBER=f92009e853b6b045) is marked in production.
    factory_legacy: bool,
}

impl PinnedRoot {
    pub(crate) fn new(der: Vec<u8>, factory_legacy: bool) -> Option<Self> {
        let cert = Certificate::from_der(&der).ok()?;
        Some(Self {
            der,
            cert,
            factory_legacy,
        })
    }

    #[cfg(test)]
    pub(crate) fn factory_legacy(&self) -> bool {
        self.factory_legacy
    }
}

/// Decode a pinned PEM constant; a corrupt constant is a build defect, caught at construction.
pub(crate) fn pem_to_der(pem: &str) -> Vec<u8> {
    let cert = Certificate::from_pem(pem.as_bytes()).expect("pinned root PEM is valid");
    cert.to_der().expect("pinned root re-encodes")
}

/// The raw bytes of `tbsCertificate`, sliced out of the certificate's original DER: signatures
/// are over these bytes, never over a re-encoding of the parsed structure.
pub(crate) fn raw_tbs(der: &[u8]) -> Option<&[u8]> {
    let outer = AnyRef::from_der(der).ok()?;
    if outer.tag() != Tag::Sequence {
        return None;
    }
    let body = outer.value();
    let mut r = SliceReader::new(body).ok()?;
    let tbs = AnyRef::decode(&mut r).ok()?;
    if tbs.tag() != Tag::Sequence {
        return None;
    }
    body.get(..usize::try_from(r.position()).ok()?)
}

/// ECDSA over a message digest already computed with the hash the signature algorithm names.
/// X.509 pairs any ECDSA hash with any curve, so the digest and the issuer curve are
/// independent: `verify_prehash` reduces the digest to the curve order as FIPS 186 specifies
/// (leftmost bits when longer, zero padding when shorter). Anything but an id-ecPublicKey key on
/// P-256 or P-384 is refused.
fn ecdsa_verifies(issuer: &SubjectPublicKeyInfoOwned, digest: &[u8], sig: &[u8]) -> bool {
    let key = issuer.subject_public_key.raw_bytes();
    if ec_key_on(issuer, CURVE_P256) {
        use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
        VerifyingKey::from_sec1_bytes(key)
            .ok()
            .zip(Signature::from_der(sig).ok())
            .is_some_and(|(k, s)| k.verify_prehash(digest, &s).is_ok())
    } else if ec_key_on(issuer, CURVE_P384) {
        use p384::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
        VerifyingKey::from_sec1_bytes(key)
            .ok()
            .zip(Signature::from_der(sig).ok())
            .is_some_and(|(k, s)| k.verify_prehash(digest, &s).is_ok())
    } else {
        false
    }
}

/// An ECDSA issuer key must be an id-ecPublicKey key on exactly `curve`.
fn ec_key_on(issuer: &SubjectPublicKeyInfoOwned, curve: Oid) -> bool {
    issuer.algorithm.oid == EC_PUBLIC_KEY
        && issuer
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<Oid>().ok())
            == Some(curve)
}

/// Verify `cert` (whose original DER is `der`) with `issuer`'s public key: ecdsa-with-SHA256 or
/// ecdsa-with-SHA384 over a P-256 or a P-384 key (any pairing, see [`ecdsa_verifies`]), or RSA
/// PKCS#1 v1.5/SHA-256.
/// The signed bytes are the raw TBS slice of `der`.
pub(crate) fn signed_by(
    cert: &Certificate,
    der: &[u8],
    issuer: &SubjectPublicKeyInfoOwned,
) -> bool {
    let tbs = cert.tbs_certificate();
    let (Some(msg), Some(sig)) = (raw_tbs(der), cert.signature().as_bytes()) else {
        return false;
    };
    let alg = cert.signature_algorithm().oid;
    if tbs.signature().oid != alg {
        return false;
    }
    match alg {
        ECDSA_SHA256 => ecdsa_verifies(issuer, &sha2::Sha256::digest(msg), sig),
        ECDSA_SHA384 => ecdsa_verifies(issuer, &sha2::Sha384::digest(msg), sig),
        RSA_SHA256 => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;
            let ok = || -> Option<()> {
                let k = rsa::PublicKey::from_public_key_der(&issuer.to_der().ok()?).ok()?;
                let sig = Signature::try_from(sig).ok()?;
                VerifyingKey::<sha2::Sha256>::new(k).verify(msg, &sig).ok()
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
    signed_by(&c, der, c.tbs_certificate().subject_public_key_info())
        .then_some(())
        .ok_or(Error::BadSignature(0))
}

fn is_valid_ca(cert: &Certificate, below: usize) -> bool {
    let tbs = cert.tbs_certificate();
    let bc = matches!(tbs.get_extension::<BasicConstraints>(),
        Ok(Some((_, b))) if b.ca && b.path_len_constraint.is_none_or(|p| usize::from(p) >= below));
    // An absent keyUsage is unrestricted; one that does not decode is a rejection.
    let ku = match tbs.get_extension::<KeyUsage>() {
        Ok(None) => true,
        Ok(Some((_, k))) => k.key_cert_sign(),
        Err(_) => false,
    };
    bc && ku
}

/// RFC 5280 4.2: a critical extension this verifier does not process makes the certificate unusable.
pub(crate) fn has_unknown_critical_extension(cert: &Certificate) -> bool {
    cert.tbs_certificate().extensions().is_some_and(|exts| {
        exts.iter()
            .any(|e| e.critical && !UNDERSTOOD_CRITICAL.contains(&e.extn_id))
    })
}

fn count_extension(cert: &Certificate, oid: Oid) -> usize {
    cert.tbs_certificate()
        .extensions()
        .map_or(0, |exts| exts.iter().filter(|e| e.extn_id == oid).count())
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
    // Each certificate's original DER (the signed bytes come from it); the pinned root's own
    // DER replaces the presented one when the root is substituted below.
    let mut ders: Vec<&[u8]> = chain_der.iter().map(Vec::as_slice).collect();
    // RKP chains (any certificate carrying the provisioning information extension) always get
    // their validity periods checked. Judged on what was presented.
    let rkp = path
        .iter()
        .any(|c| count_extension(c, PROVISIONING_OID) > 0);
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
    let anchor = if let Some(root) = roots.iter().find(|r| r.der == chain_der[last]) {
        root // exactly a pinned root
    } else if let (true, Some(root)) = (last > 0, roots.iter().find(same_root)) {
        // The presented certificate is dropped for the pinned one, so its own revocation
        // status must be checked here.
        if list.is_listed(tbs_last.serial_number().as_bytes()) {
            return Err(Error::Revoked(last));
        }
        path[last] = root.cert.clone();
        ders[last] = &root.der;
        root
    } else {
        let issued = |r: &&PinnedRoot| {
            r.cert.tbs_certificate().subject() == tbs_last.issuer()
                && signed_by(
                    &path[last],
                    ders[last],
                    r.cert.tbs_certificate().subject_public_key_info(),
                )
        };
        let root = roots.iter().find(issued).ok_or(Error::UntrustedRoot)?;
        path.push(root.cert.clone());
        ders.push(&root.der);
        root
    };
    // Google: certificates chaining to the legacy factory root stay trusted whatever their
    // validity period, unless the chain is RKP; revocation is always checked.
    let check_validity = rkp || !anchor.factory_legacy;
    for (i, c) in path.iter().enumerate() {
        let tbs = c.tbs_certificate();
        let v = tbs.validity();
        if check_validity
            && (now < v.not_before.to_system_time() || now > v.not_after.to_system_time())
        {
            return Err(Error::NotValid(i));
        }
        if list.is_listed(tbs.serial_number().as_bytes()) {
            return Err(Error::Revoked(i));
        }
        if i > 0 {
            if !is_valid_ca(c, i - 1) {
                return Err(Error::NotCa(i));
            }
            // Deliberate deviation from RFC 5280, which rejects an unrecognised critical
            // extension on ANY certificate: only the CAs (i > 0) are checked. Device leaf
            // certificates may carry vendor critical extensions and Google's guidance does not
            // require rejecting them. Trust in the leaf rests on the chain and on the
            // attestation extension; the leaf is never used for path building. A test pins it.
            if has_unknown_critical_extension(c) {
                return Err(Error::UnknownCriticalExtension(i));
            }
        }
    }
    for (i, pair) in path.windows(2).enumerate() {
        if pair[0].tbs_certificate().issuer() != pair[1].tbs_certificate().subject() {
            return Err(Error::IssuerMismatch(i));
        }
        if !signed_by(
            &pair[0],
            ders[i],
            pair[1].tbs_certificate().subject_public_key_info(),
        ) {
            return Err(Error::BadSignature(i));
        }
    }
    // Google: do not assume the leaf carries the extension; only the first occurrence (the one
    // nearest the root) can be trusted, so more than one is refused outright, and with the
    // provisioning extension present the attestation extension must be in the very next
    // certificate (towards the leaf) from the provisioning one nearest the root.
    // The anchor (always last) is a root: it never carries an attestation, so it is not searched.
    //
    // Rejecting more than one attestation extension (`MultipleAttestation`) is DELIBERATELY
    // stricter than Google's "trust the nearest one to the root": we accept no chain whose
    // extra extensions we would have to ignore. A future attest-key chain (a leaf attested by
    // an intermediate that itself carries an attestation) would legitimately hold two, and this
    // rule would have to be revisited then.
    let issued = &path[..path.len() - 1];
    let total: usize = issued
        .iter()
        .map(|c| count_extension(c, ATTESTATION_OID))
        .sum();
    if total == 0 {
        return Err(Error::NoAttestation);
    }
    if total > 1 {
        return Err(Error::MultipleAttestation);
    }
    let carrier = issued
        .iter()
        .rposition(|c| count_extension(c, ATTESTATION_OID) > 0)
        .ok_or(Error::NoAttestation)?;
    if rkp {
        let provisioning = issued
            .iter()
            .rposition(|c| count_extension(c, PROVISIONING_OID) > 0);
        if provisioning != carrier.checked_add(1) {
            return Err(Error::ProvisioningMismatch);
        }
    }
    let tbs = path[carrier].tbs_certificate();
    let extension = tbs
        .extensions()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == ATTESTATION_OID))
        .ok_or(Error::NoAttestation)?
        .extn_value
        .as_bytes()
        .to_vec();
    let leaf_spki_der = tbs
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Error::Parse(carrier))?;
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
