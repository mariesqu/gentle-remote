//! KeyDescription authorization checks (EPIC-3 T19; S3, S16, S23).
//!
//! Schema: <https://source.android.com/docs/security/features/keystore/attestation#schema>.
//! `KeyDescription ::= SEQUENCE { attestationVersion INTEGER, attestationSecurityLevel ENUMERATED,
//! keyMintVersion INTEGER, keyMintSecurityLevel ENUMERATED, attestationChallenge OCTET STRING,
//! uniqueId OCTET STRING, softwareEnforced AuthorizationList, hardwareEnforced AuthorizationList }`.
//! Every AuthorizationList field is `[tag] EXPLICIT`; tags are stable across versions, so unknown
//! ones are skipped. attestationVersion 3 (keymaster 4) and later are accepted: 3, 4 (KeyMint 1),
//! 100, 200, 300, 400. Only `hardwareEnforced` is read, except `attestationApplicationId` (709): the
//! keystore service inserts it into `softwareEnforced`, so it is taken from there when the
//! hardware one is absent. For every key, `origin` (702) must be GENERATED (0) and the hardware
//! `rootOfTrust` (704) must show a Verified, locked boot. Trailing data is rejected everywhere and
//! INTEGERs must be minimally encoded.
//! `RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN,
//! verifiedBootState ENUMERATED, verifiedBootHash OCTET STRING OPTIONAL }`.

use std::collections::BTreeSet;

use der::asn1::AnyRef;
use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::Attested;

const MIN_VERSION: i64 = 3;
const EC_ALGORITHM: i64 = 3;
const P256_CURVE: i64 = 1;
const P256_KEY_SIZE: i64 = 256;
/// Real lists hold about ten elements; the cap bounds the work an attacker-chosen one costs.
const MAX_LIST_ELEMENTS: usize = 128;
const SIGN: i64 = 2;
const ORIGIN_GENERATED: i64 = 0;
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";

/// The Gentle Mobile identity the attestation must name (configuration, not hard-coded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedApp {
    pub package_name: String,
    /// Allowed SHA-256 digests of the app signing certificate.
    pub cert_digests: Vec<[u8; 32]>,
}

/// Where the key lives; the lower of the attestation and keymaster levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityLevel {
    TrustedEnvironment,
    StrongBox,
}

/// Proof that an attestation was verified for exactly one key at one security level.
///
/// The fields are private and the only constructor is inside this module, so a struct literal
/// outside the attestation crate does not compile. The guarantee: a `VerifiedKey` exists only
/// after `Verifier::verify_registration` (chain and challenge) and `verify_key_properties` both
/// passed, and its point is derived from the registration key that `check_key` proved equal to
/// the attested one, so it cannot be attached to a different key.
///
/// ```compile_fail,E0451
/// let _ = gentle_remote_attestation::VerifiedKey {
///     sec1: [4; 65],
///     level: gentle_remote_attestation::SecurityLevel::StrongBox,
/// };
/// ```
///
/// Rustdoc on stable does not enforce the pinned error code (a wrong code still passes), so the
/// snippet above must have privacy as its only possible error. This sibling compiles the same
/// items (the public type, `SecurityLevel::StrongBox`, a `[u8; 65]` and the accessors):
///
/// ```
/// fn _same_items(k: &gentle_remote_attestation::VerifiedKey)
///     -> ([u8; 65], gentle_remote_attestation::SecurityLevel)
/// {
///     (*k.sec1(), k.security_level())
/// }
/// let _ = ([4u8; 65], gentle_remote_attestation::SecurityLevel::StrongBox);
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedKey {
    sec1: [u8; 65],
    level: SecurityLevel,
}

impl VerifiedKey {
    /// The 65-byte uncompressed SEC1 point of the attested P-256 key.
    pub fn sec1(&self) -> &[u8; 65] {
        &self.sec1
    }

    pub fn security_level(&self) -> SecurityLevel {
        self.level
    }
}

impl std::fmt::Debug for VerifiedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedKey")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

/// What a verified attestation proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyProperties {
    pub security_level: SecurityLevel,
    pub attestation_version: u32,
    /// The proof, carrying the exact key and level; it cannot be built outside this crate.
    pub verified: VerifiedKey,
}

/// One variant per rule; every one means: register nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthzError {
    #[error("the KeyDescription is malformed")]
    Malformed,
    #[error("attestation version is below 3")]
    UnsupportedVersion,
    #[error("attestationSecurityLevel is not TrustedEnvironment or StrongBox")]
    AttestationSecurityLevel,
    #[error("keymasterSecurityLevel is not TrustedEnvironment or StrongBox")]
    KeymasterSecurityLevel,
    #[error("purpose is not exactly {{SIGN}} in hardwareEnforced")]
    Purpose,
    #[error("algorithm is not EC in hardwareEnforced")]
    Algorithm,
    #[error("curve is not P-256 in hardwareEnforced")]
    Curve,
    #[error("noAuthRequired is present: the key is not authentication-bound")]
    NoAuthRequired,
    #[error("userAuthType is missing or zero")]
    UserAuthType,
    #[error("authTimeout is not 0: not per-use authentication")]
    AuthTimeout,
    #[error("attested package name is not the expected one")]
    PackageName,
    #[error("key origin is not GENERATED in hardwareEnforced")]
    NotGenerated,
    #[error("hardware rootOfTrust is missing or not a Verified, locked boot")]
    UnverifiedBoot,
    #[error("attested signing certificate digest is not an allowed one")]
    CertDigest,
    #[error("attested key is not the registration key")]
    KeyMismatch,
    #[error("connection key must not require user authentication or an unlocked device")]
    ConnectionAuthentication,
}

use AuthzError::Malformed as Bad;

/// Check the attested key's properties against the policy. Fails closed.
pub fn verify_key_properties(
    attested: &Attested,
    expected: &ExpectedApp,
    registration_spki: &[u8],
) -> Result<KeyProperties, AuthzError> {
    verify_properties(attested, expected, registration_spki, KeyPolicy::Approval)
}

enum KeyPolicy {
    Approval,
    Connection,
}

pub(crate) fn verify_connection_properties(
    attested: &Attested,
    expected: &ExpectedApp,
    proof_spki: &[u8],
) -> Result<(), AuthzError> {
    if attested.leaf_spki_der() != proof_spki {
        return Err(AuthzError::KeyMismatch);
    }
    verify_properties(attested, expected, proof_spki, KeyPolicy::Connection).map(|_| ())
}

fn verify_properties(
    attested: &Attested,
    expected: &ExpectedApp,
    registration_spki: &[u8],
    policy: KeyPolicy,
) -> Result<KeyProperties, AuthzError> {
    let seq = AnyRef::from_der(attested.extension()).map_err(|_| Bad)?;
    if seq.tag() != Tag::Sequence {
        return Err(Bad);
    }
    let mut r = SliceReader::new(seq.value()).map_err(|_| Bad)?;
    let mut next = |tag: Tag| -> Result<AnyRef<'_>, AuthzError> {
        let f = AnyRef::decode(&mut r).map_err(|_| Bad)?;
        if f.tag() == tag { Ok(f) } else { Err(Bad) }
    };
    let version = int(next(Tag::Integer)?)?;
    let att_level = int(next(Tag::Enumerated)?)?;
    next(Tag::Integer)?;
    let km_level = int(next(Tag::Enumerated)?)?;
    next(Tag::OctetString)?;
    next(Tag::OctetString)?;
    let software = next(Tag::Sequence)?;
    let hardware = next(Tag::Sequence)?;
    if !r.is_finished() {
        return Err(Bad);
    }

    const KEYMASTER4_VERSIONS: [i64; 2] = [3, 4];
    if version < MIN_VERSION {
        return Err(AuthzError::UnsupportedVersion);
    }
    let level = |v: i64, e| match v {
        1 => Ok(SecurityLevel::TrustedEnvironment),
        2 => Ok(SecurityLevel::StrongBox),
        _ => Err(e),
    };
    let att = level(att_level, AuthzError::AttestationSecurityLevel)?;
    let km = level(km_level, AuthzError::KeymasterSecurityLevel)?;

    let list = AuthList::parse(hardware.value())?;
    if list.purpose != Some(vec![SIGN]) {
        return Err(AuthzError::Purpose);
    }
    if list.algorithm != Some(EC_ALGORITHM) {
        return Err(AuthzError::Algorithm);
    }
    // Keymaster 4 and 4.1 (attestation versions 3 and 4) may omit ecCurve: then a 256-bit
    // hardware keySize is accepted, and `check_key` proves the key is P-256 by comparing it with
    // the registration key. KeyMint (version 100 and later) always reports the curve, and no
    // other version may omit it.
    let curve_ok = match list.curve {
        Some(c) => c == P256_CURVE,
        None => KEYMASTER4_VERSIONS.contains(&version) && list.key_size == Some(P256_KEY_SIZE),
    };
    if !curve_ok {
        return Err(AuthzError::Curve);
    }
    // Approval keeps its existing parser and policy. Connection auth restrictions must
    // be absent in both authorization lists, with noAuthRequired enforced in hardware.
    let software_list = match policy {
        KeyPolicy::Approval => {
            if list.no_auth_required {
                return Err(AuthzError::NoAuthRequired);
            }
            if !matches!(list.user_auth_type, Some(t) if t != 0) {
                return Err(AuthzError::UserAuthType);
            }
            if !matches!(list.auth_timeout, None | Some(0)) {
                return Err(AuthzError::AuthTimeout);
            }
            None
        }
        KeyPolicy::Connection => {
            let sw = AuthList::parse(software.value())?;
            if !list.no_auth_required || list.requires_auth() || sw.requires_auth() {
                return Err(AuthzError::ConnectionAuthentication);
            }
            Some(sw)
        }
    };
    if list.origin != Some(ORIGIN_GENERATED) {
        return Err(AuthzError::NotGenerated);
    }
    check_boot(list.root_of_trust)?;
    let app_id = match list.app_id {
        Some(a) => a,
        None => match software_list {
            Some(sw) => sw.app_id,
            None => AuthList::parse(software.value())?.app_id,
        }
        .ok_or(AuthzError::PackageName)?,
    };
    check_app_id(app_id, expected)?;
    let sec1 = check_key(attested.leaf_spki_der(), registration_spki)?;
    let security_level = att.min(km);
    Ok(KeyProperties {
        security_level,
        attestation_version: u32::try_from(version).map_err(|_| Bad)?,
        verified: VerifiedKey {
            sec1,
            level: security_level,
        },
    })
}

/// The fields of hardwareEnforced this policy reads.
#[derive(Default)]
struct AuthList<'a> {
    purpose: Option<Vec<i64>>,
    algorithm: Option<i64>,
    key_size: Option<i64>,
    curve: Option<i64>,
    no_auth_required: bool,
    user_auth_type: Option<i64>,
    auth_timeout: Option<i64>,
    unlocked_device_required: bool,
    origin: Option<i64>,
    app_id: Option<&'a [u8]>,
    root_of_trust: Option<&'a [u8]>,
}

impl<'a> AuthList<'a> {
    fn requires_auth(&self) -> bool {
        self.user_auth_type.is_some()
            || self.auth_timeout.is_some()
            || self.unlocked_device_required
    }

    fn parse(bytes: &'a [u8]) -> Result<Self, AuthzError> {
        let mut r = SliceReader::new(bytes).map_err(|_| Bad)?;
        let (mut out, mut seen) = (Self::default(), BTreeSet::<u32>::new());
        while !r.is_finished() {
            let f = AnyRef::decode(&mut r).map_err(|_| Bad)?;
            let Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(n),
            } = f.tag()
            else {
                return Err(Bad);
            };
            if seen.len() >= MAX_LIST_ELEMENTS || !seen.insert(n) {
                return Err(Bad); // too long, or a duplicated tag (ambiguous)
            }
            let inner = || AnyRef::from_der(f.value()).map_err(|_| Bad);
            match n {
                1 => out.purpose = Some(int_set(inner()?)?),
                2 => out.algorithm = Some(int(inner()?)?),
                3 => out.key_size = Some(int(inner()?)?),
                10 => out.curve = Some(int(inner()?)?),
                503 => {
                    if !inner()?.is_null() {
                        return Err(Bad);
                    }
                    out.no_auth_required = true;
                }
                504 => out.user_auth_type = Some(int(inner()?)?),
                505 => out.auth_timeout = Some(int(inner()?)?),
                509 => out.unlocked_device_required = true,
                702 => out.origin = Some(int(inner()?)?),
                704 => out.root_of_trust = Some(f.value()),
                709 => {
                    let o = inner()?;
                    if o.tag() != Tag::OctetString {
                        return Err(Bad);
                    }
                    out.app_id = Some(o.value());
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

/// The hardware rootOfTrust must say: boot Verified (0) and device locked.
fn check_boot(root: Option<&[u8]>) -> Result<(), AuthzError> {
    use AuthzError::UnverifiedBoot as Unv;
    let seq = AnyRef::from_der(root.ok_or(Unv)?).map_err(|_| Unv)?;
    let mut r = SliceReader::new(seq.value()).map_err(|_| Unv)?;
    let key = AnyRef::decode(&mut r).map_err(|_| Unv)?;
    let locked = AnyRef::decode(&mut r).map_err(|_| Unv)?;
    let state = AnyRef::decode(&mut r).map_err(|_| Unv)?;
    if !r.is_finished() {
        // Only the optional verifiedBootHash may follow, and then nothing.
        let hash = AnyRef::decode(&mut r).map_err(|_| Unv)?;
        if hash.tag() != Tag::OctetString || !r.is_finished() {
            return Err(Unv);
        }
    }
    let shape = [
        Tag::Sequence,
        Tag::OctetString,
        Tag::Boolean,
        Tag::Enumerated,
    ];
    if [seq.tag(), key.tag(), locked.tag(), state.tag()] != shape {
        return Err(Unv);
    }
    if locked.value() != [0xFF] || int(state).map_err(|_| Unv)? != 0 {
        return Err(Unv);
    }
    Ok(())
}

fn int(a: AnyRef<'_>) -> Result<i64, AuthzError> {
    if !matches!(a.tag(), Tag::Integer | Tag::Enumerated) {
        return Err(Bad);
    }
    let v = a.value();
    if v.is_empty() || v.len() > 8 {
        return Err(Bad);
    }
    // DER minimal form: no redundant leading 0x00 or 0xFF octet.
    if v.len() > 1 && ((v[0] == 0 && v[1] & 0x80 == 0) || (v[0] == 0xFF && v[1] & 0x80 != 0)) {
        return Err(Bad);
    }
    let seed = if v[0] & 0x80 != 0 { -1i64 } else { 0 };
    Ok(v.iter().fold(seed, |acc, b| (acc << 8) | i64::from(*b)))
}

fn int_set(a: AnyRef<'_>) -> Result<Vec<i64>, AuthzError> {
    if a.tag() != Tag::Set {
        return Err(Bad);
    }
    let mut r = SliceReader::new(a.value()).map_err(|_| Bad)?;
    let mut out = Vec::new();
    while !r.is_finished() {
        out.push(int(AnyRef::decode(&mut r).map_err(|_| Bad)?)?);
    }
    Ok(out)
}

/// `AttestationApplicationId ::= SEQUENCE { package_infos SET OF SEQUENCE { package_name
/// OCTET STRING, version INTEGER }, signature_digests SET OF OCTET STRING }`. Interpretation: the
/// one package must be the expected one (a shared UID with other packages is rejected) and every
/// signing digest must be allowed (none unknown, at least one).
fn check_app_id(bytes: &[u8], expected: &ExpectedApp) -> Result<(), AuthzError> {
    let seq = AnyRef::from_der(bytes).map_err(|_| Bad)?;
    let mut r = SliceReader::new(seq.value()).map_err(|_| Bad)?;
    let (pkgs, digests) = (
        AnyRef::decode(&mut r).map_err(|_| Bad)?,
        AnyRef::decode(&mut r).map_err(|_| Bad)?,
    );
    if seq.tag() != Tag::Sequence
        || pkgs.tag() != Tag::Set
        || digests.tag() != Tag::Set
        || !r.is_finished()
    {
        return Err(Bad);
    }
    let mut p = SliceReader::new(pkgs.value()).map_err(|_| Bad)?;
    let info = AnyRef::decode(&mut p).map_err(|_| Bad)?;
    let mut i = SliceReader::new(info.value()).map_err(|_| Bad)?;
    let name = AnyRef::decode(&mut i).map_err(|_| Bad)?;
    let version = AnyRef::decode(&mut i).map_err(|_| Bad)?;
    if info.tag() != Tag::Sequence
        || name.tag() != Tag::OctetString
        || version.tag() != Tag::Integer
        || !i.is_finished()
    {
        return Err(Bad);
    }
    int(version)?; // minimal encoding, like every other INTEGER
    if !p.is_finished() || name.value() != expected.package_name.as_bytes() {
        return Err(AuthzError::PackageName);
    }
    let mut d = SliceReader::new(digests.value()).map_err(|_| Bad)?;
    let mut any = false;
    while !d.is_finished() {
        let s = AnyRef::decode(&mut d).map_err(|_| Bad)?;
        if s.tag() != Tag::OctetString || !expected.cert_digests.iter().any(|c| c[..] == *s.value())
        {
            return Err(AuthzError::CertDigest);
        }
        any = true;
    }
    if any {
        Ok(())
    } else {
        Err(AuthzError::CertDigest)
    }
}

/// Both keys must be P-256 SPKIs and equal as curve points; returns that point, uncompressed.
fn check_key(attested: &[u8], registered: &[u8]) -> Result<[u8; 65], AuthzError> {
    let point = |der: &[u8]| -> Option<p256::PublicKey> {
        let spki = SubjectPublicKeyInfoOwned::from_der(der).ok()?;
        let curve = spki
            .algorithm
            .parameters
            .as_ref()?
            .decode_as::<der::asn1::ObjectIdentifier>();
        if spki.algorithm.oid.to_string() != OID_EC_PUBLIC_KEY
            || curve.ok()?.to_string() != OID_PRIME256V1
        {
            return None;
        }
        p256::PublicKey::from_sec1_bytes(spki.subject_public_key.as_bytes()?).ok()
    };
    match (point(attested), point(registered)) {
        (Some(a), Some(b)) if a == b => b
            .to_sec1_bytes()
            .as_ref()
            .try_into()
            .map_err(|_| AuthzError::KeyMismatch),
        _ => Err(AuthzError::KeyMismatch),
    }
}
