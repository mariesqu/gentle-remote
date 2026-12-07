//! Approved-device registry: record encoding and chain verification.
//!
//! Byte layout, signer rule and low-S rule are fixed by ADR-0016. Verifiers check only the
//! chain and the signer rule, never proof of possession of a new key (a writer check).

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Domain-separation tag, the first 32 bytes of every record.
pub const TAG: &[u8; 32] = b"gentle-remote/v1/registry-record";
/// Total record length.
pub const RECORD_LEN: usize = 233;
/// Length of the signed prefix (everything before the signature).
pub const SIGNED_LEN: usize = 169;

/// Why a record or a chain was refused. `index` is the position in the supplied slice.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("record has the wrong domain tag")]
    BadTag,
    #[error("record has length {0}, expected 233")]
    BadLength(usize),
    #[error("record key is not a valid uncompressed P-256 point")]
    BadPoint,
    #[error("starting head has the wrong signing domain")]
    WrongDomain,
    #[error("the chain is empty")]
    Empty,
    #[error("counter gap at record {index}")]
    CounterGap { index: usize },
    #[error("prev digest mismatch at record {index}")]
    PrevMismatch { index: usize },
    #[error("record {index} is signed by a key other than the one the signer rule requires")]
    WrongSigner { index: usize },
    #[error("bad signature at record {index}")]
    BadSignature { index: usize },
    #[error("high-S signature at record {index}")]
    HighS { index: usize },
    #[error("head digest does not match the anchor")]
    AnchorMismatch,
}

/// One registry record (the 233 bytes of ADR-0016, decoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub counter: u64,
    pub prev: [u8; 32],
    pub devices: [u8; 32],
    pub key: VerifyingKey,
    pub signature: [u8; 64],
}

/// The verified head of a chain: counter, record digest, the key current at that head and, for
/// a head the verify functions produced, the verified devices digest (so a host's start check
/// can compare its device list against the last signed record). A head rebuilt from a stored
/// pin has no devices digest: a phone pin does not store one.
/// This is also the shape a phone pin stores.
///
/// Fields are private: a value comes only from the verify functions or, for a stored pin,
/// from [`VerifiedHead::from_pinned`].
///
/// Equality compares the domain, counter, digest and key. `devices` is extra verified context,
/// so a production head equals the production pin rebuilt from the same three values.
#[derive(Debug, Clone)]
pub struct VerifiedHead {
    counter: u64,
    digest: [u8; 32],
    key: VerifyingKey,
    devices: Option<[u8; 32]>,
    domain: SigningDomain,
}

impl PartialEq for VerifiedHead {
    fn eq(&self, other: &Self) -> bool {
        self.counter == other.counter
            && self.digest == other.digest
            && self.key == other.key
            && self.domain == other.domain
    }
}

impl Eq for VerifiedHead {}

impl VerifiedHead {
    /// Rebuild a production head from a trusted stored production pin.
    ///
    /// The caller vouches that these values came from a head returned by a previous successful
    /// verification; nothing is checked here. The result carries no devices digest.
    pub fn from_pinned(counter: u64, digest: [u8; 32], key: VerifyingKey) -> Self {
        Self {
            counter,
            digest,
            key,
            devices: None,
            domain: SigningDomain::Production,
        }
    }

    /// The head a successful check of `rec` yields.
    fn verified(domain: SigningDomain, rec: &Record) -> Self {
        Self {
            counter: rec.counter,
            digest: rec.digest(),
            key: rec.key,
            devices: Some(rec.devices),
            domain,
        }
    }

    /// The devices digest of the head record, verified with the chain; `None` only for a head
    /// rebuilt by [`VerifiedHead::from_pinned`]. A start check compares the device list's digest
    /// against this.
    pub fn devices(&self) -> Option<&[u8; 32]> {
        self.devices.as_ref()
    }

    pub fn domain(&self) -> SigningDomain {
        self.domain
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }
}

/// What a record claims to be the head, with nothing verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadClaim {
    pub counter: u64,
    pub digest: [u8; 32],
    pub key: VerifyingKey,
}

/// The 169 signed bytes for the given fields.
pub fn signed_prefix(
    counter: u64,
    prev: &[u8; 32],
    devices: &[u8; 32],
    key: &VerifyingKey,
) -> [u8; SIGNED_LEN] {
    let mut out = [0u8; SIGNED_LEN];
    out[..32].copy_from_slice(TAG);
    out[32..40].copy_from_slice(&counter.to_be_bytes());
    out[40..72].copy_from_slice(prev);
    out[72..104].copy_from_slice(devices);
    out[104..].copy_from_slice(key.to_sec1_point(false).as_bytes());
    out
}

impl Record {
    /// Canonical encoding: 233 bytes.
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut out = [0u8; RECORD_LEN];
        out[..SIGNED_LEN].copy_from_slice(&signed_prefix(
            self.counter,
            &self.prev,
            &self.devices,
            &self.key,
        ));
        out[SIGNED_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Strict decoding; the tag, the exact length and the key point are validated.
    pub fn decode(bytes: &[u8]) -> Result<Self, RegistryError> {
        if bytes.len() != RECORD_LEN {
            return Err(RegistryError::BadLength(bytes.len()));
        }
        if &bytes[..32] != TAG {
            return Err(RegistryError::BadTag);
        }
        let key = VerifyingKey::from_sec1_bytes(&bytes[104..SIGNED_LEN])
            .map_err(|_| RegistryError::BadPoint)?;
        Ok(Self {
            counter: u64::from_be_bytes(bytes[32..40].try_into().expect("8 bytes")),
            prev: bytes[40..72].try_into().expect("32 bytes"),
            devices: bytes[72..104].try_into().expect("32 bytes"),
            key,
            signature: bytes[SIGNED_LEN..].try_into().expect("64 bytes"),
        })
    }

    /// Head digest: SHA-256 of all 233 bytes.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// The head this record claims to be. Unverified: only the verify functions yield a
    /// [`VerifiedHead`].
    pub fn claimed_head(&self) -> HeadClaim {
        HeadClaim {
            counter: self.counter,
            digest: self.digest(),
            key: self.key,
        }
    }
}

/// Signature context selected by the registry container, not by record contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningDomain {
    Production,
    Fixture,
}

impl SigningDomain {
    pub fn signed_bytes(self, rec: &Record) -> [u8; SIGNED_LEN] {
        let mut bytes = signed_prefix(rec.counter, &rec.prev, &rec.devices, &rec.key);
        if matches!(self, Self::Fixture) {
            bytes[..TAG.len()].copy_from_slice(b"gentle-remote/v1/fixture-record!");
        }
        bytes
    }

    pub fn verify(
        self,
        start: Option<&VerifiedHead>,
        records: &[Record],
    ) -> Result<VerifiedHead, RegistryError> {
        verify_from(self, start, records)
    }
}

/// Check one record against the previous head (`None` for the first record).
fn check(
    domain: SigningDomain,
    index: usize,
    rec: &Record,
    prev: Option<&VerifiedHead>,
) -> Result<(), RegistryError> {
    let (want_counter, want_prev) = match prev {
        None => (1, [0u8; 32]),
        Some(p) => (p.counter.wrapping_add(1), p.digest),
    };
    if rec.counter != want_counter || want_counter == 0 {
        return Err(RegistryError::CounterGap { index });
    }
    if rec.prev != want_prev {
        return Err(RegistryError::PrevMismatch { index });
    }
    let sig =
        Signature::from_slice(&rec.signature).map_err(|_| RegistryError::BadSignature { index })?;
    // High-S is reported before the signature is verified: a high-S signature over tampered
    // bytes is `HighS`, not `BadSignature`.
    if sig.normalize_s() != sig {
        return Err(RegistryError::HighS { index });
    }
    let signer = prev.map_or(&rec.key, |p| &p.key);
    let msg = &domain.signed_bytes(rec);
    if signer.verify(msg, &sig).is_ok() {
        return Ok(());
    }
    // Distinguish a record signed by a key the rule does not allow from a plain bad signature.
    if signer != &rec.key && rec.key.verify(msg, &sig).is_ok() {
        return Err(RegistryError::WrongSigner { index });
    }
    Err(RegistryError::BadSignature { index })
}

fn verify_from(
    domain: SigningDomain,
    start: Option<&VerifiedHead>,
    records: &[Record],
) -> Result<VerifiedHead, RegistryError> {
    if start.is_some_and(|head| head.domain != domain) {
        return Err(RegistryError::WrongDomain);
    }
    let mut head = start.cloned();
    for (index, rec) in records.iter().enumerate() {
        check(domain, index, rec, head.as_ref())?;
        head = Some(VerifiedHead::verified(domain, rec));
    }
    head.ok_or(RegistryError::Empty)
}

/// Verify a full chain from its first record.
pub fn verify_chain(records: &[Record]) -> Result<VerifiedHead, RegistryError> {
    SigningDomain::Production.verify(None, records)
}

/// Verify a full chain, then require its head digest to equal `anchor_digest`.
///
/// Per ADR-0010 this does not stop a same-user process that replaces the registry and the
/// anchor together: such a pair passes this check.
pub fn verify_anchored(
    records: &[Record],
    anchor_digest: &[u8; 32],
) -> Result<VerifiedHead, RegistryError> {
    let head = verify_chain(records)?;
    if &head.digest != anchor_digest {
        return Err(RegistryError::AnchorMismatch);
    }
    Ok(head)
}

/// Verify records after a pinned head: the first must follow the pin (counter, `prev`, signed by
/// the pinned key), each later one the rule. An empty extension returns the pin itself.
pub fn verify_extension(
    pinned: &VerifiedHead,
    records: &[Record],
) -> Result<VerifiedHead, RegistryError> {
    SigningDomain::Production.verify(Some(pinned), records)
}
