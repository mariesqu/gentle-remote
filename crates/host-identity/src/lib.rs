//! Host identity key storage and rotation (EPIC-3 T22, [ADR-0019]): the static X25519 key of
//! the E2EE v2 handshake ([ADR-0009](../../../docs/adr/0009-e2ee.md)) as a private file, and
//! the signed handover that tells already-paired phones the new key without re-pairing.
//!
//! [ADR-0019]: ../../../docs/adr/0019-host-identity-key-storage-and-rotation.md
//!
//! **Storage** (owner decision 2026-12-05, "Private file, 0600"): the host identity secret is
//! a 32-byte X25519 scalar in a private file written through the host-signer blob helpers
//! (0600 plus an owner check on Unix, atomic and no-follow on Windows), loaded unattended:
//! the host needs it for every connection, so unlike the registry signing key it is not
//! passphrase-encrypted and presence is never asked to load it.
//!
//! **Rotation** (owner decision 2026-12-05, "Signed handover"): rotating generates a new key
//! and a domain-separated, fixed-layout handover statement bound to the registry head
//! (counter and digest) the rotation accompanies, the old host public key and the new one.
//! The statement is signed by the CURRENT registry key through the [`Signer`] (the passphrase
//! is asked there, once per rotation); nothing is written if signing fails or presence is
//! not given. It is deliberately not a registry record: ADR-0016 Q1 fixes the record bytes,
//! and a separate statement changes nothing while reusing the registry key's authority.
//!
//! **The phone side** (reference logic, as `phone-pin` is for the registry pin; the phone
//! implementation is EPIC-5/6): the phone stores one host public key, pinned at pairing from
//! the Orca offer QR. On a connection whose host key differs it requires a handover that
//! verifies with the registry key current at the head it names — a head on the registry chain
//! the phone just verified through its pin — and that moves exactly from its pinned key.
//! The old key is refused afterwards.

use gentle_remote_e2ee::{HostKeys, StaticHostKey, Zeroizing};
use gentle_remote_host_signer::{BlobError, Signer, read_blob, write_blob, write_blob_new};
use gentle_remote_registry::VerifiedHead;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use std::path::{Path, PathBuf};

/// Domain-separation tag of the handover statement (distinct from the registry record tag).
pub const HANDOVER_TAG: &[u8] = b"gentle-remote/v1/host-key-handover";
/// Signed statement length: tag (34) + head counter (8) + head digest (32) + old key (32) + new key (32).
pub const HANDOVER_LEN: usize = HANDOVER_TAG.len() + 8 + 32 + 32 + 32;
/// Raw `r || s` signature length, as for registry records.
pub const SIGNATURE_LEN: usize = 64;
/// One stored handover entry: statement (138) + signature (64).
pub const HANDOVER_ENTRY_LEN: usize = HANDOVER_LEN + SIGNATURE_LEN;
/// How many handover entries the identity file keeps (the most recent); a phone behind more
/// rotations than this must re-pair (ADR-0019). An identity file that declares a count above
/// this cap is refused at load, whatever its length.
pub const MAX_HANDOVERS: usize = 16;

const MAGIC: &[u8; 4] = b"GRID";
const VERSION: u8 = 1;
/// File bytes before the handover entries: magic (4) + version (1) + public (32) + secret (32) + count (4).
const FILE_FIXED: usize = 73;

/// Why a handover was refused. No variant carries key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandoverError {
    #[error("handover statement has the wrong domain tag")]
    BadTag,
    #[error("handover entry has length {0}, expected {HANDOVER_ENTRY_LEN}")]
    BadLength(usize),
    #[error("handover signature is not a valid signature by the registry key")]
    BadSignature,
    #[error("high-S handover signature")]
    HighS,
    #[error("handover names the same key as old and new")]
    RotationToSameKey,
    #[error("handover is bound to another registry head than the one verified")]
    BoundHeadMismatch,
    #[error("handover does not move from the pinned host key")]
    OldKeyMismatch,
}

/// Why the store refused. No variant carries key material.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("host identity file refused: {0}")]
    Blob(#[from] BlobError),
    #[error("host identity file is corrupt")]
    Corrupt,
    #[error("unsupported host identity file version {0}")]
    UnsupportedVersion(u8),
    #[error("host identity file declares {0} handover entries, more than the {MAX_HANDOVERS} kept")]
    TooManyHandovers(u32),
    #[error("a stored handover entry is invalid: {0}")]
    Handover(#[from] HandoverError),
    #[error("the signer's key is not the registry's current key")]
    SignerMismatch,
    #[error("signing failed: {0}")]
    Sign(#[from] gentle_remote_host_signer::SignError),
    #[error("the identity file changed while the rotation was being signed")]
    Conflict,
    /// The new identity is in place and usable; only its directory entry may not survive a
    /// crash. Not a rollback: call [`HostIdentityStore::load`] to use it.
    #[error("the new identity is in place but the directory fsync failed: {0}")]
    DirSync(std::io::Error),
}

/// The handover statement the registry key signs: the fixed-layout bytes
/// `tag || head counter (u64 BE) || head digest || old host public key || new host public key`.
pub fn handover_statement(
    old_public: &[u8; 32],
    new_public: &[u8; 32],
    head_counter: u64,
    head_digest: &[u8; 32],
) -> [u8; HANDOVER_LEN] {
    let mut out = [0u8; HANDOVER_LEN];
    out[..HANDOVER_TAG.len()].copy_from_slice(HANDOVER_TAG);
    out[34..42].copy_from_slice(&head_counter.to_be_bytes());
    out[42..74].copy_from_slice(head_digest);
    out[74..106].copy_from_slice(old_public);
    out[106..].copy_from_slice(new_public);
    out
}

/// One signed handover: the statement fields plus the registry key's signature over them.
/// Public data only (the old and new public keys, the bound head and the signature); the
/// host serves stored entries to phones, which verify them against their own registry pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handover {
    head_counter: u64,
    head_digest: [u8; 32],
    old_public: [u8; 32],
    new_public: [u8; 32],
    signature: [u8; 64],
}

impl Handover {
    fn from_parts(
        head_counter: u64,
        head_digest: [u8; 32],
        old_public: [u8; 32],
        new_public: [u8; 32],
        signature: [u8; 64],
    ) -> Self {
        Self {
            head_counter,
            head_digest,
            old_public,
            new_public,
            signature,
        }
    }

    /// The registry head this statement is bound to (the head current when it was signed).
    pub fn bound_head(&self) -> (u64, [u8; 32]) {
        (self.head_counter, self.head_digest)
    }

    /// Whether the statement is bound to the given verified head; a phone refuses another head.
    pub fn bound_to_head(&self, counter: u64, digest: &[u8; 32]) -> bool {
        self.head_counter == counter && &self.head_digest == digest
    }

    pub fn old_public(&self) -> &[u8; 32] {
        &self.old_public
    }

    pub fn new_public(&self) -> &[u8; 32] {
        &self.new_public
    }

    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// The signed statement bytes.
    pub fn statement(&self) -> [u8; HANDOVER_LEN] {
        handover_statement(
            &self.old_public,
            &self.new_public,
            self.head_counter,
            &self.head_digest,
        )
    }

    /// The stored entry encoding: statement (138) + signature (64).
    pub fn encode_entry(&self) -> [u8; HANDOVER_ENTRY_LEN] {
        let mut out = [0u8; HANDOVER_ENTRY_LEN];
        out[..HANDOVER_LEN].copy_from_slice(&self.statement());
        out[HANDOVER_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Strict structural decoding of [`Handover::encode_entry`]: the tag and the exact length.
    /// The signature is NOT verified here: the host stores what it wrote, and a phone verifies
    /// what it is served (with [`verify_handover`]) before trusting any field.
    pub fn decode_entry(bytes: &[u8]) -> Result<Self, HandoverError> {
        if bytes.len() != HANDOVER_ENTRY_LEN {
            return Err(HandoverError::BadLength(bytes.len()));
        }
        if &bytes[..HANDOVER_TAG.len()] != HANDOVER_TAG {
            return Err(HandoverError::BadTag);
        }
        Ok(Self::from_parts(
            u64::from_be_bytes(bytes[34..42].try_into().expect("8 bytes")),
            bytes[42..74].try_into().expect("32 bytes"),
            bytes[74..106].try_into().expect("32 bytes"),
            bytes[106..138].try_into().expect("32 bytes"),
            bytes[HANDOVER_LEN..].try_into().expect("64 bytes"),
        ))
    }
}

/// Verify a handover: pure Rust, so the phone side can reuse it. `registry_key` must be the
/// key current at the head the statement names (a phone takes it from the registry record at
/// that counter, on the chain it verified through its pin; the host checks its own signer the
/// same way in [`HostIdentityStore::rotate`]).
///
/// Checks the domain tag, refuses a handover whose old and new keys are the same, and requires
/// a low-S ECDSA P-256 signature by `registry_key` over the exact statement bytes — the same
/// signature form as a registry record (raw `r || s`, never DER).
pub fn verify_handover(
    registry_key: &VerifyingKey,
    statement: &[u8; HANDOVER_LEN],
    signature: &[u8; 64],
) -> Result<Handover, HandoverError> {
    if &statement[..HANDOVER_TAG.len()] != HANDOVER_TAG {
        return Err(HandoverError::BadTag);
    }
    let old_public: [u8; 32] = statement[74..106].try_into().expect("32 bytes");
    let new_public: [u8; 32] = statement[106..].try_into().expect("32 bytes");
    if old_public == new_public {
        return Err(HandoverError::RotationToSameKey);
    }
    let sig = Signature::from_slice(signature).map_err(|_| HandoverError::BadSignature)?;
    // Same low-S rule as the registry, so one signature form exists everywhere.
    if sig.normalize_s() != sig {
        return Err(HandoverError::HighS);
    }
    registry_key
        .verify(statement, &sig)
        .map_err(|_| HandoverError::BadSignature)?;
    Ok(Handover::from_parts(
        u64::from_be_bytes(statement[34..42].try_into().expect("8 bytes")),
        statement[42..74].try_into().expect("32 bytes"),
        old_public,
        new_public,
        *signature,
    ))
}

/// The phone's stored host identity key (the one stored shape; the reference logic the Android
/// phone mirrors, as `phone-pin` is for the registry pin). Set once at pairing from the Orca
/// offer QR (an in-person channel) and afterwards moved only by a verified handover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHostKey {
    public: [u8; 32],
}

impl PinnedHostKey {
    pub fn new(public: [u8; 32]) -> Self {
        Self { public }
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// Whether a handshake's host key is the pinned one. After a handover the old key is
    /// refused: it no longer equals the pinned key.
    pub fn accepts(&self, host_public: &[u8; 32]) -> bool {
        self.public == *host_public
    }

    /// Accept a handover (ADR-0019, phone behaviour):
    ///
    /// - `registry_key` is the registry key current at the head the statement names — the key
    ///   of the registry record at the statement's counter, on the chain the phone verified
    ///   through its registry pin;
    /// - `verified_head_counter` and `verified_head_digest` are that record's counter and head
    ///   digest (SHA-256 of its canonical 233 bytes), and BOTH must match the statement: a
    ///   statement bound to another head is refused — including one that pairs one record's
    ///   digest with another record's counter, which names a head that is not on the chain.
    ///   This is what ties the handover into the chain the pin already proves;
    /// - the statement must move exactly from the pinned key; then the pin moves to the new
    ///   key and the old one is refused from then on.
    ///
    /// A phone that cannot supply these (its pin is newer than the head a needed handover
    /// names, so it never received that record) cannot verify the handover and refuses the
    /// host; re-pairing is the only way out (ADR-0019).
    pub fn accept_handover(
        &mut self,
        registry_key: &VerifyingKey,
        statement: &[u8; HANDOVER_LEN],
        signature: &[u8; 64],
        verified_head_counter: u64,
        verified_head_digest: &[u8; 32],
    ) -> Result<(), HandoverError> {
        let handover = verify_handover(registry_key, statement, signature)?;
        if handover.head_counter != verified_head_counter
            || &handover.head_digest != verified_head_digest
        {
            return Err(HandoverError::BoundHeadMismatch);
        }
        if handover.old_public != self.public {
            return Err(HandoverError::OldKeyMismatch);
        }
        self.public = handover.new_public;
        Ok(())
    }
}

/// A loaded host identity: the handshake key, its public half and the stored handover entries
/// (public data; the host serves them so phones that missed a rotation catch up).
#[derive(Debug)]
pub struct HostIdentity {
    keys: StaticHostKey,
    public: [u8; 32],
    handovers: Vec<Handover>,
}

impl HostIdentity {
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// The handshake side of the E2EE v2 host ([`gentle_remote_e2ee::respond`] takes it); the
    /// secret is zeroized when this value drops.
    pub fn host_keys(&self) -> &StaticHostKey {
        &self.keys
    }

    /// The stored handover entries, oldest first, at most [`MAX_HANDOVERS`].
    pub fn handovers(&self) -> &[Handover] {
        &self.handovers
    }
}

impl HostKeys for HostIdentity {
    fn public_key(&self) -> [u8; 32] {
        *self.public_key()
    }

    fn shared_key(
        &self,
        peer: &[u8; 32],
    ) -> Result<gentle_remote_e2ee::SharedKey, gentle_remote_e2ee::Error> {
        self.host_keys().shared_key(peer)
    }
}

/// The host identity file: create (never replacing), load, rotate.
///
/// File format v1: `magic "GRID" || version u8 = 1 || public key (32) || secret key (32) ||
/// handover count u32 BE || handover entries (202 each)`. The public key is stored for a
/// consistency check at load (it must equal the secret's public half), so a file whose halves
/// were swapped or edited is refused. Everything goes through the host-signer blob helpers:
/// 0600 plus an owner check and `O_NOFOLLOW | O_NONBLOCK` opens on Unix, atomic writes with a
/// no-follow identity check on Windows (see `host-signer`'s blob module for the exact checks).
pub struct HostIdentityStore {
    path: PathBuf,
}

impl HostIdentityStore {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
        }
    }

    /// Create the identity file with a fresh key, never replacing anything: an existing file
    /// (also one that appears while the call runs) is `Blob(BlobError::AlreadyExists)` and is
    /// left untouched.
    pub fn create(&self) -> Result<HostIdentity, IdentityError> {
        let (seed, keys) = generate()?;
        let public = keys.public_key();
        let bytes = encode_file(&public, &seed, &[]);
        match write_blob_new(&self.path, &bytes) {
            Ok(()) => Ok(HostIdentity {
                keys,
                public,
                handovers: Vec::new(),
            }),
            Err(BlobError::DirSync(e)) => Err(IdentityError::DirSync(e)),
            Err(e) => Err(e.into()),
        }
    }

    /// Load and verify the identity file. No passphrase, no presence: the host needs the key
    /// unattended for every connection.
    pub fn load(&self) -> Result<HostIdentity, IdentityError> {
        let (keys, public, handovers) = parse_checked(&read_blob(&self.path)?)?;
        Ok(HostIdentity {
            keys,
            public,
            handovers,
        })
    }

    /// Rotate the host identity key (ADR-0019).
    ///
    /// Generates a new X25519 key, builds the handover statement bound to `head` (the registry
    /// head the rotation accompanies) and the old and new public keys, and has it signed by
    /// `signer`, which must hold the registry key current at `head` (the passphrase is asked
    /// there; this is the rotation's presence). Nothing is written if signing fails or presence
    /// is not given: the file keeps the old key, byte for byte. Like [`HostIdentityStore::load`],
    /// it refuses a file whose halves do not match (`Corrupt`) before anything is signed or
    /// written.
    ///
    /// On success the new key file is written atomically — the old secret is not kept — with
    /// the new handover entry appended (the most recent [`MAX_HANDOVERS`] entries are kept;
    /// the entry itself is public data and is what lets phones move on). The file is re-read
    /// after the prompt and the rotation is refused with `Conflict` if it changed meanwhile;
    /// the store takes no lock, so the host must not run two rotations at once.
    ///
    /// `DirSync` means the new identity is already in place and usable; call
    /// [`HostIdentityStore::load`] for it.
    pub fn rotate(
        &self,
        signer: &dyn Signer,
        head: &VerifiedHead,
    ) -> Result<Handover, IdentityError> {
        let before = read_blob(&self.path)?;
        let (old_keys, old_public, mut handovers) = parse_checked(&before)?;
        drop(old_keys);
        // The statement is signed by the registry key current at the head it names; a signer
        // holding any other key would produce a handover no phone accepts.
        let head_key: [u8; 65] = head
            .key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .expect("65 bytes");
        if signer.public_key() != head_key {
            return Err(IdentityError::SignerMismatch);
        }
        // A fresh key; in the negligible case it equals the current one, try again (a handover
        // must move between two different keys).
        let (seed, keys) = loop {
            let (seed, keys) = generate()?;
            if keys.public_key() != old_public {
                break (seed, keys);
            }
        };
        let new_public = keys.public_key();
        let statement = handover_statement(&old_public, &new_public, head.counter(), head.digest());
        // Presence: the passphrase prompt happens here, once per rotation. Nothing is written
        // on any sign error (presence not given, cancelled, a failed key file).
        let signature = signer.sign(&statement)?;
        let handover = Handover::from_parts(
            head.counter(),
            *head.digest(),
            old_public,
            new_public,
            signature,
        );
        // The file must not have changed while the owner answered the prompt. The store takes
        // no lock, so this narrows but does not close the race: the host must not run two
        // rotations at once (ADR-0019).
        if read_blob(&self.path)? != before {
            return Err(IdentityError::Conflict);
        }
        // Keep the most recent MAX_HANDOVERS entries, then this one.
        if handovers.len() >= MAX_HANDOVERS {
            handovers.remove(0);
        }
        handovers.push(handover.clone());
        let bytes = encode_file(&new_public, &seed, &handovers);
        match write_blob(&self.path, &bytes) {
            Ok(()) => Ok(handover),
            Err(BlobError::DirSync(e)) => Err(IdentityError::DirSync(e)),
            Err(e) => Err(e.into()),
        }
    }
}

/// A fresh random X25519 key: the seed (kept for the file) and the handshake key.
fn generate() -> Result<(Zeroizing<[u8; 32]>, StaticHostKey), IdentityError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)
        .map_err(|e| IdentityError::Blob(BlobError::Io(std::io::Error::other(e))))?;
    // x25519-dalek's by-value constructor forces one transient copy of the bytes into the
    // `StaticSecret` (no `unsafe`); the `StaticSecret` itself is wiped on drop.
    let keys = StaticHostKey::from_secret(Zeroizing::new(*seed));
    Ok((seed, keys))
}

/// The file bytes for `public`, `secret` and `handover` entries. The serialised copy carries
/// the secret, so it is returned [`Zeroizing`]: both a successful and a failed write wipe
/// it when it drops.
fn encode_file(public: &[u8; 32], secret: &[u8; 32], handovers: &[Handover]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        FILE_FIXED + handovers.len() * HANDOVER_ENTRY_LEN,
    ));
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(public);
    out.extend_from_slice(secret);
    out.extend_from_slice(
        &u32::try_from(handovers.len())
            .expect("at most MAX_HANDOVERS entries")
            .to_be_bytes(),
    );
    for h in handovers {
        out.extend_from_slice(&h.encode_entry());
    }
    out
}

/// What a parsed identity file yields: the secret half, the public half as stored and the
/// handover entries.
type Parsed = (Zeroizing<[u8; 32]>, [u8; 32], Vec<Handover>);

/// Strictly parse the identity file: magic, version, exact length for the declared count, the
/// public half, the secret half and the handover entries. The public half is returned as
/// stored; the key-pair check lives in the shared [`parse_checked`].
fn parse_file(bytes: &[u8]) -> Result<Parsed, IdentityError> {
    if bytes.len() < FILE_FIXED || &bytes[..MAGIC.len()] != MAGIC {
        return Err(IdentityError::Corrupt);
    }
    if bytes[4] != VERSION {
        return Err(IdentityError::UnsupportedVersion(bytes[4]));
    }
    let count = u32::from_be_bytes(bytes[69..73].try_into().expect("4 bytes"));
    // The declared count is refused BEFORE any size arithmetic: a count above the cap is
    // refused whatever the file length, and the multiplication below is checked, so no
    // overflow is possible on 32-bit targets either.
    if count as usize > MAX_HANDOVERS {
        return Err(IdentityError::TooManyHandovers(count));
    }
    let want = (count as usize)
        .checked_mul(HANDOVER_ENTRY_LEN)
        .and_then(|entries| entries.checked_add(FILE_FIXED))
        .ok_or(IdentityError::Corrupt)?;
    if bytes.len() != want {
        return Err(IdentityError::Corrupt);
    }
    let handovers = bytes[FILE_FIXED..]
        .as_chunks::<HANDOVER_ENTRY_LEN>()
        .0
        .iter()
        .map(|c| Handover::decode_entry(c))
        .collect::<Result<Vec<_>, _>>()?;
    let public: [u8; 32] = bytes[5..37].try_into().expect("32 bytes");
    let secret: [u8; 32] = bytes[37..69].try_into().expect("32 bytes");
    Ok((Zeroizing::new(secret), public, handovers))
}

/// Parse the identity file and check its halves: the stored public key must be the secret's
/// public half. One helper shared by [`HostIdentityStore::load`] and
/// [`HostIdentityStore::rotate`], so a file whose halves were swapped or edited is refused as
/// `Corrupt` everywhere; `rotate` checks before prompting or writing, never replacing a
/// still-recoverable secret with a handover signed from the wrong key.
fn parse_checked(bytes: &[u8]) -> Result<(StaticHostKey, [u8; 32], Vec<Handover>), IdentityError> {
    let (secret, public, handovers) = parse_file(bytes)?;
    let keys = StaticHostKey::from_secret(secret);
    if keys.public_key() != public {
        return Err(IdentityError::Corrupt);
    }
    Ok((keys, public, handovers))
}
