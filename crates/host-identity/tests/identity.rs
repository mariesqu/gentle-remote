//! Behaviour tests for the host identity store and the handover (ADR-0019, EPIC-3 T22),
//! with the test-support `SoftwareSigner` and real registry chains through registry-writer.

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_identity::{
    HANDOVER_ENTRY_LEN, HANDOVER_LEN, HandoverError, HostIdentityStore, IdentityError,
    MAX_HANDOVERS, PinnedHostKey, SIGNATURE_LEN, handover_statement, verify_handover,
};
use gentle_remote_host_signer::{BlobError, SignError, Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry::VerifiedHead;
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter, load};
use p256::ecdsa::VerifyingKey;
use std::path::PathBuf;

/// A registry with a real signed chain: genesis plus one pairing per `pair()` call, so tests
/// have real heads to bind handovers to.
struct Fixture {
    dir: tempfile::TempDir,
    signer: SoftwareSigner,
    registry: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let signer = SoftwareSigner::generate();
    let registry = dir.path().join("registry.bin");
    RegistryWriter::create(&registry, &signer, DeviceList::default()).unwrap();
    Fixture {
        dir,
        signer,
        registry,
    }
}

impl Fixture {
    fn identity_path(&self) -> PathBuf {
        self.dir.path().join("identity.bin")
    }

    fn head(&self) -> VerifiedHead {
        load(&self.registry).unwrap().head
    }

    /// Append a pairing record: a real signed change that advances the head.
    fn pair(&self) {
        let device = SoftwareSigner::generate().public_key();
        let device = Device::new(
            TrustedDevice {
                device_key: registry_keys::device_key(&device),
                approval_key: ApprovalKey::from_sec1(&device).unwrap(),
                claimed_level: ClaimedSecurityLevel::StrongBox,
                label: DeviceLabel::new("phone").unwrap(),
                attestation_verified: true,
            },
            vec![],
        )
        .unwrap();
        RegistryWriter::open(&self.registry, &self.signer)
            .unwrap()
            .apply(Change::Pair(device))
            .unwrap();
    }
}

/// A signer with the right public key whose presence is never given (the S13 shape: a
/// registry change without presence produces nothing).
struct NoPresence {
    public: [u8; 65],
}

impl Signer for NoPresence {
    fn public_key(&self) -> [u8; 65] {
        self.public
    }
    fn sign(&self, _: &[u8]) -> Result<[u8; 64], SignError> {
        Err(SignError::PresenceNotGiven)
    }
}

/// A signer that counts its calls, to prove a refused rotation never reaches the prompt.
struct CountingSigner<'a> {
    inner: &'a SoftwareSigner,
    calls: std::cell::Cell<u32>,
}

impl Signer for CountingSigner<'_> {
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.sign(message)
    }
}

fn vkey(signer: &SoftwareSigner) -> VerifyingKey {
    VerifyingKey::from_sec1_bytes(&signer.public_key()).unwrap()
}

/// The two DH halves of a handshake against `host`: what the host derives and what a client
/// derives from the host's public key. Equal only if the secret round-tripped.
fn shared_secrets(host: &gentle_remote_e2ee::StaticHostKey) -> ([u8; 32], [u8; 32]) {
    use gentle_remote_e2ee::{HostKeys, SharedKey, StaticHostKey};
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let client = StaticHostKey::from_secret(gentle_remote_e2ee::Zeroizing::new(seed));
    let host_side = *host.shared_key(&client.public_key()).unwrap().as_bytes();
    let client_side = *SharedKey::box_before(&seed, &host.public_key())
        .unwrap()
        .as_bytes();
    (host_side, client_side)
}

/// Write `bytes` to `path` keeping the blob layer's 0600 check satisfiable (a plain
/// `fs::write` would leave a wider mode, which `load` refuses before parsing).
fn write_private(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn create_and_load_round_trip_the_handshake_key() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let created = store.create().unwrap();
    assert!(created.handovers().is_empty());
    assert_eq!(created.public_key().len(), 32);

    let loaded = store.load().unwrap();
    assert_eq!(loaded.public_key(), created.public_key());
    // The secret round-trips: the loaded key completes a handshake against the created one.
    let (host_side, client_side) = shared_secrets(loaded.host_keys());
    assert_eq!(host_side, client_side);
}

#[test]
fn create_never_replaces_an_existing_file() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let before = std::fs::read(f.identity_path()).unwrap();
    let err = store.create().unwrap_err();
    assert!(
        matches!(err, IdentityError::Blob(BlobError::AlreadyExists)),
        "{err:?}"
    );
    assert_eq!(std::fs::read(f.identity_path()).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn the_identity_file_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let mode = std::fs::metadata(f.identity_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_corrupt_identity_file_is_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let good = std::fs::read(f.identity_path()).unwrap();
    let path = f.identity_path();
    // Bad magic.
    let mut b = good.clone();
    b[0] ^= 1;
    write_private(&path, &b);
    assert!(matches!(store.load().unwrap_err(), IdentityError::Corrupt));
    // Unsupported version.
    let mut b = good.clone();
    b[4] = 2;
    write_private(&path, &b);
    assert!(matches!(
        store.load().unwrap_err(),
        IdentityError::UnsupportedVersion(2)
    ));
    // Truncated (before the handover count) and extended files.
    write_private(&path, &good[..good.len() - 1]);
    assert!(matches!(store.load().unwrap_err(), IdentityError::Corrupt));
    let mut long = good.clone();
    long.push(0);
    write_private(&path, &long);
    assert!(matches!(store.load().unwrap_err(), IdentityError::Corrupt));
    // The stored public half no longer matches the secret.
    let mut b = good.clone();
    b[5] ^= 1;
    write_private(&path, &b);
    assert!(matches!(store.load().unwrap_err(), IdentityError::Corrupt));
    // A stored handover entry with a wrong tag (the entry starts right after the fixed part,
    // so at the length of a freshly created file).
    write_private(&path, &good);
    store.rotate(&f.signer, &f.head()).unwrap();
    let mut with_entry = std::fs::read(&path).unwrap();
    with_entry[good.len()] ^= 1; // the first byte of the entry's statement is the tag
    write_private(&path, &with_entry);
    assert!(matches!(
        store.load().unwrap_err(),
        IdentityError::Handover(HandoverError::BadTag)
    ));
}

/// The same single flipped public-key byte as above, but through `rotate`: the secret half is
/// intact, so the old key is still recoverable, and rotation must refuse the file as `Corrupt`
/// before prompting or writing — not sign a handover from the wrong key and replace it.
#[test]
fn rotate_refuses_a_file_whose_halves_do_not_match() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let path = f.identity_path();
    let mut b = std::fs::read(&path).unwrap();
    b[5] ^= 1;
    write_private(&path, &b);
    let signer = CountingSigner {
        inner: &f.signer,
        calls: std::cell::Cell::new(0),
    };

    let err = store.rotate(&signer, &f.head()).unwrap_err();
    assert!(matches!(err, IdentityError::Corrupt), "{err:?}");
    assert_eq!(signer.calls.get(), 0, "the signer was never called");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b,
        "the file is byte-identical afterwards"
    );
}

/// The statement layout, pinned as a golden vector (the phone reproduces these bytes; see
/// `phone-pin`'s golden test for the pattern).
#[test]
fn handover_statement_layout_is_fixed() {
    let statement = handover_statement(&[0xAA; 32], &[0xBB; 32], 0x0102030405060708, &[0xCC; 32]);
    assert_eq!(statement.len(), HANDOVER_LEN);
    assert_eq!(&statement[..34], b"gentle-remote/v1/host-key-handover");
    assert_eq!(statement[34..42], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(statement[42..74], [0xCC; 32]);
    assert_eq!(statement[74..106], [0xAA; 32]);
    assert_eq!(statement[106..138], [0xBB; 32]);
    let hex: String = statement.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        concat!(
            "67656e746c652d72656d6f74652f76312f686f73742d6b65792d68616e646f766572",
            "0102030405060708",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
    );
}

#[test]
fn rotate_produces_a_handover_the_registry_key_verifies() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head = f.head();

    let handover = store.rotate(&f.signer, &head).unwrap();
    // The statement is signed by the registry key current at the bound head.
    let verified =
        verify_handover(head.key(), &handover.statement(), handover.signature()).unwrap();
    assert_eq!(verified.bound_head(), (head.counter(), *head.digest()));
    assert_eq!(verified.old_public(), old.public_key());
    assert_ne!(verified.new_public(), old.public_key());

    // The file now holds the new key and the entry; the old secret is gone.
    let loaded = store.load().unwrap();
    assert_eq!(loaded.public_key(), verified.new_public());
    assert_eq!(loaded.handovers().len(), 1);
    assert_eq!(loaded.handovers()[0], handover);
    assert_eq!(
        loaded.handovers()[0].encode_entry().len(),
        HANDOVER_ENTRY_LEN
    );
    let (host_side, client_side) = shared_secrets(loaded.host_keys());
    assert_eq!(host_side, client_side);
}

#[test]
fn a_wrong_signer_is_refused_and_writes_nothing() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let before = std::fs::read(f.identity_path()).unwrap();
    let wrong = SoftwareSigner::generate();
    let err = store.rotate(&wrong, &f.head()).unwrap_err();
    assert!(matches!(err, IdentityError::SignerMismatch), "{err:?}");
    assert_eq!(std::fs::read(f.identity_path()).unwrap(), before);

    // The verification side: a handover signed by another key is refused.
    let handover = store.rotate(&f.signer, &f.head()).unwrap();
    let other = SoftwareSigner::generate();
    assert_eq!(
        verify_handover(&vkey(&other), &handover.statement(), handover.signature()),
        Err(HandoverError::BadSignature)
    );
}

#[test]
fn a_tampered_statement_is_refused_field_by_field() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let handover = store.rotate(&f.signer, &f.head()).unwrap();
    let head = f.head();
    let registry_key = head.key();

    // One flipped byte in each field of the statement: the tag, then the head counter, the
    // head digest, the old key and the new key.
    for (at, want) in [
        (0usize, HandoverError::BadTag),
        (34, HandoverError::BadSignature),
        (42, HandoverError::BadSignature),
        (74, HandoverError::BadSignature),
        (106, HandoverError::BadSignature),
    ] {
        let mut statement = handover.statement();
        statement[at] ^= 1;
        assert_eq!(
            verify_handover(registry_key, &statement, handover.signature()),
            Err(want),
            "byte {at}"
        );
    }
    // The signature itself.
    let mut signature = *handover.signature();
    signature[0] ^= 1;
    assert_eq!(
        verify_handover(registry_key, &handover.statement(), &signature),
        Err(HandoverError::BadSignature)
    );
    // A high-S signature is refused before the signature check (as for registry records).
    let sig = p256::ecdsa::Signature::from_slice(handover.signature()).unwrap();
    let high =
        p256::ecdsa::Signature::from_scalars(sig.r().to_bytes(), (-*sig.s()).to_bytes()).unwrap();
    let high_bytes: [u8; SIGNATURE_LEN] = high.to_bytes().into();
    assert_eq!(
        verify_handover(registry_key, &handover.statement(), &high_bytes),
        Err(HandoverError::HighS)
    );
    // A handover to the same key is refused even with a valid signature.
    let head = f.head();
    let same = handover_statement(&[1; 32], &[1; 32], head.counter(), head.digest());
    let signed = f.signer.sign(&same).unwrap();
    assert_eq!(
        verify_handover(head.key(), &same, &signed),
        Err(HandoverError::RotationToSameKey)
    );
}

#[test]
fn the_old_key_is_refused_after_the_handover() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head = f.head();
    let handover = store.rotate(&f.signer, &head).unwrap();

    let mut pin = PinnedHostKey::new(*old.public_key());
    assert!(pin.accepts(old.public_key()), "the pinned key is accepted");
    pin.accept_handover(
        head.key(),
        &handover.statement(),
        handover.signature(),
        head.counter(),
        head.digest(),
    )
    .unwrap();
    assert_eq!(pin.public(), handover.new_public());
    // The old key is refused afterwards...
    assert!(!pin.accepts(old.public_key()), "the old key is refused");
    assert!(pin.accepts(pin.public()));
    // ...also as a replayed handover: it no longer moves from the pinned key.
    assert_eq!(
        pin.accept_handover(
            head.key(),
            &handover.statement(),
            handover.signature(),
            head.counter(),
            head.digest()
        ),
        Err(HandoverError::OldKeyMismatch)
    );
}

#[test]
fn a_presence_failure_writes_nothing() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let created = store.create().unwrap();
    let before = std::fs::read(f.identity_path()).unwrap();
    let refusing = NoPresence {
        public: f.signer.public_key(),
    };

    let err = store.rotate(&refusing, &f.head()).unwrap_err();
    assert!(
        matches!(err, IdentityError::Sign(SignError::PresenceNotGiven)),
        "{err:?}"
    );
    assert_eq!(std::fs::read(f.identity_path()).unwrap(), before);
    // The stored identity is untouched.
    let loaded = store.load().unwrap();
    assert_eq!(loaded.public_key(), created.public_key());
    assert!(loaded.handovers().is_empty());
}

#[test]
fn a_statement_bound_to_another_registry_head_is_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head1 = f.head();
    let handover = store.rotate(&f.signer, &head1).unwrap();
    // The registry moves on (a pairing): another, equally valid head.
    f.pair();
    let head2 = f.head();
    assert_ne!(head1.digest(), head2.digest());

    let mut pin = PinnedHostKey::new(*old.public_key());
    // The handover is bound to head1; a phone that verifies it against head2's digest refuses.
    assert!(handover.bound_to_head(head1.counter(), head1.digest()));
    assert!(!handover.bound_to_head(head2.counter(), head2.digest()));
    assert_eq!(
        pin.accept_handover(
            head2.key(),
            &handover.statement(),
            handover.signature(),
            head2.counter(),
            head2.digest(),
        ),
        Err(HandoverError::BoundHeadMismatch)
    );
    assert_eq!(pin.public(), old.public_key(), "the pin did not move");
    // Bound to the head it names, it is accepted (that head may be older than the current one).
    pin.accept_handover(
        head1.key(),
        &handover.statement(),
        handover.signature(),
        head1.counter(),
        head1.digest(),
    )
    .unwrap();
    assert_eq!(pin.public(), handover.new_public());
}

#[test]
fn a_phone_behind_two_rotations_catches_up_in_order() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head1 = f.head();
    let first = store.rotate(&f.signer, &head1).unwrap();
    f.pair();
    let head2 = f.head();
    let second = store.rotate(&f.signer, &head2).unwrap();

    let loaded = store.load().unwrap();
    assert_eq!(loaded.public_key(), second.new_public());
    assert_eq!(loaded.handovers().len(), 2);

    // The phone, pinned to `old`, applies the served entries in order and ends on the newest
    // key; the old and middle keys are refused afterwards.
    let mut pin = PinnedHostKey::new(*old.public_key());
    for (handover, head) in [(&first, &head1), (&second, &head2)] {
        pin.accept_handover(
            head.key(),
            &handover.statement(),
            handover.signature(),
            head.counter(),
            head.digest(),
        )
        .unwrap();
    }
    assert_eq!(pin.public(), loaded.public_key());
    assert!(!pin.accepts(old.public_key()));
    assert!(!pin.accepts(first.new_public()));
    assert!(pin.accepts(loaded.public_key()));
}

/// A signer that lands a replacement identity file during `sign` (a concurrent rotation
/// that finished while the owner answered this prompt) and returns a valid signature over
/// whatever it is asked to sign.
struct RacingSigner<'a> {
    inner: &'a SoftwareSigner,
    path: PathBuf,
    replacement: Vec<u8>,
}

impl Signer for RacingSigner<'_> {
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError> {
        write_private(&self.path, &self.replacement);
        self.inner.sign(message)
    }
}

#[test]
fn only_the_latest_max_handovers_are_kept() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let head = f.head();
    let mut keys = Vec::new();
    for _ in 0..(MAX_HANDOVERS + 4) {
        keys.push(*store.load().unwrap().public_key());
        store.rotate(&f.signer, &head).unwrap();
    }
    let loaded = store.load().unwrap();
    assert_eq!(loaded.handovers().len(), MAX_HANDOVERS);
    // The oldest kept entry is the rotation after the fourth dropped one.
    assert_eq!(loaded.handovers()[0].old_public(), &keys[4]);
    assert_eq!(loaded.handovers()[0].new_public(), &keys[5]);
}

/// R1-003 / R3-002: the identity file keeps at most `MAX_HANDOVERS` entries, so a correctly
/// sized file that declares one more (all entries structurally valid) is refused at load —
/// the count is checked against the cap before any length arithmetic.
#[test]
fn a_file_with_more_than_max_handovers_entries_is_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let head = f.head();
    let mut entries: Vec<[u8; HANDOVER_ENTRY_LEN]> = Vec::new();
    for _ in 0..(MAX_HANDOVERS + 1) {
        entries.push(store.rotate(&f.signer, &head).unwrap().encode_entry());
    }
    // Rebuild the file with the current key's halves and ALL the rotation entries (one more
    // than the cap), correctly sized for the declared count.
    let current = std::fs::read(f.identity_path()).unwrap();
    let mut file = current[..69].to_vec();
    file.extend_from_slice(&u32::try_from(entries.len()).unwrap().to_be_bytes());
    for entry in &entries {
        file.extend_from_slice(entry);
    }
    write_private(&f.identity_path(), &file);

    let err = store.load().unwrap_err();
    assert!(
        matches!(err, IdentityError::TooManyHandovers(n) if n == entries.len() as u32),
        "{err:?}"
    );
}

/// R1-003: a hostile declared count (u32::MAX) in a short file is refused by the count check
/// before any size arithmetic, so the entry-count multiplication cannot overflow `usize` on
/// a 32-bit target (where the pre-fix arithmetic panicked before refusing).
#[test]
fn a_maximal_handover_count_in_a_short_file_is_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let created = std::fs::read(f.identity_path()).unwrap();
    // The fixed part with a maximal count and no entries at all.
    let mut short = created[..69].to_vec();
    short.extend_from_slice(&u32::MAX.to_be_bytes());
    write_private(&f.identity_path(), &short);

    let err = store.load().unwrap_err();
    assert!(
        matches!(err, IdentityError::TooManyHandovers(u32::MAX)),
        "{err:?}"
    );
}

/// R3-003: phone acceptance requires the statement's bound counter AND digest to match the
/// verified head. A correctly signed statement that pairs one record's digest with another
/// record's counter names a head that is not on the phone's chain, so it is refused and the
/// pin stays unchanged. The inconsistent statement is signed by the real signer, never
/// edited after signing.
#[test]
fn a_statement_pairing_a_records_digest_with_another_counter_is_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head1 = f.head();
    let handover = store.rotate(&f.signer, &head1).unwrap();
    // The registry moves on: another, equally valid head at another counter.
    f.pair();
    let head2 = f.head();
    assert_ne!(head1.counter(), head2.counter());
    assert_ne!(head1.digest(), head2.digest());

    // head2's digest with head1's counter — signed by the real registry key.
    let inconsistent = handover_statement(
        old.public_key(),
        handover.new_public(),
        head1.counter(),
        head2.digest(),
    );
    let signature = f.signer.sign(&inconsistent).unwrap();

    let mut pin = PinnedHostKey::new(*old.public_key());
    assert_eq!(
        pin.accept_handover(
            head2.key(),
            &inconsistent,
            &signature,
            head2.counter(),
            head2.digest(),
        ),
        Err(HandoverError::BoundHeadMismatch)
    );
    assert_eq!(pin.public(), old.public_key(), "the pin did not move");
}

/// R3-004: the identity file changing while the owner answers the prompt (a concurrent
/// rotation lands during `sign`, which still returns a valid signature) is refused as
/// `Conflict`, and the refused rotation writes nothing over the replacement bytes.
#[test]
fn a_file_changed_during_signing_is_a_conflict_and_keeps_the_replacement() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let head = f.head();
    let before = std::fs::read(f.identity_path()).unwrap();
    // A real concurrent rotation's file: run one, keep its bytes, then put the pre-rotation
    // file back so `rotate` starts from `before`.
    store.rotate(&f.signer, &head).unwrap();
    let replacement = std::fs::read(f.identity_path()).unwrap();
    write_private(&f.identity_path(), &before);

    let racing = RacingSigner {
        inner: &f.signer,
        path: f.identity_path(),
        replacement: replacement.clone(),
    };
    let err = store.rotate(&racing, &head).unwrap_err();
    assert!(matches!(err, IdentityError::Conflict), "{err:?}");
    assert_eq!(
        std::fs::read(f.identity_path()).unwrap(),
        replacement,
        "the replacement bytes are preserved"
    );
}
