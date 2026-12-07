//! Independent verifier probes (ADR-0019 T22): out-of-order handovers, a digest mismatch at
//! the right counter, decode_entry length boundaries, a zero signature, a symlinked identity
//! file, and file-byte invariants across refused operations.
#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_identity::{
    HANDOVER_ENTRY_LEN, Handover, HandoverError, HostIdentityStore, IdentityError, PinnedHostKey,
    handover_statement, verify_handover,
};
use gentle_remote_host_signer::{Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry::VerifiedHead;
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter, load};
use std::path::PathBuf;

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
    fn pair(&self) {
        let d = SoftwareSigner::generate().public_key();
        let device = Device::new(
            TrustedDevice {
                device_key: registry_keys::device_key(&d),
                approval_key: ApprovalKey::from_sec1(&d).unwrap(),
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
    fn rk<'a>(&'a self, h: &'a VerifiedHead) -> &'a p256::ecdsa::VerifyingKey {
        VerifiedHead::key(h)
    }
}

/// A digest mismatch at the RIGHT counter is refused (the digest leg of the bound-head check).
#[test]
fn probe_digest_mismatch_at_the_same_counter_is_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head = f.head();
    let wrong = handover_statement(old.public_key(), &[7u8; 32], head.counter(), &[9u8; 32]);
    let sig = f.signer.sign(&wrong).unwrap();
    let mut pin = PinnedHostKey::new(*old.public_key());
    assert_eq!(
        pin.accept_handover(f.rk(&head), &wrong, &sig, head.counter(), head.digest()),
        Err(HandoverError::BoundHeadMismatch)
    );
    assert_eq!(pin.public(), old.public_key(), "the pin did not move");
}

/// Served entries applied out of order are refused (the second rotation first).
#[test]
fn probe_out_of_order_entries_are_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head1 = f.head();
    let first = store.rotate(&f.signer, &head1).unwrap();
    f.pair();
    let head2 = f.head();
    let second = store.rotate(&f.signer, &head2).unwrap();
    let mut pin = PinnedHostKey::new(*old.public_key());
    assert_eq!(
        pin.accept_handover(
            f.rk(&head2),
            &second.statement(),
            second.signature(),
            head2.counter(),
            head2.digest()
        ),
        Err(HandoverError::OldKeyMismatch)
    );
    assert_eq!(pin.public(), old.public_key());
    pin.accept_handover(
        f.rk(&head1),
        &first.statement(),
        first.signature(),
        head1.counter(),
        head1.digest(),
    )
    .unwrap();
    pin.accept_handover(
        f.rk(&head2),
        &second.statement(),
        second.signature(),
        head2.counter(),
        head2.digest(),
    )
    .unwrap();
    assert_eq!(pin.public(), second.new_public());
}

/// decode_entry refuses wrong lengths: short, long, empty, and a doubled entry.
#[test]
fn probe_decode_entry_refuses_wrong_lengths() {
    for len in [
        0usize,
        1,
        HANDOVER_ENTRY_LEN - 1,
        HANDOVER_ENTRY_LEN + 1,
        2 * HANDOVER_ENTRY_LEN,
    ] {
        let bytes = vec![0u8; len];
        assert_eq!(
            Handover::decode_entry(&bytes),
            Err(HandoverError::BadLength(len))
        );
    }
}

/// An all-zero signature is refused, not accepted as a valid low-S signature.
#[test]
fn probe_zero_signature_is_refused() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    let old = store.create().unwrap();
    let head = f.head();
    let stmt = handover_statement(old.public_key(), &[7u8; 32], head.counter(), head.digest());
    assert_eq!(
        verify_handover(f.rk(&head), &stmt, &[0u8; 64]),
        Err(HandoverError::BadSignature)
    );
}

/// A symlinked identity file is refused by load, rotate and create; nothing is written through
/// it. The link target is a known-loadable identity, so the refusal cannot come from the
/// target's own permissions.
#[cfg(unix)]
#[test]
fn probe_symlinked_identity_file_is_refused_and_never_written_through() {
    use std::os::unix::fs::symlink;
    let f = fixture();
    let dir = f.dir.path();
    let real = dir.join("real-identity");
    let real_store = HostIdentityStore::new(&real);
    real_store.create().unwrap();
    real_store.load().unwrap();
    let real_bytes = std::fs::read(&real).unwrap();
    let link = f.identity_path();
    symlink(&real, &link).unwrap();
    let store = HostIdentityStore::new(&link);
    assert!(matches!(store.load().unwrap_err(), IdentityError::Blob(_)));
    assert!(matches!(
        store.rotate(&f.signer, &f.head()).unwrap_err(),
        IdentityError::Blob(_)
    ));
    assert!(matches!(
        store.create().unwrap_err(),
        IdentityError::Blob(_)
    ));
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        std::fs::read(&real).unwrap() == real_bytes,
        "the target was untouched"
    );
}

/// File-byte invariants: a refused rotate (wrong signer) leaves the file byte-identical, and
/// after a real rotation the old secret half is nowhere in the new file and the size is exact.
#[test]
fn probe_file_bytes_invariants_across_refusals_and_rotation() {
    let f = fixture();
    let store = HostIdentityStore::new(&f.identity_path());
    store.create().unwrap();
    let path = f.identity_path();
    let before = std::fs::read(&path).unwrap();
    let wrong = SoftwareSigner::generate();
    assert!(matches!(
        store.rotate(&wrong, &f.head()),
        Err(IdentityError::SignerMismatch)
    ));
    assert!(
        std::fs::read(&path).unwrap() == before,
        "the file changed after the refused rotation"
    );
    let head = f.head();
    store.rotate(&f.signer, &head).unwrap();
    let after = std::fs::read(&path).unwrap();
    let old_secret = &before[37..69];
    assert!(
        !after.windows(32).any(|w| w == old_secret),
        "old secret still present"
    );
    assert_eq!(after.len(), 73 + HANDOVER_ENTRY_LEN);
}
