//! Registry writer hardening (review fixes): single writer, rollback, size caps, directory
//! fsync outcome, device validation, `load` against swapped paths, decode bounds.

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_signer::{SignError, Signer, SoftwareSigner};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_registry_writer::{
    Change, Device, DeviceList, HARD_MAX_FILE_LEN, LIST_TAG, MAX_ALLOWLIST_ENTRIES, MAX_FILE_LEN,
    MAX_LABEL_BYTES, RegistryWriter, WriterError, load, load_bytes, read_registry,
};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// A software signer that counts sign calls and runs a hook once, during the next call.
struct Hook {
    inner: SoftwareSigner,
    calls: Cell<usize>,
    on_sign: RefCell<Option<Box<dyn FnOnce()>>>,
}

impl Hook {
    fn new() -> Self {
        Self {
            inner: SoftwareSigner::generate(),
            calls: Cell::new(0),
            on_sign: RefCell::new(None),
        }
    }
    fn during_next_sign(&self, f: impl FnOnce() + 'static) {
        *self.on_sign.borrow_mut() = Some(Box::new(f));
    }
}

impl Signer for Hook {
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], SignError> {
        self.calls.set(self.calls.get() + 1);
        let hook = self.on_sign.borrow_mut().take();
        if let Some(f) = hook {
            f();
        }
        self.inner.sign(msg)
    }
}

fn trusted(label: &str) -> TrustedDevice {
    let key = SoftwareSigner::generate().public_key();
    TrustedDevice {
        device_key: registry_keys::device_key(&key),
        approval_key: ApprovalKey::from_sec1(&key).unwrap(),
        claimed_level: ClaimedSecurityLevel::StrongBox,
        label: DeviceLabel::new(label).unwrap(),
        attestation_verified: true,
    }
}

fn phone(label: &str) -> Device {
    Device::new(trusted(label), vec![]).unwrap()
}

fn paths() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    (dir, path)
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

// ---- 1. one writer ------------------------------------------------------------------------

#[test]
fn a_second_writer_gets_busy_during_apply_and_nothing_is_written() {
    let (_d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    let other = Rc::new(Hook::new());
    let verdict: Rc<RefCell<Option<bool>>> = Rc::default();
    {
        let (p, o, v) = (path.clone(), other.clone(), verdict.clone());
        hook.during_next_sign(move || {
            let mut second = RegistryWriter::open(&p, &*o).unwrap();
            let r = second.apply(Change::Pair(phone("second")));
            *v.borrow_mut() = Some(matches!(r, Err(WriterError::Busy)));
        });
    }
    w.apply(Change::Pair(phone("first"))).unwrap();
    assert_eq!(*verdict.borrow(), Some(true), "second writer got Busy");
    assert_eq!(
        other.calls.get(),
        0,
        "the second writer never asked to sign"
    );
    assert_eq!(load(&path).unwrap().records.len(), 2);
    // The lock is released when apply returns.
    let mut again = RegistryWriter::open(&path, &hook).unwrap();
    again.apply(Change::Pair(phone("third"))).unwrap();
    w.apply(Change::Pair(phone("fourth"))).unwrap();
}

#[test]
fn a_second_create_gets_busy_and_the_first_succeeds() {
    let (_d, path) = paths();
    let hook = Hook::new();
    let other = Rc::new(Hook::new());
    let verdict: Rc<RefCell<Option<bool>>> = Rc::default();
    {
        let (p, o, v) = (path.clone(), other.clone(), verdict.clone());
        hook.during_next_sign(move || {
            let r = RegistryWriter::create(&p, &*o, DeviceList::default());
            *v.borrow_mut() = Some(matches!(r, Err(WriterError::Busy)));
        });
    }
    RegistryWriter::create(&path, &hook, DeviceList::default()).unwrap();
    assert_eq!(*verdict.borrow(), Some(true));
    assert_eq!(other.calls.get(), 0);
    assert_eq!(load(&path).unwrap().records.len(), 1);
}

#[test]
fn a_file_changed_during_the_signer_call_is_a_conflict_and_nothing_is_written() {
    let (d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    // Another valid chain for the same key, with a different head.
    let alt = d.path().join("alt.bin");
    RegistryWriter::create(&alt, &hook, DeviceList::new(vec![phone("alt")]).unwrap()).unwrap();
    let alt_bytes = std::fs::read(&alt).unwrap();
    let head = w.head().clone();
    {
        let (p, a) = (path.clone(), alt.clone());
        hook.during_next_sign(move || {
            std::fs::copy(&a, &p).unwrap();
        });
    }
    let err = w.apply(Change::Pair(phone("b"))).unwrap_err();
    assert!(matches!(err, WriterError::Conflict), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), alt_bytes, "not overwritten");
    assert_eq!(*w.head(), head, "in-memory state unchanged");
    assert!(
        names(d.path()).iter().all(|n| !n.contains(".tmp-")),
        "{:?}",
        names(d.path())
    );
}

// ---- 2. rollback or fork ------------------------------------------------------------------

#[test]
fn an_older_valid_registry_is_a_rollback_refused_before_signing() {
    let (_d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    let genesis = std::fs::read(&path).unwrap();
    w.apply(Change::Pair(phone("a"))).unwrap();
    std::fs::write(&path, &genesis).unwrap();
    let calls = hook.calls.get();
    let err = w.apply(Change::Pair(phone("b"))).unwrap_err();
    assert!(matches!(err, WriterError::Rollback), "{err:?}");
    assert_eq!(hook.calls.get(), calls, "refused before presence is asked");
    assert_eq!(std::fs::read(&path).unwrap(), genesis);
    assert_eq!(w.head().counter(), 2, "the writer keeps the head it saw");
}

#[test]
fn a_different_longer_chain_is_a_fork_refused_before_signing() {
    let (d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    w.apply(Change::Pair(phone("a"))).unwrap();
    // A different valid chain of the same key, longer than ours.
    let alt = d.path().join("alt.bin");
    let mut other = RegistryWriter::create(&alt, &hook, DeviceList::new(vec![phone("x")]).unwrap())
        .unwrap()
        .0;
    other.apply(Change::Pair(phone("y"))).unwrap();
    other.apply(Change::Pair(phone("z"))).unwrap();
    assert!(other.head().counter() > w.head().counter());
    std::fs::copy(&alt, &path).unwrap();
    let calls = hook.calls.get();
    let err = w.apply(Change::Pair(phone("b"))).unwrap_err();
    assert!(matches!(err, WriterError::Rollback), "{err:?}");
    assert_eq!(hook.calls.get(), calls);
    assert_eq!(std::fs::read(&path).unwrap(), std::fs::read(&alt).unwrap());
}

#[test]
fn a_chain_another_writer_legitimately_extended_is_accepted() {
    let (_d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    let mut other = RegistryWriter::open(&path, &hook).unwrap();
    other.apply(Change::Pair(phone("a"))).unwrap();
    let a = w.apply(Change::Pair(phone("b"))).unwrap();
    assert_eq!(a.head.counter(), 3);
}

// ---- 3. size cap --------------------------------------------------------------------------

/// A device with `n` allowlist names of 64 bytes each.
fn fat(n: usize) -> Device {
    let names = (0..n).map(|i| format!("{i:064}")).collect();
    Device::new(trusted("fat"), names).unwrap()
}

fn entry_len(d: &Device) -> usize {
    DeviceList::new(vec![d.clone()]).unwrap().encode().len() - (LIST_TAG.len() + 4)
}

/// Devices whose registry file (one record) is within one name of `MAX_FILE_LEN`, with the
/// small device (the revoke target) and the list size.
fn near_cap() -> (Vec<Device>, Device, usize) {
    let fixed = 9 + 233 + LIST_TAG.len() + 4;
    let small = phone("s");
    let mut total = fixed + entry_len(&small);
    let mut devices = vec![small.clone()];
    let full = fat(MAX_ALLOWLIST_ENTRIES);
    let full_len = entry_len(&full);
    while total + full_len <= MAX_FILE_LEN as usize {
        devices.push(fat(MAX_ALLOWLIST_ENTRIES));
        total += full_len;
    }
    // One filler device whose allowlist grows in 65-byte steps up to the cap.
    let mut n = 0;
    while n < MAX_ALLOWLIST_ENTRIES && total + entry_len(&fat(n + 1)) <= MAX_FILE_LEN as usize {
        n += 1;
    }
    let filler = fat(n);
    total += entry_len(&filler);
    devices.push(filler);
    (devices, small, total)
}

#[test]
fn an_oversized_list_is_refused_at_create_before_the_prompt() {
    let (d, path) = paths();
    let hook = Hook::new();
    let mut devices = Vec::new();
    for _ in 0..(MAX_FILE_LEN as usize / entry_len(&fat(MAX_ALLOWLIST_ENTRIES)) + 2) {
        devices.push(fat(MAX_ALLOWLIST_ENTRIES));
    }
    let list = DeviceList::new(devices).unwrap();
    let err = RegistryWriter::create(&path, &hook, list).err().unwrap();
    assert!(matches!(err, WriterError::TooLarge), "{err:?}");
    assert_eq!(hook.calls.get(), 0, "refused before presence is asked");
    assert!(!path.exists());
    assert!(names(d.path()).iter().all(|n| !n.contains(".tmp-")));
}

#[test]
fn too_large_is_refused_before_the_prompt_and_a_revoke_still_succeeds_at_the_cap() {
    let (_d, path) = paths();
    let hook = Hook::new();
    let (devices, small, total) = near_cap();
    assert!(total <= MAX_FILE_LEN as usize);
    assert!(
        total + 233 - entry_len(&small) > MAX_FILE_LEN as usize,
        "the revoke result is over the cap"
    );
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::new(devices).unwrap())
        .unwrap()
        .0;
    assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, total);
    let before = std::fs::read(&path).unwrap();
    let calls = hook.calls.get();

    for change in [
        Change::Pair(phone("one more")),
        Change::SetAllowlist {
            key: small.device().approval_key.clone(),
            allowlist: vec!["a".repeat(64); 1],
        },
    ] {
        let err = w.apply(change).unwrap_err();
        assert!(matches!(err, WriterError::TooLarge), "{err:?}");
        assert_eq!(hook.calls.get(), calls, "refused before presence is asked");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    // Revocation is exempt from the cap.
    let a = w
        .apply(Change::Revoke(small.device().approval_key.clone()))
        .unwrap();
    assert_eq!(a.head.counter(), 2);
    let len = std::fs::metadata(&path).unwrap().len();
    assert!(len > MAX_FILE_LEN && len <= HARD_MAX_FILE_LEN, "{len}");
    let loaded = load(&path).expect("a file over the cap but within the ceiling still loads");
    assert_eq!(loaded.records.len(), 2);
    // Other changes stay capped; a further revocation works.
    let err = w.apply(Change::Pair(phone("again"))).unwrap_err();
    assert!(matches!(err, WriterError::TooLarge), "{err:?}");
    let victim = loaded.devices.devices()[0].device().approval_key.clone();
    w.apply(Change::Revoke(victim)).unwrap();
}

// ---- 6. load against swapped paths --------------------------------------------------------

#[cfg(unix)]
#[test]
fn a_fifo_registry_is_refused_without_hanging() {
    let (_d, path) = paths();
    match std::process::Command::new("mkfifo").arg(&path).status() {
        Ok(s) => assert!(s.success()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIPPED: the mkfifo binary is not installed");
            return;
        }
        Err(e) => panic!("cannot run mkfifo: {e}"),
    }
    assert!(matches!(load(&path).unwrap_err(), WriterError::NotRegular));
    assert!(matches!(
        read_registry(&path).unwrap_err(),
        WriterError::NotRegular
    ));
}

#[test]
fn read_registry_and_load_bytes_are_the_two_halves_of_load() {
    let (_d, path) = paths();
    assert!(matches!(
        read_registry(&path).unwrap_err(),
        WriterError::Missing
    ));
    let signer = SoftwareSigner::generate();
    RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
    let bytes = read_registry(&path).unwrap();
    assert_eq!(bytes, std::fs::read(&path).unwrap());
    assert_eq!(load_bytes(&bytes).unwrap().head, load(&path).unwrap().head);
    assert!(matches!(
        load_bytes(b"not a registry"),
        Err(WriterError::Corrupt(_))
    ));
}

// ---- 7. lock path and pre-install check ---------------------------------------------------

#[cfg(unix)]
fn lock_of(path: &Path) -> PathBuf {
    path.with_file_name("registry.bin.lock")
}

/// A registry with its lock file removed, so a test can put something else at the lock path.
#[cfg(unix)]
fn registry_without_lock(hook: &Hook) -> (tempfile::TempDir, PathBuf, RegistryWriter<'_>) {
    let (d, path) = paths();
    let w = RegistryWriter::create(&path, hook, DeviceList::default())
        .unwrap()
        .0;
    std::fs::remove_file(lock_of(&path)).unwrap();
    (d, path, w)
}

#[cfg(unix)]
fn assert_lock_path_refused(hook: &Hook, path: &Path, w: &mut RegistryWriter<'_>) {
    let before = std::fs::read(path).unwrap();
    let calls = hook.calls.get();
    let err = w.apply(Change::Pair(phone("x"))).unwrap_err();
    assert!(matches!(err, WriterError::LockPath), "{err:?}");
    assert_eq!(hook.calls.get(), calls, "refused before presence is asked");
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn a_symlink_at_the_lock_path_is_refused() {
    let hook = Hook::new();
    let (d, path, mut w) = registry_without_lock(&hook);
    let target = d.path().join("elsewhere");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, lock_of(&path)).unwrap();
    assert_lock_path_refused(&hook, &path, &mut w);
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
}

#[cfg(unix)]
#[test]
fn a_dangling_symlink_at_the_lock_path_is_refused_and_creates_nothing() {
    let hook = Hook::new();
    let (d, path, mut w) = registry_without_lock(&hook);
    let target = d.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, lock_of(&path)).unwrap();
    assert_lock_path_refused(&hook, &path, &mut w);
    assert!(!target.exists(), "the symlink was not followed");
}

#[cfg(unix)]
#[test]
fn a_directory_at_the_lock_path_is_refused() {
    let hook = Hook::new();
    let (_d, path, mut w) = registry_without_lock(&hook);
    std::fs::create_dir(lock_of(&path)).unwrap();
    assert_lock_path_refused(&hook, &path, &mut w);
}

#[cfg(unix)]
#[test]
fn a_fifo_at_the_lock_path_is_refused_without_hanging() {
    let hook = Hook::new();
    let (_d, path, mut w) = registry_without_lock(&hook);
    match std::process::Command::new("mkfifo")
        .arg(lock_of(&path))
        .status()
    {
        Ok(s) => assert!(s.success()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIPPED: the mkfifo binary is not installed");
            return;
        }
        Err(e) => panic!("cannot run mkfifo: {e}"),
    }
    assert_lock_path_refused(&hook, &path, &mut w);
}

#[cfg(unix)]
#[test]
fn create_refuses_a_bad_lock_path_and_creates_no_registry() {
    let hook = Hook::new();
    let (_d, path) = paths();
    std::fs::create_dir(lock_of(&path)).unwrap();
    let err = RegistryWriter::create(&path, &hook, DeviceList::default())
        .err()
        .unwrap();
    assert!(matches!(err, WriterError::LockPath), "{err:?}");
    assert!(!path.exists());
    assert_eq!(hook.calls.get(), 0);
}

/// The registry path's parent is a regular file (ENOTDIR). The lock file is opened first and
/// fails first, so this is `Io` from the lock open; the later non-NotFound branch of the
/// existence pre-check in `create` is a defensive guard that no public input reaches (the
/// lock file sits in the same directory, so any directory error stops it earlier).
#[cfg(unix)]
#[test]
fn create_under_a_regular_file_parent_fails_at_the_lock_open_with_io() {
    let hook = Hook::new();
    let (_d, file) = paths();
    std::fs::write(&file, b"x").unwrap();
    let path = file.join("registry.bin");
    let err = RegistryWriter::create(&path, &hook, DeviceList::default())
        .err()
        .unwrap();
    match err {
        WriterError::Io(e) => assert_eq!(e.raw_os_error(), Some(20), "ENOTDIR: {e:?}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(hook.calls.get(), 0);
    assert_eq!(std::fs::read(&file).unwrap(), b"x");
}

#[test]
fn a_registry_deleted_during_the_signer_call_is_a_conflict() {
    let (d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    let head = w.head().clone();
    let p = path.clone();
    hook.during_next_sign(move || std::fs::remove_file(&p).unwrap());
    let err = w.apply(Change::Pair(phone("b"))).unwrap_err();
    assert!(matches!(err, WriterError::Conflict), "{err:?}");
    assert!(!path.exists(), "nothing was installed");
    assert_eq!(*w.head(), head);
    assert!(names(d.path()).iter().all(|n| !n.contains(".tmp-")));
}

#[test]
fn a_registry_corrupted_during_the_signer_call_is_a_conflict() {
    let (d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    let head = w.head().clone();
    let mut corrupt = std::fs::read(&path).unwrap();
    corrupt[20] ^= 0xff;
    let (p, c) = (path.clone(), corrupt.clone());
    hook.during_next_sign(move || std::fs::write(&p, &c).unwrap());
    let err = w.apply(Change::Pair(phone("b"))).unwrap_err();
    assert!(matches!(err, WriterError::Conflict), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), corrupt, "not overwritten");
    assert_eq!(*w.head(), head);
    assert!(names(d.path()).iter().all(|n| !n.contains(".tmp-")));
}

#[test]
fn a_registry_that_became_a_symlink_during_the_signer_call_is_a_conflict() {
    let (_d, path) = paths();
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    let p = path.clone();
    hook.during_next_sign(move || {
        let bytes = std::fs::read(&p).unwrap();
        let other = p.with_file_name("real");
        std::fs::write(&other, bytes).unwrap();
        std::fs::remove_file(&p).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&other, &p).unwrap();
        #[cfg(not(unix))]
        std::fs::write(&p, b"x").unwrap();
    });
    let err = w.apply(Change::Pair(phone("b"))).unwrap_err();
    assert!(matches!(err, WriterError::Conflict), "{err:?}");
}

/// A genuine I/O error on the pre-install read is its own error, not a `Conflict`.
#[cfg(unix)]
#[test]
fn an_unreadable_registry_during_the_signer_call_is_io_and_nothing_is_written() {
    use std::os::unix::fs::PermissionsExt;
    let (d, path) = paths();
    // Root reads mode 000 files: skip there.
    let probe = d.path().join("probe");
    std::fs::write(&probe, b"x").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&probe).is_ok() {
        eprintln!("SKIPPED: running as a user that ignores file modes");
        return;
    }
    let hook = Hook::new();
    let mut w = RegistryWriter::create(&path, &hook, DeviceList::default())
        .unwrap()
        .0;
    let head = w.head().clone();
    let before = std::fs::read(&path).unwrap();
    let p = path.clone();
    hook.during_next_sign(move || {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    });
    let err = w.apply(Change::Pair(phone("b"))).unwrap_err();
    assert!(
        matches!(&err, WriterError::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "{err:?}"
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
    assert_eq!(*w.head(), head);
    assert!(names(d.path()).iter().all(|n| !n.contains(".tmp-")));
}

// ---- 5. device validation -----------------------------------------------------------------

#[test]
fn device_label_invariants_the_encoding_depends_on() {
    assert!(DeviceLabel::new("").is_err());
    assert!(DeviceLabel::new("   ").is_err());
    let four_byte = '\u{1D400}'.to_string().repeat(64);
    for text in ["a", "é", "two words", four_byte.as_str()] {
        let label = DeviceLabel::new(text).unwrap();
        assert_eq!(label.as_str(), text, "new(as_str) is an identity");
        assert_eq!(DeviceLabel::new(label.as_str()).unwrap(), label);
        assert!((1..=MAX_LABEL_BYTES).contains(&label.as_str().len()));
    }
    assert_eq!(four_byte.len(), MAX_LABEL_BYTES);
    assert!(DeviceLabel::new(&"a".repeat(65)).is_err());
}

#[test]
fn a_device_is_validated_at_construction_and_in_a_list() {
    for bad in [
        vec!["UPPER".to_string()],
        vec![String::new()],
        vec!["a".repeat(65)],
        vec!["a".into(), "a".into()],
        (0..=MAX_ALLOWLIST_ENTRIES)
            .map(|i| format!("m{i:04}"))
            .collect(),
    ] {
        assert!(matches!(
            Device::new(trusted("x"), bad),
            Err(WriterError::BadList(_))
        ));
    }
    let ok = Device::new(trusted("x"), vec!["b".into(), "a".into()]).unwrap();
    assert_eq!(ok.allowlist(), ["a".to_string(), "b".to_string()]);
    DeviceList::new(vec![ok]).unwrap();
}

// ---- 8. decode bounds ---------------------------------------------------------------------

struct Raw<'a> {
    label: &'a [u8],
    label_len: Option<u16>,
    names: Vec<Vec<u8>>,
    count: Option<u16>,
}

impl Default for Raw<'_> {
    fn default() -> Self {
        Self {
            label: b"phone",
            label_len: None,
            names: vec![],
            count: None,
        }
    }
}

fn raw_list(key: &ApprovalKey, r: &Raw) -> Vec<u8> {
    let mut out = LIST_TAG.to_vec();
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(key.as_bytes());
    out.push(2);
    out.push(1);
    let len = r.label_len.unwrap_or(r.label.len() as u16);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(r.label);
    out.extend_from_slice(&r.count.unwrap_or(r.names.len() as u16).to_be_bytes());
    for n in &r.names {
        out.push(n.len() as u8);
        out.extend_from_slice(n);
    }
    out.extend_from_slice(registry_keys::device_key(key.as_bytes()).as_bytes());
    out
}

#[test]
fn decode_rejects_canonical_unverified_device() {
    let key = trusted("k").approval_key;
    let mut bytes = raw_list(&key, &Raw::default());
    assert_eq!(DeviceList::decode(&bytes).unwrap().encode(), bytes);
    // After the tag, count, approval key and claimed level comes the verified flag.
    bytes[LIST_TAG.len() + 4 + key.as_bytes().len() + 1] = 0;
    assert!(matches!(
        DeviceList::decode(&bytes),
        Err(WriterError::BadList("device attestation is unverified"))
    ));
}

#[test]
fn decode_rejects_what_the_encoding_forbids_and_accepts_the_control() {
    let key = trusted("k").approval_key;
    let many: Vec<Vec<u8>> = (0..=MAX_ALLOWLIST_ENTRIES)
        .map(|i| format!("m{i:04}").into_bytes())
        .collect();
    let long_label = vec![b'a'; MAX_LABEL_BYTES + 1];
    let cases: Vec<(&str, Raw)> = vec![
        (
            "label length 257",
            Raw {
                label: &long_label,
                ..Raw::default()
            },
        ),
        (
            "empty label",
            Raw {
                label: b"",
                ..Raw::default()
            },
        ),
        (
            "blank label",
            Raw {
                label: b"   ",
                ..Raw::default()
            },
        ),
        (
            "label not utf-8",
            Raw {
                label: &[0xff, 0xfe],
                ..Raw::default()
            },
        ),
        (
            "label length field beyond the data",
            Raw {
                label_len: Some(300),
                ..Raw::default()
            },
        ),
        (
            "257 names",
            Raw {
                names: many,
                ..Raw::default()
            },
        ),
        (
            "uppercase name",
            Raw {
                names: vec![b"Bad".to_vec()],
                ..Raw::default()
            },
        ),
        (
            "empty name",
            Raw {
                names: vec![vec![]],
                ..Raw::default()
            },
        ),
        (
            "65-byte name",
            Raw {
                names: vec![vec![b'a'; 65]],
                ..Raw::default()
            },
        ),
        (
            "unsorted names",
            Raw {
                names: vec![b"b".to_vec(), b"a".to_vec()],
                ..Raw::default()
            },
        ),
        (
            "duplicate names",
            Raw {
                names: vec![b"a".to_vec(), b"a".to_vec()],
                ..Raw::default()
            },
        ),
        (
            "count above the names present",
            Raw {
                names: vec![b"a".to_vec()],
                count: Some(2),
                ..Raw::default()
            },
        ),
    ];
    // The control: the same builder, valid input, decodes and re-encodes to the same bytes.
    let good = raw_list(
        &key,
        &Raw {
            names: vec![b"a".to_vec(), b"b".to_vec()],
            ..Raw::default()
        },
    );
    assert_eq!(DeviceList::decode(&good).unwrap().encode(), good);
    for (what, raw) in cases {
        let bytes = raw_list(&key, &raw);
        assert!(DeviceList::decode(&bytes).is_err(), "{what}");
    }
}

#[test]
fn bounds_round_trip() {
    let one = "a";
    let big = '\u{1D400}'.to_string().repeat(64);
    for label in [one, big.as_str()] {
        for names in [
            vec![],
            (0..MAX_ALLOWLIST_ENTRIES)
                .map(|i| format!("{i:064}"))
                .collect(),
            vec!["a".repeat(64)],
            vec!["a".to_string()],
        ] {
            let d = Device::new(trusted(label), names).unwrap();
            let list = DeviceList::new(vec![d]).unwrap();
            let bytes = list.encode();
            let back = DeviceList::decode(&bytes).unwrap();
            assert_eq!(back, list);
            assert_eq!(back.encode(), bytes);
            assert_eq!(back.digest().as_slice(), Sha256::digest(&bytes).as_slice());
        }
    }
}
