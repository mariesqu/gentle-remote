//! Owner-only key file: load with permission/owner checks, locked atomic rewrite.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::SigningKey;
use rustix::fs::{FlockOperation, OFlags};
use serde::{Deserialize, Serialize};

use crate::{Issuer, IssuerError, PublicKey, PublicKeys, RETIRE_GRACE_SECS, SigningEntry, kid_for};

const FILE_VERSION: u32 = 1;
/// How long a command waits for another `keygen`/`rotate` that holds the key file lock.
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    issuer: String,
    keys: Vec<StoredKey>,
}

#[derive(Serialize, Deserialize)]
struct StoredKey {
    kid: String,
    /// base64url P-256 private scalar (32 bytes).
    secret: String,
    not_before: u64,
    retire_after: Option<u64>,
}

/// Result of [`KeyStore::rotate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub kid: String,
    /// Unix seconds from which the new key signs tokens.
    pub active_from: u64,
}

/// Identity of a key file version: a rewrite is a rename of a new file, so the inode changes;
/// size and mtime also catch an in-place edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
}

impl Fingerprint {
    pub(crate) fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
        }
    }
}

/// Parsed public keys of the last key file version served; see [`KeyStore::public_keys`].
#[derive(Default)]
pub(crate) struct PublicCache(Mutex<Option<(Fingerprint, Arc<PublicKeys>)>>);

/// Handle to the key file; every operation re-reads it so a running `serve` sees rotations.
/// `keygen` and `rotate` take an advisory `flock` on `<key file>.lock` for their whole
/// read-modify-write, so two of them (in this or another process) never lose each other's update.
#[derive(Debug, Clone)]
pub struct KeyStore {
    path: PathBuf,
    lock_timeout: Duration,
    enrol_limit: u64,
    /// Test hook: make the directory fsync after publishing fail.
    #[cfg(feature = "test-helpers")]
    fail_dir_sync: bool,
}

pub(crate) fn io_err(path: &Path, source: std::io::Error) -> IssuerError {
    IssuerError::Io {
        path: path.display().to_string(),
        source,
    }
}

fn new_signing_key() -> Result<SigningKey, IssuerError> {
    loop {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| IssuerError::Random)?;
        if let Ok(k) = SigningKey::from_slice(&bytes) {
            return Ok(k);
        }
    }
}

fn stored(key: &SigningKey, not_before: u64) -> StoredKey {
    StoredKey {
        kid: kid_for(key),
        secret: URL_SAFE_NO_PAD.encode(key.to_bytes()),
        not_before,
        retire_after: None,
    }
}

fn signing_key_of(k: &StoredKey) -> Result<SigningKey, IssuerError> {
    let secret = URL_SAFE_NO_PAD
        .decode(&k.secret)
        .map_err(|_| IssuerError::Corrupt("key encoding"))?;
    let key = SigningKey::from_slice(&secret).map_err(|_| IssuerError::Corrupt("key value"))?;
    if kid_for(&key) != k.kid {
        return Err(IssuerError::Corrupt("kid does not match key"));
    }
    Ok(key)
}

impl KeyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            enrol_limit: crate::MAX_ENROL_FILE_BYTES,
            #[cfg(feature = "test-helpers")]
            fail_dir_sync: false,
        }
    }

    /// Makes the directory fsync that follows publishing a key fail, to test that the command
    /// still succeeds. Never used outside tests.
    #[cfg(feature = "test-helpers")]
    #[must_use]
    pub fn with_failing_dir_sync(mut self) -> Self {
        self.fail_dir_sync = true;
        self
    }

    /// Lowers the enrolment file size cap so a test can reach it. Never used outside tests.
    #[cfg(feature = "test-helpers")]
    #[must_use]
    pub fn with_enrol_limit(mut self, bytes: u64) -> Self {
        self.enrol_limit = bytes;
        self
    }

    pub(crate) fn enrol_limit(&self) -> u64 {
        self.enrol_limit
    }

    /// How long `keygen` and `rotate` wait for the advisory lock before failing with
    /// [`IssuerError::LockBusy`] (default 10 s).
    #[must_use]
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(suffix);
        self.path.with_file_name(name)
    }

    fn dir(&self) -> &Path {
        self.path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    /// Takes the exclusive advisory lock; released when the returned file is dropped (or the
    /// process dies). The lock file is separate from the key file because the key file is replaced
    /// by rename, which would orphan a lock held on it.
    pub(crate) fn lock(&self) -> Result<File, IssuerError> {
        let lock_path = self.sibling(".lock");
        // NOFOLLOW: never through a symlink. NONBLOCK: opening a FIFO nobody reads must fail, not hang.
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
            .open(&lock_path)
            .map_err(|e| io_err(&lock_path, e))?;
        let meta = file.metadata().map_err(|e| io_err(&lock_path, e))?;
        if !meta.is_file() {
            return Err(IssuerError::NotRegularFile(lock_path.display().to_string()));
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(IssuerError::WrongOwner(lock_path.display().to_string()));
        }
        // A timeout too large to represent means "wait as long as it takes".
        let deadline = Instant::now().checked_add(self.lock_timeout);
        loop {
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(file),
                Err(e) if e == rustix::io::Errno::WOULDBLOCK => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(IssuerError::LockBusy(self.path.display().to_string()));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(io_err(&lock_path, e.into())),
            }
        }
    }

    /// After the key file was published (rename or link) the command has succeeded: a failing
    /// directory fsync only weakens durability across a power loss, so it is reported on stderr
    /// and never turned into a failure that would hide the already published key.
    pub(crate) fn sync_dir_after_publish(&self) {
        if let Err(e) = self.sync_dir() {
            eprintln!(
                "gentle-remote-issuer: warning: the key file was written but fsync of its directory failed ({e}); it may not survive a power loss"
            );
        }
    }

    /// Makes a rename or link durable: the directory entry must reach the disk too.
    fn sync_dir(&self) -> Result<(), IssuerError> {
        let dir = self.dir();
        #[cfg(feature = "test-helpers")]
        if self.fail_dir_sync {
            return Err(io_err(dir, std::io::Error::other("injected fsync failure")));
        }
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| io_err(dir, e))
    }

    /// Writes `file` to a private temp file next to the key file and fsyncs it. The caller
    /// publishes it (rename or link) and removes the temp file.
    fn write_temp<T: Serialize>(&self, file: &T) -> Result<PathBuf, IssuerError> {
        let mut nonce = [0u8; 6];
        getrandom::fill(&mut nonce).map_err(|_| IssuerError::Random)?;
        let tmp = self.sibling(&format!(".tmp-{}", URL_SAFE_NO_PAD.encode(nonce)));
        let result = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&serde_json::to_vec(file).expect("key file serializes"))?;
            f.sync_all()
        })();
        match result {
            Ok(()) => Ok(tmp),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(io_err(&self.path, e))
            }
        }
    }

    /// Creates the key file with one active key. Never overwrites existing key material.
    /// The file appears atomically and complete: written to a temp file, fsynced, then published
    /// with a hard link (which fails if the key file exists), and the directory is fsynced.
    /// Returns the new `kid`.
    pub fn generate(&self, issuer: &str, now: u64) -> Result<String, IssuerError> {
        if issuer.is_empty() {
            return Err(IssuerError::InvalidRequest("issuer must not be empty"));
        }
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| io_err(dir, e))?;
        }
        let _lock = self.lock()?;
        let key = stored(&new_signing_key()?, now);
        let kid = key.kid.clone();
        let file = KeyFile {
            version: FILE_VERSION,
            issuer: issuer.to_owned(),
            keys: vec![key],
        };
        let tmp = self.write_temp(&file)?;
        let published = fs::hard_link(&tmp, &self.path);
        let _ = fs::remove_file(&tmp);
        published.map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                IssuerError::AlreadyExists(self.path.display().to_string())
            }
            _ => io_err(&self.path, e),
        })?;
        self.sync_dir_after_publish();
        Ok(kid)
    }

    pub fn load(&self) -> Result<Issuer, IssuerError> {
        let file = self.read()?;
        let mut keys = Vec::with_capacity(file.keys.len());
        for k in file.keys {
            let key = signing_key_of(&k)?;
            keys.push(SigningEntry {
                kid: k.kid,
                key,
                not_before: k.not_before,
                retire_after: k.retire_after,
            });
        }
        Ok(Issuer {
            issuer: file.issuer,
            keys,
        })
    }

    /// The public keys of the current key file version. The file is opened and checked (mode,
    /// owner, not a symlink) on every call, but only parsed when its identity (inode, size, mtime)
    /// changed since the last call, and only public material is kept in memory.
    pub(crate) fn public_keys(&self, cache: &PublicCache) -> Result<Arc<PublicKeys>, IssuerError> {
        let (mut f, meta) = self.open_checked()?;
        let fingerprint = Fingerprint::of(&meta);
        let mut slot = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((cached, keys)) = slot.as_ref()
            && *cached == fingerprint
        {
            return Ok(Arc::clone(keys));
        }
        let file = self.parse(&mut f)?;
        let mut keys = Vec::with_capacity(file.keys.len());
        for k in &file.keys {
            let key = signing_key_of(k)?;
            keys.push(PublicKey::new(&key, k.kid.clone(), k.retire_after));
        }
        let keys = Arc::new(PublicKeys(keys));
        *slot = Some((fingerprint, Arc::clone(&keys)));
        Ok(keys)
    }

    /// Adds a new key that signs from `now + activate_delay_secs`, schedules the previous keys for
    /// retirement and prunes keys that already retired.
    ///
    /// Refuses (changing nothing) when no key can sign at `now`: with the clock behind the key
    /// file the signing key would look pending and be pruned, which would drop the key that is
    /// really signing.
    pub fn rotate(&self, now: u64, activate_delay_secs: u64) -> Result<Rotation, IssuerError> {
        let _lock = self.lock()?;
        let mut file = self.read()?;
        let signs_now =
            |k: &StoredKey| k.retire_after.is_none_or(|r| r > now) && k.not_before <= now;
        if !file.keys.iter().any(signs_now) {
            return Err(
                match file
                    .keys
                    .iter()
                    .map(|k| k.not_before)
                    .filter(|nb| *nb > now)
                    .min()
                {
                    Some(key_valid_from) => IssuerError::ClockBehindKeyFile {
                        now,
                        key_valid_from,
                    },
                    None => IssuerError::NoActiveKey,
                },
            );
        }
        let active_from = now.saturating_add(activate_delay_secs);
        let retire_at = active_from.saturating_add(RETIRE_GRACE_SECS);
        // Drop retired keys, and keys still pending activation: a pending key never signed, and
        // keeping it would let it take signing back from this newer rotation later.
        file.keys
            .retain(|k| k.retire_after.is_none_or(|r| r > now) && k.not_before <= now);
        // The key signing now stops when the new key activates, so it retires exactly one grace
        // period later (any earlier time was computed for a pending key dropped above). Keys that
        // already stopped signing keep their earlier retirement.
        let signing = file.keys.iter().map(|k| k.not_before).max();
        for k in &mut file.keys {
            k.retire_after = if Some(k.not_before) == signing {
                Some(retire_at)
            } else {
                Some(k.retire_after.map_or(retire_at, |r| r.min(retire_at)))
            };
        }
        let key = stored(&new_signing_key()?, active_from);
        let rotation = Rotation {
            kid: key.kid.clone(),
            active_from,
        };
        file.keys.push(key);
        self.write(&file)?;
        Ok(rotation)
    }

    /// Opens the key file and checks it on the descriptor (so the checks cannot be raced by
    /// swapping the path): a regular file, owner-only, ours, not reached through a symlink.
    fn open_checked(&self) -> Result<(File, fs::Metadata), IssuerError> {
        self.open_checked_at(&self.path)
    }

    /// [`Self::open_checked`] for another file with the same rules (the enrolment file).
    pub(crate) fn open_checked_at(
        &self,
        target: &Path,
    ) -> Result<(File, fs::Metadata), IssuerError> {
        let path = target.display().to_string();
        let f: File = OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(target)
            .map_err(|e| io_err(target, e))?;
        let meta = f.metadata().map_err(|e| io_err(target, e))?;
        if !meta.is_file() {
            return Err(IssuerError::NotRegularFile(path));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(IssuerError::InsecurePermissions {
                path,
                mode: meta.mode() & 0o777,
            });
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(IssuerError::WrongOwner(path));
        }
        Ok((f, meta))
    }

    fn parse(&self, f: &mut File) -> Result<KeyFile, IssuerError> {
        let mut buf = Vec::new();
        f.take(1024 * 1024)
            .read_to_end(&mut buf)
            .map_err(|e| io_err(&self.path, e))?;
        let file: KeyFile = serde_json::from_slice(&buf)
            .map_err(|_| IssuerError::Corrupt("not valid key file json"))?;
        if file.version != FILE_VERSION {
            return Err(IssuerError::Corrupt("unsupported key file version"));
        }
        Ok(file)
    }

    fn read(&self) -> Result<KeyFile, IssuerError> {
        let (mut f, _) = self.open_checked()?;
        self.parse(&mut f)
    }

    /// Atomic replace: write a private temp file next to the target, fsync, rename, fsync the
    /// directory so the new name is durable.
    fn write(&self, file: &KeyFile) -> Result<(), IssuerError> {
        self.write_to(&self.path, file)
    }

    /// [`Self::write`] to another file in the same directory (the enrolment file).
    pub(crate) fn write_to<T: Serialize>(
        &self,
        target: &Path,
        file: &T,
    ) -> Result<(), IssuerError> {
        let tmp = self.write_temp(file)?;
        if let Err(e) = fs::rename(&tmp, target) {
            let _ = fs::remove_file(&tmp);
            return Err(io_err(target, e));
        }
        self.sync_dir_after_publish();
        Ok(())
    }
}
