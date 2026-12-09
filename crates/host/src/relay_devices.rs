//! Which relay device each paired phone's resume credential belongs to (T45 follow-up R1-001).
//!
//! The signed registry stays as it is; this is a host-side sidecar next to it,
//! `<registry>.relay-devices`, mode 0600, replaced atomically. `pair` records an entry before it
//! installs the credential; `serve` revokes the relay credential of every entry whose phone is
//! no longer in the verified registry (at start and after each reload) and then drops the entry.
//! It holds no secret: a relay device ID names a credential but cannot present it.
//!
//! `pair` commits the registry before it writes the sidecar. A reader that loads the sidecar
//! first and the registry second therefore never sees an entry for a phone its registry view
//! lacks because the view is old: that is the order [`Revoker::sweep`] uses.
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use gentle_remote_relay::ControlHandle;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::serve::Serve;

const READ_ERROR: &str = "relay device list is unreadable";
const WRITE_ERROR: &str = "relay device list could not be written";
const BUSY: &str = "relay device list is busy";
const MAX_BYTES: u64 = 64 * 1024;
/// How long a writer waits for the other one before it gives up (`pair` reports it, `serve`
/// retries at the next check).
const LOCK_WAIT: Duration = Duration::from_secs(3);
/// A revoke that gets no answer this long is sent again at the next sweep.
const ANSWER_WAIT: Duration = Duration::from_secs(10);

/// The sidecar key of a phone: its approval-key fingerprint as text. `pair` records the relay
/// device under it, and `serve` looks it up (renewal) and compares it with the registry
/// (revocation), so every user of the sidecar builds the key here.
pub fn sidecar_key(fingerprint: &gentle_remote_pairing::Fingerprint) -> String {
    fingerprint.to_string()
}

/// The sidecar path for a registry file.
pub fn beside(registry: &Path) -> PathBuf {
    let mut name = registry.as_os_str().to_owned();
    name.push(".relay-devices");
    PathBuf::from(name)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    v: u8,
    devices: BTreeMap<String, String>,
}

/// Approval-key fingerprint to relay device ID.
#[derive(Clone)]
pub struct RelayDevices {
    path: PathBuf,
    wait: Duration,
}

impl RelayDevices {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            wait: LOCK_WAIT,
        }
    }

    /// A missing file is an empty list; an unreadable or malformed one is an error.
    pub fn load(&self) -> Result<BTreeMap<String, String>, &'static str> {
        let file = match std::fs::File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(_) => return Err(READ_ERROR),
        };
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_BYTES + 1), &mut bytes)
            .map_err(|_| READ_ERROR)?;
        let parsed: File = serde_json::from_slice(&bytes).map_err(|_| READ_ERROR)?;
        let sane = |s: &String| !s.is_empty() && s.len() <= 256;
        if bytes.len() as u64 > MAX_BYTES
            || parsed.v != 1
            || !parsed.devices.iter().all(|(k, v)| sane(k) && sane(v))
        {
            return Err(READ_ERROR);
        }
        Ok(parsed.devices)
    }

    /// Both writers (`pair`, `serve`) change the file only under the lock, so no change is lost.
    pub fn insert(&self, fingerprint: &str, device: &str) -> Result<Written, &'static str> {
        self.locked(|| {
            let mut devices = self.load()?;
            devices.insert(fingerprint.to_owned(), device.to_owned());
            self.store(devices)
        })?
    }

    pub fn remove(&self, fingerprint: &str) -> Result<Written, &'static str> {
        self.locked(|| {
            let mut devices = self.load()?;
            if devices.remove(fingerprint).is_none() {
                return Ok(Written::Durable);
            }
            self.store(devices)
        })?
    }

    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// Run `run` holding an exclusive advisory lock on `<sidecar>.lock`. The lock file is
    /// created once and never removed (as for the registry: removing it would let two writers
    /// lock two different files). Waits `self.wait` at most, then fails statically. Without
    /// Unix file locks there is no lock; `serve` and `pair` are Unix-only commands.
    fn locked<T>(&self, run: impl FnOnce() -> T) -> Result<T, &'static str> {
        #[cfg(unix)]
        let _held = self.lock()?;
        Ok(run())
    }

    #[cfg(unix)]
    fn lock(&self) -> Result<std::fs::File, &'static str> {
        use rustix::{
            fs::{FlockOperation, OFlags, flock},
            io::Errno,
        };
        use std::os::unix::fs::OpenOptionsExt;
        let flags =
            i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits()).map_err(|_| WRITE_ERROR)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(flags)
            .open(lock_path(&self.path))
            .map_err(|_| WRITE_ERROR)?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(WRITE_ERROR);
        }
        let give_up = Instant::now() + self.wait;
        loop {
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(file),
                Err(Errno::WOULDBLOCK) if Instant::now() < give_up => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(Errno::WOULDBLOCK) => return Err(BUSY),
                Err(_) => return Err(WRITE_ERROR),
            }
        }
    }

    fn store(&self, devices: BTreeMap<String, String>) -> Result<Written, &'static str> {
        self.store_with(devices, &sync_dir)
    }

    /// Write a private temporary file beside the target, flush it, rename it into place, then
    /// sync the directory. A failed directory sync leaves the change in place: `NotDurable`,
    /// not an error (the registry writer's `DirSync` is the same distinction).
    fn store_with(
        &self,
        devices: BTreeMap<String, String>,
        sync: &dyn Fn(&Path) -> std::io::Result<()>,
    ) -> Result<Written, &'static str> {
        let bytes = serde_json::to_vec(&File { v: 1, devices }).map_err(|_| WRITE_ERROR)?;
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| WRITE_ERROR)?;
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".tmp-{}", hex::encode(random)));
        let temp = PathBuf::from(name);
        let written = (|| {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&temp, &self.path)
        })();
        written.map_err(|_| {
            let _ = std::fs::remove_file(&temp);
            WRITE_ERROR
        })?;
        Ok(match sync(dir_of(&self.path)) {
            Ok(()) => Written::Durable,
            Err(_) => Written::NotDurable,
        })
    }
}

/// Whether a change is on disk, and also synced to its directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Durable,
    /// Written, but the directory sync failed: a crash could still lose it.
    NotDurable,
}

/// The directory of a path; a bare file name is in the current directory.
fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    return std::fs::File::open(dir)?.sync_all();
    #[cfg(not(unix))]
    Ok(())
}

/// The entries whose phone is not in the registry. A registry that could not be verified
/// (`None`) names nobody as removed.
pub fn stale(
    entries: &BTreeMap<String, String>,
    registered: Option<&BTreeSet<String>>,
) -> Vec<(String, String)> {
    let Some(registered) = registered else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|(fingerprint, _)| !registered.contains(*fingerprint))
        .map(|(f, d)| (f.clone(), d.clone()))
        .collect()
}

const REVOKED: &str = "Relay credential revoked for a removed phone";
const FAILED: &str = "Relay credential revoke failed; will retry";
const UNREADABLE: &str = "Relay device list unreadable; credentials not revoked";
const NOT_DURABLE: &str = "Relay device list written but not durable (directory sync failed)";
/// After a refusal an entry is tried again after 2 s, then 4 s, doubling up to 5 minutes.
const FIRST_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A failure that persists is announced once, then reminded this often.
const REMINDER: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Inner {
    handle: Option<ControlHandle>,
    /// Request ID to (fingerprint, when it was sent).
    sent: HashMap<String, (String, Instant)>,
    /// Fingerprint to (the last wait, when the entry may be tried again).
    retry: HashMap<String, (Duration, Instant)>,
    last: Option<(&'static str, Instant)>,
}

/// Revokes the relay credentials of phones that left the registry. It never touches the gate:
/// every failure is a static line and the next sweep retries.
pub struct Revoker {
    devices: RelayDevices,
    status: Arc<dyn Fn(&str) + Send + Sync>,
    inner: Mutex<Inner>,
}

impl Revoker {
    pub fn new(devices: RelayDevices, status: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        Self {
            devices,
            status,
            inner: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A line is said once per streak, and again only after `REMINDER` of the same failure.
    fn say(&self, inner: &mut Inner, line: &'static str, now: Instant) {
        let fresh = inner
            .last
            .is_none_or(|(l, at)| l != line || now.duration_since(at) >= REMINDER);
        if fresh {
            inner.last = Some((line, now));
            (self.status)(line);
        }
    }

    fn back_off(inner: &mut Inner, fingerprint: &str, now: Instant) {
        let wait = inner
            .retry
            .get(fingerprint)
            .map_or(FIRST_BACKOFF, |(last, _)| (*last * 2).min(MAX_BACKOFF));
        inner
            .retry
            .insert(fingerprint.to_owned(), (wait, now + wait));
    }

    /// A control session is up; revokes can be sent through it.
    pub fn attach(&self, handle: ControlHandle) {
        self.lock().handle = Some(handle);
    }

    /// The control session ended; requests in flight are forgotten and sent again later.
    pub fn detach(&self) {
        let mut inner = self.lock();
        inner.handle = None;
        inner.sent.clear();
        inner.retry.clear();
    }

    /// Read the sidecar, then bring the registry view up to date, then revoke. In that order
    /// (see the module note).
    pub fn sweep(&self, serve: &Serve) {
        if self.lock().handle.is_none() {
            return;
        }
        let entries = self.devices.load();
        serve.poll_registry();
        match entries {
            Ok(entries) => self.revoke_missing(&entries, serve.registered().as_ref()),
            Err(_) => {
                let mut inner = self.lock();
                self.say(&mut inner, UNREADABLE, Instant::now());
            }
        }
    }

    fn revoke_missing(
        &self,
        entries: &BTreeMap<String, String>,
        registered: Option<&BTreeSet<String>>,
    ) {
        self.revoke_missing_at(entries, registered, Instant::now());
    }

    /// `revoke_missing` at an explicit time (the tests' clock). The relay's `device-revoke` is
    /// idempotent: it answers `device-revoked` for a device it never knew too, so that answer
    /// is the terminal state and there is no "unknown device" refusal to classify. Every
    /// `control-error` (or silence) is a failure and backs the entry off.
    fn revoke_missing_at(
        &self,
        entries: &BTreeMap<String, String>,
        registered: Option<&BTreeSet<String>>,
        now: Instant,
    ) {
        let mut inner = self.lock();
        let Some(handle) = inner.handle.clone() else {
            return;
        };
        let silent: Vec<_> = inner
            .sent
            .iter()
            .filter(|(_, (_, at))| now.duration_since(*at) >= ANSWER_WAIT)
            .map(|(req, (fingerprint, _))| (req.clone(), fingerprint.clone()))
            .collect();
        for (req, fingerprint) in silent {
            inner.sent.remove(&req);
            Self::back_off(&mut inner, &fingerprint, now);
            self.say(&mut inner, FAILED, now);
        }
        for (fingerprint, device) in stale(entries, registered) {
            let waiting = inner
                .retry
                .get(&fingerprint)
                .is_some_and(|(_, at)| *at > now);
            if waiting || inner.sent.values().any(|(f, _)| *f == fingerprint) {
                continue;
            }
            match handle.revoke_device(&device) {
                Some(req) => {
                    inner.sent.insert(req, (fingerprint, now));
                }
                None => self.say(&mut inner, FAILED, now),
            }
        }
    }

    /// Feed every control frame here. Only answers to this revoker's own requests matter.
    pub fn observe(&self, frame: &Value) {
        self.observe_at(frame, Instant::now());
    }

    fn observe_at(&self, frame: &Value, now: Instant) {
        let Some(req) = frame["reqId"].as_str() else {
            return;
        };
        let Some((fingerprint, _)) = self.lock().sent.remove(req) else {
            return;
        };
        if frame["type"].as_str() != Some("device-revoked") {
            let mut inner = self.lock();
            Self::back_off(&mut inner, &fingerprint, now);
            return self.say(&mut inner, FAILED, now);
        }
        // The file lock may wait; never hold the revoker's own mutex across it.
        let removed = self.devices.remove(&fingerprint);
        let mut inner = self.lock();
        match removed {
            Ok(written) => {
                inner.retry.remove(&fingerprint);
                inner.last = None;
                (self.status)(REVOKED);
                if written == Written::NotDurable {
                    self.say(&mut inner, NOT_DURABLE, now);
                }
            }
            // The relay did revoke; the entry stays and is revoked again (idempotent) later.
            Err(_) => {
                Self::back_off(&mut inner, &fingerprint, now);
                self.say(&mut inner, FAILED, now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn list() -> (tempfile::TempDir, RelayDevices) {
        let dir = tempfile::tempdir().unwrap();
        let devices = RelayDevices::new(beside(&dir.path().join("registry")));
        (dir, devices)
    }

    #[test]
    fn the_sidecar_sits_beside_the_registry() {
        assert_eq!(
            beside(Path::new("/r/registry")),
            Path::new("/r/registry.relay-devices")
        );
    }

    #[test]
    fn entries_round_trip_and_a_missing_file_is_an_empty_list() {
        let (_dir, devices) = list();
        assert!(devices.load().unwrap().is_empty());
        devices.insert("fp-a", "dev-a").unwrap();
        devices.insert("fp-b", "dev-b").unwrap();
        devices.insert("fp-a", "dev-a2").unwrap();
        assert_eq!(
            devices.load().unwrap(),
            BTreeMap::from([
                ("fp-a".into(), "dev-a2".into()),
                ("fp-b".into(), "dev-b".into())
            ])
        );
        devices.remove("fp-a").unwrap();
        devices.remove("absent").unwrap();
        assert_eq!(devices.load().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private_and_replaced_without_leaving_temporary_files() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, devices) = list();
        devices.insert("fp-a", "dev-a").unwrap();
        devices.insert("fp-b", "dev-b").unwrap();
        let mode = std::fs::metadata(&devices.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        // The list and its lock file, which stays for good; no temporary file.
        names.sort();
        assert_eq!(
            names,
            ["registry.relay-devices", "registry.relay-devices.lock"]
        );
    }

    #[test]
    fn a_damaged_file_is_an_error_and_is_never_overwritten() {
        let (_dir, devices) = list();
        for damaged in [
            "not json",
            r#"{"v":2,"devices":{}}"#,
            r#"{"v":1,"devices":{"":"x"}}"#,
        ] {
            std::fs::write(&devices.path, damaged).unwrap();
            assert_eq!(devices.load(), Err(READ_ERROR));
            assert_eq!(devices.insert("fp", "dev"), Err(READ_ERROR));
            assert_eq!(std::fs::read_to_string(&devices.path).unwrap(), damaged);
        }
    }

    #[test]
    fn reconcile_names_only_entries_missing_from_a_verified_registry() {
        let entries = BTreeMap::from([("a".to_owned(), "1".to_owned()), ("b".into(), "2".into())]);
        let registered = BTreeSet::from(["a".to_owned()]);
        assert_eq!(
            stale(&entries, Some(&registered)),
            [("b".into(), "2".into())]
        );
        assert!(stale(&entries, Some(&BTreeSet::from(["a".into(), "b".into()]))).is_empty());
        // An unverified registry removes nobody.
        assert!(stale(&entries, None).is_empty());
    }

    fn revoker(devices: RelayDevices) -> (Revoker, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let status = Arc::new(move |l: &str| sink.lock().unwrap().push(l.to_owned()));
        (Revoker::new(devices, status), lines)
    }

    #[tokio::test]
    async fn a_revoke_is_sent_once_and_the_entry_goes_only_after_the_relay_answers() {
        let (_dir, devices) = list();
        devices.insert("gone", "dev-gone").unwrap();
        devices.insert("kept", "dev-kept").unwrap();
        let (revoker, lines) = revoker(RelayDevices::new(devices.path.clone()));
        let registered = BTreeSet::from(["kept".to_owned()]);
        let entries = devices.load().unwrap();
        revoker.revoke_missing(&entries, Some(&registered));
        let (handle, mut sent) = ControlHandle::channel();
        revoker.attach(handle);
        revoker.revoke_missing(&entries, Some(&registered));
        revoker.revoke_missing(&entries, Some(&registered));
        let frame = sent.try_recv().unwrap();
        assert_eq!(frame["type"], "device-revoke");
        assert_eq!(frame["relayDeviceId"], "dev-gone");
        assert!(
            sent.try_recv().is_err(),
            "one request while it is in flight"
        );
        assert_eq!(devices.load().unwrap().len(), 2);

        revoker.observe(&json!({"type":"device-revoked","reqId":"someone-else"}));
        assert_eq!(devices.load().unwrap().len(), 2);
        revoker.observe(&json!({"type":"device-revoked","reqId":frame["reqId"]}));
        assert_eq!(
            devices.load().unwrap(),
            BTreeMap::from([("kept".into(), "dev-kept".into())])
        );
        assert_eq!(*lines.lock().unwrap(), [REVOKED]);
    }

    #[tokio::test]
    async fn a_refused_revoke_keeps_the_entry_says_so_once_and_is_retried() {
        let (_dir, devices) = list();
        devices.insert("gone", "dev-gone").unwrap();
        let (revoker, lines) = revoker(RelayDevices::new(devices.path.clone()));
        let (handle, mut sent) = ControlHandle::channel();
        revoker.attach(handle);
        let registered = BTreeSet::new();
        let mut now = Instant::now();
        for wait in [2, 4] {
            revoker.revoke_missing_at(&devices.load().unwrap(), Some(&registered), now);
            let frame = sent.try_recv().unwrap();
            let refusal = json!({"type":"control-error","reqId":frame["reqId"],"code":"x"});
            revoker.observe_at(&refusal, now);
            now += Duration::from_secs(wait);
        }
        assert_eq!(devices.load().unwrap().len(), 1);
        assert_eq!(*lines.lock().unwrap(), [FAILED]);
        // A lost control session forgets what was in flight and sends again.
        revoker.revoke_missing_at(&devices.load().unwrap(), Some(&registered), now);
        revoker.detach();
        let (handle, mut again) = ControlHandle::channel();
        revoker.attach(handle);
        revoker.revoke_missing_at(&devices.load().unwrap(), Some(&registered), now);
        assert_eq!(again.try_recv().unwrap()["relayDeviceId"], "dev-gone");
    }

    #[test]
    fn concurrent_inserts_and_removes_from_two_writers_all_land() {
        let (_dir, devices) = list();
        for i in 0..4 {
            devices.insert(&format!("old-{i}"), "d").unwrap();
        }
        let threads: Vec<_> = (0..12)
            .map(|i| {
                let mine = RelayDevices::new(devices.path.clone());
                std::thread::spawn(move || {
                    if i < 8 {
                        mine.insert(&format!("new-{i}"), "d").unwrap();
                    } else {
                        mine.remove(&format!("old-{}", i - 8)).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let want: BTreeSet<_> = (0..8).map(|i| format!("new-{i}")).collect();
        assert_eq!(
            devices.load().unwrap().into_keys().collect::<BTreeSet<_>>(),
            want
        );
    }

    #[test]
    fn a_writer_waits_a_bounded_time_for_the_lock_then_fails_statically() {
        let (_dir, devices) = list();
        let held = RelayDevices::new(devices.path.clone());
        let other = RelayDevices::new(devices.path.clone()).with_wait(Duration::from_millis(100));
        let started = Instant::now();
        let busy = held.locked(|| other.insert("fp", "dev")).unwrap();
        assert_eq!(busy, Err(BUSY));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(devices.load().unwrap().is_empty());
        // The lock file stays, and the next writer gets in.
        assert!(lock_path(&devices.path).exists());
        other.insert("fp", "dev").unwrap();
    }

    #[test]
    fn a_bare_file_name_syncs_the_current_directory_and_a_failed_sync_is_not_durable() {
        assert_eq!(dir_of(Path::new("registry.relay-devices")), Path::new("."));
        assert_eq!(
            dir_of(Path::new("/r/registry.relay-devices")),
            Path::new("/r")
        );
        let (_dir, devices) = list();
        let synced = Mutex::new(Vec::new());
        let written = devices.store_with(BTreeMap::from([("a".into(), "1".into())]), &|dir| {
            synced.lock().unwrap().push(dir.to_owned());
            Err(std::io::Error::other("injected"))
        });
        assert_eq!(written, Ok(Written::NotDurable));
        assert_eq!(*synced.lock().unwrap(), [devices.path.parent().unwrap()]);
        // The change happened even though the directory could not be synced.
        assert_eq!(devices.load().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_refused_device_backs_off_from_two_seconds_to_a_five_minute_cap() {
        let (_dir, devices) = list();
        devices.insert("gone", "dev-gone").unwrap();
        let (revoker, _lines) = revoker(RelayDevices::new(devices.path.clone()));
        let (handle, mut sent) = ControlHandle::channel();
        revoker.attach(handle);
        let entries = devices.load().unwrap();
        let none = BTreeSet::new();
        let mut now = Instant::now();
        for wait in [2u64, 4, 8, 16, 32, 64, 128, 256, 300, 300] {
            revoker.revoke_missing_at(&entries, Some(&none), now);
            let frame = sent.try_recv().expect("sent when due");
            revoker.observe_at(&json!({"type":"control-error","reqId":frame["reqId"]}), now);
            let early = now + Duration::from_secs(wait - 1);
            revoker.revoke_missing_at(&entries, Some(&none), early);
            assert!(sent.try_recv().is_err(), "not before {wait} s");
            now += Duration::from_secs(wait);
        }
        // A relay that finally answers clears the entry, and the backoff with it.
        revoker.revoke_missing_at(&entries, Some(&none), now);
        let frame = sent.try_recv().unwrap();
        revoker.observe_at(
            &json!({"type":"device-revoked","reqId":frame["reqId"]}),
            now,
        );
        assert!(devices.load().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_persistent_failure_is_said_once_and_reminded_hourly() {
        let (_dir, devices) = list();
        devices.insert("gone", "dev-gone").unwrap();
        let (revoker, lines) = revoker(RelayDevices::new(devices.path.clone()));
        let (handle, mut sent) = ControlHandle::channel();
        revoker.attach(handle);
        let entries = devices.load().unwrap();
        let none = BTreeSet::new();
        let t0 = Instant::now();
        for i in 0..7u32 {
            let now = t0 + Duration::from_secs(600 * u64::from(i));
            revoker.revoke_missing_at(&entries, Some(&none), now);
            let frame = sent.try_recv().unwrap();
            revoker.observe_at(&json!({"type":"control-error","reqId":frame["reqId"]}), now);
        }
        assert_eq!(*lines.lock().unwrap(), [FAILED, FAILED]);
    }
}
