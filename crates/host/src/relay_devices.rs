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
const MAX_BYTES: u64 = 64 * 1024;
/// A revoke that gets no answer this long is sent again at the next sweep.
const ANSWER_WAIT: Duration = Duration::from_secs(10);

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
pub struct RelayDevices {
    path: PathBuf,
}

impl RelayDevices {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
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

    pub fn insert(&self, fingerprint: &str, device: &str) -> Result<(), &'static str> {
        let mut devices = self.load()?;
        devices.insert(fingerprint.to_owned(), device.to_owned());
        self.store(devices)
    }

    pub fn remove(&self, fingerprint: &str) -> Result<(), &'static str> {
        let mut devices = self.load()?;
        if devices.remove(fingerprint).is_none() {
            return Ok(());
        }
        self.store(devices)
    }

    /// Write a private temporary file beside the target, flush it, then rename it into place.
    fn store(&self, devices: BTreeMap<String, String>) -> Result<(), &'static str> {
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
            std::fs::rename(&temp, &self.path)?;
            #[cfg(unix)]
            if let Some(dir) = self.path.parent() {
                std::fs::File::open(dir)?.sync_all()?;
            }
            Ok::<(), std::io::Error>(())
        })();
        written.map_err(|_| {
            let _ = std::fs::remove_file(&temp);
            WRITE_ERROR
        })
    }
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

#[derive(Default)]
struct Inner {
    handle: Option<ControlHandle>,
    /// Request ID to (fingerprint, when it was sent).
    sent: HashMap<String, (String, Instant)>,
    last: Option<&'static str>,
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

    fn say(&self, inner: &mut Inner, line: &'static str) {
        if inner.last.replace(line) != Some(line) {
            (self.status)(line);
        }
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
                self.say(&mut inner, UNREADABLE);
            }
        }
    }

    fn revoke_missing(
        &self,
        entries: &BTreeMap<String, String>,
        registered: Option<&BTreeSet<String>>,
    ) {
        let mut inner = self.lock();
        let Some(handle) = inner.handle.clone() else {
            return;
        };
        inner.sent.retain(|_, (_, at)| at.elapsed() < ANSWER_WAIT);
        for (fingerprint, device) in stale(entries, registered) {
            if inner.sent.values().any(|(f, _)| *f == fingerprint) {
                continue;
            }
            match handle.revoke_device(&device) {
                Some(req) => {
                    inner.sent.insert(req, (fingerprint, Instant::now()));
                }
                None => self.say(&mut inner, FAILED),
            }
        }
    }

    /// Feed every control frame here. Only answers to this revoker's own requests matter.
    pub fn observe(&self, frame: &Value) {
        let Some(req) = frame["reqId"].as_str() else {
            return;
        };
        let mut inner = self.lock();
        let Some((fingerprint, _)) = inner.sent.remove(req) else {
            return;
        };
        match frame["type"].as_str() {
            Some("device-revoked") => match self.devices.remove(&fingerprint) {
                Ok(()) => {
                    inner.last = None;
                    (self.status)(REVOKED);
                }
                Err(_) => self.say(&mut inner, UNREADABLE),
            },
            _ => self.say(&mut inner, FAILED),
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
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["registry.relay-devices"]);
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
        for _ in 0..2 {
            revoker.revoke_missing(&devices.load().unwrap(), Some(&registered));
            let frame = sent.try_recv().unwrap();
            revoker.observe(&json!({"type":"control-error","reqId":frame["reqId"],"code":"x"}));
        }
        assert_eq!(devices.load().unwrap().len(), 1);
        assert_eq!(*lines.lock().unwrap(), [FAILED]);
        // A lost control session forgets what was in flight and sends again.
        revoker.revoke_missing(&devices.load().unwrap(), Some(&registered));
        revoker.detach();
        let (handle, mut again) = ControlHandle::channel();
        revoker.attach(handle);
        revoker.revoke_missing(&devices.load().unwrap(), Some(&registered));
        assert_eq!(again.try_recv().unwrap()["relayDeviceId"], "dev-gone");
    }
}
