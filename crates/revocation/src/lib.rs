//! Host-side E2EE authorization and revocation (ADR-0020).
//!
//! This gate consumes only snapshots verified by the registry-writer loader. It is not
//! the host startup signer check, the per-connection `host-trust::check_phone_pin_fresh`
//! check, or the pairing/activation gate. A valid chain alone does not establish freshness
//! or trust in its signing key; the host must enforce those checks separately. Reload
//! does enforce continuity with the last head this running gate accepted.
//!
//! The host must serialize authorization and session registration with reload, and reload
//! after each committed registry change before admitting more sessions. Reload compares
//! snapshots; a revoke and re-pair between reloads with the same two keys is not visible.
//! Reload closes sessions through the supplied registry before returning, even on failure.
//! Resume-ticket invalidation is deferred to EPIC-5.

use gentle_remote_e2ee::{DeviceKey, authenticate_device};
use gentle_remote_pairing::ApprovalKey;
use gentle_remote_registry_writer::{Loaded, WriterError, load};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The connection key and approval key bound together by the verified device list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRef {
    device_key: DeviceKey,
    approval_key: ApprovalKey,
}

impl DeviceRef {
    pub fn device_key(&self) -> DeviceKey {
        self.device_key
    }

    pub fn approval_key(&self) -> &ApprovalKey {
        &self.approval_key
    }
}

/// The same refusal for an invalid proof and a device not on the current allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unauthorized")]
pub struct Denied;

/// Previously authorized devices no longer allowed and how many sessions were closed.
#[derive(Debug, Default)]
pub struct Removed {
    devices: Vec<DeviceRef>,
    closed_count: usize,
}

impl Removed {
    pub fn devices(&self) -> &[DeviceRef] {
        &self.devices
    }

    pub fn closed_count(&self) -> usize {
        self.closed_count
    }
}

/// The gate denied all devices and closed their sessions because the reload failed.
#[derive(Debug, thiserror::Error)]
#[error("registry reload failed; all devices denied: {source}")]
pub struct ReloadError {
    #[source]
    source: WriterError,
    removed: Removed,
}

impl ReloadError {
    pub fn source_error(&self) -> &WriterError {
        &self.source
    }

    pub fn removed(&self) -> &Removed {
        &self.removed
    }
}

pub type SessionId = u64;

/// Registry of live E2EE connections, not Gentle Shell sessions.
pub trait SessionRegistry {
    /// Register a live session for an authorized device.
    fn register(&mut self, device_key: DeviceKey, session_id: SessionId);

    /// Forget a disconnected session. Unknown devices and sessions are ignored.
    fn unregister(&mut self, device_key: DeviceKey, session_id: SessionId);

    /// Close or invalidate all live sessions for the device before returning their count.
    fn close_device(&mut self, device_key: DeviceKey) -> usize;
}

/// Tracks logical sessions in memory; a transport adapter must also stop real connections.
#[derive(Default)]
pub struct MemorySessions {
    sessions: BTreeMap<DeviceKey, BTreeSet<SessionId>>,
}

impl MemorySessions {
    pub fn contains(&self, device_key: DeviceKey, session_id: SessionId) -> bool {
        self.sessions
            .get(&device_key)
            .is_some_and(|ids| ids.contains(&session_id))
    }
}

impl SessionRegistry for MemorySessions {
    fn register(&mut self, device_key: DeviceKey, session_id: SessionId) {
        self.sessions
            .entry(device_key)
            .or_default()
            .insert(session_id);
    }

    fn unregister(&mut self, device_key: DeviceKey, session_id: SessionId) {
        if let std::collections::btree_map::Entry::Occupied(mut entry) =
            self.sessions.entry(device_key)
        {
            let ids = entry.get_mut();
            ids.remove(&session_id);
            if ids.is_empty() {
                entry.remove();
            }
        }
    }

    fn close_device(&mut self, device_key: DeviceKey) -> usize {
        self.sessions.remove(&device_key).map_or(0, |ids| ids.len())
    }
}

#[derive(Clone, Copy)]
struct Head {
    counter: u64,
    digest: [u8; 32],
}

/// An unloaded (default) or empty gate denies every device.
#[derive(Default)]
pub struct RevocationGate {
    devices: BTreeMap<DeviceKey, DeviceRef>,
    head: Option<Head>,
    fixture: bool,
}

impl RevocationGate {
    pub fn open(path: &Path) -> Result<Self, WriterError> {
        Self::load_snapshot(path, None, false)
    }

    #[cfg(feature = "test-support")]
    pub fn open_fixture(path: &Path) -> Result<Self, WriterError> {
        Self::load_snapshot(path, None, true)
    }

    fn load_snapshot(path: &Path, seen: Option<Head>, fixture: bool) -> Result<Self, WriterError> {
        Self::from_loaded(Self::read(path, fixture)?, seen, fixture)
    }

    fn read(path: &Path, fixture: bool) -> Result<Loaded, WriterError> {
        match fixture {
            #[cfg(feature = "test-support")]
            true => gentle_remote_registry_writer::load_fixture(path),
            _ => load(path),
        }
    }

    fn from_loaded(loaded: Loaded, seen: Option<Head>, fixture: bool) -> Result<Self, WriterError> {
        if let Some(seen) = seen {
            // Defence in depth: the indexed record and digest check already imply this counter bound.
            let extends = loaded.head.counter() >= seen.counter
                && usize::try_from(seen.counter - 1)
                    .ok()
                    .and_then(|index| loaded.records.get(index))
                    .is_some_and(|record| {
                        record.counter == seen.counter && record.digest() == seen.digest
                    });
            if !extends {
                return Err(WriterError::Rollback);
            }
        }
        let head = Head {
            counter: loaded.head.counter(),
            digest: *loaded.head.digest(),
        };
        Ok(Self {
            devices: Self::allowed_devices(loaded, fixture)?,
            head: Some(head),
            fixture,
        })
    }

    /// Verify the proof against the host's transcript, then look up the authenticated key.
    pub fn authorize(
        &self,
        transcript_hash: &[u8; 32],
        device_public_key: &[u8],
        proof: &[u8],
    ) -> Result<DeviceRef, Denied> {
        let key =
            authenticate_device(transcript_hash, device_public_key, proof).map_err(|_| Denied)?;
        self.devices.get(&key).cloned().ok_or(Denied)
    }

    /// Verify a fresh snapshot, replace the gate, and close removed devices' sessions.
    /// The chain must contain the last accepted head at its original counter. A changed
    /// approval-key binding counts as a removal of the old identity. On failure, including
    /// rollback, the gate denies all and closes their sessions without forgetting the head.
    pub fn reload(
        &mut self,
        path: &Path,
        sessions: &mut dyn SessionRegistry,
    ) -> Result<Removed, ReloadError> {
        self.reload_from(Self::read(path, self.fixture), sessions)
    }

    /// [`Self::reload`] for a caller that already read and verified the registry with the
    /// registry-writer loader, so it can derive other state (such as the served head) from the
    /// same load. An `Err` is a failed load: the gate denies all and closes their sessions.
    /// The continuity check against the last accepted head is the same.
    pub fn reload_from(
        &mut self,
        loaded: Result<Loaded, WriterError>,
        sessions: &mut dyn SessionRegistry,
    ) -> Result<Removed, ReloadError> {
        let loaded = loaded.and_then(|loaded| Self::from_loaded(loaded, self.head, self.fixture));
        let (next, error) = match loaded {
            Ok(snapshot) => {
                self.head = snapshot.head;
                (snapshot.devices, None)
            }
            Err(error) => (BTreeMap::new(), Some(error)),
        };
        let previous = std::mem::replace(&mut self.devices, next);
        let mut removed = Removed::default();
        for (key, device) in previous {
            if self.devices.get(&key) != Some(&device) {
                removed.closed_count += sessions.close_device(device.device_key());
                removed.devices.push(device);
            }
        }
        match error {
            Some(source) => Err(ReloadError { source, removed }),
            None => Ok(removed),
        }
    }

    fn allowed_devices(
        loaded: Loaded,
        fixture: bool,
    ) -> Result<BTreeMap<DeviceKey, DeviceRef>, WriterError> {
        let mut devices = BTreeMap::new();
        for entry in loaded.devices.devices() {
            let device = entry.device();
            if !fixture && !device.attestation_verified {
                return Err(WriterError::BadList("device attestation is unverified"));
            }
            let reference = DeviceRef {
                device_key: device.device_key,
                approval_key: device.approval_key.clone(),
            };
            // Defence in depth: the loader already refuses duplicate device keys.
            if devices.insert(device.device_key, reference).is_some() {
                return Err(WriterError::DuplicateDevice);
            }
        }
        Ok(devices)
    }
}
