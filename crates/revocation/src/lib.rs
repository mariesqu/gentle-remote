//! Host-side E2EE authorization and revocation (ADR-0020).
//!
//! This gate consumes only snapshots verified by the registry-writer loader. It is not
//! the host startup signer check, the per-connection `host-trust::check_phone_pin_fresh`
//! check, or the pairing/activation gate. A valid chain alone does not establish freshness
//! or trust in its signing key; the host must enforce those checks separately.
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

/// The gate denied all devices and closed their sessions because the load failed.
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
    sessions: BTreeMap<[u8; 32], BTreeSet<SessionId>>,
}

impl MemorySessions {
    pub fn contains(&self, device_key: DeviceKey, session_id: SessionId) -> bool {
        self.sessions
            .get(device_key.as_bytes())
            .is_some_and(|ids| ids.contains(&session_id))
    }
}

impl SessionRegistry for MemorySessions {
    fn register(&mut self, device_key: DeviceKey, session_id: SessionId) {
        self.sessions
            .entry(*device_key.as_bytes())
            .or_default()
            .insert(session_id);
    }

    fn unregister(&mut self, device_key: DeviceKey, session_id: SessionId) {
        if let std::collections::btree_map::Entry::Occupied(mut entry) =
            self.sessions.entry(*device_key.as_bytes())
        {
            let ids = entry.get_mut();
            ids.remove(&session_id);
            if ids.is_empty() {
                entry.remove();
            }
        }
    }

    fn close_device(&mut self, device_key: DeviceKey) -> usize {
        self.sessions
            .remove(device_key.as_bytes())
            .map_or(0, |ids| ids.len())
    }
}

/// An unloaded (default) or empty gate denies every device.
#[derive(Default)]
pub struct RevocationGate {
    devices: BTreeMap<[u8; 32], DeviceRef>,
}

impl RevocationGate {
    pub fn open(path: &Path) -> Result<Self, WriterError> {
        Ok(Self {
            devices: Self::allowed_devices(load(path)?)?,
        })
    }

    /// Verify the proof against the host's transcript, then look up the authenticated key.
    pub fn authorize(
        &self,
        transcript_hash: &[u8; 32],
        device_public_key: &[u8; 32],
        proof: &[u8; 64],
    ) -> Result<DeviceRef, Denied> {
        let key =
            authenticate_device(transcript_hash, device_public_key, proof).map_err(|_| Denied)?;
        self.devices.get(key.as_bytes()).cloned().ok_or(Denied)
    }

    /// Verify a fresh snapshot, replace the gate, and close removed devices' sessions.
    /// A changed approval-key binding counts as a removal of the old identity. On load
    /// failure the gate becomes deny-all before closing every previously allowed device.
    pub fn reload(
        &mut self,
        path: &Path,
        sessions: &mut dyn SessionRegistry,
    ) -> Result<Removed, ReloadError> {
        let (next, error) = match load(path).and_then(Self::allowed_devices) {
            Ok(devices) => (devices, None),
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

    // `load` guarantees unique connection keys; refuse the entire snapshot if that
    // invariant is ever broken, rather than selecting an approval key.
    fn allowed_devices(loaded: Loaded) -> Result<BTreeMap<[u8; 32], DeviceRef>, WriterError> {
        let mut devices = BTreeMap::new();
        for entry in loaded.devices.devices() {
            let device = entry.device();
            let reference = DeviceRef {
                device_key: DeviceKey::from_trusted_bytes(device.device_key),
                approval_key: device.approval_key.clone(),
            };
            if devices.insert(device.device_key, reference).is_some() {
                return Err(WriterError::DuplicateDevice);
            }
        }
        Ok(devices)
    }
}
