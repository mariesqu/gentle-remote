//! Host trust checks for the approved-device registry (EPIC-3 T15): the start check and the
//! phone-anchor decision of [ADR-0017](../../../docs/adr/0017-platform-agnostic-host-signing-key.md)'s
//! amendment of 2026-12-05.
//!
//! **Design: the paired phones are the anchor.** There is no local OS trust anchor item (no
//! Keychain item, no ACL, no per-OS store), so this crate is pure Rust and behaves identically
//! on macOS, Linux and Windows.
//!
//! [`StartCheck::run`] is the start check:
//!
//! - it loads the registry with the registry-writer loader, which verifies the full chain (the
//!   signer rule, low-S signatures, `prev` links) and that the stored device list hashes to
//!   the devices digest of the last signed record;
//! - it refuses, fail closed (see below), when the registry file is missing, when it is corrupt
//!   or its chain is broken, when its device list was edited after the last signed change, or
//!   when the head key is not the host signer's public key;
//! - on success it returns the verified head and the registry key fingerprint (the
//!   registry-writer format) for the terminal to print at start.
//!
//! [`check_phone_pin`] is the per-connection anchor check. It compares what a connecting phone
//! presents (its pin: head counter, digest and the pinned record's key, the `phone-pin` shape)
//! with the local verified chain and decides:
//!
//! - refusal ([`PhoneRefusal::PinAhead`]) when the phone has seen a head newer than the local
//!   one: the registry file was rolled back or replaced by an older chain. Accepted limit
//!   (ADR-0017): a rollback is detected only when a still-trusted phone connects.
//! - refusal ([`PhoneRefusal::Fork`]) when the local record at the phone's counter carries the
//!   pinned key but another digest: the chain forked.
//! - refusal ([`PhoneRefusal::KeyLineage`]) when the phone pinned a different key lineage: the
//!   registry was re-set up (a rogue re-setup).
//! - acceptance otherwise, returning the catch-up records with a counter greater than the
//!   pin's (the exclusive `host.info` `since_counter` bound), which the phone verifies itself
//!   against its pin; the phone's data is read for the comparison and never trusted for
//!   anything else.
//!
//! [`check_phone_pin`] compares only against the [`Loaded`] it is given and never re-reads the
//! file, so callers must pass a load reloaded for the connection.
//! [`check_phone_pin_fresh`] is that entry point: it loads the registry fresh, with the same
//! loader and checks as [`StartCheck::run`], and then runs [`check_phone_pin`], so a registry
//! rolled back on disk after start is caught here.
//!
//! **Fail closed** (S4, S25): on any refusal the host treats every device as unpaired and
//! remote access is refused; re-pairing needs terminal confirmation plus the passphrase. This
//! crate only decides and reports: it holds no device state, no key material, and no error or
//! message carries key material.

#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is for tests only");

use gentle_remote_phone_pin::Pin;
use gentle_remote_registry::{Record, SigningDomain, VerifiedHead};
use gentle_remote_registry_writer::{Loaded, WriterError, fingerprint, load};
use std::path::Path;

/// The verified state of a successful start: the head to serve and the fingerprint to print.
#[derive(Debug, Clone)]
pub struct VerifiedStart {
    /// The verified head of the registry (counter, digest, current key, devices digest).
    pub head: VerifiedHead,
    /// The registry key fingerprint (SHA-256 of the 65-byte key, 16 groups of four lowercase
    /// hex characters; the registry-writer format), for the terminal at start.
    pub fingerprint: String,
}

/// Why the start check refused. Fail closed on every variant: all devices are unpaired and
/// re-pairing needs terminal confirmation plus the passphrase.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The registry file does not exist (a wipe, or a wrong path): all devices are unpaired
    /// and re-pairing needs terminal confirmation plus the passphrase.
    #[error(
        "registry file is missing: all devices are unpaired and re-pairing needs terminal confirmation plus the passphrase"
    )]
    Missing,
    /// The registry file is corrupt, its chain is broken or its device list no longer decodes.
    #[error(
        "registry is corrupt or its chain is broken ({0}): all devices are unpaired and re-pairing needs terminal confirmation plus the passphrase"
    )]
    Corrupt(String),
    /// The stored device list does not match the devices digest of the last signed record:
    /// the registry was edited after the last signed change.
    #[error(
        "the device list differs from the last signed record: all devices are unpaired and re-pairing needs terminal confirmation plus the passphrase"
    )]
    DeviceListMismatch,
    /// The registry's current key is not this host signer's public key: the file belongs to
    /// another host, or was re-set up with another key.
    #[error(
        "the registry's current key is not this host's signing key: all devices are unpaired and re-pairing needs terminal confirmation plus the passphrase"
    )]
    SignerKeyMismatch,
    /// Reading the registry failed: remote access stays off and all devices are unpaired
    /// until the registry is readable or re-created; re-pairing needs terminal confirmation
    /// plus the passphrase.
    #[error(
        "registry I/O error ({0}): all devices are unpaired and re-pairing needs terminal confirmation plus the passphrase"
    )]
    Io(#[from] std::io::Error),
}

impl From<WriterError> for StartError {
    fn from(e: WriterError) -> Self {
        match e {
            // `load` fails with `Missing` only when the registry file does not exist.
            WriterError::Missing => Self::Missing,
            // The device list decodes but no longer matches the last signed record.
            WriterError::DevicesDigestMismatch => Self::DeviceListMismatch,
            WriterError::Io(io) => Self::Io(io),
            // Everything else `load` can produce is a damaged file or a broken chain; the
            // variants only a change can produce cannot reach `run`, but stay fail-closed
            // here rather than trusted.
            other => Self::Corrupt(other.to_string()),
        }
    }
}

/// The host start check (S4, S25; ADR-0017 amendment of 2026-12-05).
pub struct StartCheck;

impl StartCheck {
    /// Load and verify the registry at `registry_path`, and require its head key to be
    /// `signer_public_key` (the host signer's SEC1 uncompressed public key).
    ///
    /// The registry-writer loader verifies the full chain and that the stored device list
    /// hashes to the devices digest of the last signed record, so an unsigned edit of the list
    /// is refused here. On success the terminal prints `fingerprint` (the registry key
    /// fingerprint, ADR-0017). On any error the host must fail closed: all devices are
    /// unpaired, remote access is refused, and re-pairing needs terminal confirmation plus
    /// the passphrase.
    pub fn run(
        registry_path: &Path,
        signer_public_key: &[u8; 65],
    ) -> Result<VerifiedStart, StartError> {
        let loaded = load(registry_path)?;
        let key: [u8; 65] = loaded
            .head
            .key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .expect("an uncompressed P-256 point is 65 bytes");
        if key != *signer_public_key {
            return Err(StartError::SignerKeyMismatch);
        }
        Ok(VerifiedStart {
            head: loaded.head,
            fingerprint: fingerprint(&key),
        })
    }
}

/// The accepted decision of [`check_phone_pin`]: the phone may connect.
#[derive(Debug, Clone)]
pub struct CatchUp {
    /// The verified head of the local chain (what the phone reaches once it has verified the
    /// catch-up records against its pin).
    pub head: VerifiedHead,
    /// The records with a counter greater than the phone's pin (the exclusive `host.info`
    /// `since_counter` bound), in chain order; empty when the pin is the head. The phone
    /// verifies these itself against its pinned key, so a legitimate rotation after the pin
    /// is accepted and a forged chain is not.
    pub records: Vec<Record>,
}

/// Why a connecting phone's pin was refused: remote access is refused, the phone shows its
/// refusal, and re-pairing (when the operator decides the local registry is the good one)
/// needs terminal confirmation plus the passphrase. No variant carries key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PhoneRefusal {
    #[error("registry head has the wrong signing domain")]
    WrongDomain,
    /// The phone has seen a head newer than the local one: the registry file was rolled back
    /// or replaced by an older chain. Detected only because this phone still holds a newer
    /// head (ADR-0017's accepted limit).
    #[error(
        "phone pin counter {pin} is ahead of the local head {head}: the registry was rolled back or replaced"
    )]
    PinAhead { pin: u64, head: u64 },
    /// The phone's counter names no record of this chain (a pin is always taken at a head, and
    /// head counters start at 1; with a loader-produced chain only a counter of 0 can land
    /// here).
    #[error("phone pin counter {counter} names no record of this chain")]
    UnknownRecord { counter: u64 },
    /// The local record at the phone's counter carries the pinned key but another digest: the
    /// chain forked.
    #[error("fork at counter {counter}: the local record differs from the pinned digest")]
    Fork { counter: u64 },
    /// The phone pinned a different key lineage: the record at the phone's counter carries a
    /// key other than the pinned one (a rogue re-setup).
    #[error("phone pinned a different key lineage (counter {counter}): the registry was re-set up")]
    KeyLineage { counter: u64 },
}

/// Compare a connecting phone's pin with the local verified chain and decide whether the phone
/// may connect (ADR-0017 amendment: the phones are the anchor).
///
/// This function compares the pin only against the `Loaded` it is given: it never re-reads
/// the registry file, so a `Loaded` kept from the start check cannot see a rollback that
/// happened on disk after start. Callers must pass a load reloaded for this connection — or
/// call [`check_phone_pin_fresh`], which does that reload and then runs this function. The
/// phone's data is read for the comparison and never trusted for anything else.
///
/// Accepts a pin that is the head or behind it on the same chain, returning the catch-up
/// records after the pin's counter ([`CatchUp`], the `host.info` `since_counter` bound,
/// exclusive); refuses otherwise ([`PhoneRefusal`]).
pub fn check_phone_pin(chain: &Loaded, pin: &Pin) -> Result<CatchUp, PhoneRefusal> {
    check_pin(SigningDomain::Production, chain, pin)
}

/// The ceremony's pin check, with the same comparison rules but fixture heads only.
#[cfg(feature = "test-support")]
pub fn check_fixture_phone_pin(chain: &Loaded, pin: &Pin) -> Result<CatchUp, PhoneRefusal> {
    check_pin(SigningDomain::Fixture, chain, pin)
}

fn check_pin(domain: SigningDomain, chain: &Loaded, pin: &Pin) -> Result<CatchUp, PhoneRefusal> {
    let head = &chain.head;
    if head.domain() != domain {
        return Err(PhoneRefusal::WrongDomain);
    }
    // Ahead of the local head: the registry was rolled back or replaced by an older chain.
    if pin.counter > head.counter() {
        return Err(PhoneRefusal::PinAhead {
            pin: pin.counter,
            head: head.counter(),
        });
    }
    // Counters are contiguous from 1, so index = counter - 1; a counter of 0 names no record.
    let pinned = pin
        .counter
        .checked_sub(1)
        .and_then(|at| usize::try_from(at).ok())
        .and_then(|at| chain.records.get(at));
    // Defensive guard for a hand-built `Loaded`: for a loader-produced chain this filter is
    // equivalent (the counters are contiguous, verified by `verify_chain`), so it only keeps
    // a hand-assembled `records` vector from being read at the wrong offset.
    let Some(pinned) = pinned.filter(|r| r.counter == pin.counter) else {
        return Err(PhoneRefusal::UnknownRecord {
            counter: pin.counter,
        });
    };
    // Compare only: the pinned key first (a rogue re-setup with a fresh key), then the digest
    // (a fork at the same counter on the same key).
    if pinned.key != pin.key {
        return Err(PhoneRefusal::KeyLineage {
            counter: pin.counter,
        });
    }
    if pinned.digest() != pin.digest {
        return Err(PhoneRefusal::Fork {
            counter: pin.counter,
        });
    }
    // Accepted: the pin is the head or behind it on the same chain. The catch-up is taken by
    // counter (`r.counter > pin.counter`, the exclusive `since_counter` bound), matching the
    // pinned-record lookup above: for a loader-produced chain it equals the slice after the
    // pin (contiguous counters, verified by `verify_chain`), and for a hand-built `records`
    // vector it never serves a record at or behind the pin.
    let records = chain
        .records
        .iter()
        .filter(|r| r.counter > pin.counter)
        .cloned()
        .collect();
    Ok(CatchUp {
        head: head.clone(),
        records,
    })
}

/// Why the fresh per-connection check ([`check_phone_pin_fresh`]) failed: the registry could
/// not be loaded and verified (fail closed exactly like the start check), or the pin was
/// refused. No variant carries key material.
#[derive(Debug, thiserror::Error)]
pub enum PhoneCheckError {
    /// The registry could not be loaded or verified: the same fail-closed conditions as the
    /// start check (missing, corrupt, a device-list mismatch, unreadable). Remote access is
    /// refused and all devices are treated as unpaired; re-pairing needs terminal
    /// confirmation plus the passphrase.
    #[error("{0}")]
    Load(#[from] StartError),
    /// The pin was refused: the registry was rolled back, forked or re-set up (or the pin
    /// names no record). Remote access is refused for this phone.
    #[error("{0}")]
    Refused(#[from] PhoneRefusal),
}

/// The per-connection fresh entry point: load the registry now, with the same loader and
/// checks as [`StartCheck::run`] (the full chain, the signer rule, the device list against the
/// last signed record), and then run [`check_phone_pin`] against that fresh load.
///
/// Unlike the start check, the head key is not compared with the host signer's public key:
/// that comparison does not fit the per-connection API, because the pin itself names the key
/// lineage the local chain must carry — a replaced registry with another key is refused as
/// [`PhoneRefusal::KeyLineage`] (or [`PhoneRefusal::PinAhead`]) whatever it is signed with —
/// and [`StartCheck::run`] has already enforced the signer key at start. Every load failure
/// is fail closed like at start ([`PhoneCheckError::Load`]).
pub fn check_phone_pin_fresh(registry_path: &Path, pin: &Pin) -> Result<CatchUp, PhoneCheckError> {
    let loaded = load(registry_path).map_err(StartError::from)?;
    Ok(check_phone_pin(&loaded, pin)?)
}
