//! Host-issued registration challenges: bound to device and channel, single-use, short TTL, bounded.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use subtle::ConstantTimeEq;

use crate::Clock;

/// Why a challenge was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChallengeError {
    #[error("no outstanding challenge for this device and channel (never issued or already used)")]
    NotIssued,
    #[error("the challenge has expired")]
    Expired,
    #[error("the challenge does not match")]
    Mismatch,
    #[error("too many outstanding challenges")]
    Full,
    #[error("the system random source failed")]
    Random,
    #[error("the challenge lifetime is out of range")]
    BadTtl,
}

/// Outstanding registration challenges.
///
/// SECURITY: `issue` MUST only be called for an authenticated E2EE channel and a pending device
/// (T20 enforces this), with `device` and `channel` taken from that transport and never from the
/// request body. Otherwise an attacker could fill the bounded store (`Full`) or replace a
/// legitimate device's outstanding challenge.
pub struct ChallengeStore {
    clock: Arc<dyn Clock>,
    ttl: Duration,
    max: usize,
    entries: Mutex<Vec<Entry>>,
}

struct Entry {
    device: String,
    channel: String,
    challenge: [u8; 32],
    expires: SystemTime,
}

pub(crate) fn connection_device(session: &[u8; 32]) -> String {
    format!("connection:{session:02x?}")
}

/// Longest accepted challenge lifetime.
const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);

impl ChallengeStore {
    /// `ttl` must be non-zero and at most 24 h, otherwise `BadTtl`: checked here so that `issue`
    /// cannot fail on the lifetime.
    pub fn new(clock: Arc<dyn Clock>, ttl: Duration, max: usize) -> Result<Self, ChallengeError> {
        if ttl.is_zero() || ttl > MAX_TTL {
            return Err(ChallengeError::BadTtl);
        }
        Ok(Self {
            clock,
            ttl,
            max,
            entries: Mutex::new(Vec::new()),
        })
    }

    /// An independent challenge namespace that shares the clock, lifetime and capacity.
    pub fn empty_with_same_policy(&self) -> Self {
        Self {
            clock: self.clock.clone(),
            ttl: self.ttl,
            max: self.max,
            entries: Mutex::new(Vec::new()),
        }
    }

    /// Issue the distinct connection-key challenge for this pairing transcript.
    pub fn issue_connection(
        &self,
        session: &[u8; 32],
        channel: &str,
    ) -> Result<[u8; 32], ChallengeError> {
        self.issue(&connection_device(session), channel)
    }

    /// The most live challenges this store holds at once.
    pub fn capacity(&self) -> usize {
        self.max
    }

    /// Issue a fresh 32-byte OS-CSPRNG challenge, replacing any outstanding one for the same
    /// device on any channel (one device holds at most one, so it cannot flood the store).
    /// Fails with `Full` when `max` live challenges are outstanding.
    pub fn issue(&self, device: &str, channel: &str) -> Result<[u8; 32], ChallengeError> {
        let now = self.clock.now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|e| e.expires > now && e.device != device);
        if entries.len() >= self.max {
            return Err(ChallengeError::Full);
        }
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| ChallengeError::Random)?;
        let expires = now.checked_add(self.ttl).ok_or(ChallengeError::BadTtl)?;
        entries.push(Entry {
            device: device.into(),
            channel: channel.into(),
            challenge,
            expires,
        });
        Ok(challenge)
    }

    /// Consume the challenge for `device` and `channel`. Single use: a matching or expired entry
    /// is removed; a wrong challenge leaves the outstanding one in place (it cannot be burned by
    /// someone who does not know it), so a later replay of a used challenge is `NotIssued`.
    pub fn consume(
        &self,
        device: &str,
        channel: &str,
        presented: &[u8],
    ) -> Result<(), ChallengeError> {
        let now = self.clock.now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let at = entries
            .iter()
            .position(|e| e.device == device && e.channel == channel)
            .ok_or(ChallengeError::NotIssued)?;
        if entries[at].expires <= now {
            entries.swap_remove(at);
            return Err(ChallengeError::Expired);
        }
        if entries[at].challenge.ct_eq(presented).into() {
            entries.swap_remove(at);
            Ok(())
        } else {
            Err(ChallengeError::Mismatch)
        }
    }
}
