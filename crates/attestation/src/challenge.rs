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
}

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

impl ChallengeStore {
    pub fn new(clock: Arc<dyn Clock>, ttl: Duration, max: usize) -> Self {
        Self {
            clock,
            ttl,
            max,
            entries: Mutex::new(Vec::new()),
        }
    }

    /// Issue a fresh 32-byte OS-CSPRNG challenge, replacing any outstanding one for the same
    /// device and channel. Fails with `Full` when `max` live challenges are outstanding.
    pub fn issue(&self, device: &str, channel: &str) -> Result<[u8; 32], ChallengeError> {
        let now = self.clock.now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|e| e.expires > now && !(e.device == device && e.channel == channel));
        if entries.len() >= self.max {
            return Err(ChallengeError::Full);
        }
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| ChallengeError::Random)?;
        let expires = now + self.ttl;
        entries.push(Entry {
            device: device.into(),
            channel: channel.into(),
            challenge,
            expires,
        });
        Ok(challenge)
    }

    /// Consume the challenge for `device` and `channel` (single use: any attempt removes it).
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
        let entry = entries.swap_remove(at);
        if entry.expires <= now {
            return Err(ChallengeError::Expired);
        }
        if entry.challenge.ct_eq(presented).into() {
            Ok(())
        } else {
            Err(ChallengeError::Mismatch)
        }
    }
}
