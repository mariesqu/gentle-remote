//! Single-use, expiring, bounded in-memory invite store. A token is 32 bytes from the OS
//! CSPRNG, rendered as 43-char unpadded base64url (the shape Orca's offer requires,
//! `mobile-relay-pairing-offer.ts:14,57`). Lookup compares every entry in constant time.
//!
//! Throttle: every failed presentation (unknown, malformed, used or expired token) on a
//! channel counts against each live invite issued for that channel; at
//! `MAX_FAILED_ATTEMPTS` the invite is revoked. Counting is per invite and per channel, so
//! junk sent on any other channel never touches an invite, and the real token presented on
//! a wrong channel (`WrongChannel`) is not a failure. An attacker who can reach a channel
//! can burn that channel's open invites (a denial, bounded by the host re-issuing), but
//! cannot guess a 256-bit token in the attempts allowed.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_e2ee::Transport;
use subtle::ConstantTimeEq;

/// Orca's invite lifetime ceiling (`mobile-relay-pairing-offer.ts:15`).
const MAX_TTL_MS: u64 = 10 * 60 * 1000;

/// Failed presentations on an invite's own channel before it is revoked.
const MAX_FAILED_ATTEMPTS: u8 = 5;

pub trait Clock {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteError {
    /// Unknown, malformed, used, expired or revoked: deliberately indistinguishable.
    #[error("invite invalid")]
    Invalid,
    #[error("invite was offered on a different channel")]
    WrongChannel,
    #[error("invite store full")]
    Full,
    #[error("invite ttl out of range")]
    Ttl,
}

/// A freshly issued invite. `token` is a secret: it is shown once in the offer.
pub struct Issued {
    pub token: String,
    pub expires_at_ms: u64,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("token", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Proof that an invite was spent by one specific E2EE session: later pairing steps (T4)
/// must act only on a session whose transcript hash equals `transcript_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub transport: Transport,
    pub transcript_hash: [u8; 32],
}

impl Grant {
    pub fn is_for_session(&self, transcript_hash: &[u8; 32]) -> bool {
        self.transcript_hash.ct_eq(transcript_hash).into()
    }
}

struct Entry {
    token: [u8; 32],
    transport: Transport,
    expires_at_ms: u64,
    failed_attempts: u8,
}

pub struct InviteStore<C: Clock> {
    clock: C,
    capacity: usize,
    entries: Vec<Entry>,
}

impl<C: Clock> InviteStore<C> {
    pub fn new(clock: C, capacity: usize) -> Self {
        Self {
            clock,
            capacity,
            entries: Vec::new(),
        }
    }

    fn purge_expired(&mut self) {
        let now = self.clock.now_ms();
        self.entries.retain(|e| e.expires_at_ms > now);
    }

    /// Count a failed presentation against the live invites of `transport` only, and
    /// revoke any that reach the limit.
    fn record_failure(&mut self, transport: &Transport) {
        for e in self
            .entries
            .iter_mut()
            .filter(|e| e.transport == *transport)
        {
            e.failed_attempts += 1;
        }
        self.entries
            .retain(|e| e.failed_attempts < MAX_FAILED_ATTEMPTS);
    }

    /// Issue an invite for the channel the offer will be shown for.
    pub fn issue(&mut self, transport: Transport, ttl_ms: u64) -> Result<Issued, InviteError> {
        if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
            return Err(InviteError::Ttl);
        }
        self.purge_expired();
        if self.entries.len() >= self.capacity {
            return Err(InviteError::Full);
        }
        let mut token = [0u8; 32];
        getrandom::fill(&mut token).expect("system randomness");
        let expires_at_ms = self.clock.now_ms().saturating_add(ttl_ms);
        self.entries.push(Entry {
            token,
            transport,
            expires_at_ms,
            failed_attempts: 0,
        });
        Ok(Issued {
            token: URL_SAFE_NO_PAD.encode(token),
            expires_at_ms,
        })
    }

    /// Spend an invite presented over the E2EE session `transcript_hash` on `transport`.
    /// Success removes the entry (single use) and returns a grant bound to that session.
    /// A presentation on another channel fails without spending the invite, so a stray
    /// or hostile attempt elsewhere cannot burn it.
    pub fn consume(
        &mut self,
        token: &str,
        transport: &Transport,
        transcript_hash: [u8; 32],
    ) -> Result<Grant, InviteError> {
        // Expired entries are gone before lookup, so expired reads exactly like unknown.
        self.purge_expired();
        let decoded: Option<[u8; 32]> = URL_SAFE_NO_PAD
            .decode(token)
            .ok()
            .and_then(|d| d.try_into().ok());
        let raw = decoded.unwrap_or_default();
        // Visit every entry so timing does not reveal which prefix matched.
        let mut found = None;
        for (i, e) in self.entries.iter().enumerate() {
            if decoded.is_some() && bool::from(e.token.ct_eq(&raw)) {
                found = Some(i);
            }
        }
        let Some(i) = found else {
            self.record_failure(transport);
            return Err(InviteError::Invalid);
        };
        if self.entries[i].transport != *transport {
            return Err(InviteError::WrongChannel);
        }
        let e = self.entries.swap_remove(i);
        Ok(Grant {
            transport: e.transport,
            transcript_hash,
        })
    }
}
