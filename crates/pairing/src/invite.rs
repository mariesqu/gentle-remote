//! Single-use, expiring, bounded in-memory invite store. A token is 32 bytes from the OS
//! CSPRNG, rendered as 43-char unpadded base64url (the shape Orca's offer requires,
//! `mobile-relay-pairing-offer.ts:14,57`). Lookup compares every entry in constant time.
//!
//! Tokens are 256-bit CSPRNG values, so guessing is infeasible and no attempt limit is
//! kept. A token presented on the wrong channel returns `WrongChannel` and is not spent.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gentle_remote_e2ee::{Transport, Zeroizing};
use subtle::ConstantTimeEq;

/// Orca's invite lifetime ceiling (`mobile-relay-pairing-offer.ts:15`).
const MAX_TTL_MS: u64 = 10 * 60 * 1000;

pub trait Clock {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteError {
    /// Unknown, malformed, used or expired: deliberately indistinguishable.
    #[error("invite invalid")]
    Invalid,
    #[error("invite was offered on a different channel")]
    WrongChannel,
    #[error("invite store full")]
    Full,
    #[error("invite ttl out of range")]
    Ttl,
    #[error("system randomness unavailable for invite")]
    Entropy,
}

/// A freshly issued invite. `token` is a secret: it is shown once in the offer.
pub struct Issued {
    pub token: Zeroizing<String>,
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
///
/// ```compile_fail
/// use gentle_remote_pairing::Grant;
/// fn forge() -> Grant {
///     Grant { transport: gentle_remote_e2ee::Transport::Direct, transcript_hash: [0; 32] }
/// }
/// ```
///
/// ```compile_fail
/// use gentle_remote_pairing::Grant;
/// fn duplicate(grant: Grant) -> Grant { grant.clone() }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Grant {
    transport: Transport,
    transcript_hash: [u8; 32],
}

impl Grant {
    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    pub fn transcript_hash(&self) -> &[u8; 32] {
        &self.transcript_hash
    }

    /// Synthetic grant for tests that do not exercise invite consumption.
    #[cfg(all(feature = "test-support", debug_assertions))]
    pub fn for_tests(transport: Transport, transcript_hash: [u8; 32]) -> Self {
        Self {
            transport,
            transcript_hash,
        }
    }

    pub fn is_for_session(&self, transcript_hash: &[u8; 32]) -> bool {
        self.transcript_hash.ct_eq(transcript_hash).into()
    }
}

struct Entry {
    token: Zeroizing<[u8; 32]>,
    transport: Transport,
    expires_at_ms: u64,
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

    /// Issue an invite for the channel the offer will be shown for.
    pub fn issue(&mut self, transport: Transport, ttl_ms: u64) -> Result<Issued, InviteError> {
        self.issue_with(transport, ttl_ms, getrandom::fill)
    }

    fn issue_with(
        &mut self,
        transport: Transport,
        ttl_ms: u64,
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Issued, InviteError> {
        if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
            return Err(InviteError::Ttl);
        }
        self.purge_expired();
        if self.entries.len() >= self.capacity {
            return Err(InviteError::Full);
        }
        let mut token = Zeroizing::new([0u8; 32]);
        fill(&mut *token).map_err(|_| InviteError::Entropy)?;
        let expires_at_ms = self.clock.now_ms().saturating_add(ttl_ms);
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(token.as_slice()));
        self.entries.push(Entry {
            token,
            transport,
            expires_at_ms,
        });
        Ok(Issued {
            token: encoded,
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
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(token).unwrap_or_default());
        let decoded: Option<Zeroizing<[u8; 32]>> = <[u8; 32]>::try_from(bytes.as_slice())
            .ok()
            .map(Zeroizing::new);
        let raw: Zeroizing<[u8; 32]> = decoded.clone().unwrap_or_default();
        // Visit every entry so timing does not reveal which prefix matched.
        let mut found = None;
        for (i, e) in self.entries.iter().enumerate() {
            if decoded.is_some() && bool::from(e.token.ct_eq(&*raw)) {
                found = Some(i);
            }
        }
        let Some(i) = found else {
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

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedClock;

    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            0
        }
    }

    #[test]
    fn round2_entropy_failure_leaves_capacity_free() {
        let mut store = InviteStore::new(FixedClock, 1);
        let result = store.issue_with(Transport::Direct, 1, |bytes| {
            bytes.fill(7);
            Err(getrandom::Error::UNSUPPORTED)
        });
        assert_eq!(result.unwrap_err(), InviteError::Entropy);
        assert_eq!(
            store.consume(
                &URL_SAFE_NO_PAD.encode([7; 32]),
                &Transport::Direct,
                [0; 32]
            ),
            Err(InviteError::Invalid)
        );
        let invite = store.issue(Transport::Direct, 1).unwrap();
        assert!(
            store
                .consume(&invite.token, &Transport::Direct, [0; 32])
                .is_ok()
        );
    }
}
