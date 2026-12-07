//! E2EE v2 core, wire-compatible with pinned Orca 8e2fc87. v2 only: legacy handshakes are
//! rejected. Sealed frames, device proofs and the relay host proof sit on top. No custom
//! crypto: X25519 + HSalsa20, HKDF-SHA256, XSalsa20-Poly1305, HMAC-SHA256, P-256 and Ed25519 from
//! audited RustCrypto/dalek crates.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is for tests only");

// Run fixtures in both default test profiles; opt-in builds run them as standalone targets.
#[cfg(all(test, not(feature = "test-support")))]
extern crate self as gentle_remote_e2ee;
#[cfg(all(test, not(feature = "test-support")))]
#[path = "../tests/frames_proofs.rs"]
mod frames_proofs;
#[cfg(all(test, not(feature = "test-support")))]
#[path = "../tests/no_panic.rs"]
mod no_panic;
#[cfg(all(test, not(feature = "test-support")))]
#[path = "../tests/v2_core.rs"]
mod v2_core;

use crypto_secretbox::aead::{OsRng, rand_core::RngCore};

mod frames;
mod keys;
mod proofs;
mod wire;

pub use frames::{Direction, Kind, Opener, Sealer, host_channel};
pub use keys::{HostKeys, SessionKeys, SharedKey, StaticHostKey};

/// Expose the key schedule only to golden-vector tests.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn derive_session_keys(
    shared: &SharedKey,
    hello: &Hello,
    ready: &Ready,
) -> (SessionKeys, [u8; 32]) {
    keys::derive(shared, hello, ready)
}
pub use proofs::{
    Clock, DEVICE_SPKI_LEN, DeviceKey, Purpose, RelayChallenge, RelayHostContext, SystemClock,
    answer_relay_host_challenge, authenticate_device, sign_device_proof, verify_device_proof,
};
pub use wire::{Hello, Ready, Transport, relay_host_id, transcript};
pub use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("legacy or unsupported handshake version")]
    Legacy,
    #[error("malformed handshake: {0}")]
    Malformed(&'static str),
    #[error("relay host id does not match the host key")]
    RelayHostMismatch,
    #[error("ready does not echo the client nonce")]
    NonceEchoMismatch,
    #[error("ready carries a different host key than the pinned one")]
    HostKeyMismatch,
    #[error("hello arrived on a different transport than the channel it claims")]
    TransportMismatch,
    #[error("non-contributory shared secret")]
    WeakSharedKey,
    #[error("system randomness unavailable for handshake")]
    Entropy,
    #[error("frame shorter than nonce, mac and header")]
    FrameTruncated,
    #[error("frame rejected (counter, direction, kind, header or authentication)")]
    FrameRejected,
    #[error("frame counter exhausted; the session must be re-keyed")]
    CounterExhausted,
    #[error("device proof does not verify")]
    BadDeviceProof,
    #[error("invalid host challenge: {0}")]
    ChallengeInvalid(&'static str),
    #[error("invalid host challenge: clock skew")]
    ClockSkew,
}

/// A completed host-side handshake.
#[derive(Debug)]
pub struct Established {
    pub ready_json: String,
    pub transcript_hash: [u8; 32],
    pub keys: SessionKeys,
    pub transport: Transport,
}

/// Host (responder) half: validate the hello, build the ready with a fresh 32-byte
/// desktop nonce from the OS, and derive the schedule. Entropy failure aborts the handshake.
/// `expected_transport` is the channel the hello arrived on; other contexts are rejected.
///
/// Callers cannot supply their own desktop nonce:
///
/// ```compile_fail,E0061
/// use gentle_remote_e2ee::{HostKeys, Transport, respond};
/// fn reuse(host: &impl HostKeys, hello: &[u8]) {
///     let _ = respond(host, hello, [0; 32], &Transport::Direct);
/// }
/// ```
pub fn respond(
    host: &impl HostKeys,
    hello_json: &[u8],
    expected_transport: &Transport,
) -> Result<Established, Error> {
    respond_with(host, hello_json, expected_transport, |nonce| {
        OsRng.try_fill_bytes(nonce).map_err(|_| Error::Entropy)
    })
}

/// Deterministic responder for golden vectors only.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn respond_for_vector(
    host: &impl HostKeys,
    hello_json: &[u8],
    desktop_nonce: [u8; 32],
    expected_transport: &Transport,
) -> Result<Established, Error> {
    respond_with(host, hello_json, expected_transport, |nonce| {
        *nonce = desktop_nonce;
        Ok(())
    })
}

fn respond_with(
    host: &impl HostKeys,
    hello_json: &[u8],
    expected_transport: &Transport,
    fill: impl FnOnce(&mut [u8; 32]) -> Result<(), Error>,
) -> Result<Established, Error> {
    let hello = Hello::parse(hello_json)?;
    if hello.transport != *expected_transport {
        return Err(Error::TransportMismatch);
    }
    let public = host.public_key();
    if let Transport::Relay(id) = &hello.transport {
        // Constant time is moot here: the id is public, derived from the public key.
        if *id != relay_host_id(&public) {
            return Err(Error::RelayHostMismatch);
        }
    }
    let mut desktop_nonce = [0; 32];
    fill(&mut desktop_nonce)?;
    let ready = Ready {
        desktop_public_key: public,
        client_nonce: hello.client_nonce,
        desktop_nonce,
        transport: hello.transport.clone(),
    };
    let shared = host.shared_key(&hello.client_public_key)?;
    let (keys, transcript_hash) = keys::derive(&shared, &hello, &ready);
    Ok(Established {
        ready_json: ready.to_json(),
        transcript_hash,
        keys,
        transport: hello.transport,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round2_responder_generates_fresh_nonces_and_fails_closed() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/e2ee-v2-direct.json")).unwrap();
        let hello = fixture["messages"]["helloJson"]
            .as_str()
            .unwrap()
            .as_bytes();
        let host = StaticHostKey::from_secret(Zeroizing::new([3; 32]));
        let outcome = respond_with(&host, hello, &Transport::Direct, |_| Err(Error::Entropy));
        assert_eq!(outcome.unwrap_err(), Error::Entropy);

        let answer = || {
            let session = respond(&host, hello, &Transport::Direct).unwrap();
            Ready::parse(session.ready_json.as_bytes())
                .unwrap()
                .desktop_nonce
        };
        assert_ne!(answer(), answer());
    }
}
