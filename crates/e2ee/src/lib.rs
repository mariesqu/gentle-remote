//! E2EE v2 core, wire-compatible with pinned Orca 8e2fc87. v2 only: legacy handshakes are
//! rejected. Frames and proofs follow in a later batch. No custom crypto: X25519 + HSalsa20,
//! HKDF-SHA256, SHA-256 from audited RustCrypto/dalek crates.
mod keys;
mod wire;

pub use keys::{HostKeys, SessionKeys, SharedKey, StaticHostKey, derive_session_keys};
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
}

/// A completed host-side handshake.
#[derive(Debug)]
pub struct Established {
    pub ready_json: String,
    pub transcript_hash: [u8; 32],
    pub keys: SessionKeys,
    pub transport: Transport,
}

/// Host (responder) half: validate the hello, build the ready with the caller's fresh
/// 32-byte desktop nonce, derive the schedule. `expected_transport` is the channel the
/// hello arrived on; a hello claiming another context is rejected.
pub fn respond(
    host: &impl HostKeys,
    hello_json: &[u8],
    desktop_nonce: [u8; 32],
    expected_transport: &Transport,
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
    let ready = Ready {
        desktop_public_key: public,
        client_nonce: hello.client_nonce,
        desktop_nonce,
        transport: hello.transport.clone(),
    };
    let shared = host.shared_key(&hello.client_public_key)?;
    let (keys, transcript_hash) = derive_session_keys(&shared, &hello, &ready);
    Ok(Established {
        ready_json: ready.to_json(),
        transcript_hash,
        keys,
        transport: hello.transport,
    })
}
