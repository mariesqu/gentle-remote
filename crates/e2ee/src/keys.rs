//! Shared key (`nacl.box.before`), HKDF key schedule and the host-key hook.
use crate::{
    Error,
    wire::{Hello, Ready, transcript},
};
use hkdf::Hkdf;
use salsa20::cipher::{consts::U10, generic_array::GenericArray};
use sha2::{Digest, Sha256};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// `nacl.box.before`: HSalsa20 over the X25519 output. This, not the raw X25519 output, is
/// the HKDF input.
pub struct SharedKey(Zeroizing<[u8; 32]>);

impl SharedKey {
    /// Convenience over raw bytes. x25519-dalek builds a `StaticSecret` only from a by-value
    /// array, so one transient stack copy of the caller's bytes is unavoidable here (no
    /// `unsafe`); the `StaticSecret` itself is wiped on drop. Hold a `StaticSecret` and use
    /// [`SharedKey::box_before_static`] to avoid even that.
    pub fn box_before(secret: &[u8; 32], peer_public: &[u8; 32]) -> Result<Self, Error> {
        Self::box_before_static(&StaticSecret::from(*secret), peer_public)
    }

    /// `nacl.box.before` from an already-wrapped secret: no copy of the secret bytes is made.
    pub fn box_before_static(secret: &StaticSecret, peer_public: &[u8; 32]) -> Result<Self, Error> {
        let raw = secret.diffie_hellman(&PublicKey::from(*peer_public));
        if !raw.was_contributory() {
            return Err(Error::WeakSharedKey);
        }
        let mut k = salsa20::hsalsa::<U10>(
            GenericArray::from_slice(raw.as_bytes()),
            &GenericArray::default(),
        );
        let out = Zeroizing::new(<[u8; 32]>::from(k));
        k.as_mut_slice().zeroize();
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedKey(<redacted>)")
    }
}

/// Per-direction keys and session id from the v2 schedule.
///
/// ```compile_fail,E0599
/// use gentle_remote_e2ee::SessionKeys;
/// fn duplicate(keys: SessionKeys) -> SessionKeys { keys.clone() }
/// ```
pub struct SessionKeys {
    pub(crate) m2d: Zeroizing<[u8; 32]>,
    pub(crate) d2m: Zeroizing<[u8; 32]>,
    pub(crate) sid: [u8; 32],
}

impl SessionKeys {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn mobile_to_desktop(&self) -> &[u8; 32] {
        &self.m2d
    }
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn desktop_to_mobile(&self) -> &[u8; 32] {
        &self.d2m
    }
    pub fn session_id(&self) -> &[u8; 32] {
        &self.sid
    }
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKeys(<redacted>)")
    }
}

/// salt = SHA256("orca-mobile-e2ee/v2/salt\0" || clientNonce || desktopNonce);
/// info = "orca-mobile-e2ee/v2/session\0" || transcriptHash; OKM(96) = HKDF-SHA256.
/// Returns the keys and the transcript hash.
pub(crate) fn derive(shared: &SharedKey, hello: &Hello, ready: &Ready) -> (SessionKeys, [u8; 32]) {
    let hash: [u8; 32] = Sha256::digest(transcript(hello, ready)).into();
    let salt = Sha256::new()
        .chain_update(b"orca-mobile-e2ee/v2/salt\0")
        .chain_update(hello.client_nonce)
        .chain_update(ready.desktop_nonce)
        .finalize();
    let mut info = b"orca-mobile-e2ee/v2/session\0".to_vec();
    info.extend_from_slice(&hash);
    let mut okm = Zeroizing::new([0u8; 96]);
    // hkdf 0.12 / hmac 0.12 (and the sha2 core under them) expose no `zeroize` feature, so the
    // HMAC state inside this call cannot be wiped; only the input and output keys are.
    Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
        .expand(&info, &mut *okm)
        .expect("96 <= 255*32");
    let part = |i: usize| -> Zeroizing<[u8; 32]> {
        Zeroizing::new(okm[i * 32..i * 32 + 32].try_into().expect("32 bytes"))
    };
    let keys = SessionKeys {
        m2d: part(0),
        d2m: part(1),
        sid: *part(2),
    };
    (keys, hash)
}

/// The host side of the handshake key agreement. Forward-secrecy hook (ADR-0009): the
/// static host key gives none (accepted residual); a future ephemeral host key implements
/// this trait with a per-session `public_key`/`shared_key` and the handshake is unchanged.
pub trait HostKeys {
    fn public_key(&self) -> [u8; 32];
    fn shared_key(&self, client_public_key: &[u8; 32]) -> Result<SharedKey, Error>;
}

pub struct StaticHostKey {
    /// Zeroized on drop (x25519-dalek `zeroize`).
    secret: StaticSecret,
    public: [u8; 32],
}

impl StaticHostKey {
    /// The caller's wrapper is wiped when it drops at the end of this call; x25519-dalek's
    /// by-value constructor forces one transient copy of the bytes into the `StaticSecret`.
    pub fn from_secret(secret: Zeroizing<[u8; 32]>) -> Self {
        let secret = StaticSecret::from(*secret);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }
}

impl HostKeys for StaticHostKey {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }
    fn shared_key(&self, client_public_key: &[u8; 32]) -> Result<SharedKey, Error> {
        SharedKey::box_before_static(&self.secret, client_public_key)
    }
}

impl fmt::Debug for StaticHostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticHostKey(<redacted>)")
    }
}
