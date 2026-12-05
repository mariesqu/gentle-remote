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
    pub fn box_before(secret: &[u8; 32], peer_public: &[u8; 32]) -> Result<Self, Error> {
        let raw = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*peer_public));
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
pub struct SessionKeys {
    m2d: Zeroizing<[u8; 32]>,
    d2m: Zeroizing<[u8; 32]>,
    sid: [u8; 32],
}

impl SessionKeys {
    pub fn mobile_to_desktop(&self) -> &[u8; 32] {
        &self.m2d
    }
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
pub fn derive_session_keys(
    shared: &SharedKey,
    hello: &Hello,
    ready: &Ready,
) -> (SessionKeys, [u8; 32]) {
    let hash: [u8; 32] = Sha256::digest(transcript(hello, ready)).into();
    let salt = Sha256::new()
        .chain_update(b"orca-mobile-e2ee/v2/salt\0")
        .chain_update(hello.client_nonce)
        .chain_update(ready.desktop_nonce)
        .finalize();
    let mut info = b"orca-mobile-e2ee/v2/session\0".to_vec();
    info.extend_from_slice(&hash);
    let mut okm = Zeroizing::new([0u8; 96]);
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
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl StaticHostKey {
    pub fn from_secret(secret: Zeroizing<[u8; 32]>) -> Self {
        let public = PublicKey::from(&StaticSecret::from(*secret)).to_bytes();
        Self { secret, public }
    }
}

impl HostKeys for StaticHostKey {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }
    fn shared_key(&self, client_public_key: &[u8; 32]) -> Result<SharedKey, Error> {
        SharedKey::box_before(&self.secret, client_public_key)
    }
}

impl fmt::Debug for StaticHostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticHostKey(<redacted>)")
    }
}
