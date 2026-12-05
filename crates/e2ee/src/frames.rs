//! v2 sealed frames: `nonce(24) || mac(16) || secretbox(header(42) || payload)`.
//! header = sessionId(32) || dir(1) || kind(1) || counter(u64be); nonce = sid[..12] || 2 ||
//! dir || kind || 0 || counter. Counters start at 0 and must arrive exactly in order.
use crate::{Error, SessionKeys};
use crypto_secretbox::{AeadInPlace, KeyInit, XSalsa20Poly1305};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    MobileToDesktop,
    DesktopToMobile,
}

/// The WebSocket message type the payload travelled as; bound into nonce and header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Binary,
}

const HEADER: usize = 42;
const MIN_FRAME: usize = 24 + 16 + HEADER;

struct Ctx {
    key: Zeroizing<[u8; 32]>,
    sid: [u8; 32],
    dir: u8,
    counter: u64,
}

impl Ctx {
    fn new(key: &[u8; 32], sid: &[u8; 32], dir: Direction) -> Self {
        Self {
            key: Zeroizing::new(*key),
            sid: *sid,
            dir: u8::from(dir == Direction::DesktopToMobile),
            counter: 0,
        }
    }
    fn nonce(&self, kind: Kind) -> [u8; 24] {
        let mut n = [0u8; 24];
        n[..12].copy_from_slice(&self.sid[..12]);
        n[12..16].copy_from_slice(&[2, self.dir, kind as u8, 0]);
        n[16..].copy_from_slice(&self.counter.to_be_bytes());
        n
    }
    fn header(&self, kind: Kind) -> [u8; HEADER] {
        let mut h = [0u8; HEADER];
        h[..32].copy_from_slice(&self.sid);
        h[32..34].copy_from_slice(&[self.dir, kind as u8]);
        h[34..].copy_from_slice(&self.counter.to_be_bytes());
        h
    }
    /// `XSalsa20Poly1305` zeroizes its key on drop (crypto_secretbox `Drop`), and the salsa20
    /// `zeroize` feature wipes the stream-cipher state, so this short-lived instance leaves nothing.
    fn cipher(&self) -> XSalsa20Poly1305 {
        XSalsa20Poly1305::new((&*self.key).into())
    }
}

pub struct Sealer(Ctx);
pub struct Opener(Ctx);

impl Sealer {
    pub fn new(key: &[u8; 32], sid: &[u8; 32], dir: Direction) -> Self {
        Self(Ctx::new(key, sid, dir))
    }

    pub fn seal(&mut self, kind: Kind, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let next = self
            .0
            .counter
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        let nonce = self.0.nonce(kind);
        let mut buf = Zeroizing::new(self.0.header(kind).to_vec());
        buf.extend_from_slice(payload);
        let tag = self
            .0
            .cipher()
            .encrypt_in_place_detached((&nonce).into(), b"", &mut buf)
            .map_err(|_| Error::FrameRejected)?;
        self.0.counter = next;
        Ok([&nonce[..], tag.as_slice(), &buf].concat())
    }
}

impl Opener {
    pub fn new(key: &[u8; 32], sid: &[u8; 32], dir: Direction) -> Self {
        Self(Ctx::new(key, sid, dir))
    }

    /// Opens the frame carrying exactly the next expected counter. A frame shorter than the
    /// minimum is `FrameTruncated`; any other failure (gap, replay, reflection, kind confusion,
    /// tampering) is `FrameRejected`; both leave the counter alone. A spent counter is
    /// `CounterExhausted`, checked before decrypting so no plaintext is ever discarded.
    pub fn open(&mut self, kind: Kind, frame: &[u8]) -> Result<Vec<u8>, Error> {
        let next = self
            .0
            .counter
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        if frame.len() < MIN_FRAME {
            return Err(Error::FrameTruncated);
        }
        let nonce = self.0.nonce(kind);
        if !bool::from(frame[..24].ct_eq(&nonce)) {
            return Err(Error::FrameRejected);
        }
        let mut buf = Zeroizing::new(frame[40..].to_vec());
        self.0
            .cipher()
            .decrypt_in_place_detached((&nonce).into(), b"", &mut buf, frame[24..40].into())
            .map_err(|_| Error::FrameRejected)?;
        if !bool::from(buf[..HEADER].ct_eq(&self.0.header(kind))) {
            return Err(Error::FrameRejected);
        }
        self.0.counter = next;
        Ok(buf[HEADER..].to_vec())
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sealer(<redacted>)")
    }
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Opener(<redacted>)")
    }
}

/// The host's end of an established session: seals desktop-to-mobile, opens mobile-to-desktop.
pub fn host_channel(keys: &SessionKeys) -> (Sealer, Opener) {
    let sid = keys.session_id();
    (
        Sealer::new(keys.desktop_to_mobile(), sid, Direction::DesktopToMobile),
        Opener::new(keys.mobile_to_desktop(), sid, Direction::MobileToDesktop),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spent_counter_refuses_to_seal_and_to_open() {
        let (key, sid) = ([3u8; 32], [4u8; 32]);
        let mut tx = Sealer::new(&key, &sid, Direction::MobileToDesktop);
        let mut rx = Opener::new(&key, &sid, Direction::MobileToDesktop);
        tx.0.counter = u64::MAX;
        assert_eq!(tx.seal(Kind::Text, b"x"), Err(Error::CounterExhausted));
        assert_eq!(tx.0.counter, u64::MAX);
        // Refused before decrypting: even a frame that would be rejected reports exhaustion.
        rx.0.counter = u64::MAX;
        assert_eq!(
            rx.open(Kind::Text, &[0x55; 120]),
            Err(Error::CounterExhausted)
        );
        assert_eq!(rx.open(Kind::Text, &[]), Err(Error::CounterExhausted));
    }

    #[test]
    fn the_last_usable_frame_opens_and_then_the_stream_is_spent() {
        let (key, sid) = ([3u8; 32], [4u8; 32]);
        let mut tx = Sealer::new(&key, &sid, Direction::MobileToDesktop);
        let mut rx = Opener::new(&key, &sid, Direction::MobileToDesktop);
        (tx.0.counter, rx.0.counter) = (u64::MAX - 1, u64::MAX - 1);
        let last = tx.seal(Kind::Text, b"last").unwrap();
        assert_eq!(rx.open(Kind::Text, &last).unwrap(), b"last");
        assert_eq!(tx.seal(Kind::Text, b"x"), Err(Error::CounterExhausted));
        assert_eq!(rx.open(Kind::Text, &last), Err(Error::CounterExhausted));
    }
}
