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
/// The spliced data path's WebSocket message ceiling (docs/PROTOCOL.md#limits-and-chunking).
const MAX_WIRE_FRAME: usize = 8 * 1024 * 1024;
/// Text uses padded Base64: four wire bytes per three decoded bytes.
const MAX_TEXT_FRAME: usize = MAX_WIRE_FRAME / 4 * 3;

impl Kind {
    fn max_frame(self) -> usize {
        match self {
            Self::Binary => MAX_WIRE_FRAME,
            Self::Text => MAX_TEXT_FRAME,
        }
    }
}

struct Ctx {
    key: Zeroizing<[u8; 32]>,
    sid: [u8; 32],
    dir: u8,
    counter: u64,
}

impl Ctx {
    fn new(key: Zeroizing<[u8; 32]>, sid: [u8; 32], dir: Direction) -> Self {
        Self {
            key,
            sid,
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
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn new(key: &[u8; 32], sid: &[u8; 32], dir: Direction) -> Self {
        Self(Ctx::new(Zeroizing::new(*key), *sid, dir))
    }

    /// Rejects payloads that would exceed the wire limit without spending a counter.
    pub fn seal(&mut self, kind: Kind, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let next = self
            .0
            .counter
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        if payload.len() > kind.max_frame() - MIN_FRAME {
            return Err(Error::FrameRejected);
        }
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
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn new(key: &[u8; 32], sid: &[u8; 32], dir: Direction) -> Self {
        Self(Ctx::new(Zeroizing::new(*key), *sid, dir))
    }

    /// Opens the frame carrying exactly the next expected counter. A frame shorter than the
    /// minimum is `FrameTruncated`. Frames exceeding 8 MiB on the wire (6 MiB decoded for
    /// Base64 text; both limits include E2EE overhead) are `FrameRejected`, as are gaps,
    /// replays, reflections, kind confusion and tampering. Rejection leaves the counter alone.
    /// A spent counter is
    /// `CounterExhausted`, checked before decrypting so no plaintext is ever discarded.
    pub fn open(&mut self, kind: Kind, frame: &[u8]) -> Result<Vec<u8>, Error> {
        self.open_with_copy(kind, frame, <[u8]>::to_vec)
    }

    fn open_with_copy(
        &mut self,
        kind: Kind,
        frame: &[u8],
        copy_ciphertext: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        let next = self
            .0
            .counter
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        if frame.len() < MIN_FRAME {
            return Err(Error::FrameTruncated);
        }
        if frame.len() > kind.max_frame() {
            return Err(Error::FrameRejected);
        }
        let nonce = self.0.nonce(kind);
        if !bool::from(frame[..24].ct_eq(&nonce)) {
            return Err(Error::FrameRejected);
        }
        let mut buf = Zeroizing::new(copy_ciphertext(&frame[40..]));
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
///
/// ```compile_fail
/// use gentle_remote_e2ee::{Established, host_channel};
/// fn duplicate(session: Established) {
///     let keys = session.keys;
///     let _first = host_channel(keys);
///     let _second = host_channel(keys);
/// }
/// ```
pub fn host_channel(keys: SessionKeys) -> (Sealer, Opener) {
    let SessionKeys { m2d, d2m, sid } = keys;
    (
        Sealer(Ctx::new(d2m, sid, Direction::DesktopToMobile)),
        Opener(Ctx::new(m2d, sid, Direction::MobileToDesktop)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_frame_is_rejected_without_spending_the_counter() {
        for (kind, max) in [
            (Kind::Binary, 8 * 1024 * 1024),
            (Kind::Text, 6 * 1024 * 1024),
        ] {
            let (key, sid) = ([3u8; 32], [4u8; 32]);
            let mut tx = Sealer::new(&key, &sid, Direction::MobileToDesktop);
            let mut rx = Opener::new(&key, &sid, Direction::MobileToDesktop);
            let payload = vec![1; max - MIN_FRAME];
            let allowed = tx.seal(kind, &payload).unwrap();
            let mut oversized = allowed.clone();
            oversized.push(0);
            assert_eq!(rx.open(kind, &oversized), Err(Error::FrameRejected));
            let must_not_copy = |_: &[u8]| -> Vec<u8> { panic!("copied oversize frame") };
            assert_eq!(
                rx.open_with_copy(kind, &oversized, must_not_copy),
                Err(Error::FrameRejected)
            );
            assert!(rx.open(kind, &allowed).unwrap() == payload);
        }
    }

    #[test]
    fn round2_seal_limits_preserve_counter() {
        for (kind, max) in [(Kind::Binary, 8 << 20), (Kind::Text, 6 << 20)] {
            let mut tx = Sealer::new(&[3; 32], &[4; 32], Direction::DesktopToMobile);
            let mut rx = Opener::new(&[3; 32], &[4; 32], Direction::DesktopToMobile);
            let mut payload = vec![1; max - 82];
            let frame = tx.seal(kind, &payload).unwrap();
            assert_eq!(frame.len(), max);
            assert!(rx.open(kind, &frame).unwrap() == payload);
            payload.push(1);
            assert_eq!(
                tx.seal(kind, &payload).map(|_| ()),
                Err(Error::FrameRejected)
            );
            let next = tx.seal(kind, b"next").unwrap();
            assert_eq!(rx.open(kind, &next).unwrap(), b"next");
        }
    }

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
