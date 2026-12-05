//! Phone registry pin: the reference logic the Android phone mirrors (PROTOCOL "Registry head
//! and phone pin", ADR-0016). Pure functions over decoded inputs; no networking, no storage.
//!
//! The caller stores a [`Pin`] and replaces it only with the `Pin` returned by a successful
//! check. Every check takes the pin by reference, so a refusal leaves it untouched.

use gentle_remote_registry::{HeadClaim, Record, RegistryError, VerifiedHead, verify_extension};
use p256::ecdsa::VerifyingKey;
use sha2::{Digest, Sha256};

/// Length of the stored pin encoding.
pub const PIN_LEN: usize = 106;
const PIN_VERSION: u8 = 1;

/// The one stored shape: head digest, counter and the pinned record's SE public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub counter: u64,
    pub digest: [u8; 32],
    pub key: VerifyingKey,
}

/// The head a host reports in `host.info` (digest and counter), unverified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub counter: u64,
    pub digest: [u8; 32],
}

/// What the host answered to a `host.info` call carrying `since_counter`.
#[derive(Debug, Clone, Copy)]
pub enum Reply<'a> {
    /// The host's `invalid` error: `since_counter` names no record.
    Invalid,
    /// A normal result: the reported head and the returned records (counter > `since_counter`).
    Page { head: Head, records: &'a [Record] },
}

/// Why the phone refuses the host. A refusal is final: no retry, no re-pin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("head record does not decode: {0}")]
    BadRecord(RegistryError),
    #[error("head record digest differs from the digest the operator confirmed")]
    ConfirmedDigestMismatch,
    #[error("host answered an unknown since_counter with `invalid`")]
    UnknownSince,
    #[error("first page carries no pinned record")]
    PinnedRecordMissing,
    #[error("pinned record does not match the pin")]
    PinnedRecordMismatch,
    #[error("host head counter is lower than the pin")]
    LowerCounter,
    #[error("host reports a head ahead of the cursor but returned no records")]
    RecordsWithheld,
    #[error("records are beyond the reported head")]
    BeyondHead,
    #[error("head digest differs from the digest of the verified chain")]
    HeadDigestMismatch,
    #[error("registry does not extend the pin: {0}")]
    Chain(RegistryError),
}

/// Outcome of one accepted page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// The chain reaches the reported head. Store this pin.
    Done(Pin),
    /// Verified so far, the head is further: call again with `since_counter` = this counter and
    /// no `include_pinned`. Keep the stored pin until `Done`; pass this value as the cursor.
    More(Pin),
}

impl Pin {
    /// Stable storage encoding: version `0x01`, counter (8 bytes big-endian), head digest
    /// (32 bytes), key as 65-byte uncompressed SEC1 point; 106 bytes.
    pub fn encode(&self) -> [u8; PIN_LEN] {
        let mut out = [0u8; PIN_LEN];
        out[0] = PIN_VERSION;
        out[1..9].copy_from_slice(&self.counter.to_be_bytes());
        out[9..41].copy_from_slice(&self.digest);
        out[41..].copy_from_slice(self.key.to_sec1_point(false).as_bytes());
        out
    }

    /// Strict decoding of [`Pin::encode`]; `None` for any other version, length or key.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PIN_LEN || bytes[0] != PIN_VERSION {
            return None;
        }
        Some(Self {
            counter: u64::from_be_bytes(bytes[1..9].try_into().ok()?),
            digest: bytes[9..41].try_into().ok()?,
            key: VerifyingKey::from_sec1_bytes(&bytes[41..]).ok()?,
        })
    }

    /// Pin at pairing: accept the record's key only if SHA-256 of the full canonical bytes
    /// equals the digest the operator confirmed against the terminal fingerprint.
    pub fn from_pairing(head_record: &[u8], confirmed_digest: &[u8; 32]) -> Result<Self, Refusal> {
        let digest: [u8; 32] = Sha256::digest(head_record).into();
        if &digest != confirmed_digest {
            return Err(Refusal::ConfirmedDigestMismatch);
        }
        let rec = Record::decode(head_record).map_err(Refusal::BadRecord)?;
        Ok(rec.claimed_head().into())
    }

    /// First page of an extension check (`include_pinned` set, `since_counter` = pin counter).
    pub fn check_first_page(
        &self,
        pinned_record: Option<&Record>,
        reply: Reply<'_>,
    ) -> Result<Checked, Refusal> {
        let Reply::Page { head, .. } = reply else {
            return Err(Refusal::UnknownSince);
        };
        if head.counter < self.counter {
            return Err(Refusal::LowerCounter);
        }
        let rec = pinned_record.ok_or(Refusal::PinnedRecordMissing)?;
        if rec.counter != self.counter || rec.digest() != self.digest || rec.key != self.key {
            return Err(Refusal::PinnedRecordMismatch);
        }
        self.check_next_page(reply)
    }

    /// Later page (no `pinned_record`): `self` is the cursor, the last verified head; continuity
    /// is by `prev` against it. Also the core of the first page.
    pub fn check_next_page(&self, reply: Reply<'_>) -> Result<Checked, Refusal> {
        let Reply::Page { head, records } = reply else {
            return Err(Refusal::UnknownSince);
        };
        if head.counter < self.counter {
            return Err(Refusal::LowerCounter);
        }
        let start = VerifiedHead::from_pinned(self.counter, self.digest, self.key);
        let verified = verify_extension(&start, records).map_err(Refusal::Chain)?;
        let next = Pin::from(HeadClaim {
            counter: verified.counter(),
            digest: *verified.digest(),
            key: *verified.key(),
        });
        match next.counter.cmp(&head.counter) {
            std::cmp::Ordering::Greater => Err(Refusal::BeyondHead),
            std::cmp::Ordering::Less if records.is_empty() => Err(Refusal::RecordsWithheld),
            std::cmp::Ordering::Less => Ok(Checked::More(next)),
            std::cmp::Ordering::Equal if next.digest == head.digest => Ok(Checked::Done(next)),
            std::cmp::Ordering::Equal => Err(Refusal::HeadDigestMismatch),
        }
    }
}

impl From<HeadClaim> for Pin {
    fn from(c: HeadClaim) -> Self {
        Self {
            counter: c.counter,
            digest: c.digest,
            key: c.key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};

    fn sk(n: u8) -> SigningKey {
        SigningKey::from_slice(&[n; 32]).unwrap()
    }

    /// Record `counter` after `prev`, announcing `new_key`, signed by `signer` (low-S).
    fn rec(counter: u64, prev: [u8; 32], new_key: &SigningKey, signer: &SigningKey) -> Record {
        let mut r = Record {
            counter,
            prev,
            devices: [counter as u8; 32],
            key: *new_key.verifying_key(),
            signature: [0; 64],
        };
        let sig: Signature = signer.sign(&r.encode()[..gentle_remote_registry::SIGNED_LEN]);
        r.signature = sig.normalize_s().to_bytes().into();
        r
    }

    /// Chain of `n` records, all by key 1 (the first self-signed).
    fn chain(n: u64) -> Vec<Record> {
        let k = sk(1);
        let mut out: Vec<Record> = Vec::new();
        for c in 1..=n {
            let prev = out.last().map_or([0; 32], |r| r.digest());
            out.push(rec(c, prev, &k, &k));
        }
        out
    }

    fn pin_at(chain: &[Record], counter: u64) -> Pin {
        let r = &chain[counter as usize - 1];
        Pin::from_pairing(&r.encode(), &r.digest()).unwrap()
    }

    fn page(records: &[Record]) -> Reply<'_> {
        let h = records.last().unwrap();
        Reply::Page {
            head: Head {
                counter: h.counter,
                digest: h.digest(),
            },
            records,
        }
    }

    #[test]
    fn pin_encoding_round_trips() {
        let pin = pin_at(&chain(3), 3);
        let bytes = pin.encode();
        assert_eq!(bytes.len(), PIN_LEN);
        assert_eq!(Pin::decode(&bytes), Some(pin));
        assert_eq!(Pin::decode(&bytes[..105]), None);
        let mut bad = bytes;
        bad[0] = 2;
        assert_eq!(Pin::decode(&bad), None);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn pin_encoding_golden_vector() {
        let pin = Pin {
            counter: 0x0102030405060708,
            digest: [0xAB; 32],
            key: *sk(1).verifying_key(),
        };
        let bytes = pin.encode();
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1..9], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(bytes[9..41], [0xAB; 32]);
        assert_eq!(bytes[41], 0x04);
        assert_eq!(hex(&bytes), GOLDEN);
        assert_eq!(Pin::decode(&bytes), Some(pin));
    }

    const GOLDEN: &str = concat!(
        "01",
        "0102030405060708",
        "abababababababababababababababababababababababababababababababab",
        "04",
        "6ff03b949241ce1dadd43519e6960e0a85b41a69a05c328103aa2bce1594ca16",
        "3c4f753a55bf01dc53f6c0b0c7eee78b40c6ff7d25a96e2282b989cef71c144a",
    );

    #[test]
    fn decode_rejects_malformed_inputs() {
        let good = pin_at(&chain(1), 1).encode();
        // Valid version and length, key not on the curve.
        let mut off_curve = good;
        off_curve[41] = 0x04;
        off_curve[42..].fill(1);
        assert_eq!(Pin::decode(&off_curve), None);
        // Wrong SEC1 tag (compressed-point tag).
        let mut tag = good;
        tag[41] = 0x02;
        assert_eq!(Pin::decode(&tag), None);
        // Too long, empty.
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(Pin::decode(&long), None);
        assert_eq!(Pin::decode(&[]), None);
    }

    #[test]
    fn next_page_refusals() {
        let c = chain(5);
        let cursor = pin_at(&c, 2);
        let head3 = Head {
            counter: 3,
            digest: c[2].digest(),
        };
        // `invalid` on a later page.
        assert_eq!(
            cursor.check_next_page(Reply::Invalid),
            Err(Refusal::UnknownSince)
        );
        // Non-empty verified page, head at the same counter with another digest.
        let forked = Reply::Page {
            head: Head {
                counter: 3,
                digest: [9; 32],
            },
            records: &c[2..3],
        };
        assert_eq!(
            cursor.check_next_page(forked),
            Err(Refusal::HeadDigestMismatch)
        );
        // Head ahead of the cursor but no records: withheld, not a lower counter.
        let empty = Reply::Page {
            head: head3,
            records: &[],
        };
        assert_eq!(cursor.check_next_page(empty), Err(Refusal::RecordsWithheld));
        assert_eq!(
            cursor.check_first_page(Some(&c[1]), empty),
            Err(Refusal::RecordsWithheld)
        );
        // Head below the cursor, with and without records: lower counter, not beyond head.
        let below = Head {
            counter: 1,
            digest: c[0].digest(),
        };
        let below_empty = Reply::Page {
            head: below,
            records: &[],
        };
        let below_full = Reply::Page {
            head: below,
            records: &c[2..],
        };
        assert_eq!(
            cursor.check_next_page(below_empty),
            Err(Refusal::LowerCounter)
        );
        assert_eq!(
            cursor.check_next_page(below_full),
            Err(Refusal::LowerCounter)
        );
        // Same on the first page, with and without records.
        let below_empty = Reply::Page {
            head: below,
            records: &[],
        };
        let below_full = Reply::Page {
            head: below,
            records: &c[2..],
        };
        assert_eq!(
            cursor.check_first_page(Some(&c[1]), below_empty),
            Err(Refusal::LowerCounter)
        );
        assert_eq!(
            cursor.check_first_page(Some(&c[1]), below_full),
            Err(Refusal::LowerCounter)
        );
        // Precedence: a below-pin head is LowerCounter even when the records are also corrupt.
        let mut corrupt = c[2..].to_vec();
        corrupt[0].devices[0] ^= 1;
        let below_corrupt = Reply::Page {
            head: below,
            records: &corrupt,
        };
        assert_eq!(
            cursor.check_next_page(below_corrupt),
            Err(Refusal::LowerCounter)
        );
    }

    #[test]
    fn pairing_accepts_confirmed_digest() {
        let c = chain(2);
        let pin = Pin::from_pairing(&c[1].encode(), &c[1].digest()).unwrap();
        assert_eq!((pin.counter, pin.digest), (2, c[1].digest()));
        assert_eq!(pin.key, *sk(1).verifying_key());
    }

    #[test]
    fn pairing_refuses_digest_mismatch_and_garbage() {
        let c = chain(2);
        assert_eq!(
            Pin::from_pairing(&c[1].encode(), &c[0].digest()),
            Err(Refusal::ConfirmedDigestMismatch)
        );
        let junk = [7u8; 10];
        let d: [u8; 32] = Sha256::digest(junk).into();
        assert!(matches!(
            Pin::from_pairing(&junk, &d),
            Err(Refusal::BadRecord(RegistryError::BadLength(10)))
        ));
    }

    #[test]
    fn extending_head_is_accepted() {
        let c = chain(4);
        let pin = pin_at(&c, 2);
        let got = pin.check_first_page(Some(&c[1]), page(&c[2..]));
        assert_eq!(got, Ok(Checked::Done(pin_at(&c, 4))));
    }

    #[test]
    fn head_equal_to_pin_is_accepted() {
        let c = chain(2);
        let pin = pin_at(&c, 2);
        let reply = Reply::Page {
            head: Head {
                counter: 2,
                digest: c[1].digest(),
            },
            records: &[],
        };
        assert_eq!(
            pin.check_first_page(Some(&c[1]), reply),
            Ok(Checked::Done(pin.clone()))
        );
    }

    #[test]
    fn pages_across_two_pages() {
        let c = chain(5);
        let pin = pin_at(&c, 1);
        let head = Head {
            counter: 5,
            digest: c[4].digest(),
        };
        let p1 = Reply::Page {
            head,
            records: &c[1..3],
        };
        let Ok(Checked::More(cursor)) = pin.check_first_page(Some(&c[0]), p1) else {
            panic!("first page should be More");
        };
        assert_eq!(cursor, pin_at(&c, 3));
        let p2 = Reply::Page {
            head,
            records: &c[3..],
        };
        assert_eq!(cursor.check_next_page(p2), Ok(Checked::Done(pin_at(&c, 5))));
        // A later page that does not continue from the cursor is refused.
        let skip = Reply::Page {
            head,
            records: &c[4..],
        };
        assert!(matches!(
            cursor.check_next_page(skip),
            Err(Refusal::Chain(RegistryError::CounterGap { .. }))
        ));
    }

    #[test]
    fn rotation_by_old_key_is_accepted_and_advances_key() {
        let (k1, k2) = (sk(1), sk(2));
        let r1 = rec(1, [0; 32], &k1, &k1);
        let r2 = rec(2, r1.digest(), &k2, &k1);
        let r3 = rec(3, r2.digest(), &k2, &k2);
        let pin = pin_at(std::slice::from_ref(&r1), 1);
        let rs = [r2, r3];
        let Ok(Checked::Done(p)) = pin.check_first_page(Some(&r1), page(&rs)) else {
            panic!("rotation should be accepted");
        };
        assert_eq!((p.counter, p.key), (3, *k2.verifying_key()));
        // Rotation signed by the new key instead of the old one is refused.
        let bad = [rec(2, r1.digest(), &k2, &k2)];
        assert!(matches!(
            pin.check_first_page(Some(&r1), page(&bad)),
            Err(Refusal::Chain(RegistryError::WrongSigner { index: 0 }))
        ));
    }

    #[test]
    fn non_extending_heads_are_refused_for_each_reason() {
        let c = chain(3);
        let pin = pin_at(&c, 2);
        let first = |rec: Option<&Record>, reply| pin.check_first_page(rec, reply);

        // Unknown since_counter (host `invalid`).
        assert_eq!(
            first(Some(&c[1]), Reply::Invalid),
            Err(Refusal::UnknownSince)
        );
        // Lower counter.
        let lower = Reply::Page {
            head: Head {
                counter: 1,
                digest: c[0].digest(),
            },
            records: &[],
        };
        assert_eq!(first(Some(&c[1]), lower), Err(Refusal::LowerCounter));
        // Same counter, different digest.
        let forked = Reply::Page {
            head: Head {
                counter: 2,
                digest: [9; 32],
            },
            records: &[],
        };
        assert_eq!(first(Some(&c[1]), forked), Err(Refusal::HeadDigestMismatch));
        // Bad signature (tampered devices field).
        let mut tampered = c[2].clone();
        tampered.devices = [0xEE; 32];
        assert!(matches!(
            first(Some(&c[1]), page(std::slice::from_ref(&tampered))),
            Err(Refusal::Chain(RegistryError::BadSignature { index: 0 }))
        ));
        // Broken chain (wrong prev).
        let k = sk(1);
        let wrong_prev = rec(3, [5; 32], &k, &k);
        assert!(matches!(
            first(Some(&c[1]), page(std::slice::from_ref(&wrong_prev))),
            Err(Refusal::Chain(RegistryError::PrevMismatch { index: 0 }))
        ));
        // Records signed by a key the pin does not hold (rogue re-setup).
        let rogue = sk(9);
        let r3 = rec(3, c[1].digest(), &rogue, &rogue);
        assert!(matches!(
            first(Some(&c[1]), page(std::slice::from_ref(&r3))),
            Err(Refusal::Chain(RegistryError::WrongSigner { index: 0 }))
        ));
        // Reported head lags the returned records.
        let beyond = Reply::Page {
            head: Head {
                counter: 2,
                digest: c[1].digest(),
            },
            records: &c[2..],
        };
        assert_eq!(first(Some(&c[1]), beyond), Err(Refusal::BeyondHead));
        // Missing pinned record.
        assert_eq!(
            first(None, page(&c[2..])),
            Err(Refusal::PinnedRecordMissing)
        );
    }

    #[test]
    fn pinned_record_digest_mismatch_on_first_page() {
        let c = chain(3);
        let pin = pin_at(&c, 2);
        // A valid chain from a different history at the same counter.
        let k = sk(3);
        let other1 = rec(1, [0; 32], &k, &k);
        let other2 = rec(2, other1.digest(), &k, &k);
        assert_eq!(
            pin.check_first_page(Some(&other2), page(&c[2..])),
            Err(Refusal::PinnedRecordMismatch)
        );
    }

    #[test]
    fn pin_is_unchanged_after_refusal() {
        let c = chain(3);
        let pin = pin_at(&c, 2);
        let before = pin.clone();
        let mut tampered = c[2].clone();
        tampered.devices = [0xEE; 32];
        let r = pin.check_first_page(Some(&c[1]), page(std::slice::from_ref(&tampered)));
        assert!(r.is_err());
        assert_eq!(pin, before);
        assert_eq!(pin.encode(), before.encode());
    }
}
