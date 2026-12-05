//! Regression tests adapted from the independent verifier's probe: untrusted host input never
//! panics, no mutated head record is accepted, and a rogue chain or high-S record is refused.
//! Deterministic seed, bounded iterations.
use gentle_remote_phone_pin::{Checked, Head, Pin, Refusal, Reply};
use gentle_remote_registry::{Record, RegistryError, signed_prefix};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};

const ITERATIONS: usize = 2_000;

/// xorshift64: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn sk(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn rec(counter: u64, prev: [u8; 32], key: &SigningKey, signer: &SigningKey) -> Record {
    let vk = *key.verifying_key();
    let devices = [counter as u8; 32];
    let sig: Signature = signer.sign(&signed_prefix(counter, &prev, &devices, &vk));
    Record {
        counter,
        prev,
        devices,
        key: vk,
        signature: sig.normalize_s().to_bytes().into(),
    }
}

#[test]
fn untrusted_input_never_panics_and_a_mutated_record_is_never_accepted() {
    let k = sk(1);
    let r1 = rec(1, [0; 32], &k, &k);
    let r2 = rec(2, r1.digest(), &k, &k);
    let r3 = rec(3, r2.digest(), &k, &k);
    let pin = Pin::from_pairing(&r2.encode(), &r2.digest()).unwrap();
    let mut rng = Rng(77);
    let good = r3.encode();
    for _ in 0..ITERATIONS {
        let mut b = good;
        let i = (rng.next() % 233) as usize;
        b[i] ^= (rng.next() as u8) | 1;
        let _ = Pin::decode(&b[..(rng.next() % 120) as usize]);
        let _ = Pin::from_pairing(&b, &[0; 32]);
        if let Ok(x) = Record::decode(&b) {
            let head = Head {
                counter: x.counter,
                digest: x.digest(),
            };
            let res = pin.check_first_page(
                Some(&r2),
                Reply::Page {
                    head,
                    records: std::slice::from_ref(&x),
                },
            );
            // Bytes 0..32 are the tag (a flip fails decoding); every later byte is covered by
            // the counter, prev link, signature or key rule.
            if i >= 32 {
                assert!(res.is_err(), "mutated byte {i} accepted");
            }
        }
    }
}

#[test]
fn a_rogue_chain_a_withheld_page_and_a_high_s_record_are_refused() {
    let k = sk(1);
    let r1 = rec(1, [0; 32], &k, &k);
    let r2 = rec(2, r1.digest(), &k, &k);
    let r3 = rec(3, r2.digest(), &k, &k);
    let pin = Pin::from_pairing(&r2.encode(), &r2.digest()).unwrap();

    // A whole other chain under another key, longer than the pin's.
    let e = sk(9);
    let mut rogue = vec![rec(1, [0; 32], &e, &e)];
    for c in 2..=5 {
        let prev = rogue.last().unwrap().digest();
        rogue.push(rec(c, prev, &e, &e));
    }
    let head = Head {
        counter: 5,
        digest: rogue[4].digest(),
    };
    assert_eq!(
        pin.check_first_page(
            Some(&rogue[1]),
            Reply::Page {
                head,
                records: &rogue[2..]
            }
        ),
        Err(Refusal::PinnedRecordMismatch)
    );
    assert!(matches!(
        pin.check_next_page(Reply::Page {
            head,
            records: &rogue[2..]
        }),
        Err(Refusal::Chain(_))
    ));

    // A head equal to the pin's counter but a different digest, with no records.
    let same_counter = Head {
        counter: 2,
        digest: rogue[1].digest(),
    };
    assert_eq!(
        pin.check_next_page(Reply::Page {
            head: same_counter,
            records: &[]
        }),
        Err(Refusal::HeadDigestMismatch)
    );

    // The genuine extension is accepted and yields the next pin.
    let genuine = Head {
        counter: 3,
        digest: r3.digest(),
    };
    assert_eq!(
        pin.check_first_page(
            Some(&r2),
            Reply::Page {
                head: genuine,
                records: std::slice::from_ref(&r3)
            }
        ),
        Ok(Checked::Done(
            Pin::from_pairing(&r3.encode(), &r3.digest()).unwrap()
        ))
    );

    // The same record with its S flipped to the high half is refused as high-S.
    let sig = Signature::from_slice(&r3.signature).unwrap();
    let mut high_s = r3.clone();
    high_s.signature = Signature::from_scalars(sig.r().to_bytes(), (-*sig.s()).to_bytes())
        .unwrap()
        .to_bytes()
        .into();
    let head = Head {
        counter: 3,
        digest: high_s.digest(),
    };
    assert!(matches!(
        pin.check_next_page(Reply::Page {
            head,
            records: std::slice::from_ref(&high_s)
        }),
        Err(Refusal::Chain(RegistryError::HighS { index: 0 }))
    ));
}
