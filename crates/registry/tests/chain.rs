use gentle_remote_registry::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

fn sk(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

/// Build a signed record; `signer` signs, `key` goes in the key field.
fn rec(counter: u64, prev: [u8; 32], devices: u8, key: &SigningKey, signer: &SigningKey) -> Record {
    let devices = [devices; 32];
    let vk = *key.verifying_key();
    // The signer does not normalise; writers must emit low-S (ADR-0016).
    let sig: Signature = signer.sign(&signed_prefix(counter, &prev, &devices, &vk));
    let sig = sig.normalize_s();
    Record {
        counter,
        prev,
        devices,
        key: vk,
        signature: sig.to_bytes().into(),
    }
}

/// A pin as a phone would rebuild it from a head verified earlier.
fn pin_of(r: &Record) -> VerifiedHead {
    let h = r.claimed_head();
    VerifiedHead::from_pinned(h.counter, h.digest, h.key)
}

/// n records, all with key 1 (ordinary changes).
fn chain(n: u64) -> Vec<Record> {
    let k = sk(1);
    let mut out: Vec<Record> = Vec::new();
    for i in 1..=n {
        let prev = out.last().map_or([0; 32], Record::digest);
        out.push(rec(i, prev, i as u8, &k, &k));
    }
    out
}

/// key 1, then a rotation to key 2 signed by key 1, then a change signed by key 2.
fn rotation() -> Vec<Record> {
    let (a, b) = (sk(1), sk(2));
    let r1 = rec(1, [0; 32], 1, &a, &a);
    let r2 = rec(2, r1.digest(), 2, &b, &a);
    let r3 = rec(3, r2.digest(), 3, &b, &b);
    vec![r1, r2, r3]
}

#[test]
fn valid_chains_verify() {
    for n in [1, 3] {
        let c = chain(n);
        let h = verify_chain(&c).unwrap();
        assert_eq!(h.counter(), n);
        assert_eq!(h.digest(), &c.last().unwrap().digest());
    }
    let r = rotation();
    let h = verify_chain(&r).unwrap();
    assert_eq!((h.counter(), *h.key()), (3, *sk(2).verifying_key()));
}

#[test]
fn encoding_round_trips_with_exact_layout() {
    let r = &rotation()[1];
    let bytes = r.encode();
    assert_eq!(bytes.len(), 233);
    assert_eq!(&bytes[..32], b"gentle-remote/v1/registry-record");
    assert_eq!(&bytes[32..40], &2u64.to_be_bytes());
    assert_eq!(bytes[104], 0x04);
    assert_eq!(Record::decode(&bytes).unwrap(), *r);
    assert_eq!(Record::decode(&bytes).unwrap().encode(), bytes);
}

#[test]
fn decode_errors_one_mutated_byte_per_field() {
    let good = chain(1)[0].encode();
    let mut m = good;
    m[0] ^= 1;
    assert_eq!(Record::decode(&m), Err(RegistryError::BadTag));
    m = good;
    m[31] ^= 1;
    assert_eq!(Record::decode(&m), Err(RegistryError::BadTag));
    assert_eq!(
        Record::decode(&good[..232]),
        Err(RegistryError::BadLength(232))
    );
    let mut long = good.to_vec();
    long.push(0);
    assert_eq!(Record::decode(&long), Err(RegistryError::BadLength(234)));
    m = good;
    m[104] = 0x05; // bad prefix
    assert_eq!(Record::decode(&m), Err(RegistryError::BadPoint));
    m = good;
    m[110] ^= 1; // X byte: off the curve
    assert_eq!(Record::decode(&m), Err(RegistryError::BadPoint));
    m = good;
    m[105..169].fill(0); // the point (0,0)
    assert_eq!(Record::decode(&m), Err(RegistryError::BadPoint));
}

#[test]
fn chain_errors_one_mutated_field() {
    let base = chain(3);
    assert_eq!(verify_chain(&[]), Err(RegistryError::Empty));

    let mut c = base.clone();
    c[1].counter = 3; // gap
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::CounterGap { index: 1 })
    );
    let mut c = base.clone();
    c[0].counter = 2; // first must be 1
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::CounterGap { index: 0 })
    );
    assert_eq!(
        verify_chain(&base[1..]),
        Err(RegistryError::CounterGap { index: 0 })
    );

    let mut c = base.clone();
    c[2].prev[5] ^= 1;
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::PrevMismatch { index: 2 })
    );
    let mut c = base.clone();
    c[0].prev[0] = 1; // first prev must be zero
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::PrevMismatch { index: 0 })
    );

    let mut c = base.clone();
    c[1].devices[0] ^= 1; // signed field changed after signing
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::BadSignature { index: 1 })
    );
    let mut c = base.clone();
    c[0].signature[3] ^= 1; // r byte
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::BadSignature { index: 0 })
    );
    let mut c = base.clone();
    c[2].signature = [0; 64]; // r = s = 0
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::BadSignature { index: 2 })
    );
}

#[test]
fn key_field_change_without_old_key_signature_is_rejected() {
    // Key replaced in the key field but the record is signed by the new key itself.
    let (a, b) = (sk(1), sk(2));
    let r1 = rec(1, [0; 32], 1, &a, &a);
    let r2 = rec(2, r1.digest(), 2, &b, &b);
    assert_eq!(
        verify_chain(&[r1.clone(), r2]),
        Err(RegistryError::WrongSigner { index: 1 })
    );
    // Signed by an unrelated third key: plain bad signature.
    let r2 = rec(2, r1.digest(), 2, &b, &sk(3));
    assert_eq!(
        verify_chain(&[r1, r2]),
        Err(RegistryError::BadSignature { index: 1 })
    );
}

#[test]
fn high_s_is_rejected() {
    let mut c = chain(2);
    let sig = Signature::from_slice(&c[1].signature).unwrap();
    assert_eq!(sig.normalize_s(), sig, "writer emits low-S");
    let high = Signature::from_scalars(sig.r().to_bytes(), (-*sig.s()).to_bytes()).unwrap();
    assert_ne!(high.normalize_s(), high);
    c[1].signature = high.to_bytes().into();
    assert_eq!(verify_chain(&c), Err(RegistryError::HighS { index: 1 }));
}

#[test]
fn high_s_over_tampered_bytes_is_high_s_not_bad_signature() {
    let mut c = chain(2);
    let sig = Signature::from_slice(&c[1].signature).unwrap();
    let high = Signature::from_scalars(sig.r().to_bytes(), (-*sig.s()).to_bytes()).unwrap();
    c[1].devices[0] ^= 1; // signed bytes changed: the signature no longer verifies
    // Control: the same tamper under the original low-S signature is a BadSignature.
    assert_eq!(
        verify_chain(&c),
        Err(RegistryError::BadSignature { index: 1 })
    );
    c[1].signature = high.to_bytes().into();
    assert_eq!(verify_chain(&c), Err(RegistryError::HighS { index: 1 }));
}

#[test]
fn anchored_verification() {
    let c = chain(3);
    let head = c[2].digest();
    assert_eq!(verify_anchored(&c, &head).unwrap().counter(), 3);
    // Rollback: truncated registry against the newer anchor.
    assert_eq!(
        verify_anchored(&c[..2], &head),
        Err(RegistryError::AnchorMismatch)
    );
    let mut bad = head;
    bad[31] ^= 1;
    assert_eq!(
        verify_anchored(&c, &bad),
        Err(RegistryError::AnchorMismatch)
    );
    // A broken chain is reported as such, not as an anchor mismatch.
    let mut broken = c.clone();
    broken[1].prev[0] ^= 1;
    assert_eq!(
        verify_anchored(&broken, &head),
        Err(RegistryError::PrevMismatch { index: 1 })
    );
}

#[test]
fn replace_both_passes_the_per_load_check() {
    // ADR-0010 limit: an attacker who replaces the registry and the anchor together with a
    // self-consistent chain under their own key is not detected by this check (the phone pin
    // catches it).
    let evil = sk(9);
    let forged = vec![rec(1, [0; 32], 7, &evil, &evil)];
    let forged_anchor = forged[0].digest();
    assert!(verify_anchored(&forged, &forged_anchor).is_ok());
}

#[test]
fn a_verified_head_carries_the_devices_digest_of_its_head_record() {
    // Each record has a distinct devices digest (byte = counter), so a stale one is detectable.
    let c = chain(3);
    let h = verify_chain(&c).unwrap();
    assert_eq!(h.devices(), Some(&[3u8; 32]));
    assert_eq!(verify_chain(&c[..2]).unwrap().devices(), Some(&[2u8; 32]));
    assert_eq!(
        verify_anchored(&c, &c[2].digest()).unwrap().devices(),
        Some(&[3u8; 32])
    );
    // A rotation record's own digest is the one reported, not the first record's.
    let r = rotation();
    assert_eq!(verify_chain(&r).unwrap().devices(), Some(&[3u8; 32]));
    // An extension reports the digest of its last record; an empty one returns the pin as is.
    let pin = pin_of(&c[0]);
    assert_eq!(
        verify_extension(&pin, &c[1..]).unwrap().devices(),
        Some(&[3u8; 32])
    );
    assert_eq!(verify_extension(&pin, &[]).unwrap().devices(), None);
    // A pin rebuilt from storage does not claim a devices digest.
    assert_eq!(pin.devices(), None);
    // A refused chain yields no head, hence no digest to compare against.
    let mut bad = chain(2);
    bad[1].prev[0] ^= 1;
    assert!(verify_chain(&bad).is_err());
}

#[test]
fn verified_head_equals_from_pinned_with_same_counter_digest_and_key() {
    let c = rotation();
    let h = verify_chain(&c).unwrap();
    assert!(h.devices().is_some());
    let pinned = VerifiedHead::from_pinned(h.counter(), *h.digest(), *h.key());
    assert_eq!(h, pinned);
    assert_eq!(pinned, h);
    let other = VerifiedHead::from_pinned(h.counter() + 1, *h.digest(), *h.key());
    assert_ne!(h, other);
    // A differing digest or a differing key makes the heads unequal.
    let mut digest = *h.digest();
    digest[0] ^= 1;
    assert_ne!(h, VerifiedHead::from_pinned(h.counter(), digest, *h.key()));
    assert_ne!(VerifiedHead::from_pinned(h.counter(), digest, *h.key()), h);
    let foreign = *sk(9).verifying_key();
    assert_ne!(*h.key(), foreign);
    assert_ne!(
        h,
        VerifiedHead::from_pinned(h.counter(), *h.digest(), foreign)
    );
    assert_ne!(
        VerifiedHead::from_pinned(h.counter(), *h.digest(), foreign),
        h
    );
}

#[test]
fn fixture_head_cannot_start_a_production_extension() {
    let sk = sk(1);
    let genesis = rec(1, [0; 32], 1, &sk, &sk);
    let production = verify_chain(std::slice::from_ref(&genesis)).unwrap();
    assert_eq!(verify_extension(&production, &[]).unwrap(), production);

    let mut genesis = genesis;
    let domain = SigningDomain::Fixture;
    let signature: Signature = sk.sign(&domain.signed_bytes(&genesis));
    genesis.signature = signature.normalize_s().to_bytes().into();
    let fixture = domain.verify(None, &[genesis]).unwrap();
    assert_eq!(
        verify_extension(&fixture, &[]),
        Err(RegistryError::WrongDomain)
    );
    assert_eq!(
        domain.verify(Some(&production), &[]),
        Err(RegistryError::WrongDomain)
    );
    assert_eq!(domain.verify(Some(&fixture), &[]).unwrap(), fixture);
}

#[test]
fn extension_of_a_pin() {
    let c = rotation();
    let pin = pin_of(&c[0]);
    let h = verify_extension(&pin, &c[1..]).unwrap();
    // Equal to the pin of the last record (identity is counter, digest and key); the verified
    // head also carries that record's devices digest, which a rebuilt pin does not.
    assert_eq!(h, pin_of(&c[2]));
    assert_eq!(h.devices(), Some(&c[2].devices));
    // Intended: an empty extension returns the given pin unchanged.
    assert_eq!(verify_extension(&pin, &[]).unwrap(), pin);
    // The first extension record must be signed by the pinned key and follow the pin.
    assert_eq!(
        verify_extension(&pin_of(&c[1]), &c[..1]),
        Err(RegistryError::CounterGap { index: 0 })
    );
    let other = chain(3); // same keys, different devices digests
    assert_eq!(
        verify_extension(&pin, &other[2..]),
        Err(RegistryError::CounterGap { index: 0 })
    );
    let mut forked = c[1..].to_vec();
    forked[0].prev[0] ^= 1;
    assert_eq!(
        verify_extension(&pin, &forked),
        Err(RegistryError::PrevMismatch { index: 0 })
    );
    // Pin of a different chain (key 5): first record signed by key 1 is not accepted.
    let foreign = VerifiedHead::from_pinned(pin.counter(), *pin.digest(), *sk(5).verifying_key());
    assert_eq!(
        verify_extension(&foreign, &c[1..]),
        Err(RegistryError::BadSignature { index: 0 })
    );
}

/// Golden record: key scalar = 32 bytes of 0x01, devices digest = SHA-256-sized 0x11 * 32,
/// counter 1, zero prev, signed by its own key (RFC 6979 deterministic).
const GOLDEN_HEX: &str = "67656e746c652d72656d6f74652f76312f72656769737472792d7265636f7264\
0000000000000001\
0000000000000000000000000000000000000000000000000000000000000000\
1111111111111111111111111111111111111111111111111111111111111111\
046ff03b949241ce1dadd43519e6960e0a85b41a69a05c328103aa2bce1594ca16\
3c4f753a55bf01dc53f6c0b0c7eee78b40c6ff7d25a96e2282b989cef71c144a\
e242b60507a18f6945b69cb409552bf7131857c8930abe7a205be599dd7fadd0\
711fbe0e9c78bb2a129b3204096a80f4961eafce6f2f603a37d7ca4af9cb530f";
const GOLDEN_DIGEST: &str = "bebfe661b93cfaaeb53abd7ac20632cc167ae2b573a4192f4dbc6c3a594ca9ac";

#[test]
fn golden_record() {
    let k = sk(1);
    let r = rec(1, [0; 32], 0x11, &k, &k);
    assert_eq!(hex::encode(r.encode()), GOLDEN_HEX);
    assert_eq!(hex::encode(r.digest()), GOLDEN_DIGEST);
    let decoded = Record::decode(&hex::decode(GOLDEN_HEX).unwrap()).unwrap();
    assert_eq!(verify_chain(&[decoded]).unwrap().counter(), 1);
}

#[test]
fn pin_at_max_counter_rejects_any_next_record() {
    let k = sk(1);
    let r = rec(1, [0; 32], 1, &k, &k);
    let pin = VerifiedHead::from_pinned(u64::MAX, r.digest(), *k.verifying_key());
    // Counter 0 is what wrapping would require; MAX repeats the pin's counter.
    for counter in [0, u64::MAX] {
        let next = rec(counter, r.digest(), 2, &k, &k);
        assert_eq!(
            verify_extension(&pin, &[next]),
            Err(RegistryError::CounterGap { index: 0 })
        );
    }
}
