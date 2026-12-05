//! Tests use a synthetic CA (root, intermediate, leaf with a synthetic attestation extension).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DistinguishedName,
    DnType, IsCa, KeyPair, KeyUsagePurpose, SerialNumber, date_time_ymd,
};

use crate::*;

mod authz;
mod ecdsa;
mod fetch;
mod policy;

const HOUR: Duration = Duration::from_secs(3600);
const OID: [u64; 9] = [1, 3, 6, 1, 4, 1, 11129, 2, 1];

struct TestClock(Mutex<SystemTime>);
impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}
impl TestClock {
    fn advance(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }
    fn set(&self, t: SystemTime) {
        *self.0.lock().unwrap() = t;
    }
}

fn no_fresh(detail: &str) -> Error {
    Error::NoFreshRevocationList {
        detail: detail.into(),
    }
}

struct Src {
    list: Mutex<Result<RevocationList, String>>,
    calls: AtomicUsize,
    /// Runs during each fetch (for example to move the clock).
    during: Mutex<Option<Box<dyn Fn() + Send>>>,
}
impl RevocationSource for Arc<Src> {
    fn fetch(&self) -> Result<RevocationList, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(f) = self.during.lock().unwrap().as_ref() {
            f();
        }
        self.list.lock().unwrap().clone()
    }
}

type Issuer = CertifiedIssuer<'static, KeyPair>;

fn ca_params(cn: &str, serial: u64, ca: IsCa) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = ca;
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.not_before = date_time_ymd(2024, 1, 1);
    p.not_after = date_time_ymd(2044, 1, 1);
    p.serial_number = Some(SerialNumber::from(serial));
    p
}

fn description(challenge: &[u8]) -> Vec<u8> {
    let mut body = vec![
        2,
        1,
        3,
        10,
        1,
        1,
        2,
        1,
        4,
        10,
        1,
        1,
        4,
        challenge.len() as u8,
    ];
    body.extend(challenge);
    body.extend([0x30, 0]); // a trailing field the parser must tolerate
    [vec![0x30, body.len() as u8], body].concat()
}

struct Pki {
    root: Issuer,
    int: Issuer,
}

impl Pki {
    fn new(root_cn: &str, int_ca: IsCa) -> Self {
        Self::with_root_ca(root_cn, IsCa::Ca(BasicConstraints::Unconstrained), int_ca)
    }

    fn with_root_ca(root_cn: &str, root_ca: IsCa, int_ca: IsCa) -> Self {
        let root =
            Issuer::self_signed(ca_params(root_cn, 1, root_ca), KeyPair::generate().unwrap())
                .unwrap();
        Self::under(root, int_ca)
    }

    fn under(root: Issuer, int_ca: IsCa) -> Self {
        let int = Issuer::signed_by(
            ca_params("int", 2, int_ca),
            KeyPair::generate().unwrap(),
            &root,
        )
        .unwrap();
        Self { root, int }
    }

    /// Chain, leaf first: leaf, intermediate, root.
    fn chain(&self, challenge: Option<&[u8]>) -> Vec<Vec<u8>> {
        self.chain_serial(challenge, SerialNumber::from(3u64))
    }

    fn chain_serial(&self, challenge: Option<&[u8]>, serial: SerialNumber) -> Vec<Vec<u8>> {
        let mut p = ca_params("leaf", 3, IsCa::ExplicitNoCa);
        p.serial_number = Some(serial);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if let Some(c) = challenge {
            p.custom_extensions.push(CustomExtension::from_oid_content(
                &[OID.as_slice(), &[17]].concat(),
                description(c),
            ));
        }
        let leaf = p
            .signed_by(&KeyPair::generate().unwrap(), &self.int)
            .unwrap();
        vec![
            leaf.der().to_vec(),
            self.int.der().to_vec(),
            self.root.der().to_vec(),
        ]
    }
}

struct Env {
    v: Verifier,
    clock: Arc<TestClock>,
    src: Arc<Src>,
    store: ChallengeStore,
    pki: Pki,
}

fn env() -> Env {
    let clock = Arc::new(TestClock(Mutex::new(SystemTime::from(date_time_ymd(
        2030, 1, 1,
    )))));
    let src = Arc::new(Src {
        list: Mutex::new(Ok(RevocationList::default())),
        calls: AtomicUsize::new(0),
        during: Mutex::new(None),
    });
    let pki = Pki::new("root", IsCa::Ca(BasicConstraints::Unconstrained));
    let v = Verifier::with_roots(
        vec![pki.root.der().to_vec()],
        Box::new(src.clone()),
        clock.clone(),
    );
    let store = ChallengeStore::new(clock.clone(), Duration::from_secs(300), 4).unwrap();
    Env {
        v,
        clock,
        src,
        store,
        pki,
    }
}

impl Env {
    fn run(&self, chain: &[Vec<u8>], device: &str, channel: &str) -> Result<Attested, Error> {
        self.v
            .verify_registration(chain, device, channel, &self.store)
    }
    fn issue(&self) -> [u8; 32] {
        self.store.issue("dev", "ch").unwrap()
    }
}

#[test]
fn valid_chain_and_challenge_are_accepted() {
    let e = env();
    let c = e.issue();
    let a = e.run(&e.pki.chain(Some(&c)), "dev", "ch").unwrap();
    assert_eq!(a.extension, description(&c));
    assert!(!a.leaf_spki_der.is_empty());
}

#[test]
fn broken_chain_is_rejected() {
    let e = env();
    let c = e.issue();
    let mut chain = e.pki.chain(Some(&c));
    chain.remove(1);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::IssuerMismatch(0)));
    assert_eq!(e.run(&[], "dev", "ch"), Err(Error::BadChainLength));
}

#[test]
fn bad_signature_is_rejected_and_keeps_the_challenge() {
    let e = env();
    let c = e.issue();
    let mut chain = e.pki.chain(Some(&c));
    *chain[0].last_mut().unwrap() ^= 1;
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::BadSignature(0)));
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
}

#[test]
fn expired_certificate_is_rejected() {
    let e = env();
    let c = e.issue();
    e.clock.advance(Duration::from_secs(20 * 365 * 24 * 3600));
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::NotValid(0))
    );
}

#[test]
fn untrusted_root_is_rejected_and_production_trusts_only_pinned_roots() {
    let e = env();
    let c = e.issue();
    let other = Pki::new("other", IsCa::Ca(BasicConstraints::Unconstrained));
    assert_eq!(
        e.run(&other.chain(Some(&c)), "dev", "ch"),
        Err(Error::UntrustedRoot)
    );
    let prod = Verifier::new(Box::new(e.src.clone()), e.clock.clone());
    let r = prod.verify_registration(&e.pki.chain(Some(&c)), "dev", "ch", &e.store);
    assert_eq!(r, Err(Error::UntrustedRoot));
}

#[test]
fn pinned_google_roots_parse_and_verify_their_own_signature() {
    for pem in [roots::GOOGLE_RSA_ROOT_PEM, roots::GOOGLE_ECDSA_ROOT_PEM] {
        let der = chain::pem_to_der(pem);
        assert_eq!(chain::self_signature_ok(&der), Ok(()));
    }
}

#[test]
fn non_ca_intermediate_is_rejected() {
    let e = env();
    let pki = Pki::new("root", IsCa::ExplicitNoCa);
    let e = Env {
        v: Verifier::with_roots(
            vec![pki.root.der().to_vec()],
            Box::new(e.src.clone()),
            e.clock.clone(),
        ),
        pki,
        ..e
    };
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::NotCa(1))
    );
}

#[test]
fn revoked_or_suspended_serials_are_rejected() {
    for (serial, status, idx) in [
        ("03", "REVOKED", 0),
        ("2", "SUSPENDED", 1),
        ("1", "REVOKED", 2),
    ] {
        let e = env();
        *e.src.list.lock().unwrap() = Ok(RevocationList::from_entries([(
            serial.to_string(),
            status.to_string(),
        )]));
        let c = e.issue();
        assert_eq!(
            e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
            Err(Error::Revoked(idx))
        );
    }
}

#[test]
fn no_fresh_list_fails_closed_and_stale_cache_is_not_used() {
    let e = env();
    *e.src.list.lock().unwrap() = Err("offline".into());
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(no_fresh("offline"))
    );
    *e.src.list.lock().unwrap() = Ok(RevocationList::default());
    e.clock.advance(Duration::from_secs(6)); // past the failure backoff
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
    // A cached list is reused for under 24 h without refetching.
    e.clock.advance(23 * HOUR);
    let c = e.issue();
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2); // one failed, one successful fetch
    // Past 24 h the list is refetched, and with the fetch failing there is no fallback.
    e.clock.advance(2 * HOUR);
    *e.src.list.lock().unwrap() = Err("offline".into());
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(no_fresh("offline"))
    );
}

#[test]
fn wrong_replayed_and_expired_challenges_are_rejected() {
    let e = env();
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&[7; 32])), "dev", "ch"),
        Err(Error::Challenge(ChallengeError::Mismatch))
    );
    // A wrong challenge does not burn the outstanding one.
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::Challenge(ChallengeError::NotIssued))
    );
    let c = e.issue();
    e.clock.advance(HOUR);
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::Challenge(ChallengeError::Expired))
    );
}

#[test]
fn challenge_is_bound_to_device_and_channel() {
    let e = env();
    let c = e.issue();
    let chain = e.pki.chain(Some(&c));
    for (d, ch) in [("other", "ch"), ("dev", "other")] {
        assert_eq!(
            e.run(&chain, d, ch),
            Err(Error::Challenge(ChallengeError::NotIssued))
        );
    }
    assert!(e.run(&chain, "dev", "ch").is_ok());
}

#[test]
fn leaf_without_attestation_extension_is_rejected() {
    let e = env();
    e.issue();
    assert_eq!(
        e.run(&e.pki.chain(None), "dev", "ch"),
        Err(Error::NoAttestation)
    );
}

#[test]
fn store_is_bounded_and_reissue_replaces() {
    let e = env();
    let first = e.issue();
    assert_ne!(first, e.issue(), "re-issue yields a new challenge");
    for i in 0..3 {
        e.store.issue(&format!("d{i}"), "c").unwrap();
    }
    assert_eq!(e.store.issue("x", "y"), Err(ChallengeError::Full));
    assert_eq!(
        e.store.consume("dev", "ch", &first),
        Err(ChallengeError::Mismatch)
    );
}

#[test]
fn one_device_holds_one_challenge_on_any_channel() {
    let e = env();
    let first = e.store.issue("dev", "a").unwrap();
    let second = e.store.issue("dev", "b").unwrap();
    // The first channel's challenge was replaced, not kept alongside.
    assert_eq!(
        e.store.consume("dev", "a", &first),
        Err(ChallengeError::NotIssued)
    );
    // Flooding channels never fills the store: capacity is 4, one device used one slot.
    for i in 0..20 {
        e.store.issue("dev", &format!("c{i}")).unwrap();
    }
    assert_eq!(
        e.store.consume("dev", "b", &second),
        Err(ChallengeError::NotIssued)
    );
    for i in 0..3 {
        e.store.issue(&format!("d{i}"), "c").unwrap();
    }
    assert_eq!(e.store.issue("x", "y"), Err(ChallengeError::Full));
}

#[test]
fn wrong_consume_keeps_the_entry_and_a_used_one_is_not_issued() {
    let e = env();
    let c = e.issue();
    assert_eq!(
        e.store.consume("dev", "ch", &[0; 32]),
        Err(ChallengeError::Mismatch)
    );
    assert_eq!(e.store.consume("dev", "ch", &c), Ok(()));
    assert_eq!(
        e.store.consume("dev", "ch", &c),
        Err(ChallengeError::NotIssued)
    );
    // An expired entry is removed by the attempt that finds it expired.
    let c = e.issue();
    e.clock.advance(HOUR);
    assert_eq!(
        e.store.consume("dev", "ch", &c),
        Err(ChallengeError::Expired)
    );
    assert_eq!(
        e.store.consume("dev", "ch", &c),
        Err(ChallengeError::NotIssued)
    );
}

#[test]
fn expired_entries_free_capacity_before_full() {
    let e = env();
    for i in 0..4 {
        e.store.issue(&format!("d{i}"), "c").unwrap();
    }
    assert_eq!(e.store.issue("x", "y"), Err(ChallengeError::Full));
    e.clock.advance(Duration::from_secs(301));
    assert!(e.store.issue("x", "y").is_ok());
}

#[test]
fn bad_ttl_is_rejected_at_construction() {
    let e = env();
    for ttl in [
        Duration::MAX,
        Duration::ZERO,
        Duration::from_secs(24 * 3600 + 1),
    ] {
        let r = ChallengeStore::new(e.clock.clone(), ttl, 4);
        assert_eq!(r.err(), Some(ChallengeError::BadTtl));
    }
    let ok = ChallengeStore::new(e.clock.clone(), Duration::from_secs(24 * 3600), 4).unwrap();
    assert!(ok.issue("dev", "ch").is_ok());
}

const DEC17: &str = "86772003564839308183160524895100893921280"; // 255 * 2^128
const DEC20: &str = "1461501637330902918203684832716283019655932542975"; // 2^160 - 1

fn serial17() -> Vec<u8> {
    let mut s = vec![0xFF];
    s.extend([0u8; 16]);
    s
}

#[test]
fn reissued_root_with_the_same_key_is_the_pinned_anchor() {
    let e = env();
    let key = KeyPair::generate().unwrap();
    let der = key.serialize_der();
    let ca = || IsCa::Ca(BasicConstraints::Unconstrained);
    // The pinned root is the only certificate that expires before 2044 (leaf, intermediate).
    let mut pp = ca_params("root", 1, ca());
    pp.not_after = date_time_ymd(2035, 1, 1);
    let pinned = Issuer::self_signed(pp, key).unwrap();
    let mut p = ca_params("root", 9, ca());
    p.not_after = date_time_ymd(2025, 1, 1); // expired at the 2030 test clock
    let reissued = Issuer::self_signed(p, KeyPair::try_from(der.as_slice()).unwrap()).unwrap();
    assert_ne!(pinned.der().to_vec(), reissued.der().to_vec());
    let pki = Pki::under(pinned, ca());
    let v = Verifier::with_roots(
        vec![pki.root.der().to_vec()],
        Box::new(e.src.clone()),
        e.clock.clone(),
    );
    let c = e.issue();
    let mut chain = pki.chain(Some(&c));
    chain[2] = reissued.der().to_vec();
    assert!(v.verify_registration(&chain, "dev", "ch", &e.store).is_ok());
    // The pinned root's own validity applies once it is the anchor: past 2035 only it is invalid.
    let c = e.issue();
    let mut chain = pki.chain(Some(&c));
    chain[2] = reissued.der().to_vec();
    e.clock.advance(Duration::from_secs(7 * 365 * 24 * 3600)); // 2037
    assert_eq!(
        v.verify_registration(&chain, "dev", "ch", &e.store),
        Err(Error::NotValid(2))
    );
}

#[test]
fn chain_without_the_root_is_anchored_by_issuer() {
    let e = env();
    let c = e.issue();
    let mut chain = e.pki.chain(Some(&c));
    chain.truncate(2); // leaf, intermediate: signed by the pinned root
    assert!(e.run(&chain, "dev", "ch").is_ok());
    // An intermediate signed by some other root is not anchored.
    let other = Pki::new("other", IsCa::Ca(BasicConstraints::Unconstrained));
    let c = e.issue();
    let mut chain = other.chain(Some(&c));
    chain.truncate(2);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::UntrustedRoot));
}

#[test]
fn last_certificate_with_the_pinned_subject_but_another_key_is_rejected() {
    let e = env();
    let c = e.issue();
    // Same subject name (CN=root) as the pinned root, different key: neither the exact-match nor
    // the same-key branch applies, and its own signature does not verify under the pinned key.
    let impostor = Pki::new("root", IsCa::Ca(BasicConstraints::Unconstrained));
    assert_eq!(
        e.run(&impostor.chain(Some(&c)), "dev", "ch"),
        Err(Error::UntrustedRoot)
    );
}

#[test]
fn single_certificate_chain_with_the_pinned_subject_and_key_is_not_replaced() {
    let e = env();
    let key = KeyPair::generate().unwrap();
    let der = key.serialize_der();
    let c = e.issue();
    let mut pp = ca_params("root", 1, IsCa::Ca(BasicConstraints::Unconstrained));
    // The pinned root (unrealistically) carries an attestation extension; the presented one does not.
    pp.custom_extensions.push(CustomExtension::from_oid_content(
        &[OID.as_slice(), &[17]].concat(),
        description(&c),
    ));
    let pinned = Issuer::self_signed(pp, key).unwrap();
    let same_key = KeyPair::try_from(der.as_slice()).unwrap();
    let presented = Issuer::self_signed(
        ca_params("root", 9, IsCa::Ca(BasicConstraints::Unconstrained)),
        same_key,
    )
    .unwrap();
    assert_ne!(pinned.der().to_vec(), presented.der().to_vec());
    let v = Verifier::with_roots(
        vec![pinned.der().to_vec()],
        Box::new(e.src.clone()),
        e.clock.clone(),
    );
    // Exact pinned bytes as the leaf would give the extension; different bytes must not be swapped
    // for the pinned root (the `last > 0` guard), so the presented certificate is the leaf and has none.
    let r = v.verify_registration(&[presented.der().to_vec()], "dev", "ch", &e.store);
    assert_eq!(r, Err(Error::NoAttestation));
}

#[test]
fn intermediate_naming_the_pinned_root_but_signed_by_another_key_is_rejected() {
    let e = env();
    let c = e.issue();
    // Issuer name equals the pinned root's subject, signature is by a different CN=root key.
    let impostor = Pki::new("root", IsCa::Ca(BasicConstraints::Unconstrained));
    let mut chain = impostor.chain(Some(&c));
    chain[2] = e.pki.root.der().to_vec(); // the genuine pinned root, exact bytes
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::BadSignature(1)));
    // Without the root in the chain the anchor-by-issuer branch checks the same signature.
    chain.truncate(2);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::UntrustedRoot));
}

fn wrap(body: &[u8]) -> Vec<u8> {
    [&[0x30, body.len() as u8][..], body].concat()
}

#[test]
fn malformed_key_descriptions_are_rejected() {
    assert_eq!(
        chain::attested_challenge(&description(&[9; 4])),
        Ok(vec![9; 4])
    );
    // Wrong outer tag (SET instead of SEQUENCE).
    let mut set = description(&[9; 4]);
    set[0] = 0x31;
    // Wrong first field tag (OCTET STRING instead of INTEGER).
    let wrong_field = wrap(&[4, 1, 0, 10, 1, 1, 2, 1, 4, 10, 1, 1, 4, 1, 9]);
    // Fifth field is an INTEGER, not the challenge OCTET STRING.
    let wrong_fifth = wrap(&[2, 1, 3, 10, 1, 1, 2, 1, 4, 10, 1, 1, 2, 1, 9]);
    // Truncated before the challenge.
    let truncated = wrap(&[2, 1, 3, 10, 1, 1, 2, 1, 4, 10, 1, 1]);
    // Challenge length runs past the end.
    let short = wrap(&[2, 1, 3, 10, 1, 1, 2, 1, 4, 10, 1, 1, 4, 9, 1]);
    for bad in [
        set,
        wrong_field,
        wrong_fifth,
        truncated,
        short,
        vec![],
        vec![0x30],
    ] {
        assert_eq!(chain::attested_challenge(&bad), Err(Error::NoAttestation));
    }
}

#[test]
fn over_long_and_unparsable_chains_are_rejected() {
    let e = env();
    let c = e.issue();
    assert_eq!(
        e.run(&vec![vec![0u8]; chain::MAX_CHAIN + 1], "dev", "ch"),
        Err(Error::BadChainLength)
    );
    for idx in 0..3 {
        let mut chain = e.pki.chain(Some(&c));
        chain[idx] = vec![1, 2, 3];
        assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::Parse(idx)));
    }
}

#[test]
fn path_len_violation_is_rejected() {
    let e = env();
    // The root allows no intermediate below it (pathLen 0), yet one is present.
    let pki = Pki::with_root_ca(
        "root",
        IsCa::Ca(BasicConstraints::Constrained(0)),
        IsCa::Ca(BasicConstraints::Unconstrained),
    );
    let v = Verifier::with_roots(
        vec![pki.root.der().to_vec()],
        Box::new(e.src.clone()),
        e.clock.clone(),
    );
    let c = e.issue();
    assert_eq!(
        v.verify_registration(&pki.chain(Some(&c)), "dev", "ch", &e.store),
        Err(Error::NotCa(2))
    );
}

#[test]
fn intermediate_without_basic_constraints_is_rejected() {
    let e = env();
    let pki = Pki::new("root", IsCa::NoCa);
    let v = Verifier::with_roots(
        vec![pki.root.der().to_vec()],
        Box::new(e.src.clone()),
        e.clock.clone(),
    );
    let c = e.issue();
    assert_eq!(
        v.verify_registration(&pki.chain(Some(&c)), "dev", "ch", &e.store),
        Err(Error::NotCa(1))
    );
}

#[test]
fn not_yet_valid_certificate_is_rejected() {
    let e = env();
    let c = e.issue();
    e.clock.set(SystemTime::from(date_time_ymd(2023, 6, 1)));
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::NotValid(0))
    );
}

#[test]
fn failed_fetch_is_backed_off_then_retried() {
    let e = env();
    *e.src.list.lock().unwrap() = Err("offline".into());
    let c = e.issue();
    let chain = e.pki.chain(Some(&c));
    let fail = Err(no_fresh("offline"));
    let backoff = Err(Error::RevocationBackoff);
    assert_eq!(e.run(&chain, "dev", "ch"), fail);
    for _ in 0..3 {
        assert_eq!(e.run(&chain, "dev", "ch"), backoff);
    }
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1, "no refetch storm");
    e.clock.advance(Duration::from_secs(4));
    assert_eq!(e.run(&chain, "dev", "ch"), backoff);
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1);
    e.clock.advance(Duration::from_secs(2));
    assert_eq!(e.run(&chain, "dev", "ch"), fail);
    assert_eq!(
        e.src.calls.load(Ordering::SeqCst),
        2,
        "retried after the backoff"
    );
    *e.src.list.lock().unwrap() = Ok(RevocationList::default());
    e.clock.advance(Duration::from_secs(6));
    assert!(e.run(&chain, "dev", "ch").is_ok());
}

#[test]
fn backoff_is_stamped_after_the_fetch_returns() {
    let e = env();
    *e.src.list.lock().unwrap() = Err("slow failure".into());
    let clock = e.clock.clone();
    *e.src.during.lock().unwrap() = Some(Box::new(move || clock.advance(Duration::from_secs(4))));
    let c = e.issue();
    let chain = e.pki.chain(Some(&c));
    assert_eq!(e.run(&chain, "dev", "ch"), Err(no_fresh("slow failure")));
    // 4 s after the fetch started but 0 s after it failed: still backing off.
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::RevocationBackoff));
    *e.src.during.lock().unwrap() = None;
    e.clock.advance(Duration::from_secs(4));
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::RevocationBackoff));
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1);
    e.clock.advance(Duration::from_secs(2));
    assert!(matches!(
        e.run(&chain, "dev", "ch"),
        Err(Error::NoFreshRevocationList { .. })
    ));
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn backoff_re_arms_after_a_backward_clock_step() {
    let e = env();
    *e.src.list.lock().unwrap() = Err("offline".into());
    let c = e.issue();
    let chain = e.pki.chain(Some(&c));
    let t0 = e.clock.now();
    assert_eq!(e.run(&chain, "dev", "ch"), Err(no_fresh("offline")));
    e.clock.set(t0 - 100 * HOUR);
    // failed_at is in the future now: no backoff, one fetch, which re-stamps the failure.
    assert_eq!(e.run(&chain, "dev", "ch"), Err(no_fresh("offline")));
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::RevocationBackoff));
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2, "backed off again");
}

#[test]
fn stale_list_is_not_served_after_a_backward_clock_step() {
    let e = env();
    let cache = RevocationCache::new(Box::new(e.src.clone()), e.clock.clone());
    let t0 = e.clock.now();
    assert!(cache.current().is_ok()); // list stored at t0
    // Step back with a failing source: the old list must not be served, and it is dropped.
    *e.src.list.lock().unwrap() = Err("offline".into());
    e.clock.set(t0 - HOUR);
    assert_eq!(cache.current().map(|_| ()), Err(no_fresh("offline")));
    // Back at t0 + 1 h (past the backoff) the dropped list would have been fresh again.
    e.clock.set(t0 + HOUR);
    assert_eq!(cache.current().map(|_| ()), Err(no_fresh("offline")));
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 3);
}

#[test]
fn backward_clock_step_with_a_working_source_refetches() {
    let e = env();
    let cache = RevocationCache::new(Box::new(e.src.clone()), e.clock.clone());
    let t0 = e.clock.now();
    assert!(cache.current().is_ok());
    e.clock.set(t0 - HOUR);
    assert!(cache.current().is_ok());
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2);
    // The new list is stamped with the stepped-back clock and is fresh there.
    assert!(cache.current().is_ok());
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn no_fresh_display_is_static_and_detail_is_separate() {
    let err = no_fresh("token=abc123");
    assert_eq!(err.to_string(), "no fresh revocation list");
    assert_eq!(err.detail(), Some("token=abc123"));
    assert_eq!(Error::RevocationBackoff.detail(), None);
}

#[test]
fn detail_is_hidden_from_debug_but_kept_in_the_accessor() {
    let err = no_fresh("token=abc123");
    let dbg = format!("{err:?}");
    assert!(!dbg.contains("abc123"), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
    assert_eq!(err.detail(), Some("token=abc123"));
}

#[test]
fn list_is_stamped_before_the_fetch_started() {
    let e = env();
    let cache = RevocationCache::new(Box::new(e.src.clone()), e.clock.clone());
    let t0 = e.clock.now();
    let clock = e.clock.clone();
    *e.src.during.lock().unwrap() = Some(Box::new(move || clock.advance(2 * HOUR)));
    assert!(cache.current().is_ok());
    *e.src.during.lock().unwrap() = None;
    // The list counts as 24 h old at t0 + 24 h, not at t0 + 26 h.
    e.clock.set(t0 + 24 * HOUR - Duration::from_secs(1));
    assert!(cache.current().is_ok());
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1);
    e.clock.set(t0 + 24 * HOUR);
    assert!(cache.current().is_ok());
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2, "expired at 24 h");
}

#[test]
fn a_list_already_stale_after_the_fetch_is_refused_and_not_stored() {
    // Codex P2 on PR #32: a forward clock step of 24 h or more during the fetch must not let the
    // fetching caller (or its waiters) use a list that is already stale by the post-fetch clock.
    let e = env();
    let cache = RevocationCache::new(Box::new(e.src.clone()), e.clock.clone());
    let clock = e.clock.clone();
    *e.src.during.lock().unwrap() = Some(Box::new(move || clock.advance(24 * HOUR)));
    assert!(matches!(
        cache.current(),
        Err(Error::NoFreshRevocationList { .. })
    ));
    *e.src.during.lock().unwrap() = None;
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1);
    // Nothing stale was stored; after the backoff a fresh fetch succeeds.
    e.clock.advance(Duration::from_secs(6));
    assert!(cache.current().is_ok());
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn a_backward_clock_step_during_the_fetch_keeps_the_fetched_list() {
    let e = env();
    let cache = RevocationCache::new(Box::new(e.src.clone()), e.clock.clone());
    let t0 = e.clock.now();
    let clock = e.clock.clone();
    *e.src.during.lock().unwrap() = Some(Box::new(move || clock.set(t0 - Duration::from_secs(60))));
    assert!(
        cache.current().is_ok(),
        "a backward step does not make the list stale"
    );
    *e.src.during.lock().unwrap() = None;
    // The list was stored: the next call is served without a second fetch.
    e.clock.set(t0);
    assert!(cache.current().is_ok());
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn unparsable_pinned_roots_are_dropped() {
    let e = env();
    let v = Verifier::with_roots(
        vec![vec![0xde, 0xad, 0xbe, 0xef], Vec::new()],
        Box::new(e.src.clone()),
        e.clock.clone(),
    );
    let c = e.issue();
    let chain = e.pki.chain(Some(&c));
    assert_eq!(v.root_count(), 0, "both unparsable roots are dropped");
    assert_eq!(
        v.verify_registration(&chain, "dev", "ch", &e.store),
        Err(Error::UntrustedRoot)
    );
}

/// Handshake for a fetch in flight: the source signals `started`, then blocks until `release`.
struct Gate {
    started: Mutex<std::sync::mpsc::Sender<()>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

/// A source whose fetch can be held open, fail, or panic (once), and which may call back into the cache.
struct Gated {
    calls: AtomicUsize,
    gate: Option<Gate>,
    result: Result<RevocationList, String>,
    panic_first: bool,
    cache: std::sync::OnceLock<Arc<RevocationCache>>,
    inner: Mutex<Option<Result<Arc<RevocationList>, Error>>>,
}
impl Gated {
    fn new(result: Result<RevocationList, String>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            gate: None,
            result,
            panic_first: false,
            cache: std::sync::OnceLock::new(),
            inner: Mutex::new(None),
        })
    }

    /// A source that holds every fetch open: the receiver fires once a fetch has started, and
    /// sending on the sender lets it go on.
    fn held_open(
        result: Result<RevocationList, String>,
        panic_first: bool,
    ) -> (
        Arc<Self>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let src = Arc::new(Self {
            calls: AtomicUsize::new(0),
            gate: Some(Gate {
                started: Mutex::new(started_tx),
                release: Mutex::new(release_rx),
            }),
            result,
            panic_first,
            cache: std::sync::OnceLock::new(),
            inner: Mutex::new(None),
        });
        (src, started_rx, release_tx)
    }
}
impl RevocationSource for Arc<Gated> {
    fn fetch(&self) -> Result<RevocationList, String> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(cache) = self.cache.get() {
            *self.inner.lock().unwrap() = Some(cache.current());
        }
        if let Some(gate) = &self.gate {
            gate.started.lock().unwrap().send(()).ok();
            gate.release.lock().unwrap().recv().ok();
        }
        assert!(!(self.panic_first && n == 0), "fetch panicked");
        self.result.clone()
    }
}

fn test_clock() -> Arc<TestClock> {
    Arc::new(TestClock(Mutex::new(SystemTime::from(date_time_ymd(
        2030, 1, 1,
    )))))
}

#[test]
fn reentrant_source_gets_an_error_and_does_not_hang() {
    let src = Gated::new(Ok(RevocationList::default()));
    let cache = Arc::new(RevocationCache::new(Box::new(src.clone()), test_clock()));
    src.cache.set(cache.clone()).ok();
    let (tx, rx) = std::sync::mpsc::channel();
    let c = cache.clone();
    std::thread::spawn(move || tx.send(c.current().map(|_| ())).ok());
    let outer = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the outer call must not hang");
    assert_eq!(outer, Ok(()));
    assert_eq!(
        src.inner.lock().unwrap().clone().unwrap().map(|_| ()),
        Err(Error::RevocationReentrant)
    );
}

#[test]
fn panicking_fetch_clears_in_flight_and_wakes_waiters_with_an_error() {
    let (src, started, release) = Gated::held_open(Ok(RevocationList::default()), true);
    let cache = Arc::new(RevocationCache::new(Box::new(src.clone()), test_clock()));
    let c = cache.clone();
    let fetcher = std::thread::spawn(move || c.current().map(|_| ()));
    started.recv().unwrap(); // the fetch is in flight
    let c = cache.clone();
    let waiter = std::thread::spawn(move || c.current().map(|_| ()));
    cache.wait_for_waiters(1);
    release.send(()).unwrap(); // now the fetch panics
    assert!(fetcher.join().is_err(), "the fetch panicked");
    assert!(matches!(
        waiter.join().unwrap(),
        Err(Error::NoFreshRevocationList { .. })
    ));
    // In-flight was cleared: the next call fetches again (no failure was recorded for a panic).
    release.send(()).unwrap();
    assert!(cache.current().is_ok());
    assert_eq!(src.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn waiter_gives_up_after_the_wait_cap() {
    let (src, started, release) = Gated::held_open(Ok(RevocationList::default()), false);
    let cache = Arc::new(RevocationCache::with_wait_cap(
        Box::new(src.clone()),
        test_clock(),
        Duration::from_millis(200),
    ));
    let c = cache.clone();
    let fetcher = std::thread::spawn(move || c.current().map(|_| ()));
    started.recv().unwrap(); // the fetch is in flight and stays so until released
    // This caller is the waiter; it can only return through the cap, as the fetch is held open.
    let out = cache.current().map(|_| ());
    assert!(
        matches!(out, Err(Error::NoFreshRevocationList { .. })),
        "{out:?}"
    );
    release.send(()).unwrap();
    assert_eq!(fetcher.join().unwrap(), Ok(()));
    assert_eq!(src.calls.load(Ordering::SeqCst), 1);
}

fn stampede(result: Result<RevocationList, String>) -> (Vec<Result<(), Error>>, usize) {
    let (src, started, release) = Gated::held_open(result, false);
    let cache = Arc::new(RevocationCache::new(Box::new(src.clone()), test_clock()));
    let c = cache.clone();
    let fetcher = std::thread::spawn(move || c.current().map(|_| ()));
    started.recv().unwrap(); // one fetch is in flight; the others start only now
    let waiters: Vec<_> = (0..7)
        .map(|_| {
            let c = cache.clone();
            std::thread::spawn(move || c.current().map(|_| ()))
        })
        .collect();
    cache.wait_for_waiters(7);
    release.send(()).unwrap();
    let mut out = vec![fetcher.join().unwrap()];
    out.extend(waiters.into_iter().map(|h| h.join().unwrap()));
    (out, src.calls.load(Ordering::SeqCst))
}

#[test]
fn concurrent_callers_on_a_stale_cache_cause_one_fetch() {
    let (out, calls) = stampede(Ok(RevocationList::default()));
    assert_eq!(calls, 1, "single flight");
    assert!(out.iter().all(Result::is_ok), "{out:?}");
}

#[test]
fn concurrent_callers_all_fail_closed_after_one_failed_fetch() {
    let (out, calls) = stampede(Err("offline".into()));
    assert_eq!(calls, 1, "single flight");
    // Every waiter gets the propagated fetch error, not a backoff.
    assert!(
        out.iter()
            .all(|r| matches!(r, Err(Error::NoFreshRevocationList { .. }))),
        "{out:?}"
    );
}
