//! Tests use a synthetic CA (root, intermediate, leaf with a synthetic attestation extension).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DistinguishedName,
    DnType, IsCa, KeyPair, KeyUsagePurpose, SerialNumber, date_time_ymd,
};

use crate::*;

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

struct Src {
    list: Mutex<Result<RevocationList, String>>,
    calls: AtomicUsize,
}
impl RevocationSource for Arc<Src> {
    fn fetch(&self) -> Result<RevocationList, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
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
    });
    let pki = Pki::new("root", IsCa::Ca(BasicConstraints::Unconstrained));
    let v = Verifier::with_roots(
        vec![pki.root.der().to_vec()],
        Box::new(src.clone()),
        clock.clone(),
    );
    let store = ChallengeStore::new(clock.clone(), Duration::from_secs(300), 4);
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
        Err(Error::NoFreshRevocationList)
    );
    *e.src.list.lock().unwrap() = Ok(RevocationList::default());
    e.clock.advance(Duration::from_secs(31)); // past the failure backoff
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
        Err(Error::NoFreshRevocationList)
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
        e.store.issue("d", &format!("c{i}")).unwrap();
    }
    assert_eq!(e.store.issue("x", "y"), Err(ChallengeError::Full));
    assert_eq!(
        e.store.consume("dev", "ch", &first),
        Err(ChallengeError::Mismatch)
    );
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
        e.store.issue("d", &format!("c{i}")).unwrap();
    }
    assert_eq!(e.store.issue("x", "y"), Err(ChallengeError::Full));
    e.clock.advance(Duration::from_secs(301));
    assert!(e.store.issue("x", "y").is_ok());
}

#[test]
fn ttl_overflow_is_an_error_not_a_panic() {
    let e = env();
    let store = ChallengeStore::new(e.clock.clone(), Duration::MAX, 4);
    assert_eq!(store.issue("dev", "ch"), Err(ChallengeError::BadTtl));
}

const DEC17: &str = "86772003564839308183160524895100893921280"; // 255 * 2^128
const DEC20: &str = "1461501637330902918203684832716283019655932542975"; // 2^160 - 1

fn serial17() -> Vec<u8> {
    let mut s = vec![0xFF];
    s.extend([0u8; 16]);
    s
}

#[test]
fn long_serials_match_in_decimal_and_hex() {
    let (long, max) = (serial17(), [0xFFu8; 20]);
    let list = |s: &str| RevocationList::from_entries([(s.to_string(), "REVOKED".to_string())]);
    let signed = |b: &[u8]| [&[0u8][..], b].concat(); // DER sign byte
    assert!(list(DEC17).is_listed(&long));
    assert!(list(DEC17).is_listed(&signed(&long)));
    assert!(list(DEC20).is_listed(&max));
    assert!(list(DEC20).is_listed(&signed(&max)));
    assert!(list(&format!("ff{}", "00".repeat(16))).is_listed(&signed(&long)));
    assert!(list(&"ff".repeat(20)).is_listed(&max));
    assert!(!list(DEC17).is_listed(&max));
    assert!(list("0").is_listed(&[0]));
    assert!(list("255").is_listed(&[0, 0xFF]));
    assert!(list("256").is_listed(&[1, 0]));
    assert!(!list("256").is_listed(&[0xFF]));
}

#[test]
fn revoked_long_serial_leaf_is_rejected_in_decimal_and_hex() {
    let hex17 = format!("ff{}", "00".repeat(16));
    for (listed, serial) in [
        (DEC17, serial17()),
        (DEC20, vec![0xFF; 20]),
        (&hex17, serial17()),
    ] {
        let e = env();
        *e.src.list.lock().unwrap() = Ok(RevocationList::from_entries([(
            listed.to_string(),
            "REVOKED".to_string(),
        )]));
        let c = e.issue();
        let chain = e
            .pki
            .chain_serial(Some(&c), SerialNumber::from_slice(&serial));
        assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::Revoked(0)));
    }
}

#[test]
fn reissued_root_with_the_same_key_is_the_pinned_anchor() {
    let e = env();
    let key = KeyPair::generate().unwrap();
    let der = key.serialize_der();
    let ca = || IsCa::Ca(BasicConstraints::Unconstrained);
    let pinned = Issuer::self_signed(ca_params("root", 1, ca()), key).unwrap();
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
    // The pinned root's own validity applies once it is the anchor.
    let c = e.issue();
    let mut chain = pki.chain(Some(&c));
    chain[2] = reissued.der().to_vec();
    e.clock.advance(Duration::from_secs(15 * 365 * 24 * 3600)); // past 2044
    assert_eq!(
        v.verify_registration(&chain, "dev", "ch", &e.store),
        Err(Error::NotValid(0))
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
    let fail = Err(Error::NoFreshRevocationList);
    for _ in 0..3 {
        assert_eq!(e.run(&chain, "dev", "ch"), fail);
    }
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1, "no refetch storm");
    e.clock.advance(Duration::from_secs(29));
    assert_eq!(e.run(&chain, "dev", "ch"), fail);
    assert_eq!(e.src.calls.load(Ordering::SeqCst), 1);
    e.clock.advance(Duration::from_secs(2));
    assert_eq!(e.run(&chain, "dev", "ch"), fail);
    assert_eq!(
        e.src.calls.load(Ordering::SeqCst),
        2,
        "retried after the backoff"
    );
    *e.src.list.lock().unwrap() = Ok(RevocationList::default());
    e.clock.advance(Duration::from_secs(31));
    assert!(e.run(&chain, "dev", "ch").is_ok());
}

/// A source whose first fetch calls back into the cache: it would deadlock if the cache held
/// its lock across `fetch`, so other callers are never blocked behind a slow fetch.
struct Reentrant {
    cache: std::sync::OnceLock<Arc<RevocationCache>>,
    entered: std::sync::atomic::AtomicBool,
}
impl RevocationSource for Arc<Reentrant> {
    fn fetch(&self) -> Result<RevocationList, String> {
        if !self.entered.swap(true, Ordering::SeqCst) {
            let inner = self.cache.get().unwrap().current();
            inner.map_err(|e| e.to_string())?;
        }
        Ok(RevocationList::default())
    }
}

#[test]
fn cache_lock_is_not_held_across_fetch() {
    let clock = Arc::new(TestClock(Mutex::new(SystemTime::from(date_time_ymd(
        2030, 1, 1,
    )))));
    let src = Arc::new(Reentrant {
        cache: std::sync::OnceLock::new(),
        entered: std::sync::atomic::AtomicBool::new(false),
    });
    let cache = Arc::new(RevocationCache::new(Box::new(src.clone()), clock));
    src.cache.set(cache.clone()).ok().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(cache.current().is_ok()));
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
}
