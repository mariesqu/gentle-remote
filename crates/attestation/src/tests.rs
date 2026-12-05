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
        let root = Issuer::self_signed(
            ca_params(root_cn, 1, IsCa::Ca(BasicConstraints::Unconstrained)),
            KeyPair::generate().unwrap(),
        )
        .unwrap();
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
        let mut p = ca_params("leaf", 3, IsCa::ExplicitNoCa);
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
    // The failed attempt burned the challenge: single use.
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::Challenge(ChallengeError::NotIssued))
    );
    let c = e.issue();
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
