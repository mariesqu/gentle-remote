//! T20 (S3, S11, S22, S23): the registration exchange against a synthetic attestation CA.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use gentle_remote_attestation::{
    ChallengeError, ChallengeStore, Clock, Error as AttError, ExpectedApp, RevocationList,
    RevocationSource, Verifier,
};
use gentle_remote_e2ee::{DeviceKey, Transport};
use gentle_remote_pairing::{
    ActivationError, ApprovalKey, ClaimedSecurityLevel, ConfirmPrompt, DeviceLabel, DeviceState,
    Fingerprint, Grant, METHOD_HOST_INFO, METHOD_REGISTER_APPROVAL_KEY, PendingDevices,
    PromptFailed, RegistrationRequest, StoreFailed, TrustStore, TrustedDevice, gate,
};
use gentle_remote_registration::provisional::{
    RegistrationCall, RegistrationReply, Reject, Unauthorized,
};
use gentle_remote_registration::{
    ALGORITHM, CAPABILITY, MAX_CERT_BYTES, MAX_CHAIN_CERTS, MAX_SPKI_BYTES, Registrar,
    RegistrarError, capabilities,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DistinguishedName,
    DnType, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData, SerialNumber, date_time_ymd,
};

type Issuer = CertifiedIssuer<'static, KeyPair>;

const PKG: &str = "app.gentle.mobile";
const DIGEST: [u8; 32] = [7; 32];
const OID: [u64; 9] = [1, 3, 6, 1, 4, 1, 11129, 2, 1];
const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];
const CH: &str = "ch-a";

struct TestClock(Mutex<SystemTime>);
impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

struct Src(Mutex<Vec<(String, String)>>, std::sync::atomic::AtomicBool);
impl RevocationSource for Src {
    fn fetch(&self) -> Result<RevocationList, String> {
        if self.1.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("test source unavailable".into());
        }
        Ok(RevocationList::from_entries(self.0.lock().unwrap().clone()))
    }
}

// ---- synthetic DER ----

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut out = vec![tag];
    match n {
        0..=127 => out.push(n as u8),
        128..=255 => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    [out, body.to_vec()].concat()
}

fn int(v: u8) -> Vec<u8> {
    tlv(2, &[v])
}

/// `[n] EXPLICIT inner`, with the high-tag-number form for n >= 31.
fn explicit(n: u32, inner: &[u8]) -> Vec<u8> {
    let tag = if n < 31 {
        vec![0xA0 | n as u8]
    } else {
        vec![0xBF, 0x80 | (n >> 7) as u8, (n & 0x7F) as u8]
    };
    [tag, tlv(0, inner)[1..].to_vec()].concat()
}

fn list(items: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|(n, v)| explicit(*n, v)).collect();
    tlv(0x30, &body)
}

fn app_id(pkg: &str) -> Vec<u8> {
    let info = tlv(0x30, &[tlv(4, pkg.as_bytes()), int(1)].concat());
    tlv(
        0x30,
        &[tlv(0x31, &info), tlv(0x31, &tlv(4, &DIGEST))].concat(),
    )
}

/// A KeyDescription a real device would produce, at the given attestation level.
fn description(challenge: &[u8], att_level: u8, pkg: &str) -> Vec<u8> {
    description_at(challenge, att_level, 1, pkg)
}

/// As [`description`], with an explicit keymaster level too.
fn description_at(challenge: &[u8], att_level: u8, km_level: u8, pkg: &str) -> Vec<u8> {
    let boot = tlv(
        0x30,
        &[tlv(4, &[5; 32]), tlv(1, &[0xFF]), tlv(10, &[0])].concat(),
    );
    let hardware = list(&[
        (1, tlv(0x31, &int(2))),
        (2, int(3)),
        (10, int(1)),
        (702, int(0)),
        (504, int(1)),
        (505, int(0)),
        (704, boot),
    ]);
    let software = list(&[(709, tlv(4, &app_id(pkg)))]);
    key_description(challenge, att_level, km_level, software, hardware)
}

fn key_description(
    challenge: &[u8],
    att_level: u8,
    km_level: u8,
    software: Vec<u8>,
    hardware: Vec<u8>,
) -> Vec<u8> {
    let body = [
        int(4),
        tlv(10, &[att_level]),
        int(4),
        tlv(10, &[km_level]),
        tlv(4, challenge),
        tlv(4, b""),
        software,
        hardware,
    ]
    .concat();
    tlv(0x30, &body)
}

fn ca(cn: &str, serial: u64, is_ca: IsCa, usage: KeyUsagePurpose) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = is_ca;
    p.key_usages = vec![usage];
    p.not_before = date_time_ymd(2024, 1, 1);
    p.not_after = date_time_ymd(2044, 1, 1);
    p.serial_number = Some(SerialNumber::from(serial));
    p
}

struct Pki {
    root: Issuer,
    int: Issuer,
}

impl Pki {
    fn new() -> Self {
        let unconstrained = || IsCa::Ca(BasicConstraints::Unconstrained);
        let root = Issuer::self_signed(
            ca("root", 1, unconstrained(), KeyUsagePurpose::KeyCertSign),
            KeyPair::generate().unwrap(),
        )
        .unwrap();
        let int = Issuer::signed_by(
            ca("int", 2, unconstrained(), KeyUsagePurpose::KeyCertSign),
            KeyPair::generate().unwrap(),
            &root,
        )
        .unwrap();
        Self { root, int }
    }

    /// Chain, leaf first, attesting `key` with the given KeyDescription.
    fn chain(&self, key: &KeyPair, description: Vec<u8>) -> Vec<Vec<u8>> {
        let mut p = ca(
            "leaf",
            3,
            IsCa::ExplicitNoCa,
            KeyUsagePurpose::DigitalSignature,
        );
        p.custom_extensions.push(CustomExtension::from_oid_content(
            &[OID.as_slice(), &[17]].concat(),
            description,
        ));
        let leaf = p.signed_by(key, &self.int).unwrap();
        vec![
            leaf.der().to_vec(),
            self.int.der().to_vec(),
            self.root.der().to_vec(),
        ]
    }
}

// ---- host fakes ----

#[derive(Default)]
struct Prompt(Vec<(ClaimedSecurityLevel, bool)>);
impl ConfirmPrompt for Prompt {
    fn confirm(
        &mut self,
        _: &Fingerprint,
        _: &str,
        level: ClaimedSecurityLevel,
        verified: bool,
    ) -> Result<bool, PromptFailed> {
        self.0.push((level, verified));
        Ok(true)
    }
}

#[derive(Default)]
struct Store(Vec<TrustedDevice>);
impl TrustStore for Store {
    fn persist(&mut self, d: TrustedDevice) -> Result<(), StoreFailed> {
        self.0.push(d);
        Ok(())
    }
}

struct Env {
    reg: Registrar,
    pending: Arc<Mutex<PendingDevices>>,
    challenges: Arc<ChallengeStore>,
    clock: Arc<TestClock>,
    revoked: Arc<Src>,
    pki: Pki,
}

/// The challenge store holds `max_challenges`; the pending set holds the same number, the most
/// the registrar accepts.
fn env_with(max_challenges: usize) -> Env {
    let clock = Arc::new(TestClock(Mutex::new(SystemTime::from(date_time_ymd(
        2030, 1, 1,
    )))));
    let src = Arc::new(Src(Mutex::new(Vec::new()), Default::default()));
    struct Shared(Arc<Src>);
    impl RevocationSource for Shared {
        fn fetch(&self) -> Result<RevocationList, String> {
            self.0.fetch()
        }
    }
    let pki = Pki::new();
    let verifier = Verifier::with_roots(
        vec![pki.root.der().to_vec()],
        Box::new(Shared(src.clone())),
        clock.clone(),
    );
    let challenges = Arc::new(
        ChallengeStore::new(clock.clone(), Duration::from_secs(300), max_challenges).unwrap(),
    );
    let pending = Arc::new(Mutex::new(PendingDevices::new(max_challenges)));
    admit_authenticated(&mut pending.lock().unwrap(), A);
    let expected = ExpectedApp {
        package_name: PKG.into(),
        cert_digests: vec![DIGEST],
    };
    Env {
        reg: Registrar::new(
            Arc::new(verifier),
            challenges.clone(),
            expected,
            pending.clone(),
        )
        .unwrap(),
        pending,
        challenges,
        clock,
        revoked: src,
        pki,
    }
}

fn env() -> Env {
    env_with(4)
}

#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;

fn device_public() -> DeviceKey {
    connection_keys::public_key(&connection_keys::signing_key(1))
}

fn device_proof(session: &[u8; 32]) -> Vec<u8> {
    connection_keys::proof(&connection_keys::signing_key(1), session)
}

fn admit_authenticated(pending: &mut PendingDevices, session: [u8; 32]) {
    pending.admit(grant(session)).unwrap();
    pending
        .bind_unattested_connection_key_for_tests(
            &session,
            device_public().as_bytes(),
            &device_proof(&session),
        )
        .unwrap();
}

fn grant(session: [u8; 32]) -> Grant {
    Grant {
        transport: Transport::Direct,
        transcript_hash: session,
    }
}

/// rcgen's default key type is P-384; the approval key is P-256.
fn p256_key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

fn register_call(key: &KeyPair, chain: Vec<Vec<u8>>) -> RegistrationCall {
    RegistrationCall::Register {
        algorithm: ALGORITHM.into(),
        spki_der: key.subject_public_key_info(),
        chain_der: chain,
        label: "Pixel 9 (Sam)".into(),
    }
}

impl Env {
    async fn call(
        &self,
        session: [u8; 32],
        channel: &str,
        call: RegistrationCall,
    ) -> Result<RegistrationReply, Reject> {
        self.reg.handle_detailed(&session, channel, call).await
    }

    async fn challenge(&self, session: [u8; 32], channel: &str) -> [u8; 32] {
        match self
            .call(session, channel, RegistrationCall::Challenge)
            .await
        {
            Ok(RegistrationReply::Challenge(c)) => c,
            other => panic!("expected a challenge, got {other:?}"),
        }
    }

    /// A valid registration of `key` for session A on channel CH.
    async fn register_ok(&self, key: &KeyPair) -> RegistrationReply {
        let c = self.challenge(A, CH).await;
        let chain = self.pki.chain(key, description(&c, 1, PKG));
        self.call(A, CH, register_call(key, chain)).await.unwrap()
    }

    /// A valid registration of `key` whose attestation and keymaster levels are both `level`.
    async fn register_at(&self, key: &KeyPair, level: u8) -> RegistrationReply {
        let c = self.challenge(A, CH).await;
        let chain = self.pki.chain(key, description_at(&c, level, level, PKG));
        self.call(A, CH, register_call(key, chain)).await.unwrap()
    }

    /// Without a registered approval key, confirmation stays pending and has no side effects.
    fn assert_no_trace(&self, session: [u8; 32]) {
        let mut p = self.pending.lock().unwrap();
        assert!(p.is_pending(&session));
        assert!(!p.is_registered(&session));
        let (mut prompt, mut store) = (Prompt::default(), Store::default());
        assert_eq!(
            p.confirm(&session, &mut prompt, &mut store, &|_| true),
            Err(ActivationError::NotRegistered)
        );
        assert!(prompt.0.is_empty() && store.0.is_empty());
        assert!(p.is_pending(&session));
    }

    async fn refused(&self, session: [u8; 32], channel: &str, call: RegistrationCall) -> Reject {
        let reason = self.call(session, channel, call).await.unwrap_err();
        self.assert_no_trace(session);
        reason
    }
}

// ---- tests ----

#[tokio::test]
async fn challenge_then_register_leaves_a_verified_pending_device() {
    let e = env();
    let key = p256_key();
    let RegistrationReply::Pending { fingerprint } = e.register_ok(&key).await else {
        panic!("expected pending");
    };
    let expected = ApprovalKey::from_sec1(key.public_key_raw()).unwrap();
    assert_eq!(fingerprint, expected.fingerprint());

    let mut p = e.pending.lock().unwrap();
    assert!(p.is_pending(&A) && p.is_registered(&A));
    let (mut prompt, mut store) = (Prompt::default(), Store::default());
    let confirmed = p.confirm(&A, &mut prompt, &mut store, &|_| true).unwrap();
    assert_eq!(confirmed, fingerprint);
    assert_eq!(prompt.0, [(ClaimedSecurityLevel::TrustedEnvironment, true)]);
    assert_eq!(store.0.len(), 1);
    assert!(store.0[0].attestation_verified);
    assert_eq!(store.0[0].approval_key, expected);
    assert_eq!(store.0[0].device_key, device_public());
    assert_eq!(store.0[0].label.as_str(), "Pixel 9 (Sam)");
}

#[tokio::test]
async fn an_unknown_session_gets_unauthorized_and_no_challenge_is_issued() {
    // Two challenge slots, A holds one: an issued challenge for the unknown session would take
    // the other and make B's `Full`.
    let e = env_with(2);
    e.challenge(A, CH).await;
    let key = p256_key();
    let unknown = [9; 32];
    let chain = e.pki.chain(&key, description(&[1; 32], 1, PKG));
    for call in [RegistrationCall::Challenge, register_call(&key, chain)] {
        assert_eq!(
            e.reg.handle(&unknown, CH, call.clone()).await,
            Err(Unauthorized)
        );
        assert_eq!(e.call(unknown, CH, call).await, Err(Reject::NotPending));
    }
    e.pending.lock().unwrap().admit(grant(B)).unwrap();
    e.challenge(B, "ch-b").await;
    assert!(!e.pending.lock().unwrap().is_pending(&unknown));
}

#[tokio::test]
async fn bad_inputs_are_refused_before_any_work_and_keep_the_challenge() {
    let e = env();
    let key = p256_key();
    let c = e.challenge(A, CH).await;
    let good_chain = e.pki.chain(&key, description(&c, 1, PKG));
    let call = |algorithm: &str, spki: Vec<u8>, chain: Vec<Vec<u8>>| RegistrationCall::Register {
        algorithm: algorithm.into(),
        spki_der: spki,
        chain_der: chain,
        label: "Pixel".into(),
    };
    let spki = key.subject_public_key_info();
    let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();

    let cases = [
        (
            call("ed25519", spki.clone(), good_chain.clone()),
            "algorithm",
        ),
        (
            call(
                ALGORITHM,
                spki.clone(),
                vec![vec![0; 8]; MAX_CHAIN_CERTS + 1],
            ),
            "chain",
        ),
        (
            call(ALGORITHM, spki.clone(), vec![vec![0; MAX_CERT_BYTES + 1]]),
            "cert",
        ),
        (
            call(
                ALGORITHM,
                vec![0x30; MAX_SPKI_BYTES + 1],
                good_chain.clone(),
            ),
            "spki size",
        ),
        (
            call(ALGORITHM, vec![1, 2, 3], good_chain.clone()),
            "malformed spki",
        ),
        (
            call(
                ALGORITHM,
                p384.subject_public_key_info(),
                good_chain.clone(),
            ),
            "p384 spki",
        ),
        (
            RegistrationCall::Register {
                algorithm: ALGORITHM.into(),
                spki_der: spki.clone(),
                chain_der: good_chain.clone(),
                label: String::new(),
            },
            "label",
        ),
    ];
    let expected = [
        Reject::Algorithm,
        Reject::TooLarge,
        Reject::TooLarge,
        Reject::TooLarge,
        Reject::BadKey,
        Reject::BadKey,
        Reject::BadLabel,
    ];
    for ((bad, name), want) in cases.into_iter().zip(expected) {
        assert_eq!(e.refused(A, CH, bad).await, want, "{name}");
    }
    // None of that consumed the challenge: the valid call still succeeds.
    e.call(A, CH, register_call(&key, good_chain))
        .await
        .unwrap();
}

#[tokio::test]
async fn challenge_misuse_is_refused() {
    let e = env();
    let key = p256_key();
    let not_issued = |r: Reject| {
        matches!(
            r,
            Reject::Attestation(AttError::Challenge(ChallengeError::NotIssued))
        )
    };

    // No challenge was issued.
    let chain = e.pki.chain(&key, description(&[3; 32], 1, PKG));
    assert!(not_issued(
        e.refused(A, CH, register_call(&key, chain)).await
    ));

    // A challenge from another channel.
    let c = e.challenge(A, "other").await;
    let chain = e.pki.chain(&key, description(&c, 1, PKG));
    assert!(not_issued(
        e.refused(A, CH, register_call(&key, chain)).await
    ));

    // A wrong challenge value.
    let c = e.challenge(A, CH).await;
    let chain = e.pki.chain(&key, description(&[0xEE; 32], 1, PKG));
    let r = e.refused(A, CH, register_call(&key, chain)).await;
    assert!(matches!(
        r,
        Reject::Attestation(AttError::Challenge(ChallengeError::Mismatch))
    ));

    // A replay: the challenge is spent by a failed attempt (software level), then reused.
    let soft = e.pki.chain(&key, description(&c, 0, PKG));
    assert!(matches!(
        e.refused(A, CH, register_call(&key, soft)).await,
        Reject::Authz(_)
    ));
    let chain = e.pki.chain(&key, description(&c, 1, PKG));
    assert!(not_issued(
        e.refused(A, CH, register_call(&key, chain)).await
    ));

    // An expired challenge.
    let c = e.challenge(A, CH).await;
    *e.clock.0.lock().unwrap() += Duration::from_secs(301);
    let chain = e.pki.chain(&key, description(&c, 1, PKG));
    let r = e.refused(A, CH, register_call(&key, chain)).await;
    assert!(matches!(
        r,
        Reject::Attestation(AttError::Challenge(ChallengeError::Expired))
    ));

    // Another session cannot use A's challenge.
    e.pending.lock().unwrap().admit(grant(B)).unwrap();
    let c = e.challenge(A, CH).await;
    let chain = e.pki.chain(&key, description(&c, 1, PKG));
    let r = e.call(B, CH, register_call(&key, chain)).await.unwrap_err();
    assert!(not_issued(r));
    e.assert_no_trace(B);
}

#[tokio::test]
async fn attestation_failures_store_nothing_and_leave_the_session_pending() {
    let e = env();
    let key = p256_key();

    // Software attestation level; wrong app.
    for (level, pkg) in [(0, PKG), (1, "evil.app")] {
        let c = e.challenge(A, CH).await;
        let chain = e.pki.chain(&key, description(&c, level, pkg));
        let r = e.refused(A, CH, register_call(&key, chain)).await;
        assert!(matches!(r, Reject::Authz(_)), "{r:?}");
    }

    // The registered key is not the attested one.
    let c = e.challenge(A, CH).await;
    let chain = e.pki.chain(&key, description(&c, 1, PKG));
    let other = p256_key();
    let r = e.refused(A, CH, register_call(&other, chain)).await;
    assert!(matches!(r, Reject::Authz(_)), "{r:?}");

    // A chain from an untrusted CA.
    let c = e.challenge(A, CH).await;
    let chain = Pki::new().chain(&key, description(&c, 1, PKG));
    let r = e.refused(A, CH, register_call(&key, chain)).await;
    assert!(matches!(r, Reject::Attestation(_)), "{r:?}");

    // A revoked leaf (serial 3); a fresh host, since the verifier caches the list for 24 h.
    let e = env();
    e.revoked
        .0
        .lock()
        .unwrap()
        .push(("3".into(), "REVOKED".into()));
    let c = e.challenge(A, CH).await;
    let chain = e.pki.chain(&key, description(&c, 1, PKG));
    let r = e.refused(A, CH, register_call(&key, chain)).await;
    assert!(
        matches!(r, Reject::Attestation(AttError::Revoked(_))),
        "{r:?}"
    );
    assert_eq!(
        e.reg
            .handle(&A, CH, RegistrationCall::Challenge)
            .await
            .map(|_| ()),
        Ok(())
    );
}

#[tokio::test]
async fn a_second_registration_is_unauthorized_and_changes_nothing() {
    let e = env();
    let key = p256_key();
    let RegistrationReply::Pending { fingerprint } = e.register_ok(&key).await else {
        panic!("expected pending");
    };
    let second = p256_key();
    let chain = e.pki.chain(&second, description(&[4; 32], 1, PKG));
    for call in [RegistrationCall::Challenge, register_call(&second, chain)] {
        assert_eq!(
            e.call(A, CH, call.clone()).await,
            Err(Reject::AlreadyRegistered)
        );
        assert_eq!(e.reg.handle(&A, CH, call).await, Err(Unauthorized));
    }
    let mut p = e.pending.lock().unwrap();
    let (mut prompt, mut store) = (Prompt::default(), Store::default());
    assert_eq!(
        p.confirm(&A, &mut prompt, &mut store, &|_| true),
        Ok(fingerprint)
    );
}

#[tokio::test]
async fn a_strongbox_attestation_reaches_the_prompt_and_store_as_verified_strongbox() {
    let e = env();
    let key = p256_key();
    e.register_at(&key, 2).await;
    let mut p = e.pending.lock().unwrap();
    let (mut prompt, mut store) = (Prompt::default(), Store::default());
    p.confirm(&A, &mut prompt, &mut store, &|_| true).unwrap();
    assert_eq!(prompt.0, [(ClaimedSecurityLevel::StrongBox, true)]);
    assert_eq!(store.0.len(), 1);
    assert!(store.0[0].attestation_verified);
    assert_eq!(store.0[0].claimed_level, ClaimedSecurityLevel::StrongBox);
}

#[tokio::test]
async fn a_registered_but_unconfirmed_session_is_still_pending_and_gated() {
    let e = env();
    assert!(gate(DeviceState::Pending, METHOD_REGISTER_APPROVAL_KEY).is_ok());
    e.register_ok(&p256_key()).await;
    // Real state: registered, not confirmed, so still pending (never trusted).
    let state = {
        let p = e.pending.lock().unwrap();
        assert!(p.is_pending(&A) && p.is_registered(&A));
        p.state(&A).expect("session A is pending")
    };
    assert_eq!(state, DeviceState::Pending);
    assert!(gate(state, METHOD_HOST_INFO).is_ok());
    assert_eq!(gate(state, "session.list"), Err(Unauthorized));
}

#[tokio::test]
async fn concurrent_registrations_for_one_session_store_exactly_one_key() {
    // A session holds one challenge at a time (one per device on any channel), so two calls can
    // never both carry a valid, unspent challenge: both present the one issued, the single-use
    // consume lets exactly one through, and `PendingDevices::register` is the second line.
    let e = env();
    let (k1, k2) = (p256_key(), p256_key());
    let c = e.challenge(A, CH).await;
    let c1 = e.pki.chain(&k1, description(&c, 1, PKG));
    let c2 = e.pki.chain(&k2, description(&c, 1, PKG));
    let (r1, r2) = tokio::join!(
        e.call(A, CH, register_call(&k1, c1)),
        e.call(A, CH, register_call(&k2, c2)),
    );
    let (winner, loser) = match (r1, r2) {
        (Ok(w), Err(l)) => ((w, &k1), l),
        (Err(l), Ok(w)) => ((w, &k2), l),
        other => panic!("expected exactly one success, got {other:?}"),
    };
    assert!(matches!(
        loser,
        Reject::Attestation(AttError::Challenge(ChallengeError::NotIssued))
    ));
    let expected = ApprovalKey::from_sec1(winner.1.public_key_raw()).unwrap();
    assert_eq!(
        winner.0,
        RegistrationReply::Pending {
            fingerprint: expected.fingerprint()
        }
    );
    let mut p = e.pending.lock().unwrap();
    let (mut prompt, mut store) = (Prompt::default(), Store::default());
    p.confirm(&A, &mut prompt, &mut store, &|_| true).unwrap();
    assert_eq!(store.0.len(), 1);
    assert!(store.0[0].attestation_verified);
    assert_eq!(
        store.0[0].claimed_level,
        ClaimedSecurityLevel::TrustedEnvironment
    );
    assert_eq!(store.0[0].approval_key, expected);
}

#[tokio::test]
async fn a_repeat_challenge_replaces_the_previous_one() {
    let e = env();
    let key = p256_key();
    let old = e.challenge(A, CH).await;
    let new = e.challenge(A, CH).await;
    assert_ne!(old, new);
    let chain = e.pki.chain(&key, description(&old, 1, PKG));
    let r = e.refused(A, CH, register_call(&key, chain)).await;
    assert!(matches!(
        r,
        Reject::Attestation(AttError::Challenge(ChallengeError::Mismatch))
    ));
    // A challenge for another channel replaces it too: one challenge per device.
    let other = e.challenge(A, "other").await;
    let chain = e.pki.chain(&key, description(&new, 1, PKG));
    let r = e.refused(A, CH, register_call(&key, chain)).await;
    assert!(matches!(
        r,
        Reject::Attestation(AttError::Challenge(ChallengeError::NotIssued))
    ));
    let chain = e.pki.chain(&key, description(&other, 1, PKG));
    e.call(A, "other", register_call(&key, chain))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_full_challenge_store_is_unauthorized_and_recovers_after_the_ttl() {
    let e = env_with(2);
    e.pending.lock().unwrap().admit(grant(B)).unwrap();
    // Another holder fills one slot directly (the registrar alone cannot: its pending set is no
    // larger than the store), A takes the other.
    e.challenges.issue("other-device", "other").unwrap();
    e.challenge(A, CH).await;
    // The store is at capacity: B gets nothing, and nothing is stored for B.
    assert_eq!(
        e.reg.handle(&B, "ch-b", RegistrationCall::Challenge).await,
        Err(Unauthorized)
    );
    assert_eq!(
        e.call(B, "ch-b", RegistrationCall::Challenge).await,
        Err(Reject::Challenge(ChallengeError::Full))
    );
    e.assert_no_trace(B);
    *e.clock.0.lock().unwrap() += Duration::from_secs(301);
    e.challenge(B, "ch-b").await;
}

/// The capacity check is a misconfiguration guard only: a dropped session's challenge stays in
/// the shared store until its TTL, so the next pending device can be refused. That fails closed
/// and recovers after the TTL.
#[tokio::test]
async fn a_dropped_sessions_challenge_blocks_the_next_device_until_the_ttl() {
    let e = env_with(1);
    e.challenge(A, CH).await;
    e.pending.lock().unwrap().drop_session(&A);
    e.pending.lock().unwrap().admit(grant(B)).unwrap();
    assert_eq!(
        e.reg.handle(&B, "ch-b", RegistrationCall::Challenge).await,
        Err(Unauthorized)
    );
    assert_eq!(
        e.call(B, "ch-b", RegistrationCall::Challenge).await,
        Err(Reject::Challenge(ChallengeError::Full))
    );
    e.assert_no_trace(B);
    *e.clock.0.lock().unwrap() += Duration::from_secs(301);
    e.challenge(B, "ch-b").await;
}

#[test]
fn the_registrar_refuses_a_poisoned_pending_lock_at_construction() {
    let clock = Arc::new(TestClock(Mutex::new(SystemTime::from(date_time_ymd(
        2030, 1, 1,
    )))));
    let verifier = Verifier::with_roots(
        Vec::new(),
        Box::new(Src(Mutex::new(Vec::new()), Default::default())),
        clock.clone(),
    );
    let store = ChallengeStore::new(clock, Duration::from_secs(300), 4).unwrap();
    let pending = Arc::new(Mutex::new(PendingDevices::new(4)));
    poison(&pending);
    let expected = ExpectedApp {
        package_name: PKG.into(),
        cert_digests: vec![DIGEST],
    };
    assert_eq!(
        Registrar::new(Arc::new(verifier), Arc::new(store), expected, pending).err(),
        Some(RegistrarError::Poisoned)
    );
}

/// Each size bound is inclusive: input exactly at the limit passes the size check and is
/// refused later, for a different reason, without a panic.
#[tokio::test]
async fn inputs_exactly_at_the_size_bounds_pass_the_size_check() {
    let e = env();
    let key = p256_key();
    let spki = key.subject_public_key_info();
    let call = |spki: Vec<u8>, chain: Vec<Vec<u8>>| RegistrationCall::Register {
        algorithm: ALGORITHM.into(),
        spki_der: spki,
        chain_der: chain,
        label: "Pixel".into(),
    };
    let cases = [
        (
            "max certs",
            call(spki.clone(), vec![vec![0; 8]; MAX_CHAIN_CERTS]),
        ),
        (
            "max cert bytes",
            call(spki.clone(), vec![vec![0; MAX_CERT_BYTES]]),
        ),
        ("empty chain", call(spki.clone(), Vec::new())),
    ];
    for (name, bad) in cases {
        let r = e.refused(A, CH, bad).await;
        assert!(matches!(r, Reject::Attestation(_)), "{name}: {r:?}");
    }
    let r = e
        .refused(A, CH, call(vec![0x30; MAX_SPKI_BYTES], Vec::new()))
        .await;
    assert_eq!(r, Reject::BadKey, "max spki bytes");
}

#[test]
fn capability_and_debug_output_carry_no_secrets() {
    assert_eq!(capabilities(), [CAPABILITY]);
    assert_eq!(CAPABILITY, "approval-key-registration/provisional-1");
    let call = RegistrationCall::Register {
        algorithm: ALGORITHM.into(),
        spki_der: vec![0xAB; 4],
        chain_der: vec![vec![0xCD; 4]],
        label: "x".into(),
    };
    let shown = format!("{call:?}");
    assert!(shown.contains("4 bytes") && !shown.contains("171") && !shown.contains("205"));
    assert_eq!(Unauthorized.to_string(), "unauthorized");
}

#[test]
fn reply_debug_hides_the_challenge_but_may_show_the_fingerprint() {
    let shown = format!("{:?}", RegistrationReply::Challenge([0xAB; 32]));
    assert_eq!(shown, "Challenge(<32 bytes>)");
    let fingerprint = ApprovalKey::from_sec1(&[[4u8].as_slice(), &[0x11; 64]].concat())
        .unwrap()
        .fingerprint();
    let shown = format!("{:?}", RegistrationReply::Pending { fingerprint });
    assert_eq!(shown, format!("Pending {{ fingerprint: {fingerprint:?} }}"));
}

#[test]
fn the_registrar_refuses_a_challenge_store_smaller_than_the_pending_set() {
    let build = |challenges: usize, pending: usize| {
        let clock = Arc::new(TestClock(Mutex::new(SystemTime::from(date_time_ymd(
            2030, 1, 1,
        )))));
        let verifier = Verifier::with_roots(
            Vec::new(),
            Box::new(Src(Mutex::new(Vec::new()), Default::default())),
            clock.clone(),
        );
        let store = ChallengeStore::new(clock, Duration::from_secs(300), challenges).unwrap();
        assert_eq!(store.capacity(), challenges);
        let pending = PendingDevices::new(pending);
        let expected = ExpectedApp {
            package_name: PKG.into(),
            cert_digests: vec![DIGEST],
        };
        Registrar::new(
            Arc::new(verifier),
            Arc::new(store),
            expected,
            Arc::new(Mutex::new(pending)),
        )
        .err()
    };
    assert_eq!(
        build(3, 4),
        Some(RegistrarError::ChallengeCapacity {
            challenges: 3,
            pending: 4
        })
    );
    assert_eq!(build(4, 4), None);
    assert_eq!(build(5, 4), None);
}

#[tokio::test]
async fn mixed_levels_reach_the_prompt_as_the_lower_level() {
    for (att, km) in [(1u8, 2u8), (2, 1)] {
        let e = env();
        let key = p256_key();
        let c = e.challenge(A, CH).await;
        let chain = e.pki.chain(&key, description_at(&c, att, km, PKG));
        e.call(A, CH, register_call(&key, chain)).await.unwrap();
        let mut p = e.pending.lock().unwrap();
        let (mut prompt, mut store) = (Prompt::default(), Store::default());
        p.confirm(&A, &mut prompt, &mut store, &|_| true).unwrap();
        assert_eq!(
            prompt.0,
            [(ClaimedSecurityLevel::TrustedEnvironment, true)],
            "att {att} km {km}"
        );
        assert_eq!(
            store.0[0].claimed_level,
            ClaimedSecurityLevel::TrustedEnvironment
        );
    }
}

// ---- verification runs between the gate and the store: its failure modes ----

/// A revocation source that runs a hook during verification (after the gate, before the store).
struct Hook(Box<dyn Fn() + Send + Sync>);
impl RevocationSource for Hook {
    fn fetch(&self) -> Result<RevocationList, String> {
        (self.0)();
        Ok(RevocationList::from_entries(Vec::new()))
    }
}

fn env_hook(
    pending: Arc<Mutex<PendingDevices>>,
    hook: Box<dyn Fn() + Send + Sync>,
) -> (Registrar, Pki) {
    let clock = Arc::new(TestClock(Mutex::new(SystemTime::from(date_time_ymd(
        2030, 1, 1,
    )))));
    let pki = Pki::new();
    let verifier = Verifier::with_roots(
        vec![pki.root.der().to_vec()],
        Box::new(Hook(hook)),
        clock.clone(),
    );
    let challenges = Arc::new(ChallengeStore::new(clock, Duration::from_secs(300), 4).unwrap());
    let expected = ExpectedApp {
        package_name: PKG.into(),
        cert_digests: vec![DIGEST],
    };
    let reg = Registrar::new(Arc::new(verifier), challenges, expected, pending).unwrap();
    (reg, pki)
}

async fn hooked_challenge(reg: &Registrar) -> [u8; 32] {
    match reg
        .handle_detailed(&A, CH, RegistrationCall::Challenge)
        .await
    {
        Ok(RegistrationReply::Challenge(c)) => c,
        other => panic!("expected a challenge, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn session_dropped_during_verification_stores_nothing() {
    let pending = Arc::new(Mutex::new(PendingDevices::new(4)));
    pending.lock().unwrap().admit(grant(A)).unwrap();
    let p2 = pending.clone();
    let (reg, pki) = env_hook(
        pending.clone(),
        Box::new(move || p2.lock().unwrap().drop_session(&A)),
    );
    let key = p256_key();
    let c = hooked_challenge(&reg).await;
    let chain = pki.chain(&key, description(&c, 1, PKG));
    let r = reg
        .handle_detailed(&A, CH, register_call(&key, chain.clone()))
        .await;
    assert_eq!(r, Err(Reject::Activation(ActivationError::NotPending)));
    assert_eq!(
        reg.handle(&A, CH, register_call(&key, chain)).await,
        Err(Unauthorized)
    );
    assert!(!pending.lock().unwrap().is_pending(&A));
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_racing_into_pending_during_verification_is_refused() {
    let pending = Arc::new(Mutex::new(PendingDevices::new(4)));
    admit_authenticated(&mut pending.lock().unwrap(), A);
    pending.lock().unwrap().allow_unverified_for_tests();
    let p2 = pending.clone();
    let other = p256_key();
    let other_key = ApprovalKey::from_sec1(other.public_key_raw()).unwrap();
    let racing = other_key.clone();
    let (reg, pki) = env_hook(
        pending.clone(),
        Box::new(move || {
            let request = RegistrationRequest::unverified(
                racing.clone(),
                ClaimedSecurityLevel::StrongBox,
                DeviceLabel::new("y").unwrap(),
            );
            let _ = p2.lock().unwrap().register(&A, request);
        }),
    );
    let key = p256_key();
    let c = hooked_challenge(&reg).await;
    let chain = pki.chain(&key, description(&c, 1, PKG));
    let r = reg
        .handle_detailed(&A, CH, register_call(&key, chain))
        .await;
    assert_eq!(
        r,
        Err(Reject::Activation(ActivationError::AlreadyRegistered))
    );
    // The racing key is the one stored; the refused registration did not replace it.
    let mut p = pending.lock().unwrap();
    let (mut prompt, mut store) = (Prompt::default(), Store::default());
    p.confirm(&A, &mut prompt, &mut store, &|_| true).unwrap();
    assert_eq!(store.0[0].approval_key, other_key);
    assert!(!store.0[0].attestation_verified);
}

#[tokio::test(flavor = "multi_thread")]
async fn panic_in_verification_is_unauthorized_and_stores_nothing() {
    let pending = Arc::new(Mutex::new(PendingDevices::new(4)));
    pending.lock().unwrap().admit(grant(A)).unwrap();
    let (reg, pki) = env_hook(pending.clone(), Box::new(|| panic!("boom")));
    let key = p256_key();
    let c = hooked_challenge(&reg).await;
    let chain = pki.chain(&key, description(&c, 1, PKG));
    let r = reg
        .handle_detailed(&A, CH, register_call(&key, chain.clone()))
        .await;
    assert_eq!(r, Err(Reject::Task));
    assert_eq!(
        reg.handle(&A, CH, register_call(&key, chain)).await,
        Err(Unauthorized)
    );
    assert!(!pending.lock().unwrap().is_registered(&A));
}

/// The state of a possibly poisoned pending set, read the way a test may.
fn registered_despite_poison(pending: &Mutex<PendingDevices>) -> (bool, bool) {
    let p = pending.lock().unwrap_or_else(|e| e.into_inner());
    (p.is_pending(&A), p.is_registered(&A))
}

fn poison(pending: &Arc<Mutex<PendingDevices>>) {
    let p = pending.clone();
    let _ = std::thread::spawn(move || {
        let _guard = p.lock().unwrap();
        panic!("poison");
    })
    .join();
    assert!(pending.is_poisoned());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_poisoned_pending_lock_is_unauthorized_and_stores_nothing() {
    let e = env();
    let key = p256_key();
    let c = e.challenge(A, CH).await;
    let chain = e.pki.chain(&key, description(&c, 1, PKG));
    poison(&e.pending);
    for call in [RegistrationCall::Challenge, register_call(&key, chain)] {
        assert_eq!(
            e.call(A, CH, call.clone()).await,
            Err(Reject::Poisoned),
            "{call:?}"
        );
        assert_eq!(e.reg.handle(&A, CH, call).await, Err(Unauthorized));
    }
    assert_eq!(registered_despite_poison(&e.pending), (true, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_poisoned_during_verification_stores_nothing() {
    let pending = Arc::new(Mutex::new(PendingDevices::new(4)));
    pending.lock().unwrap().admit(grant(A)).unwrap();
    let p2 = pending.clone();
    let (reg, pki) = env_hook(pending.clone(), Box::new(move || poison(&p2)));
    let key = p256_key();
    let c = hooked_challenge(&reg).await;
    let chain = pki.chain(&key, description(&c, 1, PKG));
    let r = reg
        .handle_detailed(&A, CH, register_call(&key, chain))
        .await;
    assert_eq!(r, Err(Reject::Poisoned));
    assert_eq!(registered_despite_poison(&pending), (true, false));
}

#[tokio::test]
async fn connection_attestation_refusals_and_binding() {
    use gentle_remote_attestation::AuthzError::*;
    use p256::{ecdsa::SigningKey, pkcs8::DecodePrivateKey};
    use std::sync::atomic::Ordering::Relaxed;

    for (case, expected) in [
        ("valid", Ok(RegistrationReply::ConnectionBound)),
        ("app", Err(Reject::Authz(PackageName))),
        (
            "mismatch",
            Err(Reject::Attestation(AttError::Challenge(
                ChallengeError::Mismatch,
            ))),
        ),
        (
            "replay",
            Err(Reject::Attestation(AttError::Challenge(
                ChallengeError::NotIssued,
            ))),
        ),
        (
            "other channel",
            Err(Reject::Attestation(AttError::Challenge(
                ChallengeError::NotIssued,
            ))),
        ),
        (
            "expired",
            Err(Reject::Attestation(AttError::Challenge(
                ChallengeError::Expired,
            ))),
        ),
        ("spki", Err(Reject::Authz(KeyMismatch))),
        (
            "software attestation",
            Err(Reject::Authz(AttestationSecurityLevel)),
        ),
        (
            "software keymaster",
            Err(Reject::Authz(KeymasterSecurityLevel)),
        ),
        ("auth-bound", Err(Reject::Authz(ConnectionAuthentication))),
        (
            "unlock required",
            Err(Reject::Authz(ConnectionAuthentication)),
        ),
        (
            "software unlock required",
            Err(Reject::Authz(ConnectionAuthentication)),
        ),
        ("unlocked boot", Err(Reject::Authz(UnverifiedBoot))),
        ("unverified boot", Err(Reject::Authz(UnverifiedBoot))),
        (
            "unavailable",
            Err(Reject::Attestation(AttError::NoFreshRevocationList {
                detail: "test source unavailable".into(),
            })),
        ),
        (
            "stale",
            Err(Reject::Attestation(AttError::NoFreshRevocationList {
                detail: "test source unavailable".into(),
            })),
        ),
        ("revoked", Err(Reject::Attestation(AttError::Revoked(0)))),
    ] {
        let e = env();
        e.pending.lock().unwrap().drop_session(&A);
        e.pending.lock().unwrap().admit(grant(A)).unwrap();
        let approval = p256_key();
        if case == "stale" {
            e.register_ok(&approval).await;
            *e.clock.0.lock().unwrap() += Duration::from_secs(24 * 60 * 60 + 1);
        }
        e.revoked
            .1
            .store(matches!(case, "stale" | "unavailable"), Relaxed);
        if case == "revoked" {
            e.revoked
                .0
                .lock()
                .unwrap()
                .push(("3".into(), "REVOKED".into()));
        }
        let Ok(RegistrationReply::ConnectionChallenge(mut challenge)) =
            e.call(A, CH, RegistrationCall::ConnectionChallenge).await
        else {
            panic!("expected connection challenge");
        };
        if case == "expired" {
            *e.clock.0.lock().unwrap() += Duration::from_secs(300);
        }
        if case == "mismatch" {
            challenge[0] ^= 1;
        }
        let leaf = p256_key();
        let signer = if case == "spki" {
            connection_keys::signing_key(2)
        } else {
            SigningKey::from_pkcs8_der(&leaf.serialize_der()).unwrap()
        };
        let spki = connection_keys::public_key(&signer);
        let boot = tlv(
            0x30,
            &[
                tlv(4, &[5; 32]),
                tlv(1, &[if case == "unlocked boot" { 0 } else { 0xFF }]),
                tlv(10, &[u8::from(case == "unverified boot")]),
            ]
            .concat(),
        );
        let mut fields = vec![(1, tlv(0x31, &int(2))), (2, int(3)), (10, int(1))];
        if case == "auth-bound" {
            fields.extend([(504, int(1)), (505, int(0))]);
        } else {
            fields.push((503, tlv(5, &[])));
        }
        if case == "unlock required" {
            fields.push((509, tlv(5, &[])));
        }
        fields.extend([(702, int(0)), (704, boot)]);
        let call = |pkg| {
            let mut software = vec![(709, tlv(4, &app_id(pkg)))];
            if case == "software unlock required" {
                software.push((509, tlv(5, &[])));
            }
            RegistrationCall::BindConnection {
                spki_der: spki.as_bytes().to_vec(),
                proof_der: connection_keys::proof(&signer, &A),
                chain_der: e.pki.chain(
                    &leaf,
                    key_description(
                        &challenge,
                        u8::from(case != "software attestation"),
                        u8::from(case != "software keymaster"),
                        list(&software),
                        list(&fields),
                    ),
                ),
            }
        };
        if case == "replay" {
            assert_eq!(
                e.call(A, CH, call("wrong.app")).await,
                Err(Reject::Authz(PackageName))
            );
        }
        let channel = if case == "other channel" { "wrong" } else { CH };
        let pkg = if case == "app" { "wrong.app" } else { PKG };
        assert_eq!(e.call(A, channel, call(pkg)).await, expected, "{case}");
        if case == "valid" {
            // A production-attested connection key alone cannot be confirmed.
            e.assert_no_trace(A);
        }

        if !matches!(case, "stale" | "unavailable" | "revoked") {
            e.register_ok(&approval).await;
        }
        let mut pending = e.pending.lock().unwrap();
        let (mut prompt, mut store) = (Prompt::default(), Store::default());
        let confirmed = pending.confirm(&A, &mut prompt, &mut store, &|_| true);
        if case == "valid" {
            assert!(confirmed.is_ok());
            assert_eq!(store.0[0].device_key, spki);
        } else {
            let reason = if matches!(case, "unavailable" | "revoked") {
                ActivationError::NotRegistered
            } else {
                ActivationError::MissingDeviceKey
            };
            assert_eq!(confirmed, Err(reason), "{case}");
            assert!(pending.is_pending(&A));
            assert!(prompt.0.is_empty() && store.0.is_empty());
        }
    }
}
