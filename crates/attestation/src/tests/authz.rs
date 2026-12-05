//! T19 (S3, S16, S23): KeyDescription authorization checks over synthetic DER.
//! Schema: <https://source.android.com/docs/security/features/keystore/attestation#schema>.
//! No real device KeyDescription is committed in the spike evidence, so there is no device fixture.

use rcgen::KeyPair;

use super::*;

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
    let body = inner;
    let len = tlv(0, body);
    [tag, len[1..].to_vec()].concat()
}

const PKG: &str = "app.gentle.mobile";
const DIGEST: [u8; 32] = [7; 32];

fn app_id(pkg: &str, digest: [u8; 32]) -> Vec<u8> {
    let info = tlv(0x30, &[tlv(4, pkg.as_bytes()), int(1)].concat());
    tlv(
        0x30,
        &[tlv(0x31, &info), tlv(0x31, &tlv(4, &digest))].concat(),
    )
}

/// A hardwareEnforced list; `None` fields are omitted. Defaults are the valid ones.
struct Auth(Vec<(u32, Vec<u8>)>);

fn good_auth() -> Auth {
    Auth(vec![
        (1, tlv(0x31, &int(2))),
        (2, int(3)),
        (10, int(1)),
        (504, int(1)),
        (505, int(0)),
        (704, boot(0, 0xFF)),
    ])
}

/// RootOfTrust `{ verifiedBootKey, deviceLocked, verifiedBootState }`.
fn boot(state: u8, locked: u8) -> Vec<u8> {
    let body = [tlv(4, &[5; 32]), tlv(1, &[locked]), tlv(10, &[state])].concat();
    tlv(0x30, &body)
}

/// The softwareEnforced list a real device produces: only the keystore-inserted app id.
fn good_sw() -> Auth {
    Auth(vec![(709, tlv(4, &app_id(PKG, DIGEST)))])
}

impl Auth {
    fn set(mut self, n: u32, v: Option<Vec<u8>>) -> Self {
        self.0.retain(|(t, _)| *t != n);
        self.0.extend(v.map(|v| (n, v)));
        self
    }
    fn der(&self) -> Vec<u8> {
        let body: Vec<u8> = self.0.iter().flat_map(|(n, v)| explicit(*n, v)).collect();
        tlv(0x30, &body)
    }
}

fn description(version: u8, att: u8, km: u8, software: &Auth, hardware: &Auth) -> Vec<u8> {
    let body = [
        int(version),
        tlv(10, &[att]),
        int(4),
        tlv(10, &[km]),
        tlv(4, b"challenge"),
        tlv(4, b""),
        software.der(),
        hardware.der(),
    ]
    .concat();
    tlv(0x30, &body)
}

fn expected() -> ExpectedApp {
    ExpectedApp {
        package_name: PKG.into(),
        cert_digests: vec![[1; 32], DIGEST],
    }
}

fn spki() -> Vec<u8> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let point = key.public_key_raw().to_vec();
    let alg = [
        tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1]),
        tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]),
    ]
    .concat();
    let bits = [vec![0], point].concat();
    tlv(0x30, &[tlv(0x30, &alg), tlv(3, &bits)].concat())
}

fn run(extension: Vec<u8>, spki: &[u8], reg: &[u8]) -> Result<KeyProperties, AuthzError> {
    let attested = Attested {
        extension,
        leaf_spki_der: spki.to_vec(),
    };
    verify_key_properties(&attested, &expected(), reg)
}

fn with_sw(sw: Auth, hw: Auth) -> Result<KeyProperties, AuthzError> {
    let k = spki();
    run(description(4, 1, 1, &sw, &hw), &k, &k)
}

fn with(hw: Auth) -> Result<KeyProperties, AuthzError> {
    with_sw(good_sw(), hw)
}

#[test]
fn valid_key_is_accepted_and_reports_the_lower_level() {
    let k = spki();
    let ok = |att, km| run(description(4, att, km, &good_sw(), &good_auth()), &k, &k);
    let p = ok(2, 1).unwrap();
    assert_eq!(p.security_level, SecurityLevel::TrustedEnvironment);
    assert_eq!(ok(2, 2).unwrap().security_level, SecurityLevel::StrongBox);
    assert_eq!(p.attestation_version, 4);
    // Version 3 (keymaster 4), unknown tags and a password-only auth type are tolerated.
    let hw = good_auth()
        .set(504, Some(int(2)))
        .set(600, Some(int(9)))
        .set(5, Some(tlv(0x31, &int(4))));
    assert!(run(description(3, 1, 1, &good_sw(), &hw), &k, &k).is_ok());
}

#[test]
fn software_security_levels_are_rejected() {
    let (k, hw) = (spki(), good_auth());
    let sw = Auth(vec![]);
    let r = |a, m| run(description(4, a, m, &sw, &hw), &k, &k);
    assert_eq!(r(0, 1), Err(AuthzError::AttestationSecurityLevel));
    assert_eq!(r(1, 0), Err(AuthzError::KeymasterSecurityLevel));
    assert_eq!(r(3, 1), Err(AuthzError::AttestationSecurityLevel)); // SelfSigned
}

#[test]
fn old_versions_are_rejected() {
    let (k, hw) = (spki(), good_auth());
    let r = run(description(2, 1, 1, &Auth(vec![]), &hw), &k, &k);
    assert_eq!(r, Err(AuthzError::UnsupportedVersion));
}

#[test]
fn key_must_be_authentication_bound_per_use() {
    let nar = Some(tlv(5, &[]));
    assert_eq!(
        with(good_auth().set(503, nar)),
        Err(AuthzError::NoAuthRequired)
    );
    assert_eq!(
        with(good_auth().set(504, None)),
        Err(AuthzError::UserAuthType)
    );
    assert_eq!(
        with(good_auth().set(504, Some(int(0)))),
        Err(AuthzError::UserAuthType)
    );
    assert_eq!(
        with(good_auth().set(505, Some(int(30)))),
        Err(AuthzError::AuthTimeout)
    );
    assert!(with(good_auth().set(505, None)).is_ok());
}

#[test]
fn wrong_app_id_or_certificate_digest_is_rejected() {
    let id = |p, d| Auth(vec![(709, tlv(4, &app_id(p, d)))]);
    let sw = |a| with_sw(a, good_auth());
    assert_eq!(sw(id("evil.app", DIGEST)), Err(AuthzError::PackageName));
    assert_eq!(sw(id(PKG, [9; 32])), Err(AuthzError::CertDigest));
    assert_eq!(sw(Auth(vec![])), Err(AuthzError::PackageName));
}

#[test]
fn app_id_in_hardware_is_accepted_and_needs_no_boot_state() {
    let app = (709, tlv(4, &app_id(PKG, DIGEST)));
    let mut hw = good_auth().set(704, None);
    hw.0.push(app);
    assert!(with_sw(Auth(vec![]), hw).is_ok());
}

#[test]
fn software_app_id_needs_a_verified_locked_boot() {
    let rot = |v: Option<Vec<u8>>| with(good_auth().set(704, v));
    let bad = Err(AuthzError::UnverifiedBoot);
    assert_eq!(rot(Some(boot(0, 0))), bad); // unlocked
    assert_eq!(rot(Some(boot(1, 0xFF))), bad); // SelfSigned
    assert_eq!(rot(Some(boot(2, 0xFF))), bad); // Unverified
    assert_eq!(rot(None), bad);
    assert_eq!(rot(Some(tlv(0x30, &[]))), bad);
    assert_eq!(rot(Some(tlv(4, &[0]))), bad);
    // rootOfTrust only in softwareEnforced does not count.
    let sw = good_sw().set(704, Some(boot(0, 0xFF)));
    assert_eq!(with_sw(sw, good_auth().set(704, None)), bad);
}

#[test]
fn wrong_purpose_algorithm_or_curve_is_rejected() {
    let purpose = |ps: &[u8]| {
        Some(tlv(
            0x31,
            &ps.iter().flat_map(|p| int(*p)).collect::<Vec<_>>(),
        ))
    };
    for ps in [&[3u8][..], &[2, 3], &[2, 1], &[]] {
        assert_eq!(
            with(good_auth().set(1, purpose(ps))),
            Err(AuthzError::Purpose),
            "{ps:?}"
        );
    }
    assert_eq!(with(good_auth().set(1, None)), Err(AuthzError::Purpose));
    assert_eq!(
        with(good_auth().set(2, Some(int(1)))), // RSA
        Err(AuthzError::Algorithm)
    );
    assert_eq!(
        with(good_auth().set(10, Some(int(2)))), // P-384
        Err(AuthzError::Curve)
    );
}

#[test]
fn mismatched_or_non_p256_key_is_rejected() {
    let (a, b) = (spki(), spki());
    let d = description(4, 1, 1, &good_sw(), &good_auth());
    assert_eq!(run(d.clone(), &a, &b), Err(AuthzError::KeyMismatch));
    assert_eq!(run(d.clone(), &a, &[1, 2, 3]), Err(AuthzError::KeyMismatch));
    assert_eq!(run(d, &[], &[]), Err(AuthzError::KeyMismatch));
}

#[test]
fn properties_only_in_software_enforced_do_not_count() {
    let k = spki();
    // Everything valid is in softwareEnforced; hardwareEnforced is empty.
    let d = description(4, 1, 1, &good_auth(), &Auth(vec![]));
    assert_eq!(run(d, &k, &k), Err(AuthzError::Purpose));
    // A bad value in softwareEnforced does not poison a good hardwareEnforced.
    let sw = good_sw()
        .set(505, Some(int(30)))
        .set(503, Some(tlv(5, &[])));
    assert!(run(description(4, 1, 1, &sw, &good_auth()), &k, &k).is_ok());
    // The weaker setting is missing from hardware, even if software says it is there.
    let hw = good_auth().set(504, None);
    let sw = Auth(vec![(504, int(1))]);
    assert_eq!(
        run(description(4, 1, 1, &sw, &hw), &k, &k),
        Err(AuthzError::UserAuthType)
    );
}

#[test]
fn duplicate_tags_and_trailing_bytes_are_rejected() {
    let k = spki();
    let mut dup = good_auth();
    dup.0.push((2, int(3)));
    assert_eq!(with(dup), Err(AuthzError::Malformed));
    let mut d = description(4, 1, 1, &good_sw(), &good_auth());
    d.push(0);
    assert_eq!(run(d, &k, &k), Err(AuthzError::Malformed));
}

#[test]
fn parser_never_panics_on_random_or_mutated_input() {
    let k = spki();
    let valid = description(4, 1, 1, &good_sw(), &good_auth());
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for i in 0..10_000 {
        let input: Vec<u8> = if i % 2 == 0 {
            (0..next() % 300).map(|_| next() as u8).collect()
        } else {
            let mut v = valid.clone();
            for _ in 0..1 + next() % 4 {
                let at = (next() as usize) % v.len();
                v[at] = next() as u8;
            }
            v.truncate(1 + (next() as usize) % v.len());
            v
        };
        let _ = run(input, &k, &k);
    }
}
