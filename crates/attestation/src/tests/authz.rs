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
    app_id_of(&[pkg], &[digest], &[])
}

/// `extra` is appended inside the outer sequence.
fn app_id_of(pkgs: &[&str], digests: &[[u8; 32]], extra: &[u8]) -> Vec<u8> {
    let infos: Vec<u8> = pkgs
        .iter()
        .flat_map(|p| tlv(0x30, &[tlv(4, p.as_bytes()), int(1)].concat()))
        .collect();
    let ds: Vec<u8> = digests.iter().flat_map(|d| tlv(4, d)).collect();
    tlv(
        0x30,
        &[tlv(0x31, &infos), tlv(0x31, &ds), extra.to_vec()].concat(),
    )
}

fn sw_id(id: Vec<u8>) -> Auth {
    Auth(vec![(709, tlv(4, &id))])
}

/// A hardwareEnforced list; `None` fields are omitted. Defaults are the valid ones.
struct Auth(Vec<(u32, Vec<u8>)>);

fn good_auth() -> Auth {
    Auth(vec![
        (1, tlv(0x31, &int(2))),
        (2, int(3)),
        (10, int(1)),
        (702, int(0)),
        (504, int(1)),
        (505, int(0)),
        (704, boot(0, 0xFF)),
    ])
}

/// RootOfTrust `{ verifiedBootKey, deviceLocked, verifiedBootState }`.
fn boot(state: u8, locked: u8) -> Vec<u8> {
    boot_with(state, locked, &[])
}

fn boot_with(state: u8, locked: u8, tail: &[u8]) -> Vec<u8> {
    let body = [
        tlv(4, &[5; 32]),
        tlv(1, &[locked]),
        tlv(10, &[state]),
        tail.to_vec(),
    ]
    .concat();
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
    description_ext(version, att, km, software, hardware, &[])
}

/// `extra` is appended inside the KeyDescription sequence.
fn description_ext(
    version: u8,
    att: u8,
    km: u8,
    software: &Auth,
    hardware: &Auth,
    extra: &[u8],
) -> Vec<u8> {
    let body = [
        int(version),
        tlv(10, &[att]),
        int(4),
        tlv(10, &[km]),
        tlv(4, b"challenge"),
        tlv(4, b""),
        software.der(),
        hardware.der(),
        extra.to_vec(),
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
    let curve = tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]);
    ec_spki(&curve, key.public_key_raw())
}

fn ec_spki(curve_oid: &[u8], point: &[u8]) -> Vec<u8> {
    let alg = [
        tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1]),
        curve_oid.to_vec(),
    ]
    .concat();
    let bits = [vec![0], point.to_vec()].concat();
    tlv(0x30, &[tlv(0x30, &alg), tlv(3, &bits)].concat())
}

fn p384_spki() -> Vec<u8> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    ec_spki(&tlv(6, &[0x2B, 0x81, 0x04, 0, 0x22]), key.public_key_raw())
}

/// A well-formed RSA SPKI (rsaEncryption, NULL parameters).
fn rsa_spki() -> Vec<u8> {
    let alg = [
        tlv(6, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1]),
        tlv(5, &[]),
    ]
    .concat();
    let key = tlv(0x30, &[tlv(2, &[0, 0xC5, 1, 2, 3]), int(3)].concat());
    tlv(
        0x30,
        &[tlv(0x30, &alg), tlv(3, &[vec![0], key].concat())].concat(),
    )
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
    // Version 3 (keymaster 4), unknown tags and a fingerprint-only auth type (2; password is 1) are tolerated.
    let hw = good_auth()
        .set(504, Some(int(2)))
        .set(600, Some(int(9)))
        .set(5, Some(tlv(0x31, &int(4))));
    assert!(run(description(3, 1, 1, &good_sw(), &hw), &k, &k).is_ok());
}

#[test]
fn the_proof_carries_the_registration_keys_point_and_the_level() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let curve = tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]);
    let k = ec_spki(&curve, key.public_key_raw());
    let p = run(description(4, 2, 2, &good_sw(), &good_auth()), &k, &k).unwrap();
    assert_eq!(p.verified.sec1()[..], *key.public_key_raw());
    assert_eq!(p.verified.security_level(), SecurityLevel::StrongBox);
    assert_eq!(p.verified.security_level(), p.security_level);
    // The Debug output is exactly the level: no key byte, as a list or as hex.
    let dbg = format!("{:?}", p.verified);
    assert_eq!(dbg, "VerifiedKey { level: StrongBox, .. }");
    assert!(!dbg.contains(&format!("{:?}", key.public_key_raw())));
    let hex: String = key
        .public_key_raw()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!dbg.to_lowercase().contains(&hex));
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
fn app_id_in_hardware_is_accepted_with_a_verified_locked_boot() {
    let app = (709, tlv(4, &app_id(PKG, DIGEST)));
    let mut hw = good_auth();
    hw.0.push(app.clone());
    assert!(with_sw(Auth(vec![]), hw).is_ok());
    // A hardware app id on an unlocked or unverified device is no longer enough.
    for root in [None, Some(boot(0, 0)), Some(boot(2, 0xFF))] {
        let mut hw = good_auth().set(704, root);
        hw.0.push(app.clone());
        assert_eq!(with_sw(Auth(vec![]), hw), Err(AuthzError::UnverifiedBoot));
    }
}

#[test]
fn key_must_be_generated_in_hardware() {
    assert_eq!(
        with(good_auth().set(702, Some(int(2)))), // IMPORTED
        Err(AuthzError::NotGenerated)
    );
    assert_eq!(
        with(good_auth().set(702, Some(int(1)))), // DERIVED
        Err(AuthzError::NotGenerated)
    );
    assert_eq!(
        with(good_auth().set(702, None)),
        Err(AuthzError::NotGenerated)
    );
    // GENERATED only in softwareEnforced does not count.
    let sw = good_sw().set(702, Some(int(0)));
    assert_eq!(
        with_sw(sw, good_auth().set(702, None)),
        Err(AuthzError::NotGenerated)
    );
}

#[test]
fn trailing_data_and_non_minimal_integers_are_rejected() {
    let k = spki();
    let bad = Err(AuthzError::Malformed);
    // Inside the KeyDescription sequence, after the eighth field.
    let d = description_ext(4, 1, 1, &good_sw(), &good_auth(), &int(0));
    assert_eq!(run(d, &k, &k), bad);
    // Inside AttestationApplicationId, after the digest set.
    let sw = |id| with_sw(sw_id(id), good_auth());
    assert_eq!(sw(app_id_of(&[PKG], &[DIGEST], &int(0))), bad);
    // Inside the package info.
    let info = tlv(0x30, &[tlv(4, PKG.as_bytes()), int(1), int(0)].concat());
    let id = tlv(
        0x30,
        &[tlv(0x31, &info), tlv(0x31, &tlv(4, &DIGEST))].concat(),
    );
    assert_eq!(sw(id), bad);
    // Inside RootOfTrust: the optional hash is fine, anything after it is not.
    let hash = tlv(4, &[8; 32]);
    assert!(with(good_auth().set(704, Some(boot_with(0, 0xFF, &hash)))).is_ok());
    let two = [hash.clone(), int(0)].concat();
    assert_eq!(
        with(good_auth().set(704, Some(boot_with(0, 0xFF, &two)))),
        Err(AuthzError::UnverifiedBoot)
    );
    // Non-minimal INTEGERs: a needless leading 0x00, a needless leading 0xFF.
    assert_eq!(with(good_auth().set(2, Some(tlv(2, &[0, 3])))), bad);
    assert_eq!(with(good_auth().set(505, Some(tlv(2, &[0xFF, 0x80])))), bad);
    // Minimal ones with the same prefixes are accepted: 128 is 00 80, so authTimeout 128 is policy.
    assert_eq!(
        with(good_auth().set(505, Some(tlv(2, &[0, 0x80])))),
        Err(AuthzError::AuthTimeout)
    );
}

#[test]
fn package_version_must_be_a_minimal_integer() {
    let sw = |version: Vec<u8>| {
        let info = tlv(0x30, &[tlv(4, PKG.as_bytes()), version].concat());
        let id = tlv(
            0x30,
            &[tlv(0x31, &info), tlv(0x31, &tlv(4, &DIGEST))].concat(),
        );
        with_sw(sw_id(id), good_auth())
    };
    assert!(sw(int(1)).is_ok());
    assert_eq!(sw(tlv(2, &[0, 1])), Err(AuthzError::Malformed)); // non-minimal
    assert_eq!(sw(tlv(2, &[])), Err(AuthzError::Malformed)); // empty
}

#[test]
fn trailing_data_is_rejected_at_every_nesting_level() {
    let bad = Err(AuthzError::Malformed);
    let junk = int(0);
    // Each EXPLICIT wrapper holds exactly one element: a second element or a stray byte fails
    // (the der crate's `from_der` already rejects trailing data; pinned here).
    let tags: [(u32, Vec<u8>); 4] = [
        (1, tlv(0x31, &int(2))),
        (2, int(3)),
        (503, tlv(5, &[])),
        (702, int(0)),
    ];
    for (n, v) in tags {
        for tail in [junk.clone(), vec![0]] {
            let hw = good_auth().set(n, Some([v.clone(), tail].concat()));
            assert_eq!(with(hw), bad, "hardware tag {n}");
        }
    }
    // The application id wrapper (709), in software and in hardware.
    let id = tlv(4, &app_id(PKG, DIGEST));
    let two = [id.clone(), junk.clone()].concat();
    assert_eq!(with_sw(Auth(vec![(709, two.clone())]), good_auth()), bad);
    let mut hw = good_auth();
    hw.0.push((709, two));
    assert_eq!(with_sw(Auth(vec![]), hw), bad);
    // Bytes after the RootOfTrust SEQUENCE inside its 704 wrapper.
    let after = [boot(0, 0xFF), junk.clone()].concat();
    assert_eq!(
        with(good_auth().set(704, Some(after))),
        Err(AuthzError::UnverifiedBoot)
    );
    // Digest SET: every element is exactly one OCTET STRING, and no stray bytes follow.
    let digests = |ds: Vec<u8>| {
        let info = tlv(0x30, &[tlv(4, PKG.as_bytes()), int(1)].concat());
        let id = tlv(0x30, &[tlv(0x31, &info), tlv(0x31, &ds)].concat());
        with_sw(sw_id(id), good_auth())
    };
    assert!(digests(tlv(4, &DIGEST)).is_ok());
    assert_eq!(
        digests([tlv(4, &DIGEST), junk.clone()].concat()),
        Err(AuthzError::CertDigest)
    );
    assert_eq!(digests([tlv(4, &DIGEST), vec![0]].concat()), bad);
    // After the outer KeyDescription SEQUENCE.
    let k = spki();
    let mut d = description(4, 1, 1, &good_sw(), &good_auth());
    d.extend(&junk);
    assert_eq!(run(d, &k, &k), bad);
}

#[test]
fn app_id_must_be_one_expected_package_with_only_allowed_digests() {
    let id = |pkgs: &[&str], ds: &[[u8; 32]]| with_sw(sw_id(app_id_of(pkgs, ds, &[])), good_auth());
    assert!(id(&[PKG], &[DIGEST, [1; 32]]).is_ok());
    // Shared UID: two packages.
    assert_eq!(
        id(&[PKG, "other.app"], &[DIGEST]),
        Err(AuthzError::PackageName)
    );
    // One known and one unknown signing digest.
    assert_eq!(id(&[PKG], &[DIGEST, [9; 32]]), Err(AuthzError::CertDigest));
    // No digest at all.
    assert_eq!(id(&[PKG], &[]), Err(AuthzError::CertDigest));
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
    // A single trailing element that is not an OCTET STRING hash.
    assert_eq!(rot(Some(boot_with(0, 0xFF, &int(0)))), bad);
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
fn key_must_be_the_same_p256_registration_key() {
    let (a, b) = (spki(), spki());
    let d = description(4, 1, 1, &good_sw(), &good_auth());
    assert!(run(d.clone(), &a, &a).is_ok());
    assert_eq!(run(d.clone(), &a, &b), Err(AuthzError::KeyMismatch));
    assert_eq!(run(d.clone(), &a, &[1, 2, 3]), Err(AuthzError::KeyMismatch));
    // Well-formed non-P-256 keys never match, even identical ones (curve and algorithm OIDs).
    for other in [p384_spki(), rsa_spki()] {
        assert_eq!(run(d.clone(), &other, &other), Err(AuthzError::KeyMismatch));
        assert_eq!(run(d.clone(), &a, &other), Err(AuthzError::KeyMismatch));
        assert_eq!(run(d.clone(), &other, &a), Err(AuthzError::KeyMismatch));
    }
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

/// A list of `extra` unknown unique tags on top of the good one (7 elements).
fn padded(extra: u32) -> Auth {
    let mut hw = good_auth();
    for i in 0..extra {
        hw.0.push((1000 + i, int(0)));
    }
    hw
}

#[test]
fn authorization_list_is_capped_at_128_elements() {
    assert_eq!(good_auth().0.len(), 7);
    assert!(with(padded(121)).is_ok()); // exactly 128
    assert_eq!(with(padded(122)), Err(AuthzError::Malformed)); // 129
    // The cap also applies to softwareEnforced when its app id is read.
    let mut sw = good_sw();
    for i in 0..128 {
        sw.0.push((1000 + i, int(0)));
    }
    assert_eq!(
        with_sw(sw, good_auth().set(709, None)),
        Err(AuthzError::Malformed)
    );
}

#[test]
fn missing_curve_is_accepted_only_with_a_256_bit_hardware_key_size() {
    let no_curve = || good_auth().set(10, None);
    let size = |bits: &[u8]| Some(tlv(2, bits));
    // Keymaster 4 omits ecCurve: keySize 256 (01 00) stands in for it.
    assert!(with(no_curve().set(3, size(&[1, 0]))).is_ok());
    // No curve and no or another key size.
    assert_eq!(with(no_curve()), Err(AuthzError::Curve));
    assert_eq!(
        with(no_curve().set(3, size(&[0, 0x80]))),
        Err(AuthzError::Curve)
    ); // 128
    assert_eq!(
        with(no_curve().set(3, size(&[1, 0x80]))),
        Err(AuthzError::Curve)
    ); // 384
    // A key size only in softwareEnforced does not count.
    let sw = good_sw().set(3, size(&[1, 0]));
    assert_eq!(with_sw(sw, no_curve()), Err(AuthzError::Curve));
    // A present curve must still be P-256, whatever the key size says.
    assert_eq!(
        with(good_auth().set(10, Some(int(2))).set(3, size(&[1, 0]))),
        Err(AuthzError::Curve)
    );
    assert!(with(good_auth().set(3, size(&[1, 0x80]))).is_ok()); // curve 1 wins
    // The fallback is Keymaster 4 only (versions 3 and 4): KeyMint always reports the curve.
    let k = spki();
    let km4 = |v: u8| {
        run(
            description(v, 1, 1, &good_sw(), &no_curve().set(3, size(&[1, 0]))),
            &k,
            &k,
        )
    };
    assert!(km4(3).is_ok());
    assert_eq!(km4(100), Err(AuthzError::Curve));
    assert!(km4(4).is_ok());
    assert_eq!(km4(5), Err(AuthzError::Curve));
    assert_eq!(km4(99), Err(AuthzError::Curve));
    // keySize is decoded strictly like every other field, even when ecCurve makes it unused.
    assert_eq!(
        with(good_auth().set(3, Some(tlv(4, &[1, 0])))),
        Err(AuthzError::Malformed)
    );
    assert_eq!(
        with(good_auth().set(3, Some(tlv(2, &[0, 1])))),
        Err(AuthzError::Malformed)
    ); // non-minimal
}

#[test]
fn attested_debug_prints_lengths_never_the_bytes() {
    let a = Attested {
        extension: vec![0xAB; 5],
        leaf_spki_der: vec![0xCD; 7],
    };
    let s = format!("{a:?} {a:#?}");
    assert!(s.contains("leaf_spki_der: <7 bytes>"), "{s}");
    assert!(s.contains("extension: <5 bytes>"), "{s}");
    for leak in ["171", "205", "AB", "ab", "CD", "cd", "["] {
        assert!(!s.contains(leak), "{leak} in {s}");
    }
}

#[test]
fn tag_shapes_are_checked() {
    let k = spki();
    let bad = Err(AuthzError::Malformed);
    let d = description(4, 1, 1, &good_sw(), &good_auth());
    assert_eq!(&d[..3], &[0x30, 0x81, d[2]]);
    // The outer tag must be SEQUENCE: a SET with the same content.
    let mut set = d.clone();
    set[0] = 0x31;
    assert_eq!(run(set, &k, &k), bad);
    // Each KeyDescription field has its own tag.
    let sw_at = 28;
    let hw_at = sw_at + good_sw().der().len();
    let fields = [
        (3, 0x02, 0x04),  // attestationVersion as OCTET STRING
        (6, 0x0A, 0x02),  // attestationSecurityLevel as INTEGER
        (9, 0x02, 0x04),  // keyMintVersion as OCTET STRING
        (12, 0x0A, 0x02), // keyMintSecurityLevel as INTEGER
        (15, 0x04, 0x0C), // attestationChallenge as UTF8String
        (26, 0x04, 0x0C), // uniqueId as UTF8String
        (sw_at, 0x30, 0x31),
        (hw_at, 0x30, 0x31),
    ];
    for (at, was, now) in fields {
        assert_eq!(d[at], was, "offset {at}");
        let mut m = d.clone();
        m[at] = now;
        assert_eq!(run(m, &k, &k), bad, "offset {at}");
    }
    // AuthorizationList elements must be constructed: [2] primitive instead of [2] EXPLICIT.
    let needle = [0xA2, 3, 2, 1, 3];
    let at = d.windows(5).position(|w| w == needle).unwrap();
    let mut prim = d.clone();
    prim[at] = 0x82;
    assert_eq!(run(prim, &k, &k), bad);
    // The 709 value must be an OCTET STRING, in software and in hardware.
    let utf8 = Auth(vec![(709, tlv(0x0C, &app_id(PKG, DIGEST)))]);
    assert_eq!(with_sw(utf8, good_auth()), bad);
    let mut hw = good_auth();
    hw.0.push((709, tlv(0x0C, &app_id(PKG, DIGEST))));
    assert_eq!(with_sw(Auth(vec![]), hw), bad);
    // AttestationApplicationId and its package info must be SEQUENCEs.
    let info = tlv(0x30, &[tlv(4, PKG.as_bytes()), int(1)].concat());
    let digests = tlv(0x31, &tlv(4, &DIGEST));
    let id = |outer: u8, info: Vec<u8>| {
        with_sw(
            sw_id(tlv(outer, &[tlv(0x31, &info), digests.clone()].concat())),
            good_auth(),
        )
    };
    assert!(id(0x30, info.clone()).is_ok());
    assert_eq!(id(0x31, info.clone()), bad);
    let mut set_info = info.clone();
    set_info[0] = 0x31;
    assert_eq!(id(0x30, set_info), bad);
}

#[test]
fn wrong_der_types_and_widths_are_rejected() {
    let rot = |b: Vec<u8>| with(good_auth().set(704, Some(tlv(0x30, &b))));
    assert_eq!(
        rot([tlv(4, &[5; 32]), tlv(2, &[0xFF]), tlv(10, &[0])].concat()),
        Err(AuthzError::UnverifiedBoot)
    );
    assert_eq!(
        rot([tlv(4, &[5; 32]), tlv(1, &[0xFF]), tlv(2, &[0])].concat()),
        Err(AuthzError::UnverifiedBoot)
    );
    assert_eq!(
        with(good_auth().set(1, Some(tlv(0x30, &int(2))))),
        Err(AuthzError::Malformed)
    );
    assert_eq!(
        with(good_auth().set(2, Some(tlv(4, &[3])))),
        Err(AuthzError::Malformed)
    );
    assert_eq!(
        with(good_auth().set(505, Some(tlv(2, &[1, 0, 0, 0, 0, 0, 0, 0, 0])))),
        Err(AuthzError::Malformed)
    );
    let k = spki();
    let mut d = description(4, 1, 1, &good_sw(), &good_auth());
    assert_eq!(&d[3..6], &[2u8, 1, 4]);
    d[5] = 0x80; // version -128
    assert_eq!(run(d, &k, &k), Err(AuthzError::UnsupportedVersion));
    let info = tlv(0x30, &[tlv(4, PKG.as_bytes()), int(1)].concat());
    let id = tlv(
        0x30,
        &[tlv(0x31, &info), tlv(0x31, &tlv(0x0C, &DIGEST))].concat(),
    );
    assert_eq!(with_sw(sw_id(id), good_auth()), Err(AuthzError::CertDigest));
}

#[test]
fn p256_point_under_a_wrong_oid_never_matches() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pt = key.public_key_raw();
    let good = ec_spki(&tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]), pt);
    let k1 = ec_spki(&tlv(6, &[0x2B, 0x81, 0x04, 0, 0x0A]), pt);
    let alg = [
        tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 2]),
        tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]),
    ]
    .concat();
    let bad_alg = tlv(
        0x30,
        &[tlv(0x30, &alg), tlv(3, &[vec![0], pt.to_vec()].concat())].concat(),
    );
    let d = description(4, 1, 1, &good_sw(), &good_auth());
    for (a, b) in [
        (&good, &k1),
        (&k1, &good),
        (&k1, &k1),
        (&bad_alg, &good),
        (&good, &bad_alg),
    ] {
        assert_eq!(run(d.clone(), a, b), Err(AuthzError::KeyMismatch));
    }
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

#[test]
fn the_proof_carries_the_lower_of_the_two_levels() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let curve = tlv(6, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]);
    let k = ec_spki(&curve, key.public_key_raw());
    for (att, km) in [(1, 2), (2, 1)] {
        let p = run(description(4, att, km, &good_sw(), &good_auth()), &k, &k).unwrap();
        assert_eq!(
            p.verified.security_level(),
            SecurityLevel::TrustedEnvironment,
            "att {att} km {km}"
        );
    }
}
