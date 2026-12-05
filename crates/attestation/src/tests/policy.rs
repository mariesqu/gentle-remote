//! Tests for the Google attestation verification rules (G1-G3) and the verifier findings (F1-F8).
//! Rules: <https://developer.android.com/privacy-and-security/security-key-attestation>.

use super::*;

fn listing(key: &str) -> RevocationList {
    RevocationList::from_entries([(key.to_string(), "REVOKED".to_string())])
}

fn accepted_or_revoked(r: Result<Attested, Error>, rejected: bool, what: &str) {
    if rejected {
        assert_eq!(r, Err(Error::Revoked(0)), "{what}");
    } else {
        assert!(r.is_ok(), "{what}: {r:?}");
    }
}

/// G1: Google's keys are lowercase hex of the serial; a digits-only key is hex, never decimal.
#[test]
fn revocation_keys_are_hex_only() {
    let signed = |b: &[u8]| [&[0u8][..], b].concat(); // DER sign byte
    let (long, max) = (serial17(), [0xFFu8; 20]);
    // Serial 0x1234 (decimal 4660): the digits-only key "1234" is its hex form...
    assert!(listing("1234").is_listed(&[0x12, 0x34]));
    // ...and never serial 1234 (0x04d2).
    assert!(!listing("1234").is_listed(&[0x04, 0xD2]));
    // The decimal form of 0x1234 no longer matches it.
    assert!(!listing("4660").is_listed(&[0x12, 0x34]));
    assert!(listing("4660").is_listed(&[0x46, 0x60]));
    assert!(!listing("255").is_listed(&[0, 0xFF]));
    assert!(!listing(DEC17).is_listed(&long));
    assert!(!listing(DEC20).is_listed(&max));
    let hex17 = format!("ff{}", "00".repeat(16));
    assert!(listing(&hex17).is_listed(&long));
    assert!(listing(&hex17).is_listed(&signed(&long)));
    assert!(listing(&"ff".repeat(20)).is_listed(&max));
    assert!(listing("0").is_listed(&[0]));
    assert!(listing("256").is_listed(&[2, 0x56]));
    assert!(!listing("256").is_listed(&[1, 0]));
    assert!(!listing("256").is_listed(&[0xFF]));
}

/// F4: list keys are trimmed, lowercased and stripped of leading zeros (hex only).
#[test]
fn list_keys_are_normalised_tolerantly() {
    for key in ["00AB", " ab ", "0ab", "AB", "\t00Ab\n"] {
        assert!(listing(key).is_listed(&[0xab]), "{key:?}");
        assert!(listing(key).is_listed(&[0, 0xab]), "{key:?}");
        assert!(!listing(key).is_listed(&[0xab, 0]), "{key:?}");
    }
    for key in ["0", "00", " 000 "] {
        assert!(listing(key).is_listed(&[0]), "{key:?}");
    }
    assert!(listing("00DEADbeef").is_listed(&[0xde, 0xad, 0xbe, 0xef]));
    assert!(!listing("deadbeef").is_listed(&[0xde, 0xad, 0xbe]));
}

#[test]
fn revoked_long_serial_leaf_is_rejected_by_its_hex_key_only() {
    let hex17 = format!("ff{}", "00".repeat(16));
    for (listed, serial, rejected) in [
        (hex17.as_str(), serial17(), true),
        (DEC17, serial17(), false),
        (DEC20, vec![0xFF; 20], false),
    ] {
        let e = env();
        *e.src.list.lock().unwrap() = Ok(listing(listed));
        let c = e.issue();
        let chain = e
            .pki
            .chain_serial(Some(&c), SerialNumber::from_slice(&serial));
        accepted_or_revoked(e.run(&chain, "dev", "ch"), rejected, listed);
    }
}

/// A digits-only hex serial in a real chain is matched in base 16 only.
#[test]
fn digits_only_hex_serial_leaf_matches_the_hex_key_not_the_decimal_one() {
    // Serial bytes 12 34 = hex "1234" = decimal 4660.
    for (listed, rejected) in [("1234", true), ("4660", false)] {
        let e = env();
        *e.src.list.lock().unwrap() = Ok(listing(listed));
        let c = e.issue();
        let chain = e
            .pki
            .chain_serial(Some(&c), SerialNumber::from_slice(&[0x12, 0x34]));
        accepted_or_revoked(e.run(&chain, "dev", "ch"), rejected, listed);
    }
}

/// F1: the example document from the Google page (certificate status list section).
const GOOGLE_EXAMPLE: &str = r#"{
  "entries": {
    "2c8cdddfd5e03bfc": {
      "status": "REVOKED",
      "expires": "2020-11-13",
      "reason": "KEY_COMPROMISE",
      "comment": "Key stored on unsecure system"
    },
    "c8966fcb2fbb0d7a": {
      "status": "SUSPENDED",
      "reason": "SOFTWARE_FLAW",
      "comment": "Bug in keystore causes this key malfunction b/555555"
    }
  }
}"#;

#[test]
fn google_example_document_parses_and_any_listed_serial_is_rejected() {
    let l = RevocationList::parse(GOOGLE_EXAMPLE.as_bytes()).unwrap();
    assert!(l.is_listed(&[0x2c, 0x8c, 0xdd, 0xdf, 0xd5, 0xe0, 0x3b, 0xfc])); // REVOKED
    assert!(l.is_listed(&[0xc8, 0x96, 0x6f, 0xcb, 0x2f, 0xbb, 0x0d, 0x7a])); // SUSPENDED
    assert!(!l.is_listed(&[1]));
    // Unknown statuses, and an empty list, are still well-formed documents.
    let odd = br#"{"entries":{"AB":{"status":"SOMETHING_NEW"}}}"#;
    assert!(RevocationList::parse(odd).unwrap().is_listed(&[0xab]));
    let empty = RevocationList::parse(br#"{"entries":{}}"#).unwrap();
    assert!(!empty.is_listed(&[0xab]));
}

#[test]
fn malformed_status_documents_fail_closed() {
    for bad in [
        "",
        "not json",
        "{}",
        "[]",
        "null",
        r#"{"entries":[]}"#,
        r#"{"entries":null}"#,
        r#"{"entries":{"ab":{}}}"#,
        r#"{"entries":{"ab":{"status":5}}}"#,
        r#"{"entries":{"ab":{"status":null}}}"#,
        r#"{"entries":{"ab":"REVOKED"}}"#,
        r#"{"entries":{"ab":{"status":"REVOKED"}}"#,
        r#"{"entries":{"ab":{"status":"REVOKED"}}} trailing"#,
    ] {
        assert!(RevocationList::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
    assert!(RevocationList::parse(&[0xff, 0xfe]).is_err());
}

/// Google's JSON schema for the list requires every key to match `^[a-f1-9][a-f0-9]*$`
/// (lowercase hex, no leading zero), so a conforming document is always matched by hex. The
/// parser is deliberately more tolerant than the schema: a key that violates the pattern
/// (uppercase, leading zeros, surrounding blanks) is normalised and still listed, never
/// dropped, because dropping an entry would let a revoked key through.
#[test]
fn keys_violating_googles_schema_pattern_are_still_listed() {
    for (key, serial) in [
        ("ABCDEF", vec![0xab, 0xcd, 0xef]),
        ("0abcdef", vec![0xab, 0xcd, 0xef]),
        ("00ABcdEF", vec![0xab, 0xcd, 0xef]),
        (" abcdef ", vec![0xab, 0xcd, 0xef]),
        ("0", vec![0]),
    ] {
        let doc = format!(r#"{{"entries":{{"{key}":{{"status":"REVOKED"}}}}}}"#);
        let l = RevocationList::parse(doc.as_bytes()).unwrap();
        assert!(l.is_listed(&serial), "{key:?}");
        assert!(!l.is_listed(&[0x01, 0x02]), "{key:?}");
    }
    // A non-hex key is accepted by the parser (it can never equal a hex serial) and matches nothing.
    let doc = br#"{"entries":{"xyz":{"status":"REVOKED"},"-1":{"status":"REVOKED"}}}"#;
    let l = RevocationList::parse(doc).unwrap();
    for serial in [vec![0x01], vec![0xff], vec![0x10]] {
        assert!(!l.is_listed(&serial));
    }
}

/// Google's documented example: its two keys are hex serials, matched as such in a real chain.
#[test]
fn google_example_keys_match_certificates_with_those_hex_serials() {
    for (serial, what) in [
        (
            [0x2c, 0x8c, 0xdd, 0xdf, 0xd5, 0xe0, 0x3b, 0xfc],
            "2c8cdddfd5e03bfc",
        ),
        (
            [0xc8, 0x96, 0x6f, 0xcb, 0x2f, 0xbb, 0x0d, 0x7a],
            "c8966fcb2fbb0d7a",
        ),
    ] {
        let e = env();
        *e.src.list.lock().unwrap() = Ok(RevocationList::parse(GOOGLE_EXAMPLE.as_bytes()).unwrap());
        let c = e.issue();
        let chain = e
            .pki
            .chain_serial(Some(&c), SerialNumber::from_slice(&serial));
        assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::Revoked(0)), "{what}");
    }
    // Another serial is not listed.
    let e = env();
    *e.src.list.lock().unwrap() = Ok(RevocationList::parse(GOOGLE_EXAMPLE.as_bytes()).unwrap());
    let c = e.issue();
    let chain = e
        .pki
        .chain_serial(Some(&c), SerialNumber::from_slice(&[0x2c, 0x8c]));
    assert!(e.run(&chain, "dev", "ch").is_ok());
}

/// Deliberate deviation from RFC 5280 (which rejects an unrecognised critical extension on any
/// certificate): the leaf is NOT checked. Device leaf certificates may carry vendor critical
/// extensions and Google's guidance does not require rejecting them; trust rests on the chain
/// and the attestation extension. Only the CAs above the leaf are checked.
#[test]
fn leaf_with_an_unknown_critical_extension_is_accepted() {
    let e = env();
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![]], vec![att(&c), unknown_ext(true)]);
    assert!(e.run(&chain, "dev", "ch").is_ok());
    // The same extension on the CA above it is fatal.
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![unknown_ext(true)]], vec![att(&c)]);
    assert_eq!(
        e.run(&chain, "dev", "ch"),
        Err(Error::UnknownCriticalExtension(1))
    );
}

/// F2: only the exact 32 bytes match: a prefix, a truncation or an extension is refused and
/// leaves the outstanding challenge usable.
#[test]
fn challenge_of_another_length_is_rejected() {
    let e = env();
    let c = e.issue();
    let longer = [c.as_slice(), &[0u8]].concat();
    for presented in [&c[..16], &c[..31], &c[..0], longer.as_slice()] {
        assert_eq!(
            e.run(&e.pki.chain(Some(presented)), "dev", "ch"),
            Err(Error::Challenge(ChallengeError::Mismatch)),
            "{} bytes",
            presented.len()
        );
    }
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
}

fn with_pki(e: Env, pki: Pki) -> Env {
    Env {
        v: Verifier::with_roots(
            vec![pki.root.der().to_vec()],
            Box::new(e.src.clone()),
            e.clock.clone(),
        ),
        pki,
        ..e
    }
}

fn pki_with_int(mut tweak: impl FnMut(&mut CertificateParams)) -> Pki {
    let root = Issuer::self_signed(
        ca_params("root", 1, IsCa::Ca(BasicConstraints::Unconstrained)),
        KeyPair::generate().unwrap(),
    )
    .unwrap();
    let mut p = ca_params("int", 2, IsCa::Ca(BasicConstraints::Unconstrained));
    tweak(&mut p);
    let int = Issuer::signed_by(p, KeyPair::generate().unwrap(), &root).unwrap();
    Pki { root, int }
}

/// F3: a CA whose keyUsage lacks keyCertSign is not a CA.
#[test]
fn intermediate_without_key_cert_sign_is_rejected() {
    let pki = pki_with_int(|p| {
        p.key_usages = vec![KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    });
    let e = with_pki(env(), pki);
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::NotCa(1))
    );
}

/// F3: a keyUsage that does not decode is a rejection, never "no restriction".
#[test]
fn undecodable_key_usage_is_rejected() {
    let pki = pki_with_int(|p| {
        p.key_usages = vec![];
        // keyUsage (2.5.29.15) whose value is an OCTET STRING instead of a BIT STRING.
        p.custom_extensions.push(CustomExtension::from_oid_content(
            &[2, 5, 29, 15],
            vec![0x04, 0x00],
        ));
    });
    let e = with_pki(env(), pki);
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::NotCa(1))
    );
}

fn unknown_ext(critical: bool) -> CustomExtension {
    let mut x = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 99999, 1], vec![5, 0]);
    x.set_criticality(critical);
    x
}

/// F5: RFC 5280 section 6.1.4 (k)/(o): an unrecognised critical extension on a CA is fatal.
#[test]
fn unknown_critical_extension_on_an_intermediate_is_rejected() {
    let pki = pki_with_int(|p| p.custom_extensions.push(unknown_ext(true)));
    let e = with_pki(env(), pki);
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::UnknownCriticalExtension(1))
    );
    // The same extension, not critical, is ignored.
    let pki = pki_with_int(|p| p.custom_extensions.push(unknown_ext(false)));
    let e = with_pki(env(), pki);
    let c = e.issue();
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
}

/// Everything the pinned Google roots mark critical must stay understood.
#[test]
fn pinned_roots_carry_only_understood_critical_extensions() {
    for pem in [roots::GOOGLE_RSA_ROOT_PEM, roots::GOOGLE_ECDSA_ROOT_PEM] {
        let der = chain::pem_to_der(pem);
        let cert = <x509_cert::Certificate as der::Decode>::from_der(&der).unwrap();
        assert!(!chain::has_unknown_critical_extension(&cert));
    }
}

/// F6: replacing the presented last certificate by the pinned root must not hide its revocation.
#[test]
fn presented_reissued_root_serial_is_checked_against_the_list() {
    let e = env();
    let key = KeyPair::generate().unwrap();
    let der = key.serialize_der();
    let ca = || IsCa::Ca(BasicConstraints::Unconstrained);
    let pinned = Issuer::self_signed(ca_params("root", 1, ca()), key).unwrap();
    let reissued = Issuer::self_signed(
        ca_params("root", 9, ca()),
        KeyPair::try_from(der.as_slice()).unwrap(),
    )
    .unwrap();
    let pki = Pki::under(pinned, ca());
    let verifier = || {
        Verifier::with_roots(
            vec![pki.root.der().to_vec()],
            Box::new(e.src.clone()),
            e.clock.clone(),
        )
    };
    let presented = |c: &[u8]| {
        let mut chain = pki.chain(Some(c));
        chain[2] = reissued.der().to_vec();
        chain
    };
    let c = e.issue();
    let r = verifier().verify_registration(&presented(&c), "dev", "ch", &e.store);
    assert!(r.is_ok(), "{r:?}");
    *e.src.list.lock().unwrap() = Ok(listing("9")); // the presented serial, not the pinned 1
    let c = e.issue();
    assert_eq!(
        verifier().verify_registration(&presented(&c), "dev", "ch", &e.store),
        Err(Error::Revoked(2))
    );
}

/// F7: signatures cover the original TBS bytes, sliced from the certificate DER.
#[test]
fn tbs_bytes_are_sliced_from_the_original_der() {
    use der::{Decode, Encode};
    let e = env();
    for der in e.pki.chain(None) {
        let raw = chain::raw_tbs(&der).unwrap();
        let cert = x509_cert::Certificate::from_der(&der).unwrap();
        assert_eq!(raw, cert.tbs_certificate().to_der().unwrap().as_slice());
        // A sub-slice of the input, not a copy.
        let (start, end) = (der.as_ptr() as usize, der.as_ptr() as usize + der.len());
        assert!((start..end).contains(&(raw.as_ptr() as usize)));
    }
    assert_eq!(chain::raw_tbs(&[0x30, 0x03, 0x02, 0x01, 0x00]), None);
    assert_eq!(chain::raw_tbs(&[]), None);
}

/// F7: a TBS with a non-minimal (BER) length is not DER. The `der` crate refuses it when the
/// certificate is parsed, so it never reaches signature verification: the raw-slice rule is
/// defence in depth, and there is no input where the raw and the re-encoded bytes differ and
/// parsing still succeeds.
#[test]
fn non_minimal_length_in_the_tbs_is_rejected_at_parse() {
    let e = env();
    let c = e.issue();
    let der = e.pki.chain(Some(&c))[0].clone();
    assert_eq!((der[0], der[1], der[4], der[5]), (0x30, 0x82, 0x30, 0x82));
    let outer = u16::from_be_bytes([der[2], der[3]]) + 1;
    let mut bad = vec![0x30, 0x82];
    bad.extend(outer.to_be_bytes());
    bad.extend([0x30, 0x83, 0x00]); // TBS length with a redundant leading zero octet
    bad.extend(&der[6..]);
    let mut chain = e.pki.chain(Some(&c));
    chain[0] = bad;
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::Parse(0)));
}

/// F8: an ECDSA issuer key must be on the curve the signature algorithm names.
#[test]
fn ecdsa_issuer_key_must_match_the_signature_algorithm() {
    use der::{Any, Decode};
    let e = env();
    let chain = e.pki.chain(None);
    let leaf = x509_cert::Certificate::from_der(&chain[0]).unwrap();
    let int = x509_cert::Certificate::from_der(&chain[1]).unwrap();
    let spki = int.tbs_certificate().subject_public_key_info().clone();
    let der = &chain[0];
    assert!(chain::signed_by(&leaf, der, &spki));
    // rcgen's default key here is P-384 with ecdsa-with-SHA384; claim P-256 for the same key.
    assert_eq!(
        leaf.signature_algorithm().oid.to_string(),
        "1.2.840.10045.4.3.3"
    );
    let p256 = der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    let mut wrong_curve = spki.clone();
    wrong_curve.algorithm.parameters = Some(Any::encode_from(&p256).unwrap());
    assert!(!chain::signed_by(&leaf, der, &wrong_curve));
    let mut rsa_key = spki.clone();
    rsa_key.algorithm.oid = der::oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    assert!(!chain::signed_by(&leaf, der, &rsa_key));
    let mut no_params = spki;
    no_params.algorithm.parameters = None;
    assert!(!chain::signed_by(&leaf, der, &no_params));
}

fn ext(minor: u64, content: Vec<u8>) -> CustomExtension {
    CustomExtension::from_oid_content(&[OID.as_slice(), &[minor]].concat(), content)
}

fn att(challenge: &[u8]) -> CustomExtension {
    ext(17, description(challenge))
}

/// The provisioning information extension (OID ...2.1.30); its content is not parsed here.
fn prov() -> CustomExtension {
    ext(30, vec![0xa0])
}

/// Chain, leaf first: leaf, one CA per entry of `cas` (root-side first), the root.
fn build(
    root: &Issuer,
    cas: Vec<Vec<CustomExtension>>,
    leaf: Vec<CustomExtension>,
) -> Vec<Vec<u8>> {
    let mut issuers: Vec<Issuer> = Vec::new();
    for (i, exts) in cas.into_iter().enumerate() {
        let mut p = ca_params(
            &format!("ca{i}"),
            10 + i as u64,
            IsCa::Ca(BasicConstraints::Unconstrained),
        );
        p.custom_extensions = exts;
        let parent = issuers.last().unwrap_or(root);
        let ca = Issuer::signed_by(p, KeyPair::generate().unwrap(), parent).unwrap();
        issuers.push(ca);
    }
    let mut p = ca_params("leaf", 3, IsCa::ExplicitNoCa);
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.custom_extensions = leaf;
    let parent = issuers.last().unwrap_or(root);
    let leaf = p.signed_by(&KeyPair::generate().unwrap(), parent).unwrap();
    let mut out = vec![leaf.der().to_vec()];
    out.extend(issuers.iter().rev().map(|i| i.der().to_vec()));
    out.push(root.der().to_vec());
    out
}

fn legacy_env() -> Env {
    let e = env();
    Env {
        v: Verifier::with_legacy_roots(
            vec![e.pki.root.der().to_vec()],
            Box::new(e.src.clone()),
            e.clock.clone(),
        ),
        ..e
    }
}

const TWENTY_YEARS: Duration = Duration::from_secs(20 * 365 * 24 * 3600);

/// G2: expired factory keys that chain to the legacy RSA root stay trusted.
#[test]
fn expired_factory_chain_to_a_legacy_root_is_accepted() {
    let e = legacy_env();
    e.clock.advance(TWENTY_YEARS); // every certificate has expired
    let c = e.issue();
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
    // Validity is not checked in either direction.
    e.clock.set(SystemTime::from(date_time_ymd(2023, 6, 1)));
    let c = e.issue();
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
}

#[test]
fn expired_rkp_chain_is_rejected_even_under_a_legacy_root() {
    let e = legacy_env();
    e.clock.advance(TWENTY_YEARS);
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![prov()]], vec![att(&c)]);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::NotValid(0)));
    // Inside its validity period the same RKP chain is accepted.
    e.clock.set(SystemTime::from(date_time_ymd(2030, 1, 1)));
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![prov()]], vec![att(&c)]);
    assert!(e.run(&chain, "dev", "ch").is_ok());
}

#[test]
fn expired_chain_to_a_non_legacy_root_is_rejected() {
    let e = env();
    e.clock.advance(TWENTY_YEARS);
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::NotValid(0))
    );
}

#[test]
fn factory_legacy_chains_are_still_checked_for_revocation() {
    let e = legacy_env();
    *e.src.list.lock().unwrap() = Ok(listing("3"));
    e.clock.advance(TWENTY_YEARS);
    let c = e.issue();
    assert_eq!(
        e.run(&e.pki.chain(Some(&c)), "dev", "ch"),
        Err(Error::Revoked(0))
    );
}

#[test]
fn only_the_pinned_rsa_root_is_factory_legacy() {
    let e = env();
    let prod = Verifier::new(Box::new(e.src.clone()), e.clock.clone());
    // Order: RSA root (subject SERIALNUMBER=f92009e853b6b045), ECDSA root.
    assert_eq!(prod.legacy_flags(), vec![true, false]);
    assert_eq!(e.v.legacy_flags(), vec![false]);
}

/// G3: only one certificate may carry the key attestation extension.
#[test]
fn duplicate_attestation_extensions_are_rejected() {
    let e = env();
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![att(&c)]], vec![att(&c)]);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::MultipleAttestation));
    // Also when the genuine one is further up and the fake is appended last.
    let chain = build(
        &e.pki.root,
        vec![vec![att(&c)], vec![]],
        vec![att(&[7; 32])],
    );
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::MultipleAttestation));
    // The challenge was not consumed.
    assert!(e.run(&e.pki.chain(Some(&c)), "dev", "ch").is_ok());
}

/// G3: the extension (and the attested key) come from the certificate carrying it, not
/// necessarily the leaf.
#[test]
fn attestation_extension_is_taken_from_the_certificate_that_carries_it() {
    let e = env();
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![att(&c)]], vec![]);
    let a = e.run(&chain, "dev", "ch").unwrap();
    assert_eq!(a.extension, description(&c));
    let int = <x509_cert::Certificate as der::Decode>::from_der(&chain[1]).unwrap();
    let spki = der::Encode::to_der(int.tbs_certificate().subject_public_key_info()).unwrap();
    assert_eq!(a.leaf_spki_der, spki);
}

/// G3: with the provisioning extension present, the attestation extension must be in the very
/// next certificate (towards the leaf).
#[test]
fn provisioning_extension_requires_the_attestation_extension_in_the_next_certificate() {
    let e = env();
    // Provisioning in the intermediate (index 1), attestation in the leaf (index 0): accepted.
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![prov()]], vec![att(&c)]);
    assert!(e.run(&chain, "dev", "ch").is_ok());
    // Provisioning present, attestation nowhere.
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![prov()]], vec![]);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::NoAttestation));
    // Provisioning at index 2, attestation at index 0 (not 1).
    let chain = build(&e.pki.root, vec![vec![prov()], vec![]], vec![att(&c)]);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::ProvisioningMismatch));
    // Provisioning at index 2, attestation at index 1: accepted.
    let chain = build(&e.pki.root, vec![vec![prov()], vec![att(&c)]], vec![]);
    assert!(e.run(&chain, "dev", "ch").is_ok());
    // Provisioning in the leaf itself: nothing can follow it.
    let c = e.issue();
    let chain = build(&e.pki.root, vec![vec![]], vec![prov(), att(&c)]);
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::ProvisioningMismatch));
}

#[test]
fn the_provisioning_extension_nearest_the_root_decides() {
    let e = env();
    let c = e.issue();
    // Provisioning at indexes 1 and 3 (nearest the root = 3): attestation must be at 2.
    let chain = build(
        &e.pki.root,
        vec![vec![prov()], vec![], vec![prov()]],
        vec![att(&c)],
    );
    assert_eq!(e.run(&chain, "dev", "ch"), Err(Error::ProvisioningMismatch));
}
