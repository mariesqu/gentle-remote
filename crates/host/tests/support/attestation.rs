//! Synthetic Android KeyDescription for live host challenges (never used by the CLI).
use gentle_remote_attestation::{
    ExpectedApp, RevocationList, RevocationSource, SystemClock, Verifier,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::sync::Arc;

pub const PACKAGE: &str = "dev.gentleremote.mobile";

pub fn verifier(root: &CertifiedIssuer<'_, KeyPair>) -> (Arc<Verifier>, ExpectedApp) {
    struct Empty;
    impl RevocationSource for Empty {
        fn fetch(&self) -> Result<RevocationList, String> {
            Ok(RevocationList::from_entries(Vec::new()))
        }
    }
    (
        Arc::new(Verifier::with_roots(
            vec![root.der().to_vec()],
            Box::new(Empty),
            Arc::new(SystemClock),
        )),
        ExpectedApp {
            package_name: PACKAGE.into(),
            cert_digests: vec![[7; 32]],
        },
    )
}

pub fn root() -> CertifiedIssuer<'static, KeyPair> {
    let mut cert = CertificateParams::default();
    cert.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cert.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    CertifiedIssuer::self_signed(cert, KeyPair::generate().unwrap()).unwrap()
}

pub fn leaf(
    root: &CertifiedIssuer<'_, KeyPair>,
    key: &KeyPair,
    challenge: &[u8],
    connection: bool,
) -> Vec<u8> {
    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        let n = u8::try_from(contents.len()).unwrap();
        let mut bytes = if n < 128 {
            vec![tag, n]
        } else {
            vec![tag, 0x81, n]
        };
        bytes.extend_from_slice(contents);
        bytes
    }
    fn i(n: u8) -> Vec<u8> {
        der(2, &[n])
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        der(0x30, &parts.concat())
    }
    fn tagged(n: u32, v: Vec<u8>) -> Vec<u8> {
        if n < 31 {
            der(0xa0 | n as u8, &v)
        } else {
            [
                vec![0xbf, 0x80 | (n >> 7) as u8, n as u8 & 0x7f],
                der(0, &v)[1..].to_vec(),
            ]
            .concat()
        }
    }
    let app = seq(&[
        der(0x31, &seq(&[der(4, PACKAGE.as_bytes()), i(1)])),
        der(0x31, &der(4, &[7; 32])),
    ]);
    let boot = seq(&[der(4, &[5; 32]), der(1, &[0xff]), der(10, &[0])]);
    let mut hardware = vec![
        tagged(1, der(0x31, &i(2))),
        tagged(2, i(3)),
        tagged(10, i(1)),
    ];
    if connection {
        hardware.push(tagged(503, der(5, &[])));
    } else {
        hardware.extend([tagged(504, i(1)), tagged(505, i(0))]);
    }
    hardware.extend([tagged(702, i(0)), tagged(704, boot)]);
    let description = seq(&[
        i(4),
        der(10, &[1]),
        i(4),
        der(10, &[1]),
        der(4, challenge),
        der(4, &[]),
        seq(&[tagged(709, der(4, &app))]),
        seq(&hardware),
    ]);
    let mut cert = CertificateParams::default();
    cert.subject_alt_names
        .push(SanType::DnsName("phone.test".try_into().unwrap()));
    cert.is_ca = IsCa::ExplicitNoCa;
    cert.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cert.custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            description,
        ));
    cert.signed_by(key, root).unwrap().der().to_vec()
}
