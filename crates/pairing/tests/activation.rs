//! T4 (S2, S11, S22): pending state, pre-activation gate, local confirmation, trust persistence.
use std::cell::Cell;

use gentle_remote_e2ee::{DeviceKey, Transport, authenticate_device};
use gentle_remote_pairing::{
    ActivationError, AdmitError, ApprovalKey, ApprovalKeyError, ClaimedSecurityLevel,
    ConfirmPrompt, DeviceLabel, DeviceState, Fingerprint, Grant, LabelError, MAX_LABEL_CHARS,
    METHOD_HOST_INFO, METHOD_REGISTER_APPROVAL_KEY, PendingDevices, PromptFailed,
    RegistrationRequest, StoreFailed, TrustStore, TrustedDevice, Unauthorized, gate, guarded,
};

const FP_OF_0X11: &str =
    "f0b9 315a 0459 dab7 ab5f a690 3e73 3c91 7761 1542 16cd 90e5 d979 da6c 852c 602a";

fn key() -> ApprovalKey {
    let mut b = vec![0x04];
    b.extend([0x11u8; 64]);
    ApprovalKey::from_sec1(&b).unwrap()
}

#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;

fn device_public() -> DeviceKey {
    connection_keys::public_key(&connection_keys::signing_key(1))
}

fn device_proof(session: &[u8; 32]) -> Vec<u8> {
    connection_keys::proof(&connection_keys::signing_key(1), session)
}

fn grant(n: u8) -> Grant {
    Grant::for_tests(Transport::Direct, [n; 32])
}

fn request(level: ClaimedSecurityLevel) -> RegistrationRequest {
    RegistrationRequest::unverified(key(), level, DeviceLabel::new(LABEL).unwrap())
}

const LABEL: &str = "Pixel 9 (Sam)";

#[derive(Default)]
struct FakePrompt {
    answer: Option<Result<bool, PromptFailed>>,
    shown: Vec<(String, String, ClaimedSecurityLevel, bool)>,
}
impl ConfirmPrompt for FakePrompt {
    fn confirm(
        &mut self,
        fingerprint: &Fingerprint,
        label: &str,
        claimed_level: ClaimedSecurityLevel,
        attestation_verified: bool,
    ) -> Result<bool, PromptFailed> {
        self.shown.push((
            fingerprint.to_string(),
            label.to_string(),
            claimed_level,
            attestation_verified,
        ));
        self.answer.unwrap_or(Ok(true))
    }
}

#[derive(Default)]
struct FakeStore {
    fail: bool,
    saved: Vec<TrustedDevice>,
}
impl TrustStore for FakeStore {
    fn persist(&mut self, device: TrustedDevice) -> Result<(), StoreFailed> {
        if self.fail {
            return Err(StoreFailed);
        }
        self.saved.push(device);
        Ok(())
    }
}

fn alive(_: &[u8; 32]) -> bool {
    true
}

fn registered(n: u8) -> PendingDevices {
    registered_with_capacity(4, n)
}

fn registered_with_capacity(capacity: usize, n: u8) -> PendingDevices {
    let mut p = PendingDevices::new(capacity);
    p.allow_unverified_for_tests();
    p.admit(grant(n)).unwrap();
    p.bind_unattested_connection_key_for_tests(
        &[n; 32],
        device_public().as_bytes(),
        &device_proof(&[n; 32]),
    )
    .unwrap();
    p.register(&[n; 32], request(ClaimedSecurityLevel::StrongBox))
        .unwrap();
    p
}

#[test]
fn second_authenticated_device_key_cannot_replace_the_first() {
    let second_seed = connection_keys::signing_key(2);
    let second_public = connection_keys::public_key(&second_seed);
    let transcript = [1; 32];
    let second_proof = connection_keys::proof(&second_seed, &transcript);
    assert_ne!(second_public, device_public());
    assert!(authenticate_device(&transcript, second_public.as_bytes(), &second_proof).is_ok());

    let mut p = PendingDevices::new(1);
    p.allow_unverified_for_tests();
    p.admit(grant(1)).unwrap();
    p.bind_unattested_connection_key_for_tests(
        &transcript,
        device_public().as_bytes(),
        &device_proof(&transcript),
    )
    .unwrap();
    assert_eq!(
        p.bind_unattested_connection_key_for_tests(
            &transcript,
            second_public.as_bytes(),
            &second_proof
        ),
        Err(ActivationError::DeviceKeyAlreadyBound)
    );
    p.register(&transcript, request(ClaimedSecurityLevel::StrongBox))
        .unwrap();
    let mut store = FakeStore::default();
    p.confirm(&transcript, &mut FakePrompt::default(), &mut store, &alive)
        .unwrap();
    assert_eq!(store.saved.len(), 1);
    assert_eq!(store.saved[0].device_key, device_public());
}

#[test]
fn production_binding_refuses_a_valid_proof_without_attestation() {
    let mut p = PendingDevices::new(1);
    p.allow_unverified_for_tests();
    p.admit(grant(1)).unwrap();
    p.register(&[1; 32], request(ClaimedSecurityLevel::StrongBox))
        .unwrap();
    let result = p.bind_device(
        &[1; 32],
        device_public().as_bytes(),
        &device_proof(&[1; 32]),
        None,
    );
    assert_eq!(
        result.map_err(|e| e.to_string()),
        Err("connection-key attestation required".into())
    );
    let (mut prompt, mut store) = (FakePrompt::default(), FakeStore::default());
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
        Err(ActivationError::MissingDeviceKey)
    );
    assert!(p.is_registered(&[1; 32]));
    assert!(prompt.shown.is_empty());
    assert!(store.saved.is_empty());
}

#[test]
fn confirmation_without_authenticated_device_key_fails_closed() {
    let mut p = PendingDevices::new(1);
    p.allow_unverified_for_tests();
    p.admit(grant(1)).unwrap();
    p.register(&[1; 32], request(ClaimedSecurityLevel::StrongBox))
        .unwrap();
    assert_eq!(
        p.bind_unattested_connection_key_for_tests(
            &[1; 32],
            device_public().as_bytes(),
            &device_proof(&[2; 32])
        ),
        Err(ActivationError::BadDeviceProof)
    );
    let (mut prompt, mut store) = (FakePrompt::default(), FakeStore::default());
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
        Err(ActivationError::MissingDeviceKey)
    );
    assert!(p.is_registered(&[1; 32]));
    assert!(prompt.shown.is_empty());
    assert!(store.saved.is_empty());
}

#[test]
fn state_is_pending_only_for_a_pending_session() {
    let mut p = PendingDevices::new(4);
    assert_eq!(p.state(&[1; 32]), None);
    p.admit(grant(1)).unwrap();
    assert_eq!(p.state(&[1; 32]), Some(DeviceState::Pending));
    assert_eq!(p.state(&[2; 32]), None);
}

#[test]
fn pending_device_passes_only_host_info_and_registration() {
    assert_eq!(gate(DeviceState::Pending, METHOD_HOST_INFO), Ok(()));
    assert_eq!(
        gate(DeviceState::Pending, METHOD_REGISTER_APPROVAL_KEY),
        Ok(())
    );
    for m in [
        "session.list",
        "permission.respond",
        "",
        "HOST.INFO",
        "host.info ",
        "host.info.x",
    ] {
        assert_eq!(gate(DeviceState::Pending, m), Err(Unauthorized), "{m:?}");
    }
    assert_eq!(Unauthorized.to_string(), "unauthorized");
}

#[test]
fn active_device_is_not_blocked_by_the_gate() {
    assert_eq!(gate(DeviceState::Active, "session.list"), Ok(()));
}

#[test]
fn unauthorized_call_runs_no_handler() {
    let ran = Cell::new(false);
    let r = guarded(DeviceState::Pending, "session.list", || ran.set(true));
    assert_eq!(r, Err(Unauthorized));
    assert!(!ran.get());
    assert_eq!(guarded(DeviceState::Pending, METHOD_HOST_INFO, || 7), Ok(7));
}

#[test]
fn approval_key_validates_length_and_prefix_only() {
    assert_eq!(
        ApprovalKey::from_sec1(&[0x04; 64]),
        Err(ApprovalKeyError::Length)
    );
    assert_eq!(
        ApprovalKey::from_sec1(&[0x04; 66]),
        Err(ApprovalKeyError::Length)
    );
    assert_eq!(
        ApprovalKey::from_sec1(&[0x02; 65]),
        Err(ApprovalKeyError::Prefix)
    );
    assert!(format!("{:?}", key()).contains("redacted"));
    assert!(!format!("{:?}", key()).contains("17"));
}

#[test]
fn device_label_is_bounded_at_64_characters() {
    let ok = "a".repeat(MAX_LABEL_CHARS);
    assert_eq!(DeviceLabel::new(&ok).unwrap().as_str(), ok);
    // 64 multibyte characters are 64 characters, not 64 bytes.
    assert!(DeviceLabel::new(&"é".repeat(64)).is_ok());
    assert_eq!(DeviceLabel::new(&"a".repeat(65)), Err(LabelError::TooLong));
    assert_eq!(DeviceLabel::new(&"é".repeat(65)), Err(LabelError::TooLong));
    // Length is checked first: a space-only or invisible 65-character label is TooLong.
    assert_eq!(DeviceLabel::new(&" ".repeat(65)), Err(LabelError::TooLong));
    assert_eq!(
        DeviceLabel::new(&"\u{200b}".repeat(65)),
        Err(LabelError::TooLong)
    );
    assert_eq!(DeviceLabel::new(""), Err(LabelError::Empty));
    assert_eq!(
        LabelError::TooLong.to_string(),
        "device label is longer than 64 characters"
    );
    // Exactly 64 characters with inner spaces is accepted.
    let spaced = format!("a b{}", " c".repeat(30)) + "d";
    assert_eq!(spaced.chars().count(), 64);
    assert_eq!(DeviceLabel::new(&spaced).unwrap().as_str(), spaced);
    // An enormous input is rejected without being scanned in full.
    assert_eq!(
        DeviceLabel::new(&"a".repeat(10_000_000)),
        Err(LabelError::TooLong)
    );
}

#[test]
fn empty_means_no_visible_character() {
    for s in [
        " ",
        "   ",
        "\u{200b}",
        "\u{3164}\u{115f}",
        "\u{301}",
        "\u{1b}",
        " \u{200b} ",
    ] {
        assert_eq!(DeviceLabel::new(s), Err(LabelError::Empty), "{s:?}");
    }
    // Anything with one visible character is accepted, whatever else it holds.
    assert!(DeviceLabel::new("\u{200b}a").is_ok());
    // An emoji alone is not on the visible allowlist, so it has no visible character.
    assert_eq!(DeviceLabel::new("\u{1F4F1}"), Err(LabelError::Empty));
}

#[test]
fn accepted_boundaries() {
    for good in [
        "!",
        "~",
        "a!b~c",
        "#$%&*+,-./:;<=>?@[]^_`{|}",
        "٣٤",
        "١٢٣",
        "१२",
    ] {
        let l = DeviceLabel::new(good).unwrap();
        assert_eq!(l.as_str(), good);
        assert_eq!(l.display(), good);
    }
}

#[test]
fn realistic_phone_names_are_accepted_and_shown_readably() {
    let l = DeviceLabel::new("Ana’s iPhone").unwrap();
    assert_eq!(l.display(), "Ana’s iPhone");
    assert_eq!(DeviceLabel::new("‘x’").unwrap().display(), "‘x’");
    assert_eq!(
        DeviceLabel::new("Ana \u{1F4F1}").unwrap().display(),
        "Ana \\u{1F4F1}"
    );
    assert_eq!(DeviceLabel::new("e\u{301}").unwrap().display(), "e\\u{301}");
    // The raw label is kept as given.
    assert_eq!(DeviceLabel::new("e\u{301}").unwrap().as_str(), "e\u{301}");
}

#[test]
fn display_collapses_and_trims_spaces() {
    assert_eq!(DeviceLabel::new("  a   b  ").unwrap().display(), "a b");
    assert_eq!(
        DeviceLabel::new(" a\u{200b} b ").unwrap().display(),
        "a\\u{200B} b"
    );
}

#[test]
fn marks_are_escaped_in_display() {
    for c in [
        '\u{345}', '\u{363}', '\u{300}', '\u{36f}', '\u{1ab0}', '\u{1dc0}', '\u{20d0}', '\u{fe20}',
        '\u{64b}', '\u{93c}', '\u{93e}',
    ] {
        let d = DeviceLabel::new(&format!("a{c}b")).unwrap().display();
        assert!(!d.contains(c), "{c:?} shown raw");
        assert_eq!(d, format!("a\\u{{{:X}}}b", c as u32));
    }
}

#[test]
fn prompt_receives_the_display_form_and_store_the_raw_label() {
    let raw = "Ana’s \u{1F4F1}  \u{1b}[2J";
    let mut p = PendingDevices::new(1);
    p.allow_unverified_for_tests();
    p.admit(grant(1)).unwrap();
    p.bind_unattested_connection_key_for_tests(
        &[1; 32],
        device_public().as_bytes(),
        &device_proof(&[1; 32]),
    )
    .unwrap();
    p.register(
        &[1; 32],
        RegistrationRequest::unverified(
            key(),
            ClaimedSecurityLevel::StrongBox,
            DeviceLabel::new(raw).unwrap(),
        ),
    )
    .unwrap();
    let (mut prompt, mut store) = (FakePrompt::default(), FakeStore::default());
    p.confirm(&[1; 32], &mut prompt, &mut store, &alive)
        .unwrap();
    assert_eq!(prompt.shown[0].1, "Ana’s \\u{1F4F1} \\u{1B}[2J");
    assert_eq!(store.saved[0].label.as_str(), raw);
}

#[test]
fn invisible_and_confusable_characters_are_escaped_never_shown_raw() {
    let mut chars: Vec<char> = [
        '\u{61c}',
        '\u{ad}',
        '\u{180e}',
        '\u{34f}',
        '\u{115f}',
        '\u{1160}',
        '\u{3164}',
        '\u{ffa0}',
        '\u{e0001}',
        '\u{a0}',
        '\u{3000}',
        '\u{202e}',
        '\u{200b}',
        '\u{1b}',
        '\u{9b}',
    ]
    .to_vec();
    chars.extend(('\u{fff9}'..='\u{fffb}').chain('\u{e0020}'..='\u{e007f}'));
    for c in chars {
        let l = DeviceLabel::new(&format!("a{c}b")).unwrap();
        let d = l.display();
        assert!(!d.contains(c), "{c:?} shown raw");
        assert_eq!(d, format!("a\\u{{{:X}}}b", c as u32));
        assert_eq!(l.as_str(), format!("a{c}b"));
    }
    for good in ["Pixel 8", "Teléfono de María", "手机"] {
        assert_eq!(DeviceLabel::new(good).unwrap().display(), good);
    }
}

#[test]
fn control_characters_are_escaped_so_they_cannot_inject_escape_sequences() {
    for bad in [
        "\u{1b}[2J",
        "phone\u{1b}]0;pwned\u{7}",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\0b",
        "a\u{7f}b",
        // C1 controls, including the single-byte CSI some terminals honour.
        "a\u{9b}31mb",
        "a\u{85}b",
        // Bidi overrides, zero-width and line separators.
        "a\u{202e}b",
        "a\u{2066}b",
        "a\u{200b}b",
        "a\u{2028}b",
        "a\u{feff}b",
    ] {
        let d = DeviceLabel::new(bad).unwrap().display();
        assert!(d.chars().all(|c| c == ' ' || c.is_ascii_graphic()), "{d:?}");
    }
    // Ordinary printable text, spaces, punctuation and non-ASCII letters pass unchanged.
    for good in ["Pixel 9 (Sam)", "Téléphone de Zoé", "電話", "a-b_c.d'e"] {
        assert_eq!(DeviceLabel::new(good).unwrap().display(), good);
    }
}

#[test]
fn fingerprint_is_sha256_of_key_in_grouped_hex() {
    assert_eq!(key().fingerprint().to_string(), FP_OF_0X11);
}

#[test]
fn confirmation_shows_fingerprint_and_level_then_persists_once() {
    let mut p = registered(1);
    assert!(p.is_pending(&[1; 32]));
    let (mut prompt, mut store) = (FakePrompt::default(), FakeStore::default());
    let fp = p
        .confirm(&[1; 32], &mut prompt, &mut store, &alive)
        .unwrap();
    assert_eq!(fp.to_string(), FP_OF_0X11);
    assert_eq!(
        prompt.shown,
        vec![(
            FP_OF_0X11.to_string(),
            LABEL.to_string(),
            ClaimedSecurityLevel::StrongBox,
            false
        )]
    );
    assert_eq!(store.saved.len(), 1);
    assert_eq!(store.saved[0].approval_key, key());
    assert_eq!(store.saved[0].label.as_str(), LABEL);
    assert_eq!(
        store.saved[0].claimed_level,
        ClaimedSecurityLevel::StrongBox
    );
    // An unverified request stays a claim.
    assert!(!store.saved[0].attestation_verified);
    assert!(!p.is_pending(&[1; 32]));
    // Nothing left to confirm a second time.
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
        Err(ActivationError::NotPending)
    );
    assert_eq!(store.saved.len(), 1);
}

#[test]
fn declined_or_failed_prompt_persists_nothing_and_drops_the_device() {
    for (answer, want) in [
        (Ok(false), ActivationError::Declined),
        (Err(PromptFailed), ActivationError::PromptFailed),
    ] {
        let mut p = registered(1);
        let mut prompt = FakePrompt {
            answer: Some(answer),
            ..Default::default()
        };
        let mut store = FakeStore::default();
        assert_eq!(
            p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
            Err(want)
        );
        assert!(store.saved.is_empty());
        assert!(!p.is_pending(&[1; 32]));
    }
}

#[test]
fn store_failure_drops_the_device_and_reports_it() {
    let mut p = registered(1);
    let mut store = FakeStore {
        fail: true,
        ..Default::default()
    };
    let mut prompt = FakePrompt::default();
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
        Err(ActivationError::StoreFailed)
    );
    assert_eq!(prompt.shown.len(), 1, "prompt shown exactly once");
    assert!(store.saved.is_empty());
    assert!(!p.is_pending(&[1; 32]));
}

#[test]
fn store_is_only_attempted_after_the_prompt_was_shown() {
    struct OrderedStore<'a>(&'a std::cell::RefCell<Vec<&'static str>>);
    impl TrustStore for OrderedStore<'_> {
        fn persist(&mut self, _: TrustedDevice) -> Result<(), StoreFailed> {
            self.0.borrow_mut().push("persist");
            Err(StoreFailed)
        }
    }
    struct OrderedPrompt<'a>(&'a std::cell::RefCell<Vec<&'static str>>);
    impl ConfirmPrompt for OrderedPrompt<'_> {
        fn confirm(
            &mut self,
            _: &Fingerprint,
            _: &str,
            _: ClaimedSecurityLevel,
            _: bool,
        ) -> Result<bool, PromptFailed> {
            self.0.borrow_mut().push("prompt");
            Ok(true)
        }
    }
    let log = std::cell::RefCell::new(Vec::new());
    let mut p = registered(1);
    assert_eq!(
        p.confirm(
            &[1; 32],
            &mut OrderedPrompt(&log),
            &mut OrderedStore(&log),
            &alive
        ),
        Err(ActivationError::StoreFailed)
    );
    assert_eq!(*log.borrow(), vec!["prompt", "persist"]);
}

#[test]
fn dead_session_before_the_prompt_shows_nothing_and_saves_nothing() {
    let mut p = registered(1);
    let (mut prompt, mut store) = (FakePrompt::default(), FakeStore::default());
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &|_| false),
        Err(ActivationError::SessionGone)
    );
    assert!(prompt.shown.is_empty());
    assert!(store.saved.is_empty());
    assert!(!p.is_pending(&[1; 32]));
}

#[test]
fn capacity_is_released_after_drop_and_every_confirm_outcome() {
    let mut p = registered_with_capacity(1, 1);
    let err = p.admit(grant(2)).unwrap_err();
    assert_eq!(err.to_string(), "too many pending devices");
    let AdmitError::Full(retry) = err else {
        panic!("full table did not return the grant");
    };
    assert!(p.is_pending(&[1; 32]));
    assert!(!p.is_pending(&[2; 32]));
    p.drop_session(&[1; 32]);
    assert_eq!(p.admit(retry), Ok(()));
    assert!(p.is_pending(&[2; 32]));

    type Case = (
        &'static str,
        FakePrompt,
        FakeStore,
        bool,
        Result<(), ActivationError>,
    );
    let cases: Vec<Case> = vec![
        (
            "success",
            FakePrompt::default(),
            FakeStore::default(),
            true,
            Ok(()),
        ),
        (
            "declined",
            FakePrompt {
                answer: Some(Ok(false)),
                ..Default::default()
            },
            FakeStore::default(),
            true,
            Err(ActivationError::Declined),
        ),
        (
            "prompt error",
            FakePrompt {
                answer: Some(Err(PromptFailed)),
                ..Default::default()
            },
            FakeStore::default(),
            true,
            Err(ActivationError::PromptFailed),
        ),
        (
            "store error",
            FakePrompt::default(),
            FakeStore {
                fail: true,
                ..Default::default()
            },
            true,
            Err(ActivationError::StoreFailed),
        ),
        (
            "session gone",
            FakePrompt::default(),
            FakeStore::default(),
            false,
            Err(ActivationError::SessionGone),
        ),
    ];
    for (name, mut prompt, mut store, is_live, want) in cases {
        let mut p = registered_with_capacity(1, 1);
        let AdmitError::Full(retry) = p.admit(grant(2)).unwrap_err() else {
            panic!("{name}: full table did not return the grant");
        };
        let got = p
            .confirm(&[1; 32], &mut prompt, &mut store, &|_| is_live)
            .map(|_| ());
        assert_eq!(got, want, "{name}");
        assert_eq!(p.admit(retry), Ok(()), "{name}: capacity released");
    }
}

#[test]
fn confirmation_for_a_gone_session_is_not_persisted() {
    // Session closed before the prompt.
    let mut p = registered(1);
    p.drop_session(&[1; 32]);
    let (mut prompt, mut store) = (FakePrompt::default(), FakeStore::default());
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
        Err(ActivationError::NotPending)
    );
    assert!(prompt.shown.is_empty() && store.saved.is_empty());

    // Session closed while the operator was answering.
    let mut p = registered(1);
    let calls = Cell::new(0);
    let gone_after_prompt = |_: &[u8; 32]| {
        calls.set(calls.get() + 1);
        calls.get() == 1
    };
    let mut prompt = FakePrompt::default();
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &gone_after_prompt),
        Err(ActivationError::SessionGone)
    );
    assert_eq!(prompt.shown.len(), 1);
    assert!(store.saved.is_empty());
    assert!(!p.is_pending(&[1; 32]));
}

#[test]
fn registration_is_bound_to_the_granting_session() {
    let mut p = PendingDevices::new(4);
    p.admit(grant(1)).unwrap();
    assert_eq!(
        p.register(&[2; 32], request(ClaimedSecurityLevel::StrongBox)),
        Err(ActivationError::NotPending)
    );
    let mut store = FakeStore::default();
    // Not registered yet: nothing to confirm, prompt not shown, device stays pending.
    let mut prompt = FakePrompt::default();
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
        Err(ActivationError::NotRegistered)
    );
    assert!(prompt.shown.is_empty() && p.is_pending(&[1; 32]));
}

#[test]
fn second_registration_cannot_replace_the_first() {
    let mut p = registered(1);
    assert_eq!(
        p.register(&[1; 32], request(ClaimedSecurityLevel::TrustedEnvironment)),
        Err(ActivationError::AlreadyRegistered)
    );
    let mut store = FakeStore::default();
    p.confirm(&[1; 32], &mut FakePrompt::default(), &mut store, &alive)
        .unwrap();
    assert_eq!(
        store.saved[0].claimed_level,
        ClaimedSecurityLevel::StrongBox
    );
}

/// The backslash is escaped too, so the literal text `\u{202E}` and the real U+202E never
/// render the same.
#[test]
fn backslash_is_escaped_so_the_rendering_is_unambiguous() {
    let literal = DeviceLabel::new("a\\u{202E}b").unwrap().display();
    let real = DeviceLabel::new("a\u{202E}b").unwrap().display();
    assert_eq!(literal, "a\\u{5C}u{202E}b");
    assert_eq!(real, "a\\u{202E}b");
    assert_ne!(literal, real);
    assert_eq!(DeviceLabel::new("\\").unwrap().display(), "\\u{5C}");
    assert_eq!(DeviceLabel::new("a\\\\b").unwrap().as_str(), "a\\\\b");
}

#[test]
fn admission_is_bounded_and_one_per_session() {
    let mut p = PendingDevices::new(1);
    p.admit(grant(1)).unwrap();
    assert_eq!(p.admit(grant(1)), Err(AdmitError::Duplicate));
    assert!(matches!(p.admit(grant(2)), Err(AdmitError::Full(_))));
}

#[test]
fn confirm_refuses_an_unverified_request_before_the_prompt_unless_allowed() {
    let mut p = PendingDevices::new(1);
    p.admit(grant(1)).unwrap();
    p.bind_unattested_connection_key_for_tests(
        &[1; 32],
        device_public().as_bytes(),
        &device_proof(&[1; 32]),
    )
    .unwrap();
    p.register(&[1; 32], request(ClaimedSecurityLevel::StrongBox))
        .unwrap();
    let (mut prompt, mut store) = (FakePrompt::default(), FakeStore::default());
    assert_eq!(
        p.confirm(&[1; 32], &mut prompt, &mut store, &alive),
        Err(ActivationError::Unverified)
    );
    assert!(prompt.shown.is_empty() && store.saved.is_empty());
    assert!(p.is_pending(&[1; 32]) && p.is_registered(&[1; 32]));
    // The test-support switch lifts the refusal, and only for tests.
    p.allow_unverified_for_tests();
    p.confirm(&[1; 32], &mut prompt, &mut store, &alive)
        .unwrap();
    assert_eq!(prompt.shown.len(), 1);
    assert_eq!(store.saved.len(), 1);
}

#[test]
fn capacity_is_reported() {
    assert_eq!(PendingDevices::new(7).capacity(), 7);
}

// A verified request cannot be built here: `VerifiedKey` has no public constructor, by design.
// The registration crate's tests cover verified=true reaching the prompt and the store.
#[test]
fn an_unverified_request_is_never_marked_verified() {
    assert!(!request(ClaimedSecurityLevel::StrongBox).attestation_verified());
}
