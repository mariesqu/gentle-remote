//! T4 (S2, S11, S22): pending state, pre-activation gate, local confirmation, trust persistence.
use std::cell::Cell;

use gentle_remote_e2ee::Transport;
use gentle_remote_pairing::{
    ActivationError, ApprovalKey, ApprovalKeyError, ClaimedSecurityLevel, ConfirmPrompt,
    DeviceLabel, DeviceState, Fingerprint, Grant, LabelError, MAX_LABEL_CHARS, METHOD_HOST_INFO,
    METHOD_REGISTER_APPROVAL_KEY, PendingDevices, PromptFailed, RegistrationRequest, StoreFailed,
    TrustStore, TrustedDevice, Unauthorized, gate, guarded,
};

const FP_OF_0X11: &str =
    "f0b9 315a 0459 dab7 ab5f a690 3e73 3c91 7761 1542 16cd 90e5 d979 da6c 852c 602a";

fn key() -> ApprovalKey {
    let mut b = vec![0x04];
    b.extend([0x11u8; 64]);
    ApprovalKey::from_sec1(&b).unwrap()
}

fn grant(n: u8) -> Grant {
    Grant {
        transport: Transport::Direct,
        transcript_hash: [n; 32],
    }
}

fn request(level: ClaimedSecurityLevel) -> RegistrationRequest {
    RegistrationRequest {
        approval_key: key(),
        claimed_level: level,
        label: DeviceLabel::new(LABEL).unwrap(),
    }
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
        label: &DeviceLabel,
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
    p.admit(grant(n)).unwrap();
    p.register(&[n; 32], request(ClaimedSecurityLevel::StrongBox))
        .unwrap();
    p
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
    assert_eq!(DeviceLabel::new(""), Err(LabelError::Empty));
    assert_eq!(
        LabelError::TooLong.to_string(),
        format!("device label is longer than {MAX_LABEL_CHARS} characters")
    );
}

#[test]
fn device_label_is_an_allowlist_of_visible_characters() {
    let mut bad: Vec<String> = [
        "a\u{61c}b",
        "a\u{ad}b",
        "a\u{180e}b",
        "a\u{34f}b",
        "a\u{115f}b",
        "a\u{1160}b",
        "a\u{3164}b",
        "a\u{ffa0}b",
        "a\u{e0001}b",
        "\u{a0}",
        "\u{3000}",
        "a\u{a0}b",
        "a\u{3000}b",
        "a\u{301}b",
        " ",
        " a",
        "a ",
        "a  b",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for c in ('\u{fff9}'..='\u{fffb}').chain('\u{e0020}'..='\u{e007f}') {
        bad.push(format!("a{c}b"));
    }
    for b in &bad {
        assert!(DeviceLabel::new(b).is_err(), "{b:?}");
    }
    for good in ["Pixel 8", "Teléfono de María", "手机"] {
        assert_eq!(DeviceLabel::new(good).unwrap().as_str(), good);
    }
}

#[test]
fn device_label_rejects_control_characters_so_it_cannot_inject_escape_sequences() {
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
        assert_eq!(DeviceLabel::new(bad), Err(LabelError::Forbidden), "{bad:?}");
    }
    // Ordinary printable text, spaces, punctuation and non-ASCII letters pass unchanged.
    for good in ["Pixel 9 (Sam)", "Téléphone de Zoé", "電話", "a-b_c.d'e"] {
        assert_eq!(DeviceLabel::new(good).unwrap().as_str(), good);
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
    // TODO(T18) flips this once attestation is verified; until then the level is a claim.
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
            _: &DeviceLabel,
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
    assert_eq!(p.admit(grant(2)), Err(ActivationError::Full));
    p.drop_session(&[1; 32]);
    assert_eq!(p.admit(grant(2)), Ok(()));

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
        assert_eq!(p.admit(grant(2)), Err(ActivationError::Full), "{name}");
        let got = p
            .confirm(&[1; 32], &mut prompt, &mut store, &|_| is_live)
            .map(|_| ());
        assert_eq!(got, want, "{name}");
        assert_eq!(p.admit(grant(2)), Ok(()), "{name}: capacity released");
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

#[test]
fn admission_is_bounded_and_one_per_session() {
    let mut p = PendingDevices::new(1);
    p.admit(grant(1)).unwrap();
    assert_eq!(p.admit(grant(1)), Err(ActivationError::Duplicate));
    assert_eq!(p.admit(grant(2)), Err(ActivationError::Full));
}
