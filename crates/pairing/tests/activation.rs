//! T4 (S2, S11, S22): pending state, pre-activation gate, local confirmation, trust persistence.
use std::cell::Cell;

use gentle_remote_e2ee::Transport;
use gentle_remote_pairing::{
    ActivationError, ApprovalKey, ApprovalKeyError, AttestedSecurityLevel, ConfirmPrompt,
    DeviceState, Fingerprint, Grant, METHOD_HOST_INFO, METHOD_REGISTER_APPROVAL_KEY,
    PendingDevices, PromptFailed, RegistrationRequest, StoreFailed, TrustStore, TrustedDevice,
    Unauthorized, gate, guarded,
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

fn request(level: AttestedSecurityLevel) -> RegistrationRequest {
    RegistrationRequest {
        approval_key: key(),
        attested_level: level,
    }
}

#[derive(Default)]
struct FakePrompt {
    answer: Option<Result<bool, PromptFailed>>,
    shown: Vec<(String, AttestedSecurityLevel)>,
}
impl ConfirmPrompt for FakePrompt {
    fn confirm(
        &mut self,
        fingerprint: &Fingerprint,
        level: AttestedSecurityLevel,
    ) -> Result<bool, PromptFailed> {
        self.shown.push((fingerprint.to_string(), level));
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
    let mut p = PendingDevices::new(4);
    p.admit(grant(n)).unwrap();
    p.register(&[n; 32], request(AttestedSecurityLevel::StrongBox))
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
        vec![(FP_OF_0X11.to_string(), AttestedSecurityLevel::StrongBox)]
    );
    assert_eq!(store.saved.len(), 1);
    assert_eq!(store.saved[0].approval_key, key());
    assert_eq!(
        store.saved[0].attested_level,
        AttestedSecurityLevel::StrongBox
    );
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
    assert_eq!(
        p.confirm(&[1; 32], &mut FakePrompt::default(), &mut store, &alive),
        Err(ActivationError::StoreFailed)
    );
    assert!(!p.is_pending(&[1; 32]));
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
        p.register(&[2; 32], request(AttestedSecurityLevel::StrongBox)),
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
        p.register(&[1; 32], request(AttestedSecurityLevel::TrustedEnvironment)),
        Err(ActivationError::AlreadyRegistered)
    );
    let mut store = FakeStore::default();
    p.confirm(&[1; 32], &mut FakePrompt::default(), &mut store, &alive)
        .unwrap();
    assert_eq!(
        store.saved[0].attested_level,
        AttestedSecurityLevel::StrongBox
    );
}

#[test]
fn admission_is_bounded_and_one_per_session() {
    let mut p = PendingDevices::new(1);
    p.admit(grant(1)).unwrap();
    assert_eq!(p.admit(grant(1)), Err(ActivationError::Duplicate));
    assert_eq!(p.admit(grant(2)), Err(ActivationError::Full));
}
