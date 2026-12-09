//! `gentle-remote revoke`: listing and refusals through the real binary; confirmation,
//! passphrase and commit through the library function with injected prompts.
#[expect(
    dead_code,
    reason = "shared fixture; only the key helpers are used here"
)]
#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use gentle_remote_host::revoke;
use gentle_remote_host_signer::SoftwareSigner;
use gentle_remote_host_signer::{PassphrasePrompt, PassphraseSigner, SignError, Signer};
use gentle_remote_pairing::{
    ApprovalKey, ClaimedSecurityLevel, DeviceLabel, PromptFailed, TrustedDevice,
};
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter, load};
use zeroize::Zeroizing;

const PHRASE: &str = "correct fixture phrase";

struct Phrase(&'static str);

impl PassphrasePrompt for Phrase {
    fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
        Ok(Zeroizing::new(self.0.into()))
    }
}

struct Env {
    _dir: tempfile::TempDir,
    registry: PathBuf,
    signer: PathBuf,
    keys: Vec<ApprovalKey>,
}

fn device(seed: u8, label: &str) -> (ApprovalKey, Device) {
    let approval = ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key()).unwrap();
    let device = Device::new(
        TrustedDevice {
            device_key: connection_keys::public_key(&connection_keys::signing_key(seed)),
            approval_key: approval.clone(),
            claimed_level: ClaimedSecurityLevel::StrongBox,
            label: DeviceLabel::new(label).unwrap(),
            attestation_verified: true,
        },
        vec![],
    )
    .unwrap();
    (approval, device)
}

fn env(labels: &[&str]) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let (registry, signer_file) = (dir.path().join("registry"), dir.path().join("signer"));
    let signer = PassphraseSigner::create(&signer_file, Box::new(Phrase(PHRASE))).unwrap();
    RegistryWriter::create(&registry, &signer, DeviceList::default()).unwrap();
    let mut keys = Vec::new();
    for (seed, label) in (1u8..).zip(labels) {
        let (approval, device) = self::device(seed, label);
        let mut writer = RegistryWriter::open(&registry, &signer).unwrap();
        writer.apply(Change::Pair(device)).unwrap();
        keys.push(approval);
    }
    Env {
        _dir: dir,
        registry,
        signer: signer_file,
        keys,
    }
}

fn binary(env: &Env, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .arg("revoke")
        .arg("--registry-file")
        .arg(&env.registry)
        .args(args)
        .output()
        .unwrap()
}

/// Run the command with an injected answer and passphrase; returns the result, stdout and the
/// question shown.
fn run(
    env: &Env,
    selector: &str,
    answer: Result<bool, PromptFailed>,
    phrase: &'static str,
) -> (Result<(), String>, String, Option<String>) {
    let (mut out, mut asked) = (Vec::new(), None);
    let result = revoke::revoke(
        &env.registry,
        &env.signer,
        selector,
        Phrase(phrase),
        |question| {
            asked = Some(question.to_owned());
            answer
        },
        || true,
        &mut out,
    );
    (result, String::from_utf8(out).unwrap(), asked)
}

fn remaining(path: &Path) -> Vec<ApprovalKey> {
    let loaded = load(path).unwrap();
    let devices = loaded.devices.devices();
    devices
        .iter()
        .map(|d| d.device().approval_key.clone())
        .collect()
}

#[test]
fn list_shows_each_phone_without_a_passphrase_or_a_change() {
    let env = env(&["alpha", "beta"]);
    let before = fs::read(&env.registry).unwrap();
    let out = binary(&env, &["--list"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    for (key, label) in env.keys.iter().zip(["alpha", "beta"]) {
        let line = text
            .lines()
            .find(|l| l.starts_with(&key.fingerprint().to_string()))
            .unwrap_or_else(|| panic!("missing {label}: {text}"));
        assert!(
            line.ends_with(&format!("StrongBox  {label} (unverified label)")),
            "{line}"
        );
    }
    assert_eq!(fs::read(&env.registry).unwrap(), before);
}

#[test]
fn an_ambiguous_label_is_refused_with_its_candidates() {
    let env = env(&["phone", "phone"]);
    let before = fs::read(&env.registry).unwrap();
    let out = binary(
        &env,
        &["--signer-file", env.signer.to_str().unwrap(), "phone"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(error.starts_with("more than one phone matches; select one by its fingerprint:\n"));
    for key in &env.keys {
        assert!(error.contains(&key.fingerprint().to_string()), "{error}");
    }
    assert_eq!(fs::read(&env.registry).unwrap(), before);
}

#[test]
fn an_unknown_selector_is_refused() {
    let env = env(&["alpha"]);
    let before = fs::read(&env.registry).unwrap();
    let out = binary(
        &env,
        &["--signer-file", env.signer.to_str().unwrap(), "ffffffff"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"no paired phone matches; run revoke --list\n");
    assert_eq!(fs::read(&env.registry).unwrap(), before);
}

#[test]
fn declining_leaves_the_registry_byte_identical() {
    let env = env(&["alpha", "beta"]);
    let before = fs::read(&env.registry).unwrap();
    let prefix = &env.keys[0].fingerprint().to_string()[..14];
    let (result, out, asked) = run(&env, prefix, Ok(false), PHRASE);
    assert_eq!(result, Err("revocation declined".to_owned()));
    assert!(out.is_empty());
    assert_eq!(
        asked.unwrap(),
        format!(
            "Revoke alpha (unverified label)? Approval key: {} (StrongBox). Type yes to confirm:",
            env.keys[0].fingerprint()
        )
    );
    assert_eq!(fs::read(&env.registry).unwrap(), before);
}

#[test]
fn a_failed_confirmation_prompt_changes_nothing() {
    let env = env(&["alpha"]);
    let before = fs::read(&env.registry).unwrap();
    let (result, _, _) = run(&env, "alpha", Err(PromptFailed), PHRASE);
    assert_eq!(result, Err("confirmation prompt failed".to_owned()));
    assert_eq!(fs::read(&env.registry).unwrap(), before);
}

#[test]
fn yes_and_the_passphrase_remove_exactly_that_phone() {
    let env = env(&["alpha", "beta"]);
    let (result, out, _) = run(&env, "alpha", Ok(true), PHRASE);
    assert_eq!(result, Ok(()));
    assert_eq!(remaining(&env.registry), vec![env.keys[1].clone()]);
    let head = load(&env.registry).unwrap().head;
    assert_eq!(head.counter(), 4);
    assert_eq!(
        out,
        format!(
            "Committed registry head: 4 {}\nRevoked. A running serve closes its connection and the relay credential within a few seconds; otherwise the next serve start revokes the relay credential.\n",
            &hex::encode(head.digest())[..12]
        )
    );
}

#[test]
fn a_wrong_passphrase_changes_nothing() {
    let env = env(&["alpha", "beta"]);
    let before = fs::read(&env.registry).unwrap();
    let (result, out, _) = run(&env, "beta", Ok(true), "not the passphrase at all");
    assert_eq!(
        result,
        Err("signer could not authenticate the passphrase".to_owned())
    );
    assert!(out.is_empty());
    assert_eq!(fs::read(&env.registry).unwrap(), before);
}

#[test]
fn removing_the_last_phone_warns_first() {
    let env = env(&["alpha"]);
    let (result, out, _) = run(&env, "alpha", Ok(true), PHRASE);
    assert_eq!(result, Ok(()));
    assert!(out.starts_with("No phones will be paired after this.\nCommitted registry head: 3 "));
    assert!(remaining(&env.registry).is_empty());
}

#[test]
fn a_head_that_moves_before_the_commit_is_refused_and_not_overwritten() {
    let env = env(&["alpha", "beta"]);
    let mut out = Vec::new();
    let result = revoke::revoke(
        &env.registry,
        &env.signer,
        "alpha",
        Phrase(PHRASE),
        |_| {
            // Another writer pairs a phone while the operator is answering.
            let signer = PassphraseSigner::open(&env.signer, Box::new(Phrase(PHRASE))).unwrap();
            let (_, third) = device(9, "gamma");
            let mut writer = RegistryWriter::open(&env.registry, &signer).unwrap();
            writer.apply(Change::Pair(third)).unwrap();
            Ok(true)
        },
        || true,
        &mut out,
    );
    assert_eq!(
        result,
        Err("registry changed since the phones were listed; re-run revoke".to_owned())
    );
    assert!(out.is_empty());
    // The other writer's change stands and alpha is still paired.
    assert_eq!(remaining(&env.registry).len(), 3);
    assert!(remaining(&env.registry).contains(&env.keys[0]));
}

#[test]
fn a_signer_that_is_not_the_registrys_is_refused() {
    let env = env(&["alpha"]);
    let other = env.signer.with_file_name("other-signer");
    PassphraseSigner::create(&other, Box::new(Phrase(PHRASE))).unwrap();
    let before = fs::read(&env.registry).unwrap();
    let result = revoke::revoke(
        &env.registry,
        &other,
        "alpha",
        Phrase(PHRASE),
        |_| Ok(true),
        || true,
        &mut Vec::new(),
    );
    assert_eq!(
        result,
        Err("approved device registry does not match signer".to_owned())
    );
    assert_eq!(fs::read(&env.registry).unwrap(), before);
}

/// A stdout that fails after the commit: the error says the revocation committed, so the
/// command exits non-zero without leaving the operator thinking nothing happened.
#[test]
fn a_print_failure_after_the_commit_says_it_committed() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("closed"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let env = env(&["alpha", "beta"]);
    let result = revoke::revoke(
        &env.registry,
        &env.signer,
        "alpha",
        Phrase(PHRASE),
        |_| Ok(true),
        || true,
        &mut Broken,
    );
    assert_eq!(
        result,
        Err("revocation committed but could not print registry head; check the registry before re-running revoke".to_owned())
    );
    assert_eq!(remaining(&env.registry), vec![env.keys[1].clone()]);
}
