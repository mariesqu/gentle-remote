//! Test-only registry ceremony. Older ceremony directories using production `GRRG` magic
//! cannot be resumed. Start a fresh ceremony directory for the `GRTS` fixture path.

#[path = "../../pairing/tests/support/registry_keys.rs"]
mod registry_keys;

use gentle_remote_host_signer::{
    BlobError, KdfParams, PassphrasePrompt, PassphraseSigner, SignError, Signer, SoftwareSigner,
    TerminalPrompt, prove_rotation, read_blob, write_blob_new,
};
use gentle_remote_host_trust::{
    PhoneCheckError, PhoneRefusal, StartError, check_fixture_phone_pin,
};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_phone_pin::Pin;
use gentle_remote_registry_writer::{
    Change, Device, RegistryWriter, WriterError, fingerprint, load_fixture,
};
use std::{collections::VecDeque, error::Error, fs, io, path::Path, process::ExitCode};
use zeroize::Zeroizing;

const USAGE: &str = "Usage: --dir DIR [--test-signer [--test-generation N] [--cancel-prompt]] {setup|pair LABEL|revoke LABEL|rotate|start-check|pin-save NAME|pin-check NAME|wipe}";
type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Secret = Zeroizing<String>;
type Prompt = Box<dyn PassphrasePrompt + Send>;

// Supplies only the prompts collected for this one ceremony. No values are logged or
// passed to another process. An unexpected extra request fails closed.
struct Answers(VecDeque<Secret>);
impl PassphrasePrompt for Answers {
    fn passphrase(&mut self, _: &str) -> std::result::Result<Secret, SignError> {
        self.0.pop_front().ok_or(SignError::Cancelled)
    }
}
fn answers(values: impl IntoIterator<Item = Secret>) -> Prompt {
    Box::new(Answers(values.into_iter().collect()))
}

struct AttendedPrompt;
impl PassphrasePrompt for AttendedPrompt {
    fn passphrase(&mut self, purpose: &str) -> std::result::Result<Secret, SignError> {
        // The terminal backend opens /dev/tty on Unix, regardless of stdin.
        // A terminal I/O failure (including no controlling terminal) gives no consent.
        TerminalPrompt.passphrase(purpose).map_err(|err| match err {
            SignError::Io(_) => SignError::Cancelled,
            err => err,
        })
    }
}

struct Ceremony<'a> {
    dir: &'a Path,
    test_generation: Option<u64>,
}

impl Ceremony<'_> {
    fn fixture_passphrase(&self, generation: u64) -> Secret {
        Zeroizing::new(format!(
            "synthetic fixture generation {generation}: {}",
            self.dir.display()
        ))
    }

    fn ask(
        &self,
        purpose: &str,
        generation: Option<u64>,
    ) -> std::result::Result<Secret, SignError> {
        match generation {
            Some(generation) => Ok(self.fixture_passphrase(generation)),
            None => AttendedPrompt.passphrase(purpose),
        }
    }

    fn open_prompt(&self, cancel: bool) -> Prompt {
        if cancel {
            answers([])
        } else if let Some(generation) = self.test_generation {
            answers([self.fixture_passphrase(generation)])
        } else {
            Box::new(AttendedPrompt)
        }
    }

    fn create_key(&self, path: &Path, generation: Option<u64>) -> Result<PassphraseSigner> {
        let first = self.ask("protect the new host signing key", generation)?;
        let second = self.ask("confirm the new host signing key", generation)?;
        // The first two responses are checked by create. Use the just-confirmed
        // passphrase once more for genesis or the rotation proof, without retyping it.
        let prompt = answers([first.clone(), second, first]);
        Ok(if generation.is_some() {
            PassphraseSigner::create_with_params(path, prompt, KdfParams::TEST)?
        } else {
            PassphraseSigner::create(path, prompt)?
        })
    }

    fn run(&self, args: &[String], cancel: bool) -> Result<()> {
        let registry = self.dir.join("registry.bin");
        let key = self.dir.join("host-key.bin");
        let cmd: Vec<_> = args.iter().map(String::as_str).collect();
        match cmd.as_slice() {
            ["setup"] => {
                let signer = self.create_key(&key, self.test_generation)?;
                let (_, applied) = RegistryWriter::create_fixture(&registry, &signer)?;
                println!("Fingerprint: {}", applied.fingerprint);
            }
            ["pair" | "revoke", label] => {
                let label = DeviceLabel::new(label)?;
                let signer = PassphraseSigner::open(&key, self.open_prompt(cancel))?;
                let mut writer = RegistryWriter::open_fixture(&registry, &signer)?;
                let existing = writer
                    .devices()
                    .devices()
                    .iter()
                    .find(|entry| entry.device().label == label);
                let change = if cmd[0] == "pair" {
                    if existing.is_some() {
                        return Err("label already paired".into());
                    }
                    let device_key =
                        registry_keys::device_key(&SoftwareSigner::generate().public_key());
                    let approval_key =
                        ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key())?;
                    println!(
                        "Synthetic pairing for {}: attestation is not exercised.",
                        label.display()
                    );
                    Change::Pair(Device::new_fixture(
                        TrustedDevice {
                            device_key,
                            approval_key,
                            claimed_level: ClaimedSecurityLevel::TrustedEnvironment,
                            label,
                            attestation_verified: false,
                        },
                        vec![],
                    )?)
                } else {
                    Change::Revoke(
                        existing
                            .ok_or("label is not paired")?
                            .device()
                            .approval_key
                            .clone(),
                    )
                };
                println!("Fingerprint: {}", writer.apply(change)?.fingerprint);
            }
            ["rotate"] => {
                let prompt = if cancel {
                    answers([])
                } else {
                    answers([self.ask(
                        "authorize rotation with the old signing key",
                        self.test_generation,
                    )?])
                };
                let old = PassphraseSigner::open(&key, prompt)?;
                let mut writer = RegistryWriter::open_fixture(&registry, &old)?;
                let staged = self.dir.join("next-key.bin");
                let next_generation = match self.test_generation {
                    Some(generation) => Some(
                        generation
                            .checked_add(1)
                            .ok_or("test generation overflow")?,
                    ),
                    None => None,
                };
                let new = self.create_key(&staged, next_generation)?;
                let result = prove_rotation(&new, &old.public_key(), writer.next_counter())
                    .map_err(WriterError::Sign)
                    .and_then(|proof| {
                        writer.apply(Change::Rotate {
                            new_key: new.public_key(),
                            proof: Some(proof),
                        })
                    });
                // DirSync means the registry was already installed. Other failures
                // preceded installation, so this invocation's staged key is not live.
                if result.is_ok() || matches!(result, Err(WriterError::DirSync { .. })) {
                    fs::rename(staged, key)?;
                } else {
                    fs::remove_file(staged)?;
                }
                println!("Fingerprint: {}", result?.fingerprint);
            }
            ["start-check"] => {
                let public = match PassphraseSigner::open(&key, self.open_prompt(false)) {
                    Ok(signer) => signer.public_key(),
                    // Let StartCheck report a missing registry after a full wipe. The
                    // invalid SEC1 point cannot match the head of any valid registry.
                    Err(SignError::KeyFile(BlobError::Missing)) => [0; 65],
                    Err(err) => return Err(format!("all devices are unpaired: {err}").into()),
                };
                let loaded = load_fixture(&registry).map_err(StartError::from)?;
                if loaded.head.key().to_sec1_point(false).as_bytes() != public {
                    return Err(StartError::SignerKeyMismatch.into());
                }
                println!("Fingerprint: {}", fingerprint(&public));
            }
            ["pin-save" | "pin-check", name] => {
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(
                        "invalid pin name (use letters, numbers, hyphens or underscores)".into(),
                    );
                }
                let path = self.dir.join(format!("pin-{name}.bin"));
                if cmd[0] == "pin-save" {
                    let chain = load_fixture(&registry)?;
                    let record = chain.records.last().ok_or("no head record")?;
                    // The verified local head digest stands in for the phone's independently
                    // confirmed digest in this synthetic ceremony.
                    let pin = Pin::from_pairing(&record.encode(), chain.head.digest())?;
                    write_blob_new(&path, &pin.encode())?;
                    println!("Pin saved at counter {}", pin.counter);
                } else {
                    let pin = Pin::decode(&read_blob(&path)?).ok_or("invalid pin file")?;
                    let chain = load_fixture(&registry).map_err(StartError::from)?;
                    let caught_up =
                        check_fixture_phone_pin(&chain, &pin).map_err(PhoneCheckError::from)?;
                    println!(
                        "Pin accepted at counter {} (pinned at {})",
                        caught_up.head.counter(),
                        pin.counter
                    );
                }
            }
            ["wipe"] => {
                for path in [registry, key] {
                    match fs::remove_file(path) {
                        Ok(()) => (),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => (),
                        Err(err) => return Err(err.into()),
                    }
                }
                println!("Registry and active key wiped.");
            }
            _ => return Err(USAGE.into()),
        }
        Ok(())
    }
}

#[test]
fn saved_fixture_pin_is_accepted_after_rotation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ceremony = Ceremony {
        dir: dir.path(),
        test_generation: Some(0),
    };
    let command = |words: &[&str]| {
        let args = words.iter().map(|word| (*word).into()).collect::<Vec<_>>();
        ceremony.run(&args, false)
    };
    command(&["setup"])?;
    command(&["pin-save", "phone"])?;
    command(&["rotate"])?;
    command(&["pin-check", "phone"])?;

    let pin = Pin::decode(&read_blob(&dir.path().join("pin-phone.bin"))?).unwrap();
    let chain = load_fixture(&dir.path().join("registry.bin"))?;
    let caught_up = check_fixture_phone_pin(&chain, &pin)?;
    assert_eq!(pin.counter, 1);
    assert_eq!(caught_up.head.counter(), 2);
    assert_ne!(pin.key, *caught_up.head.key());
    assert_eq!(caught_up.records.len(), 1);
    assert!(matches!(
        gentle_remote_host_trust::check_phone_pin(&chain, &pin),
        Err(PhoneRefusal::WrongDomain)
    ));
    Ok(())
}

fn run(args: &[String]) -> Result<ExitCode> {
    let [dir_flag, dir, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let mut rest = rest;
    if dir_flag != "--dir" {
        return Err(USAGE.into());
    }
    let test = rest.first().is_some_and(|arg| arg == "--test-signer");
    let test_generation = if test {
        rest = &rest[1..];
        if rest.first().is_some_and(|arg| arg == "--test-generation") {
            let [_, generation, tail @ ..] = rest else {
                return Err(USAGE.into());
            };
            rest = tail;
            Some(generation.parse().map_err(|_| USAGE)?)
        } else {
            Some(0)
        }
    } else {
        None
    };
    let cancel = test && rest.first().is_some_and(|arg| arg == "--cancel-prompt");
    if cancel {
        rest = &rest[1..];
        if !matches!(rest, [cmd, _] if cmd == "pair") && !matches!(rest, [cmd] if cmd == "rotate") {
            return Err(USAGE.into());
        }
    }
    let dir = Path::new(dir);
    if !dir.symlink_metadata()?.is_dir() {
        return Err("--dir must point to an existing state directory, not a symlink".into());
    }
    let dir = dir.canonicalize()?;
    Ceremony {
        dir: &dir,
        test_generation,
    }
    .run(rest, cancel)?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("REFUSED: {err}");
            let sign_error = match err.downcast_ref::<WriterError>() {
                Some(WriterError::Sign(err)) => Some(err),
                _ => err.downcast_ref::<SignError>(),
            };
            ExitCode::from(
                match (
                    sign_error,
                    err.downcast_ref::<PhoneCheckError>(),
                    err.downcast_ref::<StartError>(),
                ) {
                    (Some(SignError::Cancelled), _, _) => 20,
                    (Some(SignError::PresenceNotGiven), _, _) => 23,
                    (
                        _,
                        Some(PhoneCheckError::Refused(
                            PhoneRefusal::Fork { .. } | PhoneRefusal::KeyLineage { .. },
                        )),
                        _,
                    ) => 21,
                    (_, _, Some(StartError::Missing)) => 22,
                    _ => 1,
                },
            )
        }
    }
}
