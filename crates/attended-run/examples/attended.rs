use gentle_remote_host_signer::{
    BlobError, KdfParams, PassphrasePrompt, PassphraseSigner, SignError, Signer, SoftwareSigner,
    TerminalPrompt, prove_rotation, read_blob, write_blob_new,
};
use gentle_remote_host_trust::{
    PhoneCheckError, PhoneRefusal, StartCheck, StartError, check_phone_pin_fresh,
};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, DeviceLabel, TrustedDevice};
use gentle_remote_phone_pin::Pin;
use gentle_remote_registry_writer::{
    Change, Device, DeviceList, RegistryWriter, WriterError, load,
};
use std::{
    collections::VecDeque,
    error::Error,
    fs, io,
    path::Path,
    process::{Command, ExitCode},
};
use zeroize::Zeroizing;

const USAGE: &str = "Usage: --dir DIR [--test-signer [--cancel-prompt]] {setup|pair LABEL|revoke LABEL|rotate|start-check|pin-save NAME|pin-check NAME|wipe}";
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

struct Ceremony<'a> {
    dir: &'a Path,
    test: bool,
}

impl Ceremony<'_> {
    fn ask(&self, purpose: &str) -> std::result::Result<Secret, SignError> {
        if self.test {
            // Distinct disposable fixture directories use different fake passphrases.
            Ok(Zeroizing::new(format!(
                "synthetic fixture: {}",
                self.dir.display()
            )))
        } else {
            TerminalPrompt.passphrase(purpose)
        }
    }

    fn open_prompt(&self, cancel: bool) -> Prompt {
        if cancel {
            answers([])
        } else if self.test {
            // Fixture input is infallible. Normal commands still use the real signer.
            answers(self.ask("authorize a registry change"))
        } else {
            Box::new(TerminalPrompt)
        }
    }

    fn create_key(&self, path: &Path) -> Result<PassphraseSigner> {
        let first = self.ask("protect the new host signing key")?;
        let second = self.ask("confirm the new host signing key")?;
        // The first two responses are checked by create. Use the just-confirmed
        // passphrase once more for genesis or the rotation proof, without retyping it.
        let prompt = answers([first.clone(), second, first]);
        Ok(if self.test {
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
                let signer = self.create_key(&key)?;
                let (_, applied) =
                    RegistryWriter::create(&registry, &signer, DeviceList::new(vec![])?)?;
                println!("Fingerprint: {}", applied.fingerprint);
            }
            ["pair" | "revoke", label] => {
                let label = DeviceLabel::new(label)?;
                let signer = PassphraseSigner::open(&key, self.open_prompt(cancel))?;
                let mut writer = RegistryWriter::open(&registry, &signer)?;
                let existing = writer
                    .devices()
                    .devices()
                    .iter()
                    .find(|entry| entry.device().label == label);
                let change = if cmd[0] == "pair" {
                    if existing.is_some() {
                        return Err("label already paired".into());
                    }
                    let mut seed = Zeroizing::new([0; 32]);
                    getrandom::fill(&mut *seed).map_err(io::Error::other)?;
                    let device_key = ed25519_dalek::SigningKey::from_bytes(&seed)
                        .verifying_key()
                        .to_bytes();
                    let approval_key =
                        ApprovalKey::from_sec1(&SoftwareSigner::generate().public_key())?;
                    println!(
                        "Synthetic pairing for {}: attestation is not exercised.",
                        label.display()
                    );
                    Change::Pair(Device::new(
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
                let old = PassphraseSigner::open(
                    &key,
                    answers([self.ask("authorize rotation with the old signing key")?]),
                )?;
                let mut writer = RegistryWriter::open(&registry, &old)?;
                let staged = self.dir.join("next-key.bin");
                let new = self.create_key(&staged)?;
                let proof = prove_rotation(&new, &old.public_key(), writer.next_counter())?;
                let result = writer.apply(Change::Rotate {
                    new_key: new.public_key(),
                    proof: Some(proof),
                });
                // Even a directory sync error may mean the registry was already installed.
                if result.is_ok() || matches!(result, Err(WriterError::DirSync { .. })) {
                    fs::rename(staged, key)?;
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
                println!(
                    "Fingerprint: {}",
                    StartCheck::run(&registry, &public)?.fingerprint
                );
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
                    let chain = load(&registry)?;
                    let record = chain.records.last().ok_or("no head record")?;
                    // The verified local head digest stands in for the phone's independently
                    // confirmed digest in this synthetic ceremony.
                    let pin = Pin::from_pairing(&record.encode(), chain.head.digest())?;
                    write_blob_new(&path, &pin.encode())?;
                    println!("Pin saved at counter {}", pin.counter);
                } else {
                    let pin = Pin::decode(&read_blob(&path)?).ok_or("invalid pin file")?;
                    let caught_up = check_phone_pin_fresh(&registry, &pin)?;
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

fn run(args: &[String]) -> Result<ExitCode> {
    if let [cmd, script, rest @ ..] = args
        && cmd == "with-temp"
        && script == "scripts/attended/t24.sh"
    {
        let temp = tempfile::Builder::new().prefix("gentle-t24-").tempdir()?;
        let status = Command::new("bash")
            .arg(script)
            .args(rest)
            .env("T24_STATE_DIR", temp.path())
            .status();
        if std::env::var_os("KEEP").is_some_and(|v| v == "1") {
            println!("Kept state: {}", temp.keep().display());
        } else {
            temp.close()?;
        }
        return Ok(ExitCode::from(status?.code().unwrap_or(1) as u8));
    }
    let [dir_flag, dir, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let mut rest = rest;
    if dir_flag != "--dir" {
        return Err(USAGE.into());
    }
    let test = rest.first().is_some_and(|arg| arg == "--test-signer");
    if test {
        rest = &rest[1..];
    }
    let cancel = test && rest.first().is_some_and(|arg| arg == "--cancel-prompt");
    if cancel {
        rest = &rest[1..];
        if !matches!(rest, [cmd, _] if cmd == "pair") {
            return Err(USAGE.into());
        }
    }
    let dir = Path::new(dir);
    if !dir.symlink_metadata()?.is_dir() {
        return Err("--dir must point to an existing state directory, not a symlink".into());
    }
    Ceremony { dir, test }.run(rest, cancel)?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("REFUSED: {err}");
            ExitCode::from(
                match (
                    err.downcast_ref::<WriterError>(),
                    err.downcast_ref::<PhoneCheckError>(),
                    err.downcast_ref::<StartError>(),
                ) {
                    (
                        Some(WriterError::Sign(SignError::Cancelled | SignError::PresenceNotGiven)),
                        _,
                        _,
                    ) => 20,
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
