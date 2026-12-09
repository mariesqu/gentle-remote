//! `gentle-remote revoke`: list the paired phones and remove one with a single signed registry
//! change. The relay resume credential is not touched here: `serve` reconciles its sidecar
//! against the registry and revokes the credential of any phone that is no longer in it.
use std::{io::Write, path::Path};

use gentle_remote_host_signer::{PassphrasePrompt, PassphraseSigner, SignError, Signer};
use gentle_remote_host_trust::{StartCheck, StartError};
use gentle_remote_pairing::{ApprovalKey, ClaimedSecurityLevel, PromptFailed};
use gentle_remote_registry_writer::{Change, RegistryWriter, WriterError, load};

const INVALID_REGISTRY: &str = "could not verify approved device registry";

/// The registry head a change is built on: counter and digest.
pub type Head = (u64, [u8; 32]);

/// One paired phone, as shown to the operator.
pub struct Phone {
    key: ApprovalKey,
    /// 16 groups of four hex characters.
    fingerprint: String,
    level: &'static str,
    /// Raw label, as the phone sent it; never printed.
    raw_label: String,
    /// Terminal-safe rendering of the label.
    label: String,
}

impl Phone {
    /// `<fingerprint>  <level>  <label> (unverified label)`
    pub fn line(&self) -> String {
        format!(
            "{}  {}  {} (unverified label)",
            self.fingerprint, self.level, self.label
        )
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn question(&self) -> String {
        format!(
            "Revoke {} (unverified label)? Approval key: {} ({}). Type yes to confirm:",
            self.label, self.fingerprint, self.level
        )
    }
}

/// The phones in the verified registry and the head they were read at.
pub fn phones(registry: &Path) -> Result<(Vec<Phone>, Head), &'static str> {
    let loaded = load(registry).map_err(|_| INVALID_REGISTRY)?;
    let phones = loaded
        .devices
        .devices()
        .iter()
        .map(|entry| {
            let device = entry.device();
            Phone {
                key: device.approval_key.clone(),
                fingerprint: device.approval_key.fingerprint().to_string(),
                level: match device.claimed_level {
                    ClaimedSecurityLevel::TrustedEnvironment => "TEE",
                    ClaimedSecurityLevel::StrongBox => "StrongBox",
                },
                raw_label: device.label.as_str().to_owned(),
                label: device.label.display(),
            }
        })
        .collect();
    Ok((phones, (loaded.head.counter(), *loaded.head.digest())))
}

/// Print the paired phones. Needs no passphrase and changes nothing.
pub fn list(registry: &Path, out: &mut impl Write) -> Result<(), String> {
    let (phones, _) = phones(registry)?;
    let text = if phones.is_empty() {
        "No phones are paired.\n".to_owned()
    } else {
        phones.iter().map(|p| p.line() + "\n").collect()
    };
    out.write_all(text.as_bytes())
        .map_err(|_| "could not print the phone list".to_owned())
}

/// Pick one phone by fingerprint prefix (8 or more hex characters, spaces ignored) or exact
/// label. No match, or more than one, is refused; the candidates are listed.
pub fn select<'a>(phones: &'a [Phone], selector: &str) -> Result<&'a Phone, String> {
    let compact: String = selector.split_whitespace().collect::<String>();
    let compact = compact.to_ascii_lowercase();
    let by_key = compact.len() >= 8 && compact.bytes().all(|b| b.is_ascii_hexdigit());
    let found: Vec<&Phone> = phones
        .iter()
        .filter(|p| {
            (by_key && p.fingerprint.replace(' ', "").starts_with(&compact))
                || p.raw_label == selector
                || p.label == selector
        })
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err("no paired phone matches; run revoke --list".to_owned()),
        many => Err(format!(
            "more than one phone matches; select one by its fingerprint:\n{}",
            many.iter().map(|p| p.line()).collect::<Vec<_>>().join("\n")
        )),
    }
}

/// Sign and commit the removal of `phone` on top of exactly `head`. `permit` runs once, just
/// before the signed record is staged: past it the change lands even if the process is signalled.
pub fn commit(
    registry: &Path,
    signer: &dyn Signer,
    phone: &Phone,
    head: Head,
    permit: impl FnOnce() -> bool,
) -> Result<(u64, String), &'static str> {
    let mut writer = RegistryWriter::open(registry, signer)
        .map_err(|_| "could not open verified registry for revocation")?;
    let applied = writer
        .apply_if_head_equals(Change::Revoke(phone.key.clone()), head, permit)
        .map_err(commit_message)?;
    let reloaded = load(registry).map_err(
        |_| "revocation committed but reload failed; check the registry before re-running revoke",
    )?;
    if reloaded.head.digest() != applied.head.digest() {
        return Err(
            "revocation committed but head changed; check the registry before re-running revoke",
        );
    }
    Ok((reloaded.head.counter(), hex::encode(reloaded.head.digest())))
}

fn commit_message(error: WriterError) -> &'static str {
    match error {
        WriterError::Conflict => "registry changed since the phones were listed; re-run revoke",
        WriterError::DirSync { .. } => {
            "revocation possibly committed (directory sync failed); check the registry before re-running revoke"
        }
        _ => "could not commit revocation registry change",
    }
}

/// The whole command: select, confirm, ask for the passphrase, commit, report. Nothing changes
/// before `permit`; a declined confirmation, a wrong passphrase or any refusal leaves the
/// registry byte-identical.
pub fn revoke(
    registry: &Path,
    signer_file: &Path,
    selector: &str,
    prompt: impl PassphrasePrompt + Send + 'static,
    confirm: impl FnOnce(&str) -> Result<bool, PromptFailed>,
    permit: impl FnOnce() -> bool,
    out: &mut impl Write,
) -> Result<(), String> {
    let signer = PassphraseSigner::open(signer_file, Box::new(prompt))
        .map_err(|_| "could not open registry signer")?;
    let start = StartCheck::run(registry, &signer.public_key()).map_err(|error| match error {
        StartError::SignerKeyMismatch => "approved device registry does not match signer",
        _ => INVALID_REGISTRY,
    })?;
    let (phones, head) = phones(registry)?;
    if head != (start.head.counter(), *start.head.digest()) {
        return Err("registry changed while it was being read; re-run revoke".into());
    }
    let phone = select(&phones, selector)?;
    let warn = |out: &mut dyn Write, text: &str| {
        out.write_all(text.as_bytes())
            .map_err(|_| "could not print to the terminal".to_owned())
    };
    if phones.len() == 1 {
        warn(out, "No phones will be paired after this.\n")?;
    }
    match confirm(&phone.question()) {
        Ok(true) => {}
        Ok(false) => return Err("revocation declined".into()),
        Err(PromptFailed) => return Err("confirmation prompt failed".into()),
    }
    let unlocked = signer.unlock().map_err(|error| match error {
        SignError::Cancelled => "passphrase prompt cancelled",
        SignError::PresenceNotGiven => "signer could not authenticate the passphrase",
        _ => "could not unlock registry signer",
    })?;
    let (counter, digest) = commit(registry, &unlocked, phone, head, permit)?;
    warn(
        out,
        &format!(
            "Committed registry head: {counter} {}\nRevoked. A running serve closes its connection and the relay credential within a few seconds; otherwise the next serve start revokes the relay credential.\n",
            &digest[..12]
        ),
    )
    .map_err(|_| {
        "revocation committed but could not print registry head; check the registry before re-running revoke".to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phone(fingerprint: &str, label: &str) -> Phone {
        let key = gentle_remote_host_signer::SoftwareSigner::generate().public_key();
        Phone {
            key: ApprovalKey::from_sec1(&key).unwrap(),
            fingerprint: fingerprint.into(),
            level: "TEE",
            raw_label: label.into(),
            label: label.into(),
        }
    }

    fn fixtures() -> Vec<Phone> {
        vec![
            phone("aabb ccdd 1122 3344", "one"),
            phone("aabb ccdd 5566 7788", "two"),
            phone("0011 2233 4455 6677", "two"),
        ]
    }

    #[test]
    fn a_unique_prefix_ignores_spaces_and_case() {
        let phones = fixtures();
        assert_eq!(
            select(&phones, "AABB ccdd 11").unwrap().fingerprint,
            "aabb ccdd 1122 3344"
        );
        assert_eq!(select(&phones, "one").unwrap().label, "one");
    }

    #[test]
    fn a_shared_prefix_or_label_lists_the_candidates() {
        let phones = fixtures();
        for selector in ["aabbccdd", "two"] {
            let error = select(&phones, selector).err().unwrap();
            assert!(error.starts_with("more than one phone matches"), "{error}");
            assert_eq!(error.lines().count(), 3, "{error}");
        }
    }

    #[test]
    fn short_or_unknown_selectors_match_nothing() {
        let phones = fixtures();
        for selector in ["aabbccd", "ffffffff", ""] {
            let error = select(&phones, selector).err().unwrap();
            assert_eq!(error, "no paired phone matches; run revoke --list");
        }
    }
}
