use std::process::Command;

#[test]
fn unknown_command_is_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .arg("unknown")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "error: unrecognized subcommand 'unknown'\n\nUsage: gentle-remote <COMMAND>\n\nFor more information, try '--help'.\n"
    );
}

#[cfg(unix)]
#[test]
fn invalid_registry_is_refused_without_output_or_changes() {
    check_registry(false, b"could not verify approved device registry\n");
}

#[cfg(unix)]
#[test]
fn mismatched_registry_signer_is_refused_without_output_or_changes() {
    check_registry(true, b"approved device registry does not match signer\n");
}

#[cfg(unix)]
fn check_registry(mismatch: bool, diagnostic: &[u8]) {
    let dir = tempfile::tempdir().unwrap();
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::{fs, os::unix::fs::PermissionsExt};

    use gentle_remote_host_signer::{PassphrasePrompt, PassphraseSigner, SignError};
    use zeroize::Zeroizing;
    struct Fixed;
    impl PassphrasePrompt for Fixed {
        fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
            Ok(Zeroizing::new("correct fixture phrase".into()))
        }
    }
    let signer = dir.path().join("signer");
    PassphraseSigner::create(&signer, Box::new(Fixed)).unwrap();
    let registry = dir.path().join("registry");
    let token = dir.path().join("token");
    let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"test","prof":"test","exp":1}"#);
    let jwt = format!("a.{payload}.b");
    fs::write(&token, &jwt).unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    if mismatch {
        use gentle_remote_registry_writer::{DeviceList, RegistryWriter};
        let other = PassphraseSigner::create(&dir.path().join("other"), Box::new(Fixed)).unwrap();
        RegistryWriter::create(&registry, &other, DeviceList::default()).unwrap();
    } else {
        fs::write(&registry, b"corrupt").unwrap();
    }
    let before = fs::read(&registry).unwrap();
    let count = fs::read_dir(dir.path()).unwrap().count();
    let out = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .args([
            "pair",
            "--relay-origin",
            "https://relay.example.test",
            "--relay-token-file",
        ])
        .arg(&token)
        .arg("--identity-file")
        .arg(dir.path().join("identity"))
        .arg("--registry-file")
        .arg(&registry)
        .arg("--signer-file")
        .arg(&signer)
        .args([
            "--app-package",
            "dev.gentleremote.mobile",
            "--app-cert-sha256",
            &"ab".repeat(32),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, diagnostic);
    assert_eq!(fs::read(&registry).unwrap(), before);
    assert_eq!(fs::read_to_string(&token).unwrap(), jwt);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), count);
}

#[cfg(unix)]
#[test]
fn permissive_token_file_is_refused_without_output_or_changes() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    fs::write(&path, "fixture").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .args([
            "pair",
            "--relay-origin",
            "https://relay.example.test",
            "--relay-token-file",
        ])
        .arg(&path)
        .arg("--identity-file")
        .arg(dir.path().join("identity"))
        .arg("--registry-file")
        .arg(dir.path().join("registry"))
        .arg("--signer-file")
        .arg(dir.path().join("signer"))
        .args([
            "--app-package",
            "dev.gentleremote.mobile",
            "--app-cert-sha256",
            &"ab".repeat(32),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"relay token file must be private (0600 or stricter)\n"
    );
    assert_eq!(fs::read(&path).unwrap(), b"fixture");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(all(unix, debug_assertions, feature = "cli-test-transport"))]
#[tokio::test]
async fn sigint_exits_while_offer_output_is_blocked() {
    use std::{process::Stdio, time::Duration};
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        time::timeout,
    };

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .env("GENTLE_REMOTE_TEST_BLOCKED_OFFER", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
    let bound = Duration::from_secs(3);
    let line = timeout(bound, stderr.next_line()).await.unwrap().unwrap();
    assert_eq!(line.as_deref(), Some("writing test offer"));
    // Leave stdout unread: the test offer is larger than the pipe can hold.
    assert!(
        timeout(Duration::from_millis(100), child.wait())
            .await
            .is_err()
    );
    let pid = child.id().unwrap().to_string();
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    let status = timeout(bound, child.wait())
        .await
        .expect("SIGINT exit timed out")
        .unwrap();
    assert_eq!(status.code(), Some(130));
}

#[cfg(all(unix, debug_assertions, feature = "cli-test-transport"))]
#[tokio::test]
async fn blocked_stderr_after_offer_timeout_is_bounded_and_cancellable() {
    use std::time::Duration;
    use tokio::time::timeout;

    for code in [130, 1] {
        let (_unread, pipe) = std::io::pipe().unwrap();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
            .env("GENTLE_REMOTE_TEST_BLOCKED_OFFER", "timeout")
            .stdout(pipe.try_clone().unwrap())
            .stderr(pipe)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        if code == 130 {
            // The offer expires at 100 ms; interrupt while the error writer is blocked.
            let grace = Duration::from_millis(500);
            assert!(timeout(grace, child.wait()).await.is_err());
            let pid = child.id().unwrap().to_string();
            let sent = Command::new("kill").args(["-INT", &pid]).status().unwrap();
            assert!(sent.success());
        }
        let status = timeout(Duration::from_secs(3), child.wait())
            .await
            .unwrap_or_else(|_| panic!("blocked stderr exit {code} timed out"))
            .unwrap();
        assert_eq!(status.code(), Some(code));
    }
}

#[cfg(unix)]
fn init_args(dir: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gentle-remote"));
    cmd.arg("init")
        .arg("--identity-file")
        .arg(dir.join("identity"))
        .arg("--signer-file")
        .arg(dir.join("signer"))
        .arg("--registry-file")
        .arg(dir.join("registry"));
    cmd
}

#[cfg(unix)]
#[test]
fn init_refuses_existing_target_leaving_it_unchanged() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("signer"), b"trust").unwrap();
    let out = init_args(dir.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let expected = format!(
        "refusing to overwrite existing file: {}\n",
        dir.path().join("signer").display()
    );
    assert_eq!(String::from_utf8(out.stderr).unwrap(), expected);
    assert_eq!(fs::read(dir.path().join("signer")).unwrap(), b"trust");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn init_refuses_loose_parent_directory() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
    let out = init_args(dir.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"target directory must exist, be owned by you and not be group- or world-writable\n"
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn init_requires_every_path_argument() {
    let out = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .args(["init", "--identity-file", "a", "--signer-file", "b"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.starts_with("error: the following required arguments were not provided:\n  --registry-file <REGISTRY_FILE>\n"), "{stderr}");
}
