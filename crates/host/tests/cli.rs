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
        .arg(dir.join("registry"))
        .arg("--mint-key-file")
        .arg(dir.join("mint-key"));
    cmd
}

#[cfg(unix)]
#[test]
fn init_without_a_mint_key_file_is_still_a_valid_invocation() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("signer"), b"trust").unwrap();
    // The three flags `init` took before: it parses, and refuses on the existing file (not on
    // a missing argument), creating nothing.
    let out = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .arg("init")
        .arg("--identity-file")
        .arg(dir.path().join("identity"))
        .arg("--signer-file")
        .arg(dir.path().join("signer"))
        .arg("--registry-file")
        .arg(dir.path().join("registry"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        format!(
            "refusing to overwrite existing file: {}\n",
            dir.path().join("signer").display()
        )
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(unix)]
fn mint_key_args(dir: &std::path::Path, extra: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gentle-remote"));
    cmd.arg("mint-key")
        .arg("--mint-key-file")
        .arg(dir.join("mint-key"))
        .args(extra);
    cmd
}

#[cfg(unix)]
#[test]
fn mint_key_creates_the_credential_and_prints_the_enrol_line() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let identity = dir.path().join("identity");
    let keys = gentle_remote_host_identity::HostIdentityStore::new(&identity)
        .create()
        .unwrap();
    let host = gentle_remote_relay::HostIdentity::from_keys(keys)
        .relay_host_id()
        .to_owned();
    let out = mint_key_args(dir.path(), &["--identity-file", identity.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.starts_with(&format!(
            "Mint credential created: {}\nRelay host ID: {host}\n",
            dir.path().join("mint-key").display()
        )),
        "{stdout}"
    );
    assert!(stdout.contains(&format!(" --sub <SUB> --prof <PROF> --host-id={host}\n")));
    // A second run refuses and changes nothing.
    let before = fs::read(dir.path().join("mint-key")).unwrap();
    let again = mint_key_args(dir.path(), &["--identity-file", identity.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));
    assert!(again.stdout.is_empty());
    assert_eq!(fs::read(dir.path().join("mint-key")).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn mint_key_option_rules() {
    let dir = tempfile::tempdir().unwrap();
    // --rotate and --activate exclude each other.
    let out = mint_key_args(dir.path(), &["--rotate", "--activate"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    // --activate reads no identity, so naming one is an error, not silently ignored.
    let out = mint_key_args(dir.path(), &["--activate", "--identity-file", "x"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("cannot be used with")
    );
    // Without --activate the identity file is required.
    let out = mint_key_args(dir.path(), &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("--identity-file <IDENTITY_FILE>")
    );
    // --activate needs none, and fails on its own terms when nothing is pending.
    let out = mint_key_args(dir.path(), &["--activate"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        format!(
            "no pending rotation: {} does not exist\n",
            dir.path().join("mint-key.new").display()
        )
    );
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

/// A private directory with a host identity, a registry and a token file expiring at `exp`.
#[cfg(unix)]
fn serve_files(exp: u64) -> (tempfile::TempDir, Vec<std::ffi::OsString>) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use gentle_remote_host_identity::HostIdentityStore;
    use gentle_remote_host_signer::SoftwareSigner;
    use gentle_remote_registry_writer::{DeviceList, RegistryWriter};
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let (identity, registry, token) = (
        dir.path().join("identity"),
        dir.path().join("registry"),
        dir.path().join("token"),
    );
    HostIdentityStore::new(&identity).create().unwrap();
    RegistryWriter::create(
        &registry,
        &SoftwareSigner::generate(),
        DeviceList::default(),
    )
    .unwrap();
    let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"test","prof":"test","exp":{exp}}}"#));
    fs::write(&token, format!("a.{payload}.b")).unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let args = [
        "serve".into(),
        "--identity-file".into(),
        identity.into(),
        "--registry-file".into(),
        registry.into(),
        "--relay-token-file".into(),
        token.into(),
        "--relay-origin".into(),
        "https://127.0.0.1:1".into(),
    ];
    (dir, args.into())
}

#[cfg(unix)]
#[test]
fn serve_refuses_a_bad_origin_an_expired_token_and_a_bad_registry_with_a_static_message() {
    let far = u64::MAX / 2;
    let run = |exp: u64, change: &dyn Fn(&mut Vec<std::ffi::OsString>)| {
        let (_dir, mut args) = serve_files(exp);
        change(&mut args);
        let out = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        String::from_utf8(out.stderr).unwrap()
    };
    assert_eq!(
        run(far, &|a| a[8] = "http://127.0.0.1:1".into()),
        "relay origin must be a canonical HTTPS origin\n"
    );
    assert_eq!(run(1, &|_| {}), "relay token file holds an expired token\n");
    assert_eq!(
        run(far, &|a| {
            std::fs::write(&a[4], b"corrupt").unwrap();
        }),
        "could not verify approved device registry\n"
    );
}

#[cfg(unix)]
fn serve_without_agent_env(args: Vec<std::ffi::OsString>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gentle-remote"));
    command.args(args);
    for name in ["GENTLE_PI_AGENT_HOME", "PI_CODING_AGENT_DIR", "HOME"] {
        command.env_remove(name);
    }
    command
}

#[cfg(unix)]
#[test]
fn serve_without_an_agent_directory_starts_and_says_the_session_list_is_unavailable() {
    let (_dir, args) = serve_files(u64::MAX / 2);
    let lines = first_lines(serve_without_agent_env(args), 2);
    assert!(lines[0].starts_with("Serving paired phones for relay host "));
    assert_eq!(
        lines[1],
        "Session list unavailable: agent directory not found; pass --agent-dir"
    );
}

#[cfg(unix)]
#[test]
fn serve_prints_the_session_directory_it_reads_from_the_flag() {
    let (dir, mut args) = serve_files(u64::MAX / 2);
    args.extend(["--agent-dir".into(), dir.path().into()]);
    let lines = first_lines(serve_without_agent_env(args), 2);
    let socket_dir = gentle_remote_shell_client::session_socket_dir(dir.path());
    assert_eq!(lines[1], format!("Session list: {}", socket_dir.display()));
}

/// Starts the command, reads its first `count` stdout lines and stops it.
#[cfg(unix)]
fn first_lines(mut command: Command, count: usize) -> Vec<String> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .take(count)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    lines
}

#[cfg(unix)]
#[test]
fn serve_prints_its_head_and_exits_zero_on_sigterm() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let (_dir, args) = serve_files(u64::MAX / 2);
    let mut child = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    let pid = rustix::process::Pid::from_raw(child.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "serve did not exit");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(status.success(), "{status:?}");
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert_eq!(stderr, "", "serve exits cleanly with nothing on stderr");
    let (head, rest) = first.split_once(" at registry head 1 ").unwrap();
    assert!(head.starts_with("Serving paired phones for relay host "));
    let digest = rest.trim_end();
    assert!(digest.len() == 12 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[cfg(unix)]
#[test]
fn serve_exits_zero_on_sigterm_even_when_stdout_is_stalled() {
    use std::{io::Write, process::Stdio};
    let (_dir, mut args) = serve_files(u64::MAX / 2);
    // The relay origin is a local listener: its first connection shows that serve is past its
    // signal handlers and its first output line, so SIGTERM can be sent deterministically.
    let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    relay.set_nonblocking(true).unwrap();
    args[8] = format!("https://127.0.0.1:{}", relay.local_addr().unwrap().port()).into();
    let (_reader, mut writer) = std::io::pipe().unwrap();
    // Fill the pipe, which nobody reads, so the first line cannot be written.
    rustix::fs::fcntl_setfl(&writer, rustix::fs::OFlags::NONBLOCK).unwrap();
    while writer.write(&[b'x'; 4096]).is_ok() {}
    rustix::fs::fcntl_setfl(&writer, rustix::fs::OFlags::empty()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .args(args)
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let _relay_side = loop {
        match relay.accept() {
            Ok((socket, _)) => break socket,
            Err(_) if std::time::Instant::now() < ready => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => {
                child.kill().unwrap();
                panic!("serve never reached the relay: {error}");
            }
        }
    };
    let pid = rustix::process::Pid::from_raw(child.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("serve did not exit on SIGTERM with stdout stalled");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(status.success(), "{status:?}");
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert_eq!(stderr, "", "serve exits cleanly with nothing on stderr");
}

#[cfg(unix)]
const PHONE_INPUT_LINE: &str = "Phone input allowed: approvals and replies (signed, fingerprint)";

#[cfg(unix)]
#[test]
fn allow_phone_input_without_an_agent_directory_is_refused_at_startup() {
    let (_dir, mut args) = serve_files(u64::MAX / 2);
    args.push("--allow-phone-input".into());
    let out = serve_without_agent_env(args).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "--allow-phone-input needs an agent directory; pass --agent-dir\n"
    );
}

#[cfg(unix)]
#[test]
fn allow_phone_input_with_an_agent_directory_says_so_once_after_the_session_line() {
    let (dir, mut args) = serve_files(u64::MAX / 2);
    let agent = dir.path().join("agent");
    args.extend([
        "--agent-dir".into(),
        agent.into(),
        "--allow-phone-input".into(),
    ]);
    let lines = first_lines(serve_without_agent_env(args), 3);
    assert!(lines[0].starts_with("Serving paired phones for relay host "));
    assert!(lines[1].starts_with("Session list: "));
    assert_eq!(lines[2], PHONE_INPUT_LINE);
}

#[cfg(unix)]
#[test]
fn without_the_flag_no_phone_input_line_is_printed() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let (dir, mut args) = serve_files(u64::MAX / 2);
    args.extend(["--agent-dir".into(), dir.path().join("agent").into()]);
    let mut command = serve_without_agent_env(args);
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    for _ in 0..2 {
        line.clear();
        out.read_line(&mut line).unwrap();
        assert!(!line.contains("Phone input"), "{line}");
    }
    assert!(line.starts_with("Session list: "), "{line}");
    // The lines are printed in order; give a third a moment to (not) appear.
    child.kill().unwrap();
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut out, &mut rest).unwrap();
    child.wait().unwrap();
    assert!(!rest.contains("Phone input"), "{rest}");
}

#[test]
fn the_flag_is_a_plain_switch_of_serve_help() {
    let out = Command::new(env!("CARGO_BIN_EXE_gentle-remote"))
        .args(["serve", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(help.contains("--allow-phone-input\n"), "{help}");
}
