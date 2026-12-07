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
