//! T39: the Gentle Shell feed outbox reader (`desktop-action-result/v1` files).
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use gentle_remote_shell_client::{
    current_uid,
    outbox::{Answer, MAX_RESULT_BYTES, Refusal, outbox_dir, wait_result_as},
};
use serde_json::{Value, json};

const ID: &str = "0123456789abcdef0123456789abcdef";
const SESSION: &str = "sess-1";
const POLL: Duration = Duration::from_millis(10);

fn agent() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let out = outbox_dir(dir.path(), SESSION);
    fs::create_dir_all(&out).unwrap();
    for path in [
        dir.path().join("desktop"),
        dir.path().join("desktop/outbox"),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::set_permissions(&out, fs::Permissions::from_mode(0o700)).unwrap();
    (dir, out)
}

fn put(out: &Path, body: &Value) -> PathBuf {
    let file = out.join(format!("{ID}.json"));
    fs::write(&file, format!("{body}\n")).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    file
}

fn ok() -> Value {
    json!({"schema":"gentle-shell.desktop-action-result/v1","id":ID,"sessionId":SESSION,
        "kind":"send_prompt","ok":true,"data":{"queued":false},"finishedAt":"2026-12-10T10:00:00.000Z"})
}

fn refused(code: &str) -> Value {
    json!({"schema":"gentle-shell.desktop-action-result/v1","id":ID,"sessionId":SESSION,
        "kind":"send_prompt","ok":false,"error":{"code":code,"message":"secret text"},
        "finishedAt":"2026-12-10T10:00:00.000Z"})
}

fn wait(dir: &Path, deadline: Duration) -> Answer {
    wait_result_as(dir, SESSION, ID, deadline, POLL, current_uid())
}

#[test]
fn an_ok_result_is_done_and_each_refusal_code_is_classified() {
    let (dir, out) = agent();
    put(&out, &ok());
    assert_eq!(wait(dir.path(), Duration::from_secs(1)), Answer::Done);
    for (code, refusal) in [
        ("stale", Refusal::Stale),
        ("question_open", Refusal::QuestionOpen),
        ("session_compacting", Refusal::SessionCompacting),
        ("invalid_action", Refusal::InvalidAction),
        ("terminal_command", Refusal::TerminalCommand),
        ("whatever_else", Refusal::Other),
    ] {
        put(&out, &refused(code));
        assert_eq!(
            wait(dir.path(), Duration::from_secs(1)),
            Answer::Refused(refusal),
            "{code}"
        );
    }
    assert_eq!(Refusal::Stale.name(), "feed_stale");
    assert_eq!(Refusal::QuestionOpen.name(), "feed_question_open");
    assert_eq!(Refusal::Other.name(), "feed_other");
}

#[test]
fn a_result_written_after_the_wait_began_is_found() {
    let (dir, out) = agent();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        put(&out, &refused("stale"));
    });
    assert_eq!(
        wait(dir.path(), Duration::from_secs(3)),
        Answer::Refused(Refusal::Stale)
    );
    writer.join().unwrap();
}

#[test]
fn no_result_is_silent_at_the_deadline_and_not_before() {
    let (dir, _out) = agent();
    let start = Instant::now();
    assert_eq!(wait(dir.path(), Duration::from_millis(300)), Answer::Silent);
    assert!(start.elapsed() >= Duration::from_millis(300));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_missing_outbox_is_silent() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(wait(dir.path(), Duration::from_millis(50)), Answer::Silent);
}

#[test]
fn unsafe_or_malformed_results_are_ignored_as_silent() {
    let short = Duration::from_millis(80);
    // A symlink to a good result.
    let (dir, out) = agent();
    let elsewhere = dir.path().join("elsewhere.json");
    fs::write(&elsewhere, ok().to_string()).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&elsewhere, out.join(format!("{ID}.json"))).unwrap();
    assert_eq!(wait(dir.path(), short), Answer::Silent, "symlink");
    // Wrong mode.
    let (dir, out) = agent();
    let file = put(&out, &ok());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(wait(dir.path(), short), Answer::Silent, "mode");
    // Oversize.
    let (dir, out) = agent();
    let mut body = ok();
    body["data"] = json!({"pad": "x".repeat(MAX_RESULT_BYTES)});
    put(&out, &body);
    assert_eq!(wait(dir.path(), short), Answer::Silent, "oversize");
    // Another owner.
    let (dir, out) = agent();
    put(&out, &ok());
    assert_eq!(
        wait_result_as(dir.path(), SESSION, ID, short, POLL, current_uid() + 1),
        Answer::Silent,
        "owner"
    );
    // A group-accessible session folder.
    let (dir, out) = agent();
    put(&out, &ok());
    fs::set_permissions(&out, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(wait(dir.path(), short), Answer::Silent, "folder mode");
    // Not the schema, another action's ID, another session, or no verdict.
    for (what, body) in [
        (
            "schema",
            json!({"schema":"x/v1","id":ID,"sessionId":SESSION,"ok":true}),
        ),
        (
            "id",
            json!({"schema":"gentle-shell.desktop-action-result/v1","id":"other","sessionId":SESSION,"ok":true}),
        ),
        (
            "session",
            json!({"schema":"gentle-shell.desktop-action-result/v1","id":ID,"sessionId":"s2","ok":true}),
        ),
        (
            "verdict",
            json!({"schema":"gentle-shell.desktop-action-result/v1","id":ID,"sessionId":SESSION}),
        ),
        (
            "code",
            json!({"schema":"gentle-shell.desktop-action-result/v1","id":ID,"sessionId":SESSION,"ok":false}),
        ),
    ] {
        let (dir, out) = agent();
        put(&out, &body);
        assert_eq!(wait(dir.path(), short), Answer::Silent, "{what}");
    }
}
