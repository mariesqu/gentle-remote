//! T10 discovery against fake bridge sockets in a scratch directory.

mod common;

use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::{Duration, Instant};

use common::{TempDir, accept_on, bind_in, event};
use gentle_remote_shell_client::{
    Limits, SessionState, SessionSummary, current_uid, default_agent_dir, discover_in, socket_dir,
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

/// A live fake session: answers the handshake with this ID and these flags, then streams one
/// event carrying a marker the discovery result must never contain.
fn live(dir: &Path, name: &str, id: &'static str, working: bool, question: bool) -> JoinHandle<()> {
    let (listener, sock, secret) = bind_in(dir, name);
    tokio::spawn(async move {
        let mut conn = accept_on(&listener, &sock, secret).await;
        conn.handshake_with(1, 1, move |frame: &mut Value| {
            frame["sessionId"] = json!(id);
            frame["working"] = json!(working);
            frame["question_open"] = json!(question);
        })
        .await;
        let mut marker = event(2);
        marker["data"] = json!({"text": "TRANSCRIPT-MARKER"});
        conn.try_send(&marker).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    })
}

fn summary(id: &str, state: SessionState, pending: u32) -> SessionSummary {
    SessionSummary {
        id: id.into(),
        title_or_folder: None,
        cwd_display: None,
        state,
        last_activity_ms: None,
        pending_approvals: pending,
    }
}

async fn scan(dir: &Path) -> Vec<SessionSummary> {
    discover_in(dir, Limits::default(), current_uid()).await
}

#[tokio::test]
async fn two_live_sessions_are_mapped_from_their_hello() {
    let dir = TempDir::new();
    let _a = live(dir.path(), "s-a.sock", "alpha", true, false);
    let _b = live(dir.path(), "s-b.sock", "beta", false, true);
    let _c = live(dir.path(), "s-c.sock", "gamma", false, false);
    assert_eq!(
        scan(dir.path()).await,
        [
            summary("alpha", SessionState::Working, 0),
            summary("beta", SessionState::WaitingApproval, 1),
            summary("gamma", SessionState::Idle, 0),
        ]
    );
}

#[tokio::test]
async fn the_result_holds_only_the_explicit_fields_and_no_transcript() {
    let dir = TempDir::new();
    let _a = live(dir.path(), "s-a.sock", "alpha", true, false);
    let found = serde_json::to_value(scan(dir.path()).await).unwrap();
    assert_eq!(
        found,
        json!([{
            "id": "alpha", "title_or_folder": null, "cwd_display": null, "state": "working",
            "last_activity_ms": null, "pending_approvals": 0
        }])
    );
    assert!(!found.to_string().contains("TRANSCRIPT-MARKER"));
}

#[tokio::test]
async fn a_stale_socket_is_skipped_silently() {
    let dir = TempDir::new();
    let _a = live(dir.path(), "s-a.sock", "alpha", false, false);
    // The listener is gone but its socket file stays, as after a crashed session.
    drop(bind_in(dir.path(), "s-dead.sock"));
    // Files that are not session sockets are ignored.
    std::fs::write(dir.path().join("notes.txt"), "x").unwrap();
    assert_eq!(
        scan(dir.path()).await,
        [summary("alpha", SessionState::Idle, 0)]
    );
}

#[tokio::test]
async fn a_symlinked_socket_is_refused() {
    let elsewhere = TempDir::new();
    let _live = live(elsewhere.path(), "s-real.sock", "alpha", false, false);
    let dir = TempDir::new();
    symlink(
        elsewhere.path().join("s-real.sock"),
        dir.path().join("s-link.sock"),
    )
    .unwrap();
    assert_eq!(scan(dir.path()).await, []);
}

#[tokio::test]
async fn a_socket_owned_by_someone_else_is_refused() {
    let dir = TempDir::new();
    let _a = live(dir.path(), "s-a.sock", "alpha", false, false);
    let found = discover_in(dir.path(), Limits::default(), current_uid() + 1).await;
    assert_eq!(found, []);
}

#[tokio::test]
async fn a_missing_directory_is_an_empty_list() {
    let dir = TempDir::new();
    assert_eq!(scan(&dir.path().join("absent")).await, []);
}

#[tokio::test]
async fn the_number_of_sessions_is_bounded() {
    let dir = TempDir::new();
    let _tasks: Vec<_> = ["s-a.sock", "s-b.sock", "s-c.sock"]
        .iter()
        .zip(["a", "b", "c"])
        .map(|(name, id)| live(dir.path(), name, id, false, false))
        .collect();
    let limits = Limits {
        max_sessions: 2,
        ..Limits::default()
    };
    let found = discover_in(dir.path(), limits, current_uid()).await;
    assert_eq!(found.len(), 2);
}

#[tokio::test]
async fn the_number_of_sockets_tried_is_bounded() {
    let dir = TempDir::new();
    let _tasks: Vec<_> = ["s-a.sock", "s-b.sock", "s-c.sock"]
        .iter()
        .zip(["a", "b", "c"])
        .map(|(name, id)| live(dir.path(), name, id, false, false))
        .collect();
    let limits = Limits {
        max_candidates: 1,
        ..Limits::default()
    };
    assert_eq!(
        discover_in(dir.path(), limits, current_uid()).await.len(),
        1
    );
}

/// A bridge that accepts and then says nothing.
fn silent(dir: &Path, name: &str) -> JoinHandle<()> {
    let (listener, _sock, _secret) = bind_in(dir, name);
    tokio::spawn(async move {
        let _held = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    })
}

#[tokio::test]
async fn a_silent_socket_costs_one_session_budget_and_not_the_others() {
    let dir = TempDir::new();
    let _quiet = silent(dir.path(), "s-quiet.sock");
    let _a = live(dir.path(), "s-a.sock", "alpha", false, false);
    let limits = Limits {
        per_session: Duration::from_millis(300),
        ..Limits::default()
    };
    let started = Instant::now();
    let found = discover_in(dir.path(), limits, current_uid()).await;
    assert_eq!(found, [summary("alpha", SessionState::Idle, 0)]);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn the_whole_scan_ends_at_the_total_budget() {
    let dir = TempDir::new();
    let _quiet = silent(dir.path(), "s-quiet.sock");
    let limits = Limits {
        per_session: Duration::from_secs(30),
        total: Duration::from_millis(300),
        ..Limits::default()
    };
    let started = Instant::now();
    assert_eq!(discover_in(dir.path(), limits, current_uid()).await, []);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn the_agent_directory_follows_the_bridge() {
    let env = |pairs: &'static [(&str, &str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.into())
        }
    };
    let all = &[
        ("GENTLE_PI_AGENT_HOME", "/g"),
        ("PI_CODING_AGENT_DIR", "/p"),
        ("HOME", "/h"),
    ];
    assert_eq!(default_agent_dir(env(all)), Some("/g".into()));
    assert_eq!(
        default_agent_dir(env(&[("PI_CODING_AGENT_DIR", "/p"), ("HOME", "/h")])),
        Some("/p".into())
    );
    assert_eq!(
        default_agent_dir(env(&[("HOME", "/h")])),
        Some("/h/.pi/agent".into())
    );
    assert_eq!(default_agent_dir(env(&[])), None);
}

#[test]
fn a_long_agent_directory_uses_the_short_fallback() {
    let bases = ["relative".into(), "/run/user".into()];
    assert_eq!(
        socket_dir(Path::new("/home/u/agent"), &bases),
        Path::new("/home/u/agent/remote")
    );
    let long = format!("/{}", "d".repeat(90));
    let dir = socket_dir(Path::new(&long), &bases);
    assert!(dir.starts_with("/run/user/gentle-remote"));
    assert_eq!(dir.file_name().unwrap().len(), 10);
    assert_eq!(socket_dir(Path::new(&long), &bases), dir, "deterministic");
}
