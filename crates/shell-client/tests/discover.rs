//! T10 discovery against fake bridge sockets in a scratch directory.

mod common;

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{TempDir, accept_on, bind_in, event};
use gentle_remote_shell_client::{
    DirStatus, Limits, SessionState, SessionSummary, checked_socket_dir, current_uid,
    default_agent_dir, discover_in, display_cwd, folder_name, open_session, scan_in,
    scan_in_with_home, socket_dir,
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

/// A live fake session: answers the handshake with this ID and these flags, then streams one
/// event carrying a marker the discovery result must never contain.
fn live(dir: &Path, name: &str, id: &str, working: bool, question: bool) -> JoinHandle<()> {
    let (listener, sock, secret) = bind_in(dir, name);
    let id = id.to_owned();
    tokio::spawn(async move {
        let mut conn = accept_on(&listener, &sock, secret).await;
        conn.handshake_with(1, 1, move |frame: &mut Value| {
            frame["sessionId"] = json!(id.as_str());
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

/// `live`, with extra hello fields (the bridge's session metadata) merged into both hello frames.
fn live_meta(dir: &Path, name: &str, id: &str, working: bool, extra: Value) -> JoinHandle<()> {
    let (listener, sock, secret) = bind_in(dir, name);
    let id = id.to_owned();
    tokio::spawn(async move {
        let mut conn = accept_on(&listener, &sock, secret).await;
        conn.handshake_with(1, 1, move |frame: &mut Value| {
            frame["sessionId"] = json!(id.as_str());
            frame["working"] = json!(working);
            for (key, value) in extra.as_object().unwrap() {
                frame[key] = value.clone();
            }
        })
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    })
}

async fn scan_home(dir: &Path) -> Vec<SessionSummary> {
    scan_in_with_home(
        dir,
        Limits::default(),
        current_uid(),
        Some(PathBuf::from("/home/u")),
    )
    .await
    .sessions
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
        // Priority order: needing approval, working, idle.
        [
            summary("beta", SessionState::WaitingApproval, 1),
            summary("alpha", SessionState::Working, 0),
            summary("gamma", SessionState::Idle, 0),
        ]
    );
}

#[tokio::test]
async fn the_bridge_metadata_is_mapped_with_the_home_directory_shown_as_a_tilde() {
    let dir = TempDir::new();
    let _a = live_meta(
        dir.path(),
        "s-a.sock",
        "alpha",
        false,
        json!({"cwd": "/home/u/proj/app", "title": "Fix login", "lastActivityMs": 1234}),
    );
    let found = scan_home(dir.path()).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].title_or_folder.as_deref(), Some("Fix login"));
    assert_eq!(found[0].cwd_display.as_deref(), Some("~/proj/app"));
    assert_eq!(found[0].last_activity_ms, Some(1234));
}

#[tokio::test]
async fn without_a_title_the_folder_name_is_used() {
    let dir = TempDir::new();
    let _a = live_meta(
        dir.path(),
        "s-a.sock",
        "alpha",
        false,
        json!({"cwd": "/srv/other/app/", "lastActivityMs": 5}),
    );
    let found = scan_home(dir.path()).await;
    assert_eq!(found[0].title_or_folder.as_deref(), Some("app"));
    assert_eq!(found[0].cwd_display.as_deref(), Some("/srv/other/app/"));
}

#[tokio::test]
async fn an_older_bridge_hello_without_the_fields_still_maps_with_nulls() {
    let dir = TempDir::new();
    let _a = live_meta(dir.path(), "s-a.sock", "alpha", true, json!({}));
    assert_eq!(
        scan_home(dir.path()).await,
        [summary("alpha", SessionState::Working, 0)]
    );
}

#[tokio::test]
async fn a_cwd_or_title_that_is_not_plain_is_left_out() {
    let dir = TempDir::new();
    let _a = live_meta(
        dir.path(),
        "s-a.sock",
        "alpha",
        false,
        json!({"cwd": "relative/dir", "title": "bad\u{1b}title"}),
    );
    let _b = live_meta(
        dir.path(),
        "s-b.sock",
        "beta",
        false,
        json!({"cwd": "/x".repeat(600), "title": "", "lastActivityMs": 9}),
    );
    // Unicode format characters (bidi override, zero width) and a padded cwd are not plain either.
    let _c = live_meta(
        dir.path(),
        "s-c.sock",
        "gamma",
        false,
        json!({"cwd": "/work/\u{202e}app", "title": "a\u{200b}b"}),
    );
    let _d = live_meta(
        dir.path(),
        "s-d.sock",
        "delta",
        false,
        json!({"cwd": "/work/app ", "title": "\u{feff}"}),
    );
    let found = scan_home(dir.path()).await;
    for id in ["gamma", "delta"] {
        let s = found.iter().find(|s| s.id == id).unwrap();
        assert_eq!((&s.title_or_folder, &s.cwd_display), (&None, &None), "{id}");
    }
    let a = found.iter().find(|s| s.id == "alpha").unwrap();
    assert_eq!((&a.title_or_folder, &a.cwd_display), (&None, &None));
    let b = found.iter().find(|s| s.id == "beta").unwrap();
    assert_eq!((&b.title_or_folder, &b.cwd_display), (&None, &None));
    assert_eq!(b.last_activity_ms, Some(9));
}

#[tokio::test]
async fn within_a_state_the_most_recent_activity_comes_first_and_unknown_activity_last() {
    let dir = TempDir::new();
    let _a = live_meta(
        dir.path(),
        "s-a.sock",
        "a-old",
        false,
        json!({"lastActivityMs": 10}),
    );
    let _b = live_meta(
        dir.path(),
        "s-b.sock",
        "b-new",
        false,
        json!({"lastActivityMs": 30}),
    );
    let _c = live_meta(dir.path(), "s-c.sock", "c-none", false, json!({}));
    let _d = live_meta(
        dir.path(),
        "s-d.sock",
        "d-tie",
        false,
        json!({"lastActivityMs": 30}),
    );
    // The state still dominates: a working session with old activity precedes every idle one.
    let _e = live_meta(
        dir.path(),
        "s-e.sock",
        "e-working",
        true,
        json!({"lastActivityMs": 1}),
    );
    assert_eq!(
        ids(&scan_home(dir.path()).await),
        ["e-working", "b-new", "d-tie", "a-old", "c-none"]
    );
}

#[test]
fn the_home_directory_is_shown_as_a_tilde_only_as_a_whole_path_prefix() {
    let home = Some(Path::new("/home/u"));
    assert_eq!(display_cwd("/home/u", home), "~");
    assert_eq!(display_cwd("/home/u/", home), "~/");
    assert_eq!(display_cwd("/home/u/a/b", home), "~/a/b");
    assert_eq!(display_cwd("/home/u2/a", home), "/home/u2/a");
    assert_eq!(display_cwd("/srv/home/u/a", home), "/srv/home/u/a");
    assert_eq!(display_cwd("/home/u/a", None), "/home/u/a");
    assert_eq!(display_cwd("/a", Some(Path::new("/"))), "/a");
    assert_eq!(display_cwd("/a", Some(Path::new("relative"))), "/a");
    assert_eq!(display_cwd("/home/u/a", Some(Path::new("/home/u/"))), "~/a");
}

#[test]
fn the_folder_is_the_last_path_component() {
    assert_eq!(folder_name("/a/b/app").as_deref(), Some("app"));
    assert_eq!(folder_name("/a/b/app///").as_deref(), Some("app"));
    assert_eq!(folder_name("/app").as_deref(), Some("app"));
    assert_eq!(folder_name("/"), None);
    assert_eq!(folder_name(""), None);
}

/// Sets a socket file's modification time, to order candidates deterministically.
fn touch(dir: &Path, name: &str, secs: i64) {
    use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, utimensat};
    let at = Timespec {
        tv_sec: secs,
        tv_nsec: 0,
    };
    let times = Timestamps {
        last_access: at,
        last_modification: at,
    };
    utimensat(CWD, dir.join(name), &times, AtFlags::empty()).unwrap();
}

fn ids(found: &[SessionSummary]) -> Vec<&str> {
    found.iter().map(|s| s.id.as_str()).collect()
}

#[tokio::test]
async fn more_sockets_than_the_cap_probe_the_newest_first() {
    let dir = TempDir::new();
    let _tasks: Vec<_> = [("a", 100), ("b", 400), ("c", 300), ("d", 200)]
        .iter()
        .map(|(id, secs)| {
            let name = format!("s-{id}.sock");
            let task = live(dir.path(), &name, id, false, false);
            touch(dir.path(), &name, *secs);
            task
        })
        .collect();
    let limits = Limits {
        max_candidates: 2,
        ..Limits::default()
    };
    let found = discover_in(dir.path(), limits, current_uid()).await;
    assert_eq!(ids(&found), ["b", "c"]);
}

#[tokio::test]
async fn equal_modification_times_fall_back_to_the_name() {
    let dir = TempDir::new();
    let _tasks: Vec<_> = ["d", "b", "c", "a"]
        .iter()
        .map(|id| {
            let name = format!("s-{id}.sock");
            let task = live(dir.path(), &name, id, false, false);
            touch(dir.path(), &name, 100);
            task
        })
        .collect();
    let limits = Limits {
        max_candidates: 2,
        ..Limits::default()
    };
    let found = discover_in(dir.path(), limits, current_uid()).await;
    assert_eq!(ids(&found), ["a", "b"]);
}

#[tokio::test]
async fn one_silent_socket_does_not_hold_back_the_sessions_behind_it() {
    let dir = TempDir::new();
    // The silent socket is the newest, so it is probed first; 40 live sessions follow, more than
    // one window of 32.
    let _quiet = silent(dir.path(), "s-quiet.sock");
    touch(dir.path(), "s-quiet.sock", 1_000_000);
    let _tasks: Vec<_> = (0..40)
        .map(|i| {
            let name = format!("s-l{i:02}.sock");
            let task = live(dir.path(), &name, &format!("id{i:02}"), false, false);
            touch(dir.path(), &name, 1_000 + i);
            task
        })
        .collect();
    let limits = Limits {
        per_session: Duration::from_secs(5),
        total: Duration::from_millis(1_500),
        ..Limits::default()
    };
    let found = discover_in(dir.path(), limits, current_uid()).await;
    assert_eq!(found.len(), 40);
}

#[tokio::test]
async fn truncation_keeps_the_sessions_that_need_approval() {
    let dir = TempDir::new();
    let _tasks = [
        live(dir.path(), "s-1.sock", "a", false, false),
        live(dir.path(), "s-2.sock", "b", false, false),
        live(dir.path(), "s-3.sock", "c", true, false),
        live(dir.path(), "s-4.sock", "z", false, true),
    ];
    let limits = Limits {
        max_sessions: 2,
        ..Limits::default()
    };
    let found = discover_in(dir.path(), limits, current_uid()).await;
    assert_eq!(ids(&found), ["z", "c"]);
}

#[tokio::test]
async fn the_directory_state_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    async fn scan(dir: &Path, uid: u32) -> gentle_remote_shell_client::Scan {
        scan_in(dir, Limits::default(), uid).await
    }
    let dir = TempDir::new();
    let uid = current_uid();
    assert_eq!(scan(dir.path(), uid).await.dir, DirStatus::Ready);
    assert_eq!(
        scan(&dir.path().join("absent"), uid).await.dir,
        DirStatus::Missing
    );
    assert_eq!(scan(dir.path(), uid + 1).await.dir, DirStatus::ForeignOwner);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let loose = scan(dir.path(), uid).await;
    assert_eq!(loose.dir, DirStatus::NotPrivate);
    assert_eq!(loose.sessions, []);
    // A plain file is not a private directory either.
    let file = dir.path().join("file");
    std::fs::write(&file, "x").unwrap();
    assert_eq!(scan(&file, uid).await.dir, DirStatus::NotPrivate);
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

/// The same vectors, with the same expected paths, run against the bridge's own `socketDir`
/// in `packages/gentle-remote-bridge/test/socket-path.test.ts`. Change both together.
/// The bridge's `ensureOwnedBase` (with `verify`), over real directories: a fallback base must
/// exist (symlinks followed), be a directory, be ours and not be writable by group or others;
/// the first of TMPDIR, XDG_RUNTIME_DIR that passes is used. The same layout runs in
/// `packages/gentle-remote-bridge/test/socket-path.test.ts`; change both together.
#[test]
fn an_unsafe_fallback_base_is_skipped_like_the_bridge_does() {
    use std::os::unix::fs::PermissionsExt;
    let agent = PathBuf::from(format!("/{}", "a".repeat(73)));
    let fallback = |base: &Path| base.join("gentle-remote").join("63aa963111");
    let root = TempDir::new();
    let make = |name: &str, mode: u32| {
        let dir = root.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        dir
    };
    let (private, shared, sticky, group, plain) = (
        make("private", 0o700),
        make("shared", 0o777),
        make("sticky", 0o1777),
        make("group", 0o770),
        make("plain", 0o755),
    );
    let file = root.path().join("file");
    std::fs::write(&file, "x").unwrap();
    let link = root.path().join("link");
    symlink(&private, &link).unwrap();
    let absent = root.path().join("absent");
    let uid = current_uid();
    let pick =
        |tmp: &Path, xdg: &Path| checked_socket_dir(&agent, &[tmp.to_owned(), xdg.to_owned()], uid);
    // A world-writable or group-writable TMPDIR is skipped for a private XDG_RUNTIME_DIR.
    for unsafe_base in [&shared, &sticky, &group, &file, &absent, Path::new("rel")] {
        assert_eq!(
            pick(unsafe_base, &private),
            fallback(&private),
            "{unsafe_base:?}"
        );
    }
    // A directory nobody else can write into is used, whoever may read it; so is a symlink to one.
    assert_eq!(pick(&plain, &private), fallback(&plain));
    assert_eq!(pick(&link, &plain), fallback(&link));
    assert_eq!(pick(&private, &shared), fallback(&private));
    // Nothing usable: the bridge refuses to start, so there is nothing to find; the primary
    // directory is returned and is simply not there.
    assert_eq!(pick(&shared, &sticky), agent.join("remote"));
    assert_eq!(
        checked_socket_dir(&agent, std::slice::from_ref(&private), uid + 1),
        agent.join("remote"),
        "a base owned by someone else"
    );
}

#[test]
fn the_socket_directory_matches_the_bridge_vectors() {
    let a72 = format!("/{}", "a".repeat(72));
    let a73 = format!("/{}", "a".repeat(73));
    // (agent dir, TMPDIR, XDG_RUNTIME_DIR, expected)
    let vectors: Vec<(String, Option<&str>, Option<&str>, String)> = vec![
        (
            "/home/u/.pi/agent".into(),
            None,
            None,
            "/home/u/.pi/agent/remote".into(),
        ),
        (
            "/home/u/.pi/agent/".into(),
            None,
            None,
            "/home/u/.pi/agent/remote".into(),
        ),
        // 72 characters: the socket path is exactly 100 bytes, which still fits.
        (a72.clone(), Some("/run/t"), None, format!("{a72}/remote")),
        // The same with a trailing slash: the path is normalized, the threshold is unchanged.
        (
            format!("{a72}/"),
            Some("/run/t"),
            None,
            format!("{a72}/remote"),
        ),
        // 73 characters: 101 bytes, so the fallback, hashed from the agent dir as given.
        (
            a73.clone(),
            Some("/run/t"),
            None,
            "/run/t/gentle-remote/63aa963111".into(),
        ),
        (
            a73.clone(),
            Some("/run/t/"),
            None,
            "/run/t/gentle-remote/63aa963111".into(),
        ),
        (
            a73.clone(),
            None,
            Some("/run/x"),
            "/run/x/gentle-remote/63aa963111".into(),
        ),
        (
            a73.clone(),
            Some("/run/t"),
            Some("/run/x"),
            "/run/t/gentle-remote/63aa963111".into(),
        ),
        (
            a73.clone(),
            Some("rel"),
            Some("/run/x"),
            "/run/x/gentle-remote/63aa963111".into(),
        ),
        (
            format!("{a73}/"),
            Some("/run/t"),
            None,
            "/run/t/gentle-remote/25bf4be20d".into(),
        ),
    ];
    // path.join normalizes the primary path before the length check, and the fallback hashes the
    // agent directory exactly as given. Expected values come from the bridge's `socketDir`.
    let t = Some("/run/t");
    let a80 = "a".repeat(80);
    let fb = |hash: &str| format!("/run/t/gentle-remote/{hash}");
    let normalized: Vec<(String, Option<&str>, Option<&str>, String)> = vec![
        (format!("{a73}/../agent"), t, None, "/agent/remote".into()),
        (
            "/home//u///.pi/agent".into(),
            None,
            None,
            "/home/u/.pi/agent/remote".into(),
        ),
        (
            format!("/{}agent", "/".repeat(80)),
            t,
            None,
            "/agent/remote".into(),
        ),
        (
            "/home/./u/./agent".into(),
            None,
            None,
            "/home/u/agent/remote".into(),
        ),
        (
            format!("/agent{}", "/.".repeat(50)),
            t,
            None,
            "/agent/remote".into(),
        ),
        ("/../x".into(), None, None, "/x/remote".into()),
        ("/../../x/..".into(), None, None, "/remote".into()),
        ("rel/../x".into(), None, None, "x/remote".into()),
        ("../x".into(), None, None, "../x/remote".into()),
        (
            "/home/u/agent//".into(),
            None,
            None,
            "/home/u/agent/remote".into(),
        ),
        (format!("/{a80}"), t, None, fb("585db4ff6d")),
        (format!("/{a80}//./"), t, None, fb("f33786e1d7")),
        (format!("/{a80}/../{a80}"), t, None, fb("c125dc7901")),
    ];
    let vectors = vectors.into_iter().chain(normalized);
    for (agent, tmp, xdg, expected) in vectors {
        let bases: Vec<PathBuf> = [tmp, xdg]
            .into_iter()
            .flatten()
            .map(PathBuf::from)
            .collect();
        // Compared as text: `Path` equality would hide a repeated separator.
        let dir = socket_dir(Path::new(&agent), &bases);
        assert_eq!(
            dir.to_str(),
            Some(expected.as_str()),
            "{agent} {tmp:?} {xdg:?}"
        );
    }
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

#[tokio::test]
async fn open_session_connects_to_the_socket_whose_hello_names_the_id() {
    let dir = TempDir::new();
    let _a = live(dir.path(), "s-a.sock", "alpha", false, false);
    let _b = live(dir.path(), "s-b.sock", "beta", true, false);
    let client = open_session(dir.path(), "beta", Limits::default(), current_uid())
        .await
        .expect("beta is live");
    assert_eq!(client.hello().session_id, "beta");
    assert!(client.hello().working);
}

#[tokio::test]
async fn open_session_finds_nothing_for_an_unknown_id_or_an_unusable_directory() {
    let dir = TempDir::new();
    let _a = live(dir.path(), "s-a.sock", "alpha", false, false);
    let uid = current_uid();
    assert!(
        open_session(dir.path(), "gamma", Limits::default(), uid)
            .await
            .is_none()
    );
    let missing = dir.path().join("nope");
    assert!(
        open_session(&missing, "alpha", Limits::default(), uid)
            .await
            .is_none()
    );
    // The same checks as the list: a directory that is not private is not read.
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    assert!(
        open_session(dir.path(), "alpha", Limits::default(), uid)
            .await
            .is_none()
    );
}
