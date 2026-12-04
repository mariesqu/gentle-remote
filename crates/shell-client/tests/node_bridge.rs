//! Cross-language integration: the Rust client against the real TypeScript `BridgeServer`
//! (driven by `packages/gentle-remote-bridge/test/launcher.ts`). Needs `node` >= 24 on PATH; when
//! node or the launcher is missing the tests print a SKIPPED line and pass, so a machine without
//! node still gets a green Rust run (the skip is visible with `--nocapture`). Set
//! `GENTLE_REMOTE_REQUIRE_NODE=1` (CI) to turn that skip into a failure.

mod common;

use std::future::Future;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use common::TempDir;
use gentle_remote_shell_client::{Client, Config, Item};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

/// Every wait on the launcher or the stream is bounded: a hung node must fail the test, not the CI job.
const IO_TIMEOUT: Duration = Duration::from_secs(15);

async fn bounded<T>(what: &str, future: impl Future<Output = T>) -> T {
    timeout(IO_TIMEOUT, future)
        .await
        .unwrap_or_else(|_| panic!("timed out after {IO_TIMEOUT:?} waiting for {what}"))
}

fn launcher_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/gentle-remote-bridge/test/launcher.ts")
}

/// `Some(reason)` when these tests cannot run on this machine.
fn skip_reason() -> Option<String> {
    let launcher = launcher_path();
    if !launcher.exists() {
        return Some(format!("launcher {} not found", launcher.display()));
    }
    let output = match std::process::Command::new("node").arg("--version").output() {
        Ok(output) if output.status.success() => output,
        Ok(_) => return Some("`node --version` failed".into()),
        Err(e) => return Some(format!("node is not available on PATH ({e})")),
    };
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let major: u32 = version
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    if major < 24 {
        return Some(format!("node {version} found, node >= 24 is required"));
    }
    None
}

/// Whether `GENTLE_REMOTE_REQUIRE_NODE` asks for a missing node to fail the tests (CI sets it to 1).
fn require_node(value: Option<&str>) -> bool {
    matches!(value, Some(v) if !v.is_empty() && v != "0")
}

macro_rules! bridge_or_skip {
    ($options:expr) => {
        if let Some(reason) = skip_reason() {
            assert!(
                !require_node(std::env::var("GENTLE_REMOTE_REQUIRE_NODE").ok().as_deref()),
                "GENTLE_REMOTE_REQUIRE_NODE is set but the cross-language test cannot run: {reason}"
            );
            eprintln!("SKIPPED (cross-language test): {reason}");
            return;
        } else {
            Bridge::start($options).await
        }
    };
}

struct Bridge {
    _dir: TempDir,
    _child: Child,
    stdin: ChildStdin,
    out: Lines<BufReader<ChildStdout>>,
    sock: PathBuf,
    epoch: String,
}

impl Bridge {
    async fn start(options: &str) -> Bridge {
        let dir = TempDir::new();
        let sock = dir.path().join("s-launcher.sock");
        let mut child = Command::new("node")
            .args(["--experimental-strip-types", "--no-warnings"])
            .arg(launcher_path())
            .arg(&sock)
            .arg(options)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("node was found a moment ago and must spawn");
        let stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = bounded("the launcher to start", out.next_line())
            .await
            .unwrap()
            .expect("launcher output");
        let epoch = ready
            .strip_prefix("ready ")
            .unwrap_or_else(|| panic!("launcher said {ready:?}"))
            .to_string();
        Bridge {
            _dir: dir,
            _child: child,
            stdin,
            out,
            sock,
            epoch,
        }
    }

    /// Sends one launcher command and returns the bridge revision after it.
    async fn run(&mut self, line: &str) -> u64 {
        self.stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
        let reply = bounded("the launcher's answer", self.out.next_line())
            .await
            .unwrap()
            .expect("launcher answer");
        reply
            .strip_prefix("ok ")
            .unwrap_or_else(|| panic!("launcher said {reply:?}"))
            .parse()
            .unwrap()
    }
}

async fn next_item(client: &mut Client) -> Option<Item> {
    bounded("the next stream item", client.next())
        .await
        .expect("next")
}

async fn event_rev(client: &mut Client) -> u64 {
    match next_item(client).await.expect("an item") {
        Item::Event(e) => e.rev,
        other => panic!("expected an event, got {other:?}"),
    }
}

#[tokio::test]
async fn hello_and_ordered_events_from_the_real_bridge() {
    let mut bridge = bridge_or_skip!("{}");
    let mut client = Client::connect(&bridge.sock, Config::default())
        .await
        .expect("connect: file checks and peer_cred pass for a real bridge socket");
    assert_eq!(client.hello().epoch, bridge.epoch);
    assert_eq!((client.hello().rev, client.hello().oldest_rev), (0, 1));
    assert_eq!(client.hello().session_id, "launcher-session");
    assert_eq!(bridge.run(r#"emit agent {"state":"start"}"#).await, 1);
    bridge
        .run(r#"emit message {"phase":"end","role":"assistant","text":"hi"}"#)
        .await;
    match next_item(&mut client).await.unwrap() {
        Item::Event(e) => assert_eq!(
            (e.rev, e.kind.as_str(), e.data["state"].as_str()),
            (1, "agent", Some("start"))
        ),
        other => panic!("{other:?}"),
    }
    match next_item(&mut client).await.unwrap() {
        Item::Event(e) => assert_eq!(
            (e.rev, e.kind.as_str(), e.data["text"].as_str()),
            (2, "message", Some("hi"))
        ),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_client_that_stopped_reading_catches_up_by_replay_without_losing_or_reordering_events() {
    let mut bridge = bridge_or_skip!(r#"{"maxBufferedBytes":65536}"#);
    let mut client = Client::connect(&bridge.sock, Config::default())
        .await
        .expect("connect");
    // The client does not read while the bridge bursts ~800 KiB: the bridge drops live frames for it.
    assert_eq!(bridge.run("flood 40 20000").await, 40);
    let mut revs = Vec::new();
    while revs.len() < 40 {
        revs.push(event_rev(&mut client).await);
    }
    assert_eq!(revs, (1..=40).collect::<Vec<_>>());
    bridge.run(r#"emit agent {"state":"settled"}"#).await;
    assert_eq!(event_rev(&mut client).await, 41);
}

#[tokio::test]
async fn when_the_ring_no_longer_holds_the_range_the_client_resyncs_from_hello() {
    let mut bridge = bridge_or_skip!(r#"{"maxBufferedBytes":65536,"ringMaxBytes":3000}"#);
    let mut client = Client::connect(&bridge.sock, Config::default())
        .await
        .expect("connect");
    assert_eq!(bridge.run("flood 40 20000").await, 40);
    let mut last_event = 0;
    let resync = loop {
        match next_item(&mut client).await.expect("an item") {
            Item::Event(e) => last_event = e.rev,
            Item::Resync(hello) => break hello,
        }
    };
    assert!(last_event < 40, "the slow client missed events");
    assert_eq!(
        (resync.rev, resync.oldest_rev),
        (40, 41),
        "the ring holds nothing: resync from the current position"
    );
    assert_eq!(client.last_rev(), 40);
    bridge.run(r#"emit agent {"state":"settled"}"#).await;
    assert_eq!(event_rev(&mut client).await, 41);
}

#[tokio::test]
async fn closing_the_bridge_ends_the_stream_after_a_shutdown_event() {
    let mut bridge = bridge_or_skip!("{}");
    let mut client = Client::connect(&bridge.sock, Config::default())
        .await
        .expect("connect");
    bridge.run("close").await;
    match next_item(&mut client).await.unwrap() {
        Item::Event(e) => assert_eq!(
            (e.kind.as_str(), e.data["phase"].as_str()),
            ("session", Some("shutdown"))
        ),
        other => panic!("{other:?}"),
    }
    assert!(
        next_item(&mut client).await.is_none(),
        "clean EOF after the shutdown event"
    );
    assert!(!bridge.sock.exists(), "the bridge removed its socket");
}

#[test]
fn strict_mode_turns_a_missing_node_into_a_failure_only_when_asked() {
    assert!(!require_node(None));
    assert!(!require_node(Some("")));
    assert!(!require_node(Some("0")));
    assert!(require_node(Some("1")));
    assert!(require_node(Some("true")));
}
