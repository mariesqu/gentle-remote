//! Cross-language integration: the Rust client against the real TypeScript `BridgeServer`
//! (driven by `packages/gentle-remote-bridge/test/launcher.ts`). Needs `node` >= 24 on PATH.

mod common;

use std::path::PathBuf;
use std::process::Stdio;

use common::TempDir;
use gentle_remote_shell_client::{Client, Config, Item};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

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
        let launcher = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/gentle-remote-bridge/test/launcher.ts");
        let mut child = Command::new("node")
            .args(["--experimental-strip-types", "--no-warnings"])
            .arg(launcher)
            .arg(&sock)
            .arg(options)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("node must be installed to run the cross-language tests");
        let stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = out.next_line().await.unwrap().expect("launcher output");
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
        let reply = self
            .out
            .next_line()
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

async fn event_rev(client: &mut Client) -> u64 {
    match client.next().await.expect("next").expect("an item") {
        Item::Event(e) => e.rev,
        other => panic!("expected an event, got {other:?}"),
    }
}

#[tokio::test]
async fn hello_and_ordered_events_from_the_real_bridge() {
    let mut bridge = Bridge::start("{}").await;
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
    match client.next().await.unwrap().unwrap() {
        Item::Event(e) => assert_eq!(
            (e.rev, e.kind.as_str(), e.data["state"].as_str()),
            (1, "agent", Some("start"))
        ),
        other => panic!("{other:?}"),
    }
    match client.next().await.unwrap().unwrap() {
        Item::Event(e) => assert_eq!(
            (e.rev, e.kind.as_str(), e.data["text"].as_str()),
            (2, "message", Some("hi"))
        ),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_client_that_stopped_reading_catches_up_by_replay_without_losing_or_reordering_events() {
    let mut bridge = Bridge::start(r#"{"maxBufferedBytes":65536}"#).await;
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
    let mut bridge = Bridge::start(r#"{"maxBufferedBytes":65536,"ringMaxBytes":3000}"#).await;
    let mut client = Client::connect(&bridge.sock, Config::default())
        .await
        .expect("connect");
    assert_eq!(bridge.run("flood 40 20000").await, 40);
    let mut last_event = 0;
    let resync = loop {
        match client.next().await.expect("next").expect("an item") {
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
    let mut bridge = Bridge::start("{}").await;
    let mut client = Client::connect(&bridge.sock, Config::default())
        .await
        .expect("connect");
    bridge.run("close").await;
    match client.next().await.unwrap().unwrap() {
        Item::Event(e) => assert_eq!(
            (e.kind.as_str(), e.data["phase"].as_str()),
            ("session", Some("shutdown"))
        ),
        other => panic!("{other:?}"),
    }
    assert!(
        client.next().await.unwrap().is_none(),
        "clean EOF after the shutdown event"
    );
    assert!(!bridge.sock.exists(), "the bridge removed its socket");
}
