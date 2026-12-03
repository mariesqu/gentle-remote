//! Test support: scratch dirs under /tmp (short, sun_path-safe) and a scripted fake bridge.
#![allow(dead_code)]

use std::fs::{DirBuilder, Permissions, remove_dir_all, set_permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};

pub const EPOCH: &str = "00112233445566aa";

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A 0700 directory removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let path = PathBuf::from(format!(
            "/tmp/grc-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create scratch dir");
        TempDir(path)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = remove_dir_all(&self.0);
    }
}

pub fn hello(rev: u64, oldest_rev: u64, id: Option<&str>) -> Value {
    let mut frame = json!({"type": "hello", "epoch": EPOCH, "rev": rev, "oldest_rev": oldest_rev, "sessionId": "session-1", "working": false, "question_open": false});
    if let Some(id) = id {
        frame["id"] = json!(id);
    }
    frame
}

pub fn event(rev: u64) -> Value {
    json!({"type": "event", "epoch": EPOCH, "rev": rev, "kind": "agent", "data": {"n": rev}})
}

pub fn body(rev: u64) -> Value {
    json!({"epoch": EPOCH, "rev": rev, "kind": "agent", "data": {"n": rev}})
}

pub struct Fake {
    listener: UnixListener,
    pub sock: PathBuf,
    pub dir: TempDir,
}

impl Fake {
    /// A listening socket that passes the client's file checks (0600 in a 0700 dir).
    pub fn bind() -> Fake {
        let dir = TempDir::new();
        let sock = dir.path().join("s.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        set_permissions(&sock, Permissions::from_mode(0o600)).expect("chmod");
        Fake {
            listener,
            sock,
            dir,
        }
    }

    pub async fn accept(&self) -> Conn {
        let (stream, _) = self.listener.accept().await.expect("accept");
        Conn::new(stream)
    }
}

pub struct Conn {
    rd: BufReader<OwnedReadHalf>,
    wr: OwnedWriteHalf,
}

impl Conn {
    pub fn new(stream: UnixStream) -> Conn {
        let (rd, wr) = stream.into_split();
        Conn {
            rd: BufReader::new(rd),
            wr,
        }
    }

    pub async fn send(&mut self, frame: &Value) {
        self.send_raw(format!("{frame}\n").as_bytes()).await;
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.wr.write_all(bytes).await.expect("write");
    }

    pub async fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.rd.read_line(&mut line).await.expect("read");
        assert!(n > 0, "client closed the connection");
        serde_json::from_str(&line).expect("client sent json")
    }

    /// Unsolicited hello, then answer the client's explicit hello command with `rev`.
    pub async fn handshake(&mut self, rev: u64, oldest_rev: u64) {
        self.send(&hello(rev, oldest_rev, None)).await;
        let command = self.recv().await;
        assert_eq!(command["cmd"], "hello");
        let id = command["id"].as_str().expect("hello has an id").to_string();
        self.send(&hello(rev, oldest_rev, Some(&id))).await;
    }

    /// Reads the client's replay command, asserts its content and returns its id.
    pub async fn expect_replay(&mut self, after: u64) -> String {
        let command = self.recv().await;
        assert_eq!(command["cmd"], "replay", "{command}");
        assert_eq!(command["after"], after, "{command}");
        assert_eq!(command["epoch"], EPOCH, "{command}");
        command["id"]
            .as_str()
            .expect("replay has an id")
            .to_string()
    }
}
