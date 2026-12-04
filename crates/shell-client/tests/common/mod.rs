//! Test support: scratch dirs under /tmp (short, sun_path-safe) and a scripted fake bridge.
#![allow(dead_code)]

use std::fs::{DirBuilder, File, Permissions, remove_dir_all, set_permissions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};

pub const EPOCH: &str = "00112233445566aa";

/// A 0700 directory removed on drop. Its name is random (a predictable name under shared /tmp
/// could be pre-created by someone else) and the directory is created exclusively.
pub struct TempDir(PathBuf);

fn random_suffix() -> String {
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .expect("read /dev/urandom");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl TempDir {
    pub fn new() -> Self {
        // Short on purpose: unix socket paths are limited to 104 bytes on macOS.
        for _ in 0..16 {
            let path = PathBuf::from(format!("/tmp/grc-{}", random_suffix()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return TempDir(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create scratch dir: {e}"),
            }
        }
        panic!("could not create a scratch dir");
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

    /// Like `send`, but a client that already hung up is not a test failure.
    pub async fn try_send(&mut self, frame: &Value) {
        let _ = self.wr.write_all(format!("{frame}\n").as_bytes()).await;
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
