//! Test support: scratch dirs under /tmp (short, sun_path-safe) and a scripted fake bridge.
#![allow(dead_code)]

use std::fs::{DirBuilder, File, Permissions, remove_dir_all, set_permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};

use gentle_remote_shell_client::compute_mac;

pub const EPOCH: &str = "00112233445566aa";

fn b64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).expect("base64url")
}

fn b64s(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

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
    /// The ADR-0018 secret, written next to the socket exactly as the real bridge does.
    pub secret: [u8; 32],
    pub dir: TempDir,
}

impl Fake {
    /// A listening socket that passes the client's file checks (0600 in a 0700 dir) with its
    /// per-session secret file next to it (0600, 32 bytes, exclusive create).
    pub fn bind() -> Fake {
        let dir = TempDir::new();
        let (listener, sock, secret) = bind_in(dir.path(), "s-fake.sock");
        Fake {
            listener,
            sock,
            secret,
            dir,
        }
    }
}

/// One fake bridge socket named `name` in `dir` (0600, secret file beside it).
pub fn bind_in(dir: &Path, name: &str) -> (UnixListener, PathBuf, [u8; 32]) {
    let sock = dir.join(name);
    let listener = UnixListener::bind(&sock).expect("bind");
    set_permissions(&sock, Permissions::from_mode(0o600)).expect("chmod");
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).expect("os rng");
    let secret_path = gentle_remote_shell_client::secret_and_channel(&sock)
        .expect("derive")
        .0;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&secret_path)
        .expect("create the secret");
    file.write_all(&secret).expect("write the secret");
    drop(file);
    (listener, sock, secret)
}

impl Fake {
    pub async fn accept(&self) -> Conn {
        accept_on(&self.listener, &self.sock, self.secret).await
    }
}

/// Accepts one connection on a fake bridge socket made by [`bind_in`].
pub async fn accept_on(listener: &UnixListener, sock: &Path, secret: [u8; 32]) -> Conn {
    let (stream, _) = listener.accept().await.expect("accept");
    let channel = gentle_remote_shell_client::secret_and_channel(sock)
        .expect("derive")
        .1;
    Conn::new(stream, secret, channel)
}

pub struct Conn {
    rd: BufReader<OwnedReadHalf>,
    wr: OwnedWriteHalf,
    pub secret: [u8; 32],
    pub channel: String,
    /// The nonce this connection sent in its proof; kept so the host's proof can be verified.
    auth_bridge_nonce: [u8; 32],
}

impl Conn {
    pub fn new(stream: UnixStream, secret: [u8; 32], channel: String) -> Conn {
        let (rd, wr) = stream.into_split();
        Conn {
            rd: BufReader::new(rd),
            wr,
            secret,
            channel,
            auth_bridge_nonce: [0u8; 32],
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

    /// Reads one line. `Ok(Some(line))` on a line, `Ok(None)` on EOF — the peer closed the
    /// connection — and `Err` when `limit` ran out with the peer still connected but silent.
    /// A read error fails the test: it is neither a close nor a timeout, and must not be
    /// mistaken for either. A test asserting `Ok(None)` proves the peer actually hung up;
    /// `Err` only proves it stayed silent.
    pub async fn recv_line_within(
        &mut self,
        limit: Duration,
    ) -> Result<Option<String>, tokio::time::error::Elapsed> {
        let mut line = String::new();
        match tokio::time::timeout(limit, self.rd.read_line(&mut line)).await {
            Ok(Ok(0)) => Ok(None),
            Ok(Ok(_)) => Ok(Some(line)),
            Ok(Err(e)) => panic!("read error that is neither a close nor a timeout: {e}"),
            Err(elapsed) => Err(elapsed),
        }
    }

    /// Unsolicited hello, then answer the client's explicit hello command with `rev`.
    /// The ADR-0018 auth exchange runs first, exactly as the real bridge does.
    pub async fn handshake(&mut self, rev: u64, oldest_rev: u64) {
        self.handshake_with(rev, oldest_rev, |_| {}).await;
    }

    /// `handshake`, with `tweak` applied to both hello frames (session ID, flags).
    pub async fn handshake_with(&mut self, rev: u64, oldest_rev: u64, tweak: impl Fn(&mut Value)) {
        self.auth().await;
        let mut greeting = hello(rev, oldest_rev, None);
        tweak(&mut greeting);
        self.send(&greeting).await;
        let command = self.recv().await;
        assert_eq!(command["cmd"], "hello");
        let id = command["id"].as_str().expect("hello has an id").to_string();
        let mut answer = hello(rev, oldest_rev, Some(&id));
        tweak(&mut answer);
        self.send(&answer).await;
    }

    /// Reads the client's `auth.init`, asserting its shape, and returns it.
    pub async fn expect_auth_init(&mut self) -> Value {
        let init = self.recv().await;
        assert_eq!(init["t"], "auth.init");
        assert_eq!(init["v"], 1);
        assert_eq!(
            init["nonce"].as_str().map(str::len),
            Some(43),
            "a 32-byte nonce is 43 base64url characters"
        );
        init
    }

    /// The honest bridge role of the ADR-0018 exchange: `auth.init` in, a correct proof out,
    /// the host's proof verified in constant time. Panics when the client's proof is wrong.
    pub async fn auth(&mut self) {
        let init = self.expect_auth_init().await;
        let host_nonce: [u8; 32] = b64(init["nonce"].as_str().expect("nonce"))
            .try_into()
            .expect("32 bytes");
        let secret = self.secret;
        self.proof_with(&secret, &host_nonce).await;
        let proof = self.recv().await;
        assert_eq!(proof["t"], "auth.proof");
        assert_eq!(proof["v"], 1);
        let presented: [u8; 32] = b64(proof["mac"].as_str().expect("mac"))
            .try_into()
            .expect("32 bytes");
        let expected = compute_mac(
            &self.secret,
            b"host",
            &host_nonce,
            &self.auth_bridge_nonce,
            &self.channel,
        );
        assert!(
            bool::from(expected.ct_eq(&presented)),
            "the fake bridge must see a verifying host proof"
        );
    }

    /// Replies to `auth.init` with a proof computed from `secret` instead of our own: the
    /// client must reject it (and never send its host proof, so none is read).
    pub async fn auth_with_secret(&mut self, secret: &[u8; 32]) {
        let init = self.expect_auth_init().await;
        let host_nonce: [u8; 32] = b64(init["nonce"].as_str().expect("nonce"))
            .try_into()
            .expect("32 bytes");
        self.proof_with(secret, &host_nonce).await;
    }

    /// Sends the proof this connection already built with one MAC byte flipped: the client
    /// must reject it (and never send its host proof, so none is read).
    pub async fn auth_with_flipped_mac(&mut self) {
        let init = self.expect_auth_init().await;
        let host_nonce: [u8; 32] = b64(init["nonce"].as_str().expect("nonce"))
            .try_into()
            .expect("32 bytes");
        let secret = self.secret;
        let channel = self.channel.clone();
        let mut bridge_nonce = [0u8; 32];
        getrandom::fill(&mut bridge_nonce).expect("os rng");
        let mut mac = compute_mac(&secret, b"bridge", &host_nonce, &bridge_nonce, &channel);
        mac[0] ^= 0xff;
        self.auth_bridge_nonce = bridge_nonce;
        self.send(
            &json!({"t": "auth.proof", "v": 1, "nonce": b64s(&bridge_nonce), "mac": b64s(&mac)}),
        )
        .await;
    }

    /// Computes and sends this connection's bridge proof.
    async fn proof_with(&mut self, secret: &[u8; 32], host_nonce: &[u8; 32]) {
        let frame = self.proof_frame(secret, host_nonce);
        self.send(&frame).await;
    }

    /// Builds this connection's bridge proof — an honest MAC for `secret` — without sending
    /// it, keeping the bridge nonce for the host's proof.
    fn proof_frame(&mut self, secret: &[u8; 32], host_nonce: &[u8; 32]) -> Value {
        let mut bridge_nonce = [0u8; 32];
        getrandom::fill(&mut bridge_nonce).expect("os rng");
        let mac = compute_mac(secret, b"bridge", host_nonce, &bridge_nonce, &self.channel);
        self.auth_bridge_nonce = bridge_nonce;
        json!({"t": "auth.proof", "v": 1, "nonce": b64s(&bridge_nonce), "mac": b64s(&mac)})
    }

    /// Replies with the honest proof plus one extra unrelated key: a verifying MAC must not
    /// be enough, the client refuses the frame for its shape alone, exactly as the bridge does.
    pub async fn auth_with_extra_key(&mut self) {
        let init = self.expect_auth_init().await;
        let host_nonce: [u8; 32] = b64(init["nonce"].as_str().expect("nonce"))
            .try_into()
            .expect("32 bytes");
        let secret = self.secret;
        let mut frame = self.proof_frame(&secret, &host_nonce);
        frame["cmd"] = json!("hello");
        self.send(&frame).await;
    }

    /// Replies with an honest MAC under the wrong version: only `"v":1` is the ADR-0018
    /// exchange, the frame is refused however well it verifies.
    pub async fn auth_with_wrong_version(&mut self) {
        let init = self.expect_auth_init().await;
        let host_nonce: [u8; 32] = b64(init["nonce"].as_str().expect("nonce"))
            .try_into()
            .expect("32 bytes");
        let secret = self.secret;
        let mut frame = self.proof_frame(&secret, &host_nonce);
        frame["v"] = json!(2);
        self.send(&frame).await;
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
