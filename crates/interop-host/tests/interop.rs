//! Test-only transport: one scenario, serial admissions, no relay or production listener.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use gentle_remote_e2ee::{
    DeviceKey, Error, HostKeys, Kind, Opener, Sealer, StaticHostKey, Transport, Zeroizing,
    authenticate_device, host_channel, respond,
};
use gentle_remote_host_signer::SoftwareSigner;
use gentle_remote_pairing::{
    ClaimedSecurityLevel, Clock, ConfirmPrompt, Fingerprint, InviteStore,
    METHOD_REGISTER_APPROVAL_KEY, PairingOffer, PendingDevices, PromptFailed, StoreFailed,
    TrustStore, TrustedDevice,
};
use gentle_remote_registry_writer::{Change, Device, DeviceList, RegistryWriter};
use gentle_remote_revocation::{RevocationGate, SessionId, SessionRegistry};
use serde_json::{Value, json};
use std::{
    io::ErrorKind,
    net::{Shutdown, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tungstenite::{
    Message, WebSocket,
    protocol::{CloseFrame, frame::coding::CloseCode},
};

mod registration;

type Socket = WebSocket<TcpStream>;

struct WallClock;
impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap()
    }
}

// The only live socket is held here during reload. No other connection can be admitted
// between registry commit, reload, and transport shutdown (ADR-0020 caller contract).
struct Live(Option<Socket>, Option<DeviceKey>);
impl SessionRegistry for Live {
    fn register(&mut self, key: DeviceKey, id: SessionId) {
        assert_eq!(id, 1);
        assert!(self.1.replace(key).is_none() && self.0.is_some());
    }
    fn unregister(&mut self, key: DeviceKey, id: SessionId) {
        if id == 1 && self.1 == Some(key) {
            self.1 = None;
            self.0 = None;
        }
    }
    fn close_device(&mut self, key: DeviceKey) -> usize {
        if self.1 != Some(key) {
            return 0;
        }
        close(self.0.as_mut().unwrap(), "revoked");
        self.unregister(key, 1);
        1
    }
}

struct LocalConfirm;
impl ConfirmPrompt for LocalConfirm {
    fn confirm(
        &mut self,
        _: &Fingerprint,
        _: &str,
        _: ClaimedSecurityLevel,
        verified: bool,
    ) -> Result<bool, PromptFailed> {
        assert!(!verified, "fixture must not imply real attestation");
        Ok(true)
    }
}

struct Registry<'a, 'b>(&'a mut RegistryWriter<'b>);
impl TrustStore for Registry<'_, '_> {
    fn persist(&mut self, device: TrustedDevice) -> Result<(), StoreFailed> {
        let device = Device::new(device, vec![]).map_err(|_| StoreFailed)?;
        self.0
            .apply(Change::Pair(device))
            .map_err(|_| StoreFailed)?;
        Ok(())
    }
}

fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn accept(listener: &TcpListener, child: &mut Child) -> Socket {
    let deadline = Instant::now() + Duration::from_secs(12);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "Node exited before connecting"
                );
                assert!(Instant::now() < deadline, "Node did not connect");
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("accept: {err}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    tungstenite::accept(stream).unwrap()
}

fn close(socket: &mut Socket, reason: &'static str) {
    socket
        .close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: reason.into(),
        }))
        .unwrap();
    // Drive the closing handshake as a server; the peer can observe the reason before EOF.
    assert!(matches!(
        socket.read(),
        Ok(Message::Close(_)) | Err(tungstenite::Error::ConnectionClosed)
    ));
    let _ = socket.get_ref().shutdown(Shutdown::Both);
}

struct Channel(Sealer, Opener);
impl Channel {
    fn read(&mut self, socket: &mut Socket) -> Value {
        let frame = socket.read().unwrap().into_text().unwrap();
        let plaintext = self
            .1
            .open(Kind::Text, &STANDARD.decode(frame.as_bytes()).unwrap())
            .unwrap();
        serde_json::from_slice(&plaintext).unwrap()
    }
    fn send(&mut self, socket: &mut Socket, value: Value) {
        let frame = self
            .0
            .seal(Kind::Text, value.to_string().as_bytes())
            .unwrap();
        socket.send(Message::text(STANDARD.encode(frame))).unwrap();
    }
}

fn auth(socket: &mut Socket, host: &StaticHostKey) -> (Channel, [u8; 32], [u8; 32], [u8; 64]) {
    let hello = socket.read().unwrap().into_text().unwrap();
    let session = respond(host, hello.as_bytes(), random(), &Transport::Direct).unwrap();
    socket.send(Message::text(session.ready_json)).unwrap();
    let (seal, open) = host_channel(&session.keys);
    let mut channel = Channel(seal, open);
    let auth = channel.read(socket);
    assert_eq!(auth["type"], "e2ee_auth");
    assert_eq!(auth["v"], 2);
    assert_eq!(
        auth["transcriptHashB64"],
        STANDARD.encode(session.transcript_hash)
    );
    let key = URL_SAFE_NO_PAD
        .decode(auth["deviceId"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let proof = STANDARD
        .decode(auth["deviceProofB64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    (channel, session.transcript_hash, key, proof)
}

#[test]
#[ignore = "requires prepared Orca sources and Node; see packages/interop-harness/README.md"]
fn orca_mobile_interop() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let host = StaticHostKey::from_secret(Zeroizing::new(random()));
    let mut invites = InviteStore::new(WallClock, 1);
    let invite = invites.issue(Transport::Direct, 30_000).unwrap();
    let offer = PairingOffer::new(
        format!("ws://{}", listener.local_addr().unwrap()),
        invite.token.to_string(),
        STANDARD.encode(host.public_key()),
        None,
    )
    .encode()
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.bin");
    let signer = SoftwareSigner::generate();
    let (mut writer, _) = RegistryWriter::create(&path, &signer, DeviceList::default()).unwrap();
    let mut gate = RevocationGate::open(&path).unwrap();
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/interop-harness/interop.mjs");
    let mut node = Command::new("node")
        .arg("--experimental-transform-types")
        .arg(script)
        .env("GENTLE_REMOTE_TEST_OFFER", offer)
        .spawn()
        .unwrap();

    let mut socket = accept(&listener, &mut node);
    let (mut channel, transcript, key, proof) = auth(&mut socket, &host);
    authenticate_device(&transcript, &key, &proof).unwrap();
    channel.send(&mut socket, json!({"type":"e2ee_authenticated", "v":2, "transcriptHashB64":STANDARD.encode(transcript)}));

    let request = channel.read(&mut socket);
    assert_eq!(request["method"], METHOD_REGISTER_APPROVAL_KEY);
    let grant = invites
        .consume(
            request["token"].as_str().unwrap(),
            &Transport::Direct,
            transcript,
        )
        .unwrap();
    let mut pending = PendingDevices::new(1);
    pending.allow_unverified_for_tests();
    pending.admit(grant).unwrap();
    pending.bind_device(&transcript, &key, &proof).unwrap();
    let approval = registration::register(&mut channel, &mut socket, &mut pending, &transcript);
    pending
        .confirm(
            &transcript,
            &mut LocalConfirm,
            &mut Registry(&mut writer),
            &|id| *id == transcript,
        )
        .unwrap();
    let mut live = Live(None, None);
    gate.reload(&path, &mut live).unwrap();
    let identity = gate.authorize(&transcript, &key, &proof).unwrap();
    live.0 = Some(socket);
    live.register(identity.device_key(), 1);
    let socket = live.0.as_mut().unwrap();
    channel.send(socket, json!({"status":"paired"}));
    assert_eq!(channel.read(socket), json!({"message":"phone to Rust"}));
    channel.send(socket, json!({"message":"Rust to phone"}));

    writer.apply(Change::Revoke(approval)).unwrap();
    assert_eq!(gate.reload(&path, &mut live).unwrap().closed_count(), 1);
    assert!(live.0.is_none());

    let mut socket = accept(&listener, &mut node);
    let (mut channel, transcript, reconnect_key, proof) = auth(&mut socket, &host);
    assert_eq!(key, reconnect_key);
    authenticate_device(&transcript, &reconnect_key, &proof).unwrap();
    assert!(gate.authorize(&transcript, &reconnect_key, &proof).is_err());
    channel.send(
        &mut socket,
        json!({"type":"e2ee_auth_error", "error":{"code":"unauthorized"}}),
    );
    close(&mut socket, "unauthorized");

    let mut socket = accept(&listener, &mut node);
    let legacy = socket.read().unwrap().into_text().unwrap();
    assert!(matches!(
        respond(&host, legacy.as_bytes(), random(), &Transport::Direct),
        Err(Error::Legacy)
    ));
    close(&mut socket, "legacy handshake");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = node.try_wait().unwrap() {
            assert!(status.success(), "Orca scenario failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            // The child can exit between try_wait and kill.
            if let Err(err) = node.kill() {
                assert!(
                    node.try_wait().unwrap().is_some(),
                    "could not kill Node: {err}"
                );
            }
            node.wait().unwrap();
            panic!("Node did not exit within 30 seconds");
        }
        thread::sleep(Duration::from_millis(5));
    }
}
