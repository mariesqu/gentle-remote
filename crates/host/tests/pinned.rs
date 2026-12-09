// Allow a read-only prepared relay in another checkout without worktree links.
macro_rules! env {
    ("CARGO_MANIFEST_DIR") => {
        std::env::var("GENTLE_REMOTE_RELAY_FIXTURE_CRATE")
            .unwrap_or_else(|_| std::env!("CARGO_MANIFEST_DIR").into())
    };
}

// Reuse the pinned Orca/issuer fixture without shipping it in the host.
#[path = "../../relay-it/tests/common/mod.rs"]
mod common;

#[path = "support/attestation.rs"]
mod attestation;
#[path = "../../e2ee/tests/support/connection_keys.rs"]
mod connection_keys;

use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use gentle_remote_e2ee::{
    Direction, Hello, HostKeys, Kind, Opener, Ready, Sealer, StaticHostKey, Transport, Zeroizing,
    derive_session_keys,
};
use gentle_remote_host::pair_session::PairSession;
use gentle_remote_host_signer::{
    PassphrasePrompt, PassphraseSigner, SignError, Signer, prove_rotation,
};
use gentle_remote_pairing::{ClaimedSecurityLevel, ConfirmPrompt, Fingerprint, PromptFailed};
use gentle_remote_pairing::{Clock, InviteStore, METHOD_REGISTER_APPROVAL_KEY};
use gentle_remote_registry_writer::{Change, DeviceList, RegistryWriter, load};
use p256::{ecdsa::SigningKey, pkcs8::DecodePrivateKey};
use rcgen::{KeyPair, PublicKeyData};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use common::{Fixture, within};
use futures_util::{SinkExt, StreamExt};
use gentle_remote_host::pair_transport;
use gentle_remote_host_identity::HostIdentityStore;
use gentle_remote_relay::{ControlConfig, HostIdentity, RelayError, TransportPolicy};
use serde_json::{Value, json};
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build; see crates/relay-it/README.md"]
async fn pair_attaches_outbound_and_drop_does_not_persist_pairing() {
    splice(false, false, None).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn stale_ticket_after_phone_disconnect_is_not_attachment_success() {
    splice(true, false, None).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn attached_but_idle_phone_times_out() {
    splice(false, true, None).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn live_attestation_keeps_both_keys_pending() {
    splice(false, false, Some(Attest::Complete)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn failed_attestation_reports_local_challenge_category_at_attempt_end() {
    splice(false, false, Some(Attest::Reject)).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attest {
    Complete,
    Activate(Answer),
    Reject,
    LoseControl,
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn pending_pairing_fails_when_control_times_out() {
    splice(false, false, Some(Attest::LoseControl)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn consent_and_passphrase_activate_after_verified_commit() {
    splice(false, false, Some(Attest::Activate(Answer::Yes))).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn aborted_prompts_never_activate_or_change_trust() {
    for answer in [
        Answer::No,
        Answer::EofConsent,
        Answer::InterruptConsent,
        Answer::EofPass,
        Answer::InterruptPass,
        Answer::Wrong,
        Answer::LostConsent,
        Answer::LostPass,
        Answer::LostControl,
        Answer::Intervening,
    ] {
        splice(false, false, Some(Attest::Activate(answer))).await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    EofConsent,
    InterruptConsent,
    EofPass,
    InterruptPass,
    Wrong,
    LostConsent,
    LostPass,
    LostControl,
    Intervening,
}

struct Prompt(
    Answer,
    Option<(
        tokio::sync::oneshot::Sender<()>,
        std::sync::mpsc::Receiver<()>,
    )>,
);
impl Prompt {
    fn block(&mut self) {
        let (started, hold) = self.1.take().unwrap();
        started.send(()).unwrap();
        let _ = hold.recv();
    }
}
impl ConfirmPrompt for Prompt {
    fn confirm(
        &mut self,
        fingerprint: &Fingerprint,
        label: &str,
        level: ClaimedSecurityLevel,
        verified: bool,
    ) -> Result<bool, PromptFailed> {
        assert_eq!(label, "Fixture phone");
        assert_eq!(fingerprint.to_string().len(), 79);
        assert_eq!(level, ClaimedSecurityLevel::TrustedEnvironment);
        assert!(verified);
        match self.0 {
            Answer::No => Ok(false),
            Answer::EofConsent | Answer::InterruptConsent => Err(PromptFailed),
            Answer::LostConsent => {
                self.block();
                Ok(true)
            }
            _ => Ok(true),
        }
    }
}
// The activation thread owns the consent prompt until it leaves the worker closure.
struct TrackedConsent {
    prompt: Prompt,
    _worker: tokio::sync::oneshot::Sender<()>,
}

impl ConfirmPrompt for TrackedConsent {
    fn confirm(
        &mut self,
        fingerprint: &Fingerprint,
        label: &str,
        level: ClaimedSecurityLevel,
        verified: bool,
    ) -> Result<bool, PromptFailed> {
        self.prompt.confirm(fingerprint, label, level, verified)
    }
}

impl PassphrasePrompt for Prompt {
    fn passphrase(&mut self, _: &str) -> Result<Zeroizing<String>, SignError> {
        match self.0 {
            Answer::EofPass | Answer::InterruptPass => Err(SignError::Cancelled),
            Answer::Wrong => Ok(Zeroizing::new("incorrect fixture phrase".into())),
            Answer::LostPass | Answer::LostControl | Answer::Intervening => {
                self.block();
                Ok(Zeroizing::new("correct fixture phrase".into()))
            }
            _ => Ok(Zeroizing::new("correct fixture phrase".into())),
        }
    }
}

async fn splice(stale: bool, idle: bool, attestation: Option<Attest>) {
    require_env!();
    let fx = Fixture::start().await;
    let dir = tempfile::tempdir().unwrap();
    let identity_path = dir.path().join("identity");
    let store = HostIdentityStore::new(&identity_path);
    let public = *store.create().unwrap().public_key();
    let host = HostIdentity::from_keys(store.load().unwrap());
    let ttl = match attestation {
        Some(Attest::Complete) => 20,
        _ => 600,
    };
    let provider = common::KeyProvider::new(&fx.issuer.store, &host, ttl);
    let cfg = ControlConfig {
        silence_timeout: Duration::from_secs(match attestation {
            Some(Attest::LoseControl | Attest::Activate(Answer::LostControl)) => 4,
            _ => 17,
        }),
        refresh_min_interval: Duration::from_secs(1),
        transport: TransportPolicy {
            allow_insecure_loopback: true,
            ..TransportPolicy::default()
        },
        ..ControlConfig::default()
    };
    let (mut session, offer, device) = within(
        30,
        "create relay invite",
        pair_transport::begin(&fx.relay.origin, &host, provider.clone(), &cfg),
    )
    .await
    .unwrap();
    assert_eq!(offer.relay_host_id, host.relay_host_id());
    assert!(offer.invite_expires_at > common::unix_now() * 1000);

    let mut phone = within(
        15,
        "phone dial",
        connect_async(format!(
            "ws://127.0.0.1:{}/v1/connect/{}",
            fx.relay.port,
            host.relay_host_id()
        )),
    )
    .await
    .unwrap()
    .0;
    within(
        15,
        "phone auth",
        phone.send(Message::text(
            json!({
                "type":"relay-auth", "v":1, "mode":"connect", "credential":offer.invite_token
            })
            .to_string(),
        )),
    )
    .await
    .unwrap();
    if stale {
        let open = within(15, "conn-open", session.next_event()).await;
        let gentle_remote_relay::ControlEvent::Message(open) = open else {
            panic!("control closed before conn-open");
        };
        assert!(open["type"] == "conn-open");
        // Let the relay retire the pending ticket before trying it. A client-side close
        // races relay cleanup and can instead hit the retired-during-attachment path.
        let refusal = within(15, "relay attach deadline", phone.next()).await;
        assert!(matches!(refusal, Some(Ok(Message::Text(_)))));
        let closed = within(2, "expired phone close", phone.next()).await;
        assert!(matches!(closed, Some(Ok(Message::Close(Some(f)))) if u16::from(f.code) == 4404));
        let id = open["connId"].as_str().unwrap();
        let ticket = open["connTicket"].as_str().unwrap();
        let budget = Duration::from_secs(2);
        let deadline = tokio::time::Instant::now() + budget;
        let result = session
            .attach_data(id, ticket, deadline, budget, None)
            .await;
        assert!(
            matches!(result, Err(RelayError::RejectedAfterUpgrade)),
            "{result:?}"
        );
        return;
    }
    let mobile = StaticHostKey::from_secret(Zeroizing::new([11; 32]));
    let host_id = host.relay_host_id();
    let hello = json!({
        "type":"e2ee_hello", "v":2, "clientPublicKeyB64":STANDARD.encode(mobile.public_key()),
        "clientNonceB64":STANDARD.encode([22; 32]),
        "capabilities":{"framing":[2],"payloadKinds":["text","binary"]},
        "context":{"protocol":"orca-mobile-e2ee","initiator":"mobile","responder":"desktop",
                   "transport":"relay","relayHostId":host_id}
    })
    .to_string();
    let (result, ()) = tokio::join!(
        pair_transport::attach(
            &mut session,
            tokio::time::Instant::now() + Duration::from_secs(15),
            &device,
            Duration::from_millis(if idle { 500 } else { 5_000 }),
        ),
        async {
            let relay_hello = within(15, "phone relay hello", phone.next())
                .await
                .unwrap()
                .unwrap();
            let frame: Value = serde_json::from_str(relay_hello.to_text().unwrap()).unwrap();
            assert!(frame["type"] == "relay-hello" && frame["ok"] == true);
            if attestation.is_some() {
                phone.send(Message::text(hello.clone())).await.unwrap();
            } else if !idle {
                phone.send(Message::binary(b"peer".to_vec())).await.unwrap();
            }
        },
    );
    if idle {
        assert_eq!(
            result.err().as_deref(),
            Some("phone connected but did not start the secure handshake within 500ms")
        );
        return;
    }
    let (mut data, first) = result.unwrap();
    if let Some(mode) = attestation {
        let root = attestation::root();
        let (verifier, expected) = attestation::verifier(&root);
        let registry = dir.path().join("registry");
        let signer_path = dir.path().join("signer");
        let initial = if matches!(mode, Attest::Activate(_)) {
            let signer =
                PassphraseSigner::create(&signer_path, Box::new(Prompt(Answer::Yes, None)))
                    .unwrap();
            let (_, applied) =
                RegistryWriter::create(&registry, &signer, DeviceList::default()).unwrap();
            (applied.head.counter(), *applied.head.digest())
        } else {
            (42, [7; 32])
        };
        let mut pairing = PairSession::new(verifier, expected, initial.0, &initial.1).unwrap();
        struct Now;
        impl Clock for Now {
            fn now_ms(&self) -> u64 {
                common::unix_now() * 1000
            }
        }
        let mut invites = InviteStore::new(Now, 1);
        let transport = Transport::Relay(host_id.into());
        let invite = invites.issue(transport.clone(), 60_000).unwrap();
        let minted_before = provider.minted().len();
        let budget = if mode == Attest::LoseControl { 6 } else { 25 };
        let (host_hash, (phone_hash, mut opener)) = within(budget, "attest both keys", async {
            tokio::join!(
                async {
                    let result = pair_transport::with_live_control(
                        &mut session,
                        pairing.attest(&mut data, first, &host, &mut invites),
                    )
                    .await;
                    if mode == Attest::Complete {
                        assert!(result.is_ok(), "{result:?}");
                    }
                    result
                },
                phone_attest(
                    &mut phone,
                    &mobile,
                    &public,
                    &hello,
                    &invite.token,
                    &root,
                    (mode, initial)
                ),
            )
        })
        .await;
        match mode {
            Attest::Activate(answer) => {
                assert_eq!(host_hash, Ok(phone_hash));
                let mut before = std::fs::read(&registry).unwrap();
                let (entered, observed) = tokio::sync::oneshot::channel();
                let (release, hold) = std::sync::mpsc::channel();
                let mut release = Some(release);
                let (consent, pass) = match answer {
                    Answer::LostConsent => (
                        Prompt(answer, Some((entered, hold))),
                        Prompt(Answer::Yes, None),
                    ),
                    Answer::LostPass | Answer::LostControl | Answer::Intervening => (
                        Prompt(Answer::Yes, None),
                        Prompt(answer, Some((entered, hold))),
                    ),
                    _ => (Prompt(answer, None), Prompt(answer, None)),
                };
                let (worker, done) = tokio::sync::oneshot::channel();
                let consent = TrackedConsent {
                    prompt: consent,
                    _worker: worker,
                };
                let signer = PassphraseSigner::open(&signer_path, Box::new(pass)).unwrap();
                let installing = std::cell::Cell::new(false);
                pairing.set_relay_device(&device);
                let (result, phone) = within(10, "activate pairing", async {
                    tokio::join!(
                        pairing.activate(
                            &mut session,
                            &mut data,
                            registry.clone(),
                            signer,
                            consent,
                            &installing
                        ),
                        async {
                            if answer == Answer::Intervening {
                                observed.await.unwrap();
                                let prompt = || Box::new(Prompt(Answer::Yes, None));
                                let old = PassphraseSigner::open(&signer_path, prompt()).unwrap();
                                let next = dir.path().join("next");
                                let next = PassphraseSigner::create(&next, prompt()).unwrap();
                                let new_key = next.public_key();
                                let mut w = RegistryWriter::open(&registry, &old).unwrap();
                                let proof =
                                    prove_rotation(&next, &old.public_key(), w.next_counter()).ok();
                                w.apply(Change::Rotate { new_key, proof }).unwrap();
                                before = std::fs::read(&registry).unwrap();
                                drop(release.take());
                                Some(phone)
                            } else if answer == Answer::LostControl {
                                // Control dies by silence while the prompt is held; data stays open.
                                observed.await.unwrap();
                                Some(phone)
                            } else if matches!(answer, Answer::LostConsent | Answer::LostPass) {
                                observed.await.unwrap();
                                phone.close(None).await.unwrap();
                                None
                            } else {
                                Some(phone)
                            }
                        },
                    )
                })
                .await;
                drop(release);
                within(10, "activation worker shutdown", done)
                    .await
                    .unwrap_err();
                let loaded = load(&registry).unwrap();
                drop(data);
                if answer == Answer::Yes {
                    let (counter, digest, replied, reconnect) = result.unwrap();
                    assert!(replied && reconnect == Ok(true) && installing.get());
                    // The sidecar names the phone's relay device, keyed by its approval-key fingerprint.
                    let fingerprint = loaded.devices.devices()[0]
                        .device()
                        .approval_key
                        .fingerprint()
                        .to_string();
                    let recorded = gentle_remote_host::relay_devices::RelayDevices::new(
                        gentle_remote_host::relay_devices::beside(&registry),
                    );
                    assert_eq!(
                        recorded.load().unwrap(),
                        [(fingerprint, device.clone())].into()
                    );
                    assert_eq!(counter, initial.0 + 1);
                    assert_eq!(digest, hex::encode(loaded.head.digest()));
                    assert_eq!(loaded.devices.devices().len(), 1);
                    assert!(loaded.devices.devices()[0].allowlist().is_empty());
                    let frame = within(2, "encrypted activation reply", phone.unwrap().next())
                        .await
                        .unwrap()
                        .unwrap();
                    let bytes = opener.open(Kind::Binary, &frame.into_data()).unwrap();
                    let mut reply = serde_json::from_slice::<Value>(&bytes).unwrap();
                    let token = reply["result"]
                        .as_object_mut()
                        .unwrap()
                        .remove("resume_token")
                        .expect("activation carries the resume token");
                    assert_eq!(
                        reply,
                        json!({"result":{"status":"activated","head":{"counter":counter,"digest":digest}}})
                    );
                    // The relay accepts the token as a resume credential for this pairing.
                    let mut again = within(
                        15,
                        "phone resume dial",
                        connect_async(format!(
                            "ws://127.0.0.1:{}/v1/connect/{}",
                            fx.relay.port,
                            host.relay_host_id()
                        )),
                    )
                    .await
                    .unwrap()
                    .0;
                    let auth =
                        json!({"type":"relay-auth","v":1,"mode":"connect","credential":token});
                    again.send(Message::text(auth.to_string())).await.unwrap();
                    // The relay answers only once the host attaches the data leg it announced.
                    let open = loop {
                        match within(15, "resume conn-open", session.next_event()).await {
                            gentle_remote_relay::ControlEvent::Message(v)
                                if v["type"] == "conn-open" =>
                            {
                                break v;
                            }
                            gentle_remote_relay::ControlEvent::Closed(why) => {
                                panic!("control closed: {why:?}")
                            }
                            gentle_remote_relay::ControlEvent::Message(_) => {}
                        }
                    };
                    assert_eq!(open["kind"], "resume");
                    let end = tokio::time::Instant::now() + Duration::from_secs(10);
                    let (attached, hello) = tokio::join!(
                        session.attach_data(
                            open["connId"].as_str().unwrap(),
                            open["connTicket"].as_str().unwrap(),
                            end,
                            Duration::from_secs(10),
                            None,
                        ),
                        async {
                            let hello = within(15, "resume hello", again.next())
                                .await
                                .unwrap()
                                .unwrap();
                            again
                                .send(Message::binary(b"first".to_vec()))
                                .await
                                .unwrap();
                            serde_json::from_str::<Value>(hello.to_text().unwrap()).unwrap()
                        }
                    );
                    attached.unwrap();
                    assert!(
                        hello["ok"] == true && hello["credentialKind"] == "resume",
                        "{hello}"
                    );
                } else {
                    let expected = match answer {
                        Answer::No => "confirmation declined",
                        Answer::EofConsent | Answer::InterruptConsent => {
                            "confirmation prompt failed"
                        }
                        Answer::EofPass | Answer::InterruptPass => "passphrase prompt cancelled",
                        // The passphrase prompt is still held when activation returns.
                        Answer::LostControl => "relay control connection lost during pairing",
                        Answer::Wrong => "signer could not authenticate the passphrase",
                        Answer::Intervening => {
                            "registry changed since the phone was shown it; re-run pair"
                        }
                        _ => "phone disconnected before registry commit",
                    };
                    assert_eq!(result, Err(expected), "{answer:?}");
                    assert!(!installing.get());
                    assert_eq!(std::fs::read(&registry).unwrap(), before);
                    assert_eq!(
                        loaded.head.counter(),
                        initial.0 + u64::from(answer == Answer::Intervening)
                    );
                    if answer != Answer::Intervening {
                        assert_eq!(loaded.head.digest(), &initial.1);
                    }
                    assert!(loaded.devices.devices().is_empty());
                    if let Some(mut phone) = phone {
                        assert!(
                            !matches!(within(2, "closed without activation", phone.next()).await, Some(Ok(message)) if message.is_binary())
                        );
                    }
                }
                return;
            }
            Attest::Complete => {
                assert_eq!(host_hash, Ok(phone_hash));
                assert!(provider.minted().len() > minted_before, "no refresh");
            }
            Attest::Reject => {
                assert_eq!(host_hash, Err("attestation challenge rejected"));
                return;
            }
            Attest::LoseControl => {
                let lost = "relay control connection lost during pairing";
                assert_eq!(host_hash, Err(lost));
                return;
            }
        }
        assert!(
            invites
                .consume(&invite.token, &transport, phone_hash)
                .is_err()
        );
    } else {
        assert!(first.into_data().as_ref() == b"peer");
    }

    let (started, signal) = tokio::sync::oneshot::channel();
    drop(data);
    let (hold, blocked) = std::sync::mpsc::channel::<()>();
    let (thread, writer) = pair_transport::output_thread(move || {
        started.send(()).unwrap();
        blocked.recv().map_err(std::io::Error::other)
    });
    tokio::select! {
        _ = within(4, "writer start", signal) => assert_eq!(pair_transport::cancel(Some(session)).await, std::process::ExitCode::from(130)),
        _ = writer => panic!("blocked writer completed"),
    };
    drop(hold);
    within(4, "writer exit and host shutdown", async {
        while !thread.is_finished() || !fx.relay.log().contains("\"host shutdown\"") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    thread.join().unwrap();
    let closed = within(15, "phone disconnection", phone.next()).await;
    assert!(!matches!(closed, Some(Ok(message)) if !message.is_close()));
    assert_eq!(*store.load().unwrap().public_key(), public);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

type PhoneSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn phone_attest(
    phone: &mut PhoneSocket,
    mobile: &StaticHostKey,
    host_pk: &[u8; 32],
    hello: &str,
    invite: &str,
    root: &rcgen::CertifiedIssuer<'_, KeyPair>,
    (mode, head): (Attest, (u64, [u8; 32])),
) -> ([u8; 32], Opener) {
    let ready = Ready::parse(&phone.next().await.unwrap().unwrap().into_data()).unwrap();
    let hello = Hello::parse(hello.as_bytes()).unwrap();
    ready.check_against(&hello, host_pk).unwrap();
    let (keys, hash) = derive_session_keys(&mobile.shared_key(host_pk).unwrap(), &hello, &ready);
    let mut seal = Sealer::new(
        keys.mobile_to_desktop(),
        keys.session_id(),
        Direction::MobileToDesktop,
    );
    let mut open = Opener::new(
        keys.desktop_to_mobile(),
        keys.session_id(),
        Direction::DesktopToMobile,
    );
    async fn exchange(
        phone: &mut PhoneSocket,
        seal: &mut Sealer,
        open: &mut Opener,
        bytes: &[u8],
    ) -> Value {
        phone
            .send(Message::binary(seal.seal(Kind::Binary, bytes).unwrap()))
            .await
            .unwrap();
        let reply = phone.next().await.unwrap().unwrap().into_data();
        serde_json::from_slice(&open.open(Kind::Binary, &reply).unwrap()).unwrap()
    }
    assert_eq!(
        exchange(phone, &mut seal, &mut open, invite.as_bytes()).await,
        json!({"result":{"status":"admitted"}})
    );
    macro_rules! call {
        ($request:expr) => {
            exchange(phone, &mut seal, &mut open, $request.to_string().as_bytes()).await
        };
    }
    macro_rules! registration {
        ($params:expr) => { call!(json!({"method":METHOD_REGISTER_APPROVAL_KEY,"params":$params})) };
    }
    let denied = json!({"error":"unauthorized"});
    assert_eq!(call!(json!({"method":"session.list"})), denied);
    let info = call!(
        json!({"method":"host.info","params":{"include_head":true,"since_counter":"invalid"}})
    );
    assert_eq!(
        info,
        json!({"result":{"versions":["pairing-provisional-1"],"features":gentle_remote_registration::capabilities(),"head":{"counter":head.0,"digest":hex::encode(head.1)}}})
    );
    if mode == Attest::LoseControl {
        let reply = registration!(json!({"op":"connection_challenge"}));
        assert!(reply["result"]["challenge"].is_string());
        return (hash, open);
    }
    if mode == Attest::Complete {
        // Key generation spans the relay's 15 s control ping interval.
        tokio::time::sleep(Duration::from_secs(18)).await;
        let escaped = br#"{"method":"host\u002einfo"}"#;
        assert_eq!(exchange(phone, &mut seal, &mut open, escaped).await, info);
    }
    assert_eq!(registration!(json!({"op":"challenge"})), denied);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let signer = SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap();
    for case in ["wrong", "proof", "spki", "missing", "valid"] {
        let reply = registration!(json!({"op":"connection_challenge"}));
        let mut challenge = STANDARD
            .decode(reply["result"]["challenge"].as_str().unwrap())
            .unwrap();
        if case == "wrong" {
            challenge[0] ^= 1;
        }
        let chain = if case == "missing" {
            vec![]
        } else {
            vec![
                STANDARD.encode(attestation::leaf(root, &key, &challenge, true)),
                STANDARD.encode(root.der()),
            ]
        };
        let spki = if case == "spki" {
            connection_keys::public_key(&connection_keys::signing_key(2))
                .as_bytes()
                .to_vec()
        } else {
            key.subject_public_key_info()
        };
        let proof = connection_keys::proof(&signer, if case == "proof" { &[0; 32] } else { &hash });
        let mut params = json!({"op":"bind_connection","spki_der":STANDARD.encode(spki),"proof_der":STANDARD.encode(proof),"chain_der":chain});
        let reply = registration!(&params);
        if case == "valid" {
            assert_eq!(reply, json!({"result":{"status":"connection_bound"}}));
        } else {
            assert_eq!(reply, denied, "{case}");
            if case == "proof" {
                // The correct attestation spent the challenge before proof verification failed.
                params["proof_der"] =
                    json!(STANDARD.encode(connection_keys::proof(&signer, &hash)));
                assert_eq!(registration!(params), denied, "valid replay");
            }
        }
    }
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    for wrong in [true, false] {
        let reply = registration!(json!({"op":"challenge"}));
        let mut challenge = STANDARD
            .decode(reply["result"]["challenge"].as_str().unwrap())
            .unwrap();
        if wrong {
            challenge[0] ^= 1;
        }
        let reply = registration!(
            json!({"op":"register","algorithm":"ecdsa-p256","label":"Fixture phone",
            "spki_der":STANDARD.encode(key.subject_public_key_info()),
            "chain_der":[STANDARD.encode(attestation::leaf(root, &key, &challenge, false)),STANDARD.encode(root.der())]})
        );
        if wrong {
            assert_eq!(reply, denied);
            if mode == Attest::Reject {
                let frame = seal.seal(Kind::Binary, b"{").unwrap();
                phone.send(Message::binary(frame)).await.unwrap();
                break;
            }
        } else {
            assert_eq!(reply["result"]["status"], "pending");
        }
    }
    (hash, open)
}
