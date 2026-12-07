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

use std::time::Duration;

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
    splice(false, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn stale_ticket_after_phone_disconnect_is_not_attachment_success() {
    splice(true, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the pinned relay build"]
async fn attached_but_idle_phone_times_out() {
    splice(false, true).await;
}

async fn splice(stale: bool, idle: bool) {
    require_env!();
    let fx = Fixture::start().await;
    let dir = tempfile::tempdir().unwrap();
    let identity_path = dir.path().join("identity");
    let store = HostIdentityStore::new(&identity_path);
    let public = *store.create().unwrap().public_key();
    let host = HostIdentity::from_keys(store.load().unwrap());
    let provider = common::KeyProvider::new(&fx.issuer.store, &host, 600);
    let cfg = ControlConfig {
        transport: TransportPolicy {
            allow_insecure_loopback: true,
            ..TransportPolicy::default()
        },
        ..ControlConfig::default()
    };
    let (mut session, offer, device) = within(
        30,
        "create relay invite",
        pair_transport::begin(&fx.relay.origin, &host, provider, &cfg),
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
    let (result, ()) = tokio::join!(
        pair_transport::attach(
            &mut session,
            tokio::time::Instant::now() + Duration::from_secs(15),
            &device,
            Duration::from_millis(if idle { 500 } else { 5_000 }),
        ),
        async {
            let hello = within(15, "phone relay hello", phone.next())
                .await
                .unwrap()
                .unwrap();
            let frame: Value = serde_json::from_str(hello.to_text().unwrap()).unwrap();
            assert!(frame["type"] == "relay-hello" && frame["ok"] == true);
            if !idle {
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
    let (data, first) = result.unwrap();
    assert!(first.into_data().as_ref() == b"peer");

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
