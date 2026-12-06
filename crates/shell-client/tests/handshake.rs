//! The ADR-0018 local-channel handshake: the host and the bridge prove they share the
//! per-session secret before any other frame, and anything else closes the connection.
//! The first three tests were written first (RED) against the public `Client` API before the
//! handshake existed; the rest pin the typed failures and the failed-handshake behavior.

mod common;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::time::Duration;

use common::{Conn, Fake, hello};
use gentle_remote_shell_client::{Client, Config, Error};
use tokio::task::JoinHandle;

/// The secret path the ADR derives from a socket path: the same directory, the socket's stem
/// with `.secret` instead of `.sock`. Derived test-side, independently of the crate.
fn secret_of(fake: &Fake) -> std::path::PathBuf {
    let name = fake.sock.file_name().unwrap().to_str().unwrap();
    fake.sock
        .parent()
        .unwrap()
        .join(name.replace(".sock", ".secret"))
}

/// Starts the fake bridge with `script` and connects a client to it, as `tests/client.rs` does.
async fn start<F, Fut>(config: Config, script: F) -> (Result<Client, Error>, JoinHandle<Conn>)
where
    F: FnOnce(Conn) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Conn> + Send,
{
    let fake = Fake::bind();
    let sock = fake.sock.clone();
    let server = tokio::spawn(async move {
        let conn = fake.accept().await;
        script(conn).await
    });
    let result = Client::connect(&sock, config).await;
    (result, server)
}

/// The failure must be the handshake's own typed error — not the pre-existing connect/hello
/// timeouts the client produced before the handshake existed, and never a success.
fn expect_handshake_failure(result: Result<Client, Error>) {
    match result {
        Err(Error::Timeout(stage)) => panic!("only a {stage} timeout: the handshake did not run"),
        Err(_) => {}
        Ok(_) => panic!("the connect succeeded without the handshake"),
    }
}

/// A rejected proof — a wrong secret, a corrupt MAC — must surface as the very typed auth
/// failure the handshake closes the connection with, matching the variant, never a success
/// or a bare timeout.
fn expect_auth_failure(result: Result<Client, Error>) {
    match result {
        Err(Error::Auth(_)) => {}
        Err(Error::Timeout(stage)) => panic!("only a {stage} timeout: the handshake did not run"),
        Err(other) => panic!("expected the typed auth failure, got {other:?}"),
        Ok(_) => panic!("the connect succeeded without the handshake"),
    }
}

#[tokio::test]
async fn the_exchange_completes_and_then_the_normal_hello_flow_runs() {
    let (result, server) = start(Config::default(), |mut c| async move {
        c.handshake(7, 3).await; // auth, then the unsolicited and explicit hellos
        c
    })
    .await;
    let client = result.expect("connect");
    assert_eq!((client.hello().rev, client.hello().oldest_rev), (7, 3));
    drop(server.await.unwrap());
}

#[tokio::test]
async fn connect_fails_without_a_secret_file() {
    let fake = Fake::bind();
    let _ = std::fs::remove_file(secret_of(&fake)); // the bridge removes its secret on stop
    let result = Client::connect(&fake.sock, Config::default()).await;
    match &result {
        Err(Error::Secret(m)) => assert!(m.contains("missing"), "{m}"),
        other => panic!("expected a typed secret error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_secret_file_that_is_not_a_plain_0600_32_byte_file_of_ours_is_refused() {
    for case in ["mode-0644", "symlink", "31-bytes", "33-bytes"] {
        let fake = Fake::bind();
        let secret = secret_of(&fake);
        match case {
            "mode-0644" => {
                std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            "symlink" => {
                let target = secret.with_extension("real");
                std::fs::rename(&secret, &target).unwrap();
                symlink(&target, &secret).unwrap();
            }
            "31-bytes" => {
                std::fs::write(&secret, [0u8; 31]).unwrap();
                std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            "33-bytes" => {
                std::fs::write(&secret, [0u8; 33]).unwrap();
                std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            _ => unreachable!(),
        }
        let result = Client::connect(&fake.sock, Config::default()).await;
        assert!(
            matches!(result, Err(Error::Secret(_))),
            "{case}: {result:?}"
        );
    }
}

#[tokio::test]
async fn a_bridge_with_a_different_secret_is_refused_and_the_hello_flow_never_runs() {
    let (result, server) = start(Config::default(), |mut c| async move {
        let wrong = [7u8; 32];
        c.auth_with_secret(&wrong).await;
        c.send(&hello(0, 1, None)).await; // the greeting must be ignored: the client is gone
        assert!(
            matches!(
                c.recv_line_within(Duration::from_millis(200)).await,
                Ok(None)
            ),
            "the client closed the connection instead of sending its proof or a hello"
        );
        c
    })
    .await;
    expect_auth_failure(result);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_bridge_with_a_corrupted_mac_is_refused_and_the_hello_flow_never_runs() {
    let (result, server) = start(Config::default(), |mut c| async move {
        c.auth_with_flipped_mac().await;
        c.send(&hello(0, 1, None)).await;
        assert!(
            matches!(
                c.recv_line_within(Duration::from_millis(200)).await,
                Ok(None)
            ),
            "the client closed the connection instead of sending its proof or a hello"
        );
        c
    })
    .await;
    expect_auth_failure(result);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_bridge_proof_with_an_extra_key_is_refused() {
    let (result, server) = start(Config::default(), |mut c| async move {
        c.auth_with_extra_key().await; // an honest MAC plus one extra "cmd":"hello" key
        assert!(
            matches!(
                c.recv_line_within(Duration::from_millis(200)).await,
                Ok(None)
            ),
            "the client closed the connection instead of sending its proof or a hello"
        );
        c
    })
    .await;
    expect_auth_failure(result);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_bridge_proof_with_a_wrong_version_is_refused() {
    let (result, server) = start(Config::default(), |mut c| async move {
        c.auth_with_wrong_version().await; // an honest MAC under "v":2
        assert!(
            matches!(
                c.recv_line_within(Duration::from_millis(200)).await,
                Ok(None)
            ),
            "the client closed the connection instead of sending its proof or a hello"
        );
        c
    })
    .await;
    expect_auth_failure(result);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn the_auth_deadline_closes_a_stalled_exchange() {
    let config = Config {
        auth_timeout: Duration::from_millis(100),
        ..Config::default()
    };
    let (result, server) = start(config, |mut c| async move {
        c.expect_auth_init().await;
        tokio::time::sleep(Duration::from_millis(400)).await; // the bridge stalls past the budget
        c
    })
    .await;
    match result {
        Err(Error::Timeout(stage)) => assert_eq!(stage, "auth"),
        other => panic!("expected an auth timeout, got {other:?}"),
    }
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_bridge_that_greets_before_the_handshake_is_refused() {
    let (result, server) = start(Config::default(), |mut c| async move {
        c.send(&hello(0, 1, None)).await; // the old unsolicited greeting
        // The client speaks first regardless; it then reads the greeting, refuses it and hangs up.
        let mut saw_auth_init = false;
        loop {
            // A timeout here is not a hang-up: the loop only ends on the peer actually closing.
            let line = match c.recv_line_within(Duration::from_millis(300)).await {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(_) => panic!("the client stayed silent instead of hanging up"),
            };
            let frame: serde_json::Value = serde_json::from_str(&line).expect("json");
            assert_ne!(
                frame["cmd"], "hello",
                "the explicit hello command never runs after a refused handshake"
            );
            if frame["t"] == "auth.init" {
                saw_auth_init = true;
            }
        }
        assert!(saw_auth_init, "the client spoke first with auth.init");
        c
    })
    .await;
    expect_handshake_failure(result);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_stream_frame_in_place_of_the_bridge_proof_is_refused() {
    let (result, server) = start(Config::default(), |mut c| async move {
        c.expect_auth_init().await;
        c.send(&hello(0, 1, None)).await; // a normal frame before auth.proof
        assert!(
            matches!(
                c.recv_line_within(Duration::from_millis(200)).await,
                Ok(None)
            ),
            "the client closed the connection"
        );
        c
    })
    .await;
    expect_handshake_failure(result);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn the_hosts_first_frame_is_auth_init() {
    let fake = Fake::bind();
    let sock = fake.sock.clone();
    let server = tokio::spawn(async move {
        let mut conn = fake.accept().await;
        let first = conn.recv_line_within(Duration::from_millis(500)).await;
        (first, conn)
    });
    let _ = Client::connect(&sock, Config::default()).await;
    let (first, _) = server.await.unwrap();
    let line = first
        .expect("the host spoke first")
        .expect("the client hung up before speaking");
    let frame: serde_json::Value = serde_json::from_str(&line).expect("json");
    assert_eq!(frame["t"], "auth.init");
    assert_eq!(frame["v"], 1);
    assert_eq!(frame["nonce"].as_str().map(str::len), Some(43));
}
