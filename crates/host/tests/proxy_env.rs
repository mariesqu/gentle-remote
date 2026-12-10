//! Whether the relay HTTP client (`http_client()`, the one `assign` and `HttpTokens` use) sends
//! its HTTPS requests through the proxy named by `HTTPS_PROXY` (ADR-0025, T46b2). The test runs
//! itself again as a child with the variable set, because a test cannot set the environment of
//! its own process (`unsafe`).
use std::{
    io::{BufRead, BufReader},
    net::TcpListener,
    process::Command,
    time::Duration,
};

const PROBE: &str = "GENTLE_REMOTE_PROXY_PROBE";

/// The child's half: one request to a host that does not exist. Only `HTTPS_PROXY` can carry it
/// anywhere.
#[tokio::test]
async fn probe() {
    if std::env::var_os(PROBE).is_none() {
        return;
    }
    let _ = gentle_remote_relay::http_client()
        .post("https://relay.invalid/v1/issuer/mint")
        .send()
        .await;
}

#[test]
fn the_relay_http_client_sends_https_requests_through_https_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "probe", "--test-threads=1"])
        .env(PROBE, "1")
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .spawn()
        .unwrap();
    // A client that ignores the proxy never connects here, and resolving the host fails at once.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let mut line = String::new();
        let _ = BufReader::new(stream).read_line(&mut line);
        let _ = tx.send(line);
    });
    let first = rx.recv_timeout(Duration::from_secs(20));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        first.as_deref().map(str::trim_end),
        Ok("CONNECT relay.invalid:443 HTTP/1.1")
    );
}
