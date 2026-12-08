//! An intermediary (proxy, firewall) answering the control upgrade is classified without
//! ever surfacing its body.
mod common;

use common::TestProvider;
use gentle_remote_relay::{
    Assignment, ControlConfig, HostIdentity, RelayError, TransportPolicy, connect,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

/// Serves one canned HTTP answer to the first connection, whatever it asks.
async fn answer(status: &str, content_type: &str, body: &str) -> RelayError {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cell_url = format!("http://{}", listener.local_addr().unwrap());
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await;
        s.write_all(response.as_bytes()).await.unwrap();
        let _ = s.shutdown().await;
    });
    let cfg = ControlConfig {
        transport: TransportPolicy {
            allow_insecure_loopback: true,
            ..TransportPolicy::default()
        },
        ..ControlConfig::default()
    };
    connect(
        &HostIdentity::from_secret([3u8; 32]),
        &Assignment::new(cell_url, 7, "lease-secret-1"),
        TestProvider::new(300),
        &mut None,
        &cfg,
        &CancellationToken::new(),
    )
    .await
    .map(|_| ())
    .expect_err("the answer is not an upgrade")
}

#[tokio::test]
async fn an_html_403_is_a_likely_proxy_block_and_the_body_never_surfaces() {
    let err = answer(
        "403 Forbidden",
        "text/html; charset=utf-8",
        "<html>Zscaler caution page</html>",
    )
    .await;
    assert!(
        matches!(
            err,
            RelayError::HttpAnswer {
                status: 403,
                html: true
            }
        ),
        "{err:?}"
    );
    assert!(err.likely_proxy_block());
    for text in [err.to_string(), format!("{err:?}")] {
        assert!(
            !text.contains("Zscaler") && !text.contains("<html>"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_json_503_is_not_a_proxy_block() {
    let err = answer(
        "503 Service Unavailable",
        "application/json",
        "{\"e\":\"Zscaler\"}",
    )
    .await;
    assert!(
        matches!(
            err,
            RelayError::HttpAnswer {
                status: 503,
                html: false
            }
        ),
        "{err:?}"
    );
    assert!(!err.likely_proxy_block());
    assert!(!err.to_string().contains("Zscaler"));
}
