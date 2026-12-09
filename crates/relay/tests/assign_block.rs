//! An intermediary answering `/v1/assign` is classified without surfacing its body, and the
//! permanence rules for 401/403 stay exactly as they were.
mod common;

use common::TestProvider;
use gentle_remote_relay::{BackoffConfig, RelayError, TransportPolicy, assign, http_client};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

/// Serves one canned HTTP answer to the first connection, whatever it asks.
async fn answer(status: &str, content_type: &str, body: &str) -> RelayError {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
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
    let policy = TransportPolicy {
        allow_insecure_loopback: true,
        ..TransportPolicy::default()
    };
    assign(
        &http_client(),
        &origin,
        TestProvider::new(300).as_ref(),
        "host-id",
        false,
        &BackoffConfig::default(),
        &policy,
        &CancellationToken::new(),
    )
    .await
    .map(|_| ())
    .expect_err("the answer is not an assignment")
}

#[tokio::test]
async fn an_html_403_on_assign_is_a_likely_proxy_block_and_stays_permanent() {
    let err = answer(
        "403 Forbidden",
        "text/html; charset=utf-8",
        "<html>Zscaler caution page</html>",
    )
    .await;
    assert!(err.likely_proxy_block(), "{err:?}");
    // Only the message improves: a 403 is still an unauthorized host.
    assert_eq!(err.permanent_kind(), Some("assign-unauthorized"));
    assert!(!err.reached_relay());
    for text in [err.to_string(), format!("{err:?}")] {
        assert!(
            !text.contains("Zscaler") && !text.contains("<html>"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn an_html_407_on_assign_is_a_likely_proxy_block_and_not_permanent() {
    let err = answer("407 Proxy Authentication Required", "text/html", "<html/>").await;
    assert!(err.likely_proxy_block(), "{err:?}");
    assert_eq!(err.permanent_kind(), None);
}

#[tokio::test]
async fn json_answers_on_assign_are_unchanged() {
    let err = answer("403 Forbidden", "application/json", "{\"e\":\"no\"}").await;
    assert!(matches!(err, RelayError::AssignStatus(403)), "{err:?}");
    assert!(!err.likely_proxy_block());
    assert_eq!(err.permanent_kind(), Some("assign-unauthorized"));
    let err = answer("401 Unauthorized", "text/html", "<html/>").await;
    assert!(matches!(err, RelayError::AssignStatus(401)), "{err:?}");
}
