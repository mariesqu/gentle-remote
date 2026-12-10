//! Manual check against a live bridge: prints what a fresh `session.subscribe` would push.
//!
//! ```text
//! GS_SOCKET_DIR=~/.gentle-shell/agent/remote GS_SESSION_ID=<id> \
//!   cargo test -p gentle-remote-host --test real_backfill -- --ignored --nocapture
//! ```
//! Prints frame kinds and revisions only, never content.
use std::{path::PathBuf, sync::Arc};

use gentle_remote_host::subscribe::{BridgeFeeds, SessionFeeds, Subscriptions};
use serde_json::json;

#[tokio::test]
#[ignore = "needs a live bridge: GS_SOCKET_DIR and GS_SESSION_ID"]
async fn print_the_frames_a_fresh_subscribe_pushes() {
    let dir = PathBuf::from(std::env::var("GS_SOCKET_DIR").expect("GS_SOCKET_DIR"));
    let id = std::env::var("GS_SESSION_ID").expect("GS_SESSION_ID");
    let feeds: Arc<dyn SessionFeeds> = Arc::new(BridgeFeeds::in_dir(dir));
    let mut subs = Subscriptions::default();
    println!(
        "reply: {}",
        subs.subscribe(&feeds, &json!({"session_id": id})).await
    );
    while let Ok(frame) =
        tokio::time::timeout(std::time::Duration::from_millis(500), subs.next_push()).await
    {
        let payload = &frame["payload"];
        println!(
            "{} rev={} kind={} phase={} role={} textlen={:?}",
            frame["event"],
            frame["revision"],
            payload["kind"],
            payload["data"]["phase"],
            payload["data"]["role"],
            payload["data"]["text"].as_str().map(str::len)
        );
    }
}
