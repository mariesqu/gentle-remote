//! The client against a scripted in-process fake bridge: ordering, epoch, gaps, replay, limits.

mod common;

use std::time::Duration;

use common::{Conn, EPOCH, Fake, body, event, hello};
use gentle_remote_protocol::{PermissionRespondRequest, PermissionStatus};
use gentle_remote_shell_client::{Client, Config, Error, Item};
use serde_json::json;
use tokio::task::JoinHandle;

/// Starts the fake bridge with `script` and connects a client to it. The script's connection and
/// the scratch dir stay alive until the returned handle is awaited.
async fn start<F, Fut>(
    config: Config,
    script: F,
) -> (Result<Client, Error>, JoinHandle<(Conn, Fake)>)
where
    F: FnOnce(Conn) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Conn> + Send,
{
    let fake = Fake::bind();
    let sock = fake.sock.clone();
    let server = tokio::spawn(async move {
        let conn = fake.accept().await;
        (script(conn).await, fake)
    });
    (Client::connect(&sock, config).await, server)
}

async fn next_rev(client: &mut Client) -> u64 {
    match client.next().await.expect("next").expect("an item") {
        Item::Event(e) => e.rev,
        other => panic!("expected an event, got {other:?}"),
    }
}

#[tokio::test]
async fn connect_exposes_the_hello_snapshot_and_streams_events_in_order() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(7, 3).await;
        for rev in 8..=10 {
            c.send(&event(rev)).await;
        }
        c
    })
    .await;
    let mut client = client.expect("connect");
    let hello = client.hello();
    assert_eq!(
        (
            hello.epoch.as_str(),
            hello.rev,
            hello.oldest_rev,
            hello.session_id.as_str()
        ),
        (EPOCH, 7, 3, "session-1")
    );
    assert_eq!(client.last_rev(), 7);
    assert_eq!(
        [
            next_rev(&mut client).await,
            next_rev(&mut client).await,
            next_rev(&mut client).await
        ],
        [8, 9, 10]
    );
    assert_eq!(client.last_rev(), 10);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn events_that_arrive_between_the_two_hellos_are_covered_by_the_explicit_hello() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.auth().await;
        c.send(&hello(5, 1, None)).await;
        let command = c.recv().await;
        c.send(&event(6)).await; // sent before the answer, so the answer's rev covers it
        c.send(&hello(6, 1, command["id"].as_str())).await;
        c.send(&event(7)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(client.last_rev(), 6);
    assert_eq!(next_rev(&mut client).await, 7);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_duplicate_or_reordered_revision_is_ignored() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        for rev in [1, 1, 2, 1, 3] {
            c.send(&event(rev)).await;
        }
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(
        [
            next_rev(&mut client).await,
            next_rev(&mut client).await,
            next_rev(&mut client).await
        ],
        [1, 2, 3]
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_gap_is_repaired_by_replay_in_order_and_the_stream_continues() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&event(1)).await;
        c.send(&event(4)).await; // 2 and 3 were lost
        c.send(&event(5)).await; // already covered by the replay below
        let id = c.expect_replay(1).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": false, "frames": [body(2), body(3), body(4), body(5)]})).await;
        c.send(&event(6)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    let revs = [
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
    ];
    assert_eq!(revs, [1, 2, 3, 4, 5, 6]);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_gap_marker_from_the_bridge_triggers_a_replay_and_a_stale_marker_is_ignored() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&event(1)).await;
        c.send(&json!({"type": "gap", "epoch": EPOCH, "rev": 1})).await; // nothing missing
        c.send(&json!({"type": "gap", "epoch": EPOCH, "rev": 3})).await;
        let id = c.expect_replay(1).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": false, "frames": [body(2), body(3)]})).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(
        [
            next_rev(&mut client).await,
            next_rev(&mut client).await,
            next_rev(&mut client).await
        ],
        [1, 2, 3]
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn an_evicted_range_forces_a_resync_from_a_fresh_hello_that_the_caller_sees() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&event(1)).await;
        c.send(&event(50)).await;
        let id = c.expect_replay(1).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": true, "frames": []}))
            .await;
        let command = c.recv().await;
        assert_eq!(command["cmd"], "hello");
        c.send(&hello(52, 40, command["id"].as_str())).await;
        c.send(&event(53)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(next_rev(&mut client).await, 1);
    match client.next().await.unwrap().unwrap() {
        Item::Resync(h) => assert_eq!((h.rev, h.oldest_rev), (52, 40)),
        other => panic!("a gap:true replay must surface as a resync, got {other:?}"),
    }
    assert_eq!(client.hello().rev, 52);
    assert_eq!(next_rev(&mut client).await, 53);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_refused_replay_is_an_error_never_success_and_the_client_stays_failed() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&event(1)).await;
        c.send(&event(3)).await;
        let id = c.expect_replay(1).await;
        c.send(&json!({"type": "error", "id": id, "code": "invalid", "message": "nope"}))
            .await;
        c.send(&event(4)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(next_rev(&mut client).await, 1);
    match client.next().await {
        Err(Error::Server { code, .. }) => assert_eq!(code, "invalid"),
        other => panic!("expected a server error, got {other:?}"),
    }
    assert!(
        matches!(client.next().await, Err(Error::Failed)),
        "a failed client never yields data again"
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_replay_that_is_not_contiguous_or_does_not_close_the_gap_is_a_protocol_error() {
    for frames in [vec![body(2), body(4)], vec![body(3)], vec![body(2)], vec![]] {
        let (client, server) = start(Config::default(), move |mut c| async move {
            c.handshake(0, 1).await;
            c.send(&event(1)).await;
            c.send(&event(4)).await;
            let id = c.expect_replay(1).await;
            c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": false, "frames": frames})).await;
            c
        })
        .await;
        let mut client = client.expect("connect");
        assert_eq!(next_rev(&mut client).await, 1);
        let mut result = Ok(None);
        for _ in 0..4 {
            result = client.next().await;
            if result.is_err() {
                break;
            }
        }
        assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
        drop(server.await.unwrap());
    }
}

#[tokio::test]
async fn an_event_from_another_epoch_ends_the_stream_with_an_error() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&json!({"type": "event", "epoch": "ffffffffffffffff", "rev": 1, "kind": "agent", "data": {}})).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    match client.next().await {
        Err(Error::EpochChanged { expected, got }) => assert_eq!(
            (expected.as_str(), got.as_str()),
            (EPOCH, "ffffffffffffffff")
        ),
        other => panic!("{other:?}"),
    }
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_stream_frame_before_or_after_the_handshake_in_place_of_hello_is_refused() {
    // A stream frame as the very first answer to auth.init: not an auth frame at all.
    let (result, server) = start(Config::default(), |mut c| async move {
        c.expect_auth_init().await;
        c.send(&event(1)).await;
        c
    })
    .await;
    assert!(
        matches!(result, Err(Error::Auth(_))),
        "a stream frame during the handshake is refused"
    );
    drop(server.await.unwrap());

    let (result, server) = start(Config::default(), |mut c| async move {
        c.auth().await;
        c.send(&hello(0, 1, None)).await;
        let command = c.recv().await;
        let mut other = hello(0, 1, command["id"].as_str());
        other["epoch"] = json!("ffffffffffffffff");
        c.send(&other).await;
        c
    })
    .await;
    assert!(
        matches!(result, Err(Error::Protocol(_))),
        "the explicit hello disagrees on the epoch"
    );
    drop(server.await.unwrap());

    let (result, server) = start(Config::default(), |mut c| async move {
        c.auth().await;
        c.send(&hello(5, 9, None)).await; // oldest_rev beyond rev + 1 cannot be true
        c
    })
    .await;
    assert!(
        matches!(result, Err(Error::Protocol(_))),
        "inconsistent oldest_rev"
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_line_over_the_cap_is_refused_before_it_is_buffered_whole() {
    let config = Config {
        max_line_bytes: 1024,
        ..Config::default()
    };
    let (client, server) = start(config, |mut c| async move {
        c.handshake(0, 1).await;
        c.send_raw(&vec![b'x'; 4096]).await; // no newline: an unbounded reader would keep growing
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert!(matches!(
        client.next().await,
        Err(Error::LineTooLong { limit: 1024 })
    ));
    drop(server.await.unwrap());

    let (result, server) = start(
        Config {
            max_line_bytes: 200,
            ..Config::default()
        },
        |mut c| async move {
            c.handshake(0, 1).await;
            c
        },
    )
    .await;
    assert!(
        result.is_ok(),
        "frames at or under the cap pass: {result:?}"
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn the_default_line_cap_is_8_mib() {
    assert_eq!(Config::default().max_line_bytes, 8 * 1024 * 1024);
}

#[tokio::test]
async fn eof_is_a_clean_end_but_a_truncated_line_is_an_error() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&event(1)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(next_rev(&mut client).await, 1);
    drop(server.await.unwrap()); // closes the connection
    assert!(matches!(client.next().await, Ok(None)));

    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send_raw(b"{\"type\":\"eve").await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    drop(server.await.unwrap());
    assert!(matches!(client.next().await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn an_unanswered_replay_times_out_as_an_error() {
    let config = Config {
        request_timeout: Duration::from_millis(150),
        ..Config::default()
    };
    let (client, server) = start(config, |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&event(2)).await;
        let _ = c.expect_replay(0).await; // never answered
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert!(matches!(client.next().await, Err(Error::Timeout(_))));
    drop(server.await.unwrap());
}

/// Cancels `client.next()` after 80 ms (the way a `select!` branch or a timeout would).
async fn cancelled_next(client: &mut Client) {
    let outcome = tokio::time::timeout(Duration::from_millis(80), client.next()).await;
    assert!(
        outcome.is_err(),
        "next() was expected to still be waiting, got {outcome:?}"
    );
}

#[tokio::test]
async fn cancelling_next_while_a_gap_is_being_repaired_loses_nothing_and_does_not_fail_the_client()
{
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        c.send(&event(8)).await; // 6 and 7 are missing
        let id = c.expect_replay(5).await;
        let _ = released.await; // the answer arrives only after the caller cancelled twice
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": false, "frames": [body(6), body(7), body(8)]})).await;
        c.send(&event(9)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    cancelled_next(&mut client).await;
    cancelled_next(&mut client).await;
    release.send(()).unwrap();
    let revs = [
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
    ];
    assert_eq!(
        revs,
        [6, 7, 8, 9],
        "the late replay answer is consumed, not a protocol error"
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn cancelling_next_while_a_resync_is_pending_still_ends_in_the_resync_item() {
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        c.send(&event(8)).await;
        let id = c.expect_replay(5).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": true, "frames": []}))
            .await;
        let command = c.recv().await; // the follow-up hello, answered late
        assert_eq!(command["cmd"], "hello");
        let _ = released.await;
        c.send(&hello(20, 18, command["id"].as_str())).await;
        c.send(&event(21)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    cancelled_next(&mut client).await;
    release.send(()).unwrap();
    match client.next().await.expect("next").expect("an item") {
        Item::Resync(h) => assert_eq!((h.rev, h.oldest_rev), (20, 18)),
        other => panic!("expected a resync, got {other:?}"),
    }
    assert_eq!(next_rev(&mut client).await, 21);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn revision_arithmetic_is_checked_at_the_top_of_the_range() {
    let top = u64::MAX;
    let (client, server) = start(Config::default(), move |mut c| async move {
        c.handshake(top - 2, 1).await;
        c.send(&event(top)).await; // top - 1 is missing
        let id = c.expect_replay(top - 2).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": false, "frames": [body(top - 1), body(top)]})).await;
        c.send(&event(top)).await; // a duplicate at the very top is ignored
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(next_rev(&mut client).await, top - 1);
    assert_eq!(next_rev(&mut client).await, top);
    assert_eq!(client.last_rev(), top);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn the_handshake_budget_covers_connect_greeting_and_explicit_hello_together() {
    let config = Config {
        handshake_timeout: Duration::from_millis(300),
        ..Config::default()
    };
    let (result, server) = start(config, |mut c| async move {
        c.auth().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        c.send(&hello(0, 1, None)).await;
        let command = c.recv().await;
        tokio::time::sleep(Duration::from_millis(200)).await; // each step is inside 300 ms, the total is not
        c.try_send(&hello(0, 1, command["id"].as_str())).await; // the client may be gone already
        c
    })
    .await;
    assert!(
        matches!(result, Err(Error::Timeout(_))),
        "expected a handshake timeout, got {result:?}"
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn an_unsolicited_error_frame_is_an_error() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&json!({"type": "error", "code": "invalid", "message": "boom"}))
            .await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert!(matches!(client.next().await, Err(Error::Server { .. })));
    drop(server.await.unwrap());
}

#[tokio::test]
async fn an_unreasonably_large_request_timeout_does_not_overflow_the_deadline() {
    let config = Config {
        request_timeout: Duration::MAX,
        ..Config::default()
    };
    let (client, server) = start(config, |mut c| async move {
        c.handshake(0, 1).await;
        c.send(&event(2)).await; // a gap: the client issues a replay with a deadline
        let id = c.expect_replay(0).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": false, "frames": [body(1), body(2)]})).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert_eq!(next_rev(&mut client).await, 1);
    assert_eq!(next_rev(&mut client).await, 2);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn a_handshake_timeout_names_the_stage_that_was_stuck() {
    // The auth exchange stalls: the bridge never answers auth.init.
    let config = Config {
        auth_timeout: Duration::from_millis(150),
        ..Config::default()
    };
    let (result, server) = start(config, |mut c| async move {
        c.expect_auth_init().await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        c
    })
    .await;
    match result {
        Err(Error::Timeout(stage)) => assert_eq!(stage, "auth"),
        other => panic!("expected an auth timeout, got {other:?}"),
    }
    drop(server.await.unwrap());

    // The auth exchange completes, but the bridge never greets.
    let config = Config {
        handshake_timeout: Duration::from_millis(150),
        ..Config::default()
    };
    let (result, server) = start(config, |mut c| async move {
        c.auth().await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        c
    })
    .await;
    match result {
        Err(Error::Timeout(stage)) => assert_eq!(stage, "hello"),
        other => panic!("expected a hello timeout, got {other:?}"),
    }
    drop(server.await.unwrap());
}

#[tokio::test]
async fn replay_from_replays_the_retained_range_after_the_given_revision_in_order() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        let id = c.expect_replay(2).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": false, "frames": [body(3), body(4), body(5)]})).await;
        c.send(&event(6)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    client.replay_from(2).expect("replay_from");
    assert_eq!(client.last_rev(), 2);
    let revs = [
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
        next_rev(&mut client).await,
    ];
    assert_eq!(revs, [3, 4, 5, 6]);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn replay_from_a_range_the_bridge_no_longer_holds_surfaces_a_resync() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(50, 40).await;
        let id = c.expect_replay(2).await;
        c.send(&json!({"type": "replay", "id": id, "epoch": EPOCH, "gap": true, "frames": []}))
            .await;
        let command = c.recv().await;
        assert_eq!(command["cmd"], "hello");
        c.send(&hello(51, 40, command["id"].as_str())).await;
        c.send(&event(52)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    client.replay_from(2).expect("replay_from");
    match client.next().await.unwrap().unwrap() {
        Item::Resync(h) => assert_eq!((h.rev, h.oldest_rev), (51, 40)),
        other => panic!("expected a resync, got {other:?}"),
    }
    assert_eq!(next_rev(&mut client).await, 52);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn replay_from_the_current_revision_asks_for_nothing_and_a_future_one_is_refused() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        c.send(&event(6)).await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    assert!(matches!(client.replay_from(6), Err(Error::Protocol(_))));
    client.replay_from(5).expect("nothing to replay");
    assert_eq!(next_rev(&mut client).await, 6);
    // Only before the first item: once the stream has moved on it is refused.
    assert!(matches!(client.replay_from(1), Err(Error::Protocol(_))));
    drop(server.await.unwrap());
}

fn respond_request() -> PermissionRespondRequest {
    PermissionRespondRequest {
        session_id: "session-1".into(),
        epoch: EPOCH.into(),
        revision: 12,
        request_id: "req-1".into(),
        host_nonce: "5c".repeat(32),
        digest: "fe".repeat(32),
        decision: "allow_once".into(),
        expires: 1_800_000_120,
        idem: "idem-resp-tool-0001".into(),
        sig: "MEQ=".into(),
    }
}

#[tokio::test]
async fn permission_respond_sends_the_command_and_returns_the_status_of_its_id() {
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        let command = c.recv().await;
        assert_eq!(command["cmd"], "permission_respond");
        assert_eq!(command["device_fingerprint"], "ab".repeat(32));
        assert_eq!(command["request"]["request_id"], "req-1");
        // A live event first (covered and dropped), then the verdict.
        c.send(&event(6)).await;
        let id = command["id"].as_str().unwrap();
        c.send(&json!({"type":"permission_result","id":id,"status":"already_resolved"}))
            .await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    let status = client
        .permission_respond(&"ab".repeat(32), respond_request())
        .await
        .expect("a verdict");
    assert_eq!(status, PermissionStatus::AlreadyResolved);
    drop(server.await.unwrap());
}

#[tokio::test]
async fn permission_respond_reads_an_error_frame_a_wrong_id_and_a_silent_bridge_as_failures() {
    // `read_only`: the bridge has no trust configuration.
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        let command = c.recv().await;
        let id = command["id"].as_str().unwrap();
        c.send(&json!({"type":"error","id":id,"code":"read_only","message":"no"}))
            .await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    let error = client
        .permission_respond(&"ab".repeat(32), respond_request())
        .await
        .unwrap_err();
    assert!(matches!(&error, Error::Server { code, .. } if code == "read_only"));
    // Any failure ends the client.
    assert!(matches!(
        client
            .permission_respond(&"ab".repeat(32), respond_request())
            .await,
        Err(Error::Failed)
    ));
    drop(server.await.unwrap());

    // A result for a different id is a protocol violation, never a verdict.
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        c.recv().await;
        c.send(&json!({"type":"permission_result","id":"other","status":"resolved"}))
            .await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    let error = client
        .permission_respond(&"ab".repeat(32), respond_request())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::AfterSend(inner) if matches!(**inner, Error::Protocol(_))),
        "{error:?}"
    );
    drop(server.await.unwrap());

    // No answer inside the request timeout.
    let config = Config {
        request_timeout: Duration::from_millis(200),
        ..Config::default()
    };
    let (client, server) = start(config, |mut c| async move {
        c.handshake(5, 1).await;
        c.recv().await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    let error = client
        .permission_respond(&"ab".repeat(32), respond_request())
        .await
        .unwrap_err();
    // The command was written, so the bridge may have acted on it.
    assert!(
        matches!(&error, Error::AfterSend(inner) if matches!(**inner, Error::Timeout(_))),
        "{error:?}"
    );
    drop(server.await.unwrap());
}

#[tokio::test]
async fn every_failure_after_the_command_was_written_says_so_and_an_answer_does_not() {
    // The bridge reads the command and hangs up.
    let fake = Fake::bind();
    let sock = fake.sock.clone();
    let server = tokio::spawn(async move {
        let mut c = fake.accept().await;
        c.handshake(5, 1).await;
        c.recv().await;
        drop(c);
        fake
    });
    let mut client = Client::connect(&sock, Config::default())
        .await
        .expect("connect");
    let error = client
        .permission_respond(&"ab".repeat(32), respond_request())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::AfterSend(inner) if matches!(**inner, Error::Closed(_))),
        "{error:?}"
    );
    drop(server.await.unwrap());

    // A frame that is not a frame, in place of the result.
    let (client, server) = start(Config::default(), |mut c| async move {
        c.handshake(5, 1).await;
        c.recv().await;
        c.send_raw(b"not json\n").await;
        c
    })
    .await;
    let mut client = client.expect("connect");
    let error = client
        .permission_respond(&"ab".repeat(32), respond_request())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::AfterSend(inner) if matches!(**inner, Error::Protocol(_))),
        "{error:?}"
    );
    // The client has failed, and nothing was sent by this call.
    let again = client
        .permission_respond(&"ab".repeat(32), respond_request())
        .await
        .unwrap_err();
    assert!(matches!(again, Error::Failed), "{again:?}");
    drop(server.await.unwrap());
}
