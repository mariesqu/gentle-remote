//! The golden frames in `fixtures/frames.json` are shared with the TypeScript bridge tests
//! (`packages/gentle-remote-bridge/test/protocol.test.ts`): both sides must keep matching them.

use gentle_remote_protocol::{
    Command, Frame, PermissionRespondRequest, PermissionResult, PermissionStatus,
};
use serde_json::{Value, json};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../fixtures/frames.json")).expect("fixture is valid json")
}

fn frame(name: &str) -> Value {
    fixture()[name].clone()
}

#[test]
fn every_server_frame_round_trips_to_the_identical_json() {
    for name in [
        "hello",
        "hello_unsolicited",
        "event",
        "replay",
        "replay_gap",
        "gap",
        "error",
        "error_without_id",
        "event_approval",
        "event_approval_close",
        "permission_result",
    ] {
        let value = frame(name);
        let parsed: Frame =
            serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value, "{name}");
    }
}

#[test]
fn frames_deserialize_to_the_expected_variants_and_fields() {
    match serde_json::from_value::<Frame>(frame("hello")).unwrap() {
        Frame::Hello(h) => {
            assert_eq!(h.id.as_deref(), Some("c1"));
            assert_eq!((h.rev, h.oldest_rev), (7, 3));
            assert_eq!(h.session_id, "session-1");
            assert!(h.working && !h.question_open);
        }
        other => panic!("{other:?}"),
    }
    match serde_json::from_value::<Frame>(frame("hello_unsolicited")).unwrap() {
        Frame::Hello(h) => assert_eq!(h.id, None),
        other => panic!("{other:?}"),
    }
    match serde_json::from_value::<Frame>(frame("event")).unwrap() {
        Frame::Event(e) => {
            assert_eq!((e.rev, e.kind.as_str()), (8, "message"));
            assert_eq!(e.data["text"], "hi");
        }
        other => panic!("{other:?}"),
    }
    match serde_json::from_value::<Frame>(frame("replay")).unwrap() {
        Frame::Replay(r) => {
            assert!(!r.gap);
            assert_eq!(r.frames.iter().map(|f| f.rev).collect::<Vec<_>>(), [6, 7]);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        matches!(serde_json::from_value::<Frame>(frame("replay_gap")).unwrap(), Frame::Replay(r) if r.gap && r.frames.is_empty())
    );
    assert!(
        matches!(serde_json::from_value::<Frame>(frame("gap")).unwrap(), Frame::Gap(g) if g.rev == 42)
    );
    assert!(
        matches!(serde_json::from_value::<Frame>(frame("error")).unwrap(), Frame::Error(e) if e.code == "read_only" && e.id.as_deref() == Some("c4"))
    );
}

#[test]
fn approval_events_are_ordinary_events_with_their_own_kinds() {
    match serde_json::from_value::<Frame>(frame("event_approval")).unwrap() {
        Frame::Event(e) => {
            assert_eq!((e.rev, e.kind.as_str()), (12, "approval"));
            assert_eq!(e.data["request_id"], "req-tool-1");
            assert_eq!(e.data["expires"], 1_800_000_120u64);
        }
        other => panic!("{other:?}"),
    }
    match serde_json::from_value::<Frame>(frame("event_approval_close")).unwrap() {
        Frame::Event(e) => {
            assert_eq!(e.kind, "approval_close");
            assert_eq!(e.data["reason"], "resolved_remotely");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_permission_result_frame_carries_the_id_and_the_status() {
    let Frame::PermissionResult(r) =
        serde_json::from_value::<Frame>(frame("permission_result")).unwrap()
    else {
        panic!("not a permission_result");
    };
    assert_eq!(r.id, "c5");
    assert_eq!(r.status, PermissionStatus::Resolved);
}

#[test]
fn every_permission_status_has_its_snake_case_wire_name() {
    for (status, name) in [
        (PermissionStatus::Resolved, "resolved"),
        (PermissionStatus::AlreadyResolved, "already_resolved"),
        (PermissionStatus::Conflict, "conflict"),
        (PermissionStatus::Expired, "expired"),
        (PermissionStatus::Invalid, "invalid"),
        (PermissionStatus::Unauthorized, "unauthorized"),
    ] {
        let value = json!({"type": "permission_result", "id": "c5", "status": name});
        let frame = Frame::PermissionResult(PermissionResult {
            id: "c5".into(),
            status,
        });
        assert_eq!(serde_json::to_value(&frame).unwrap(), value, "{name}");
        assert_eq!(
            serde_json::from_value::<Frame>(value).unwrap(),
            frame,
            "{name}"
        );
    }
}

#[test]
fn a_status_from_a_newer_bridge_is_unknown_not_an_unreadable_frame() {
    let value = json!({"type": "permission_result", "id": "c5", "status": "quarantined"});
    let Frame::PermissionResult(r) = serde_json::from_value::<Frame>(value).unwrap() else {
        panic!("not a permission_result");
    };
    assert_eq!(r.status, PermissionStatus::Unknown);
}

#[test]
fn a_permission_result_without_an_id_or_status_is_rejected() {
    for bad in [
        json!({"type": "permission_result", "status": "resolved"}),
        json!({"type": "permission_result", "id": "c5"}),
        json!({"type": "permission_result", "id": 5, "status": "resolved"}),
    ] {
        assert!(
            serde_json::from_value::<Frame>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

fn respond_command() -> Command {
    Command::PermissionRespond {
        id: "c5".into(),
        device_fingerprint: "1".repeat(64),
        request: PermissionRespondRequest {
            session_id: "session-1".into(),
            epoch: "00112233445566aa".into(),
            revision: 12,
            request_id: "req-tool-1".into(),
            host_nonce: "5c".repeat(32),
            digest: "fe95a0cc26830d58e95d85c4acd7fae9f2be7c497277e3ef512663c66356b105".into(),
            decision: "allow_once".into(),
            expires: 1_800_000_120,
            idem: "idem-respond-00001".into(),
            sig: "MAYCAQECAQE=".into(),
        },
    }
}

#[test]
fn the_permission_respond_command_serializes_to_the_golden_json_and_back() {
    let command = respond_command();
    let golden = frame("command_permission_respond");
    assert_eq!(serde_json::to_value(&command).unwrap(), golden);
    assert_eq!(serde_json::from_value::<Command>(golden).unwrap(), command);
}

#[test]
fn a_permission_respond_command_missing_a_field_is_rejected() {
    for key in ["id", "device_fingerprint", "request"] {
        let mut value = frame("command_permission_respond");
        value.as_object_mut().unwrap().remove(key);
        assert!(serde_json::from_value::<Command>(value).is_err(), "{key}");
    }
    for key in [
        "session_id",
        "epoch",
        "revision",
        "request_id",
        "host_nonce",
        "digest",
        "decision",
        "expires",
        "idem",
        "sig",
    ] {
        let mut value = frame("command_permission_respond");
        value["request"].as_object_mut().unwrap().remove(key);
        assert!(serde_json::from_value::<Command>(value).is_err(), "{key}");
    }
}

fn hello_with(extra: Value) -> Value {
    let mut hello = frame("hello_unsolicited");
    for (key, value) in extra.as_object().unwrap() {
        hello[key] = value.clone();
    }
    hello
}

#[test]
fn a_hello_with_session_metadata_parses_and_round_trips() {
    let value = hello_with(
        json!({"cwd": "/work/app", "title": "Fix login", "lastActivityMs": 1_700_000_000_123u64}),
    );
    let Frame::Hello(h) = serde_json::from_value::<Frame>(value.clone()).unwrap() else {
        panic!("not a hello");
    };
    assert_eq!(h.cwd.as_deref(), Some("/work/app"));
    assert_eq!(h.title.as_deref(), Some("Fix login"));
    assert_eq!(h.last_activity_ms, Some(1_700_000_000_123));
    assert_eq!(serde_json::to_value(Frame::Hello(h)).unwrap(), value);
}

#[test]
fn a_hello_without_session_metadata_has_none_and_serializes_without_the_keys() {
    let Frame::Hello(h) = serde_json::from_value::<Frame>(frame("hello_unsolicited")).unwrap()
    else {
        panic!("not a hello");
    };
    assert_eq!(
        (h.cwd.as_ref(), h.title.as_ref(), h.last_activity_ms),
        (None, None, None)
    );
    let out = serde_json::to_value(Frame::Hello(h)).unwrap();
    for key in ["cwd", "title", "lastActivityMs"] {
        assert!(out.get(key).is_none(), "{key}");
    }
    assert_eq!(out, frame("hello_unsolicited"));
}

#[test]
fn an_unknown_extra_hello_field_is_ignored() {
    let value = hello_with(json!({"cwd": "/work/app", "futureField": {"x": 1}}));
    let Frame::Hello(h) = serde_json::from_value::<Frame>(value).unwrap() else {
        panic!("not a hello");
    };
    assert_eq!(h.cwd.as_deref(), Some("/work/app"));
    assert_eq!(h.session_id, "session-1");
}

#[test]
fn a_mistyped_metadata_field_becomes_none_and_the_hello_still_parses() {
    let all = json!({"cwd": 7, "title": ["x"], "lastActivityMs": "soon"});
    for extra in [
        json!({"lastActivityMs": "soon"}),
        json!({"lastActivityMs": -1}),
        json!({"lastActivityMs": 1.5}),
        json!({"cwd": 7}),
        json!({"title": {"a": 1}}),
        json!({"title": null}),
        all,
    ] {
        let Frame::Hello(h) = serde_json::from_value::<Frame>(hello_with(extra.clone()))
            .unwrap_or_else(|e| panic!("{extra}: {e}"))
        else {
            panic!("not a hello");
        };
        assert_eq!(h.session_id, "session-1", "{extra}");
        let bad = extra.as_object().unwrap();
        assert!(bad.get("cwd").is_none() || h.cwd.is_none(), "{extra}");
        assert!(bad.get("title").is_none() || h.title.is_none(), "{extra}");
        assert!(
            bad.get("lastActivityMs").is_none() || h.last_activity_ms.is_none(),
            "{extra}"
        );
        // None is not serialized: the frame is the golden one again.
        assert_eq!(
            serde_json::to_value(Frame::Hello(h)).unwrap(),
            frame("hello_unsolicited")
        );
    }
}

#[test]
fn a_mistyped_required_hello_field_is_still_rejected() {
    for (key, value) in [
        ("working", json!("yes")),
        ("sessionId", json!(7)),
        ("rev", json!("1")),
    ] {
        let mut hello = frame("hello_unsolicited");
        hello[key] = value;
        assert!(serde_json::from_value::<Frame>(hello).is_err(), "{key}");
    }
}

#[test]
fn commands_serialize_to_the_golden_json() {
    let hello = Command::Hello { id: "c1".into() };
    assert_eq!(
        serde_json::to_value(&hello).unwrap(),
        frame("command_hello")
    );
    let replay = Command::Replay {
        id: "c2".into(),
        after: 5,
        epoch: Some("00112233445566aa".into()),
    };
    assert_eq!(
        serde_json::to_value(&replay).unwrap(),
        frame("command_replay")
    );
    assert_eq!(
        serde_json::to_value(Command::Replay {
            id: "c2".into(),
            after: 5,
            epoch: None
        })
        .unwrap(),
        json!({"cmd": "replay", "id": "c2", "after": 5})
    );
}

#[test]
fn malformed_frames_are_rejected_not_defaulted() {
    for bad in [
        json!({"type": "teleport"}),
        json!({"type": "event", "epoch": "e", "rev": -1, "kind": "agent", "data": {}}),
        json!({"type": "event", "epoch": "e", "kind": "agent", "data": {}}),
        json!({"type": "hello", "epoch": "e", "rev": 1, "sessionId": "s", "working": false, "question_open": false}),
        json!({"type": "replay", "id": "c", "epoch": "e", "frames": []}),
        json!({"epoch": "e"}),
    ] {
        assert!(
            serde_json::from_value::<Frame>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}
