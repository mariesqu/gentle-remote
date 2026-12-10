//! The pending approvals a bridge carries in its hello, so a phone that subscribes late sees them.

use gentle_remote_protocol::{Frame, Hello, MAX_HELLO_APPROVALS, PendingApproval};
use serde_json::{Value, json};

fn hello(extra: Value) -> Value {
    let mut frame = json!({"type":"hello","epoch":"e","rev":5,"oldest_rev":1,"sessionId":"s",
        "working":true,"question_open":true});
    if !extra.is_null() {
        frame["approvals"] = extra;
    }
    frame
}

fn parse(frame: Value) -> Hello {
    match serde_json::from_value::<Frame>(frame).unwrap() {
        Frame::Hello(h) => h,
        other => panic!("not a hello: {other:?}"),
    }
}

#[test]
fn a_hello_carries_each_pending_approval_with_its_revision_and_exact_data() {
    let data = json!({"request_id":"r1","type":"tool","tool":"bash","digest":"ab","options":["x"]});
    let h = parse(hello(json!([{"revision":3,"data":data}])));
    assert_eq!(
        h.approvals,
        vec![PendingApproval {
            revision: 3,
            data: data.clone()
        }]
    );
    // And it round-trips unchanged.
    assert_eq!(
        serde_json::to_value(Frame::Hello(h)).unwrap()["approvals"],
        json!([{"revision":3,"data":data}])
    );
}

#[test]
fn an_older_bridge_without_the_field_gives_an_empty_list_and_none_is_written_back() {
    let h = parse(hello(Value::Null));
    assert!(h.approvals.is_empty());
    assert!(
        serde_json::to_value(Frame::Hello(h))
            .unwrap()
            .get("approvals")
            .is_none()
    );
}

#[test]
fn a_mistyped_field_or_a_malformed_entry_never_makes_the_hello_unreadable() {
    for bad in [json!("x"), json!(7), json!({"a":1}), json!(null)] {
        let mut frame = hello(Value::Null);
        frame["approvals"] = bad;
        assert!(parse(frame).approvals.is_empty());
    }
    let good = json!({"revision":2,"data":{"request_id":"ok"}});
    let h = parse(hello(json!([
        null,
        "x",
        {"revision":-1,"data":{}},
        {"revision":1.5,"data":{}},
        {"revision":1,"data":[1]},
        {"revision":1,"data":"s"},
        {"data":{}},
        good,
    ])));
    assert_eq!(h.approvals.len(), 1);
    assert_eq!(h.approvals[0].revision, 2);
}

#[test]
fn at_most_sixteen_are_kept() {
    let many: Vec<Value> = (0..40)
        .map(|i| json!({"revision":i,"data":{"request_id":format!("r{i}")}}))
        .collect();
    let h = parse(hello(json!(many)));
    assert_eq!(MAX_HELLO_APPROVALS, 16);
    assert_eq!(h.approvals.len(), 16);
    assert_eq!(h.approvals[15].revision, 15);
}
