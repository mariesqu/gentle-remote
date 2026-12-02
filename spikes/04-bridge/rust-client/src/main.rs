//! Scenario driver. Usage:
//!   bridge-client <socket> basic [--drop-nth N]
//!   bridge-client <socket> abort
//!   bridge-client <socket> resume <epoch> <rev>
//!   bridge-client <socket> refuse   (expects the pre-connect guard to refuse the socket)
//! Prints one JSON summary line on stdout; progress goes to stderr.

use anyhow::{bail, Result};
use serde_json::{json, Value};
use spike04_rust_client::{effective_uid, Client, ResumeOutcome};
use std::path::PathBuf;

fn kind_is(e: &Value, kind: &str, key: &str, val: &str) -> bool {
    e["kind"] == kind && e["data"][key] == val
}

fn summary(c: &Client, extra: Value) -> Value {
    let revs: Vec<u64> = c.events.iter().map(|e| e["rev"].as_u64().unwrap_or(0)).collect();
    let contiguous = revs.windows(2).all(|w| w[1] == w[0] + 1);
    json!({
        "epoch": c.epoch(), "events": c.events.len(), "first_rev": revs.first(), "last_rev": revs.last(),
        "contiguous": contiguous, "gaps": c.stats.gaps, "replays": c.stats.replays,
        "replayed_frames": c.stats.replayed_frames, "dropped_for_test": c.stats.dropped_for_test,
        "resync_required": c.stats.resync_required, "epoch_changed": c.stats.epoch_changed, "extra": extra,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        bail!("usage: bridge-client <socket> <basic|abort|resume|refuse> ...");
    }
    let path = PathBuf::from(&args[0]);
    let uid = effective_uid();
    let drop_nth = args.iter().position(|a| a == "--drop-nth").and_then(|i| args.get(i + 1)).and_then(|v| v.parse().ok());
    match args[1].as_str() {
        "refuse" => {
            let e = Client::connect(&path, uid, None).await.err().map(|e| e.to_string());
            println!("{}", json!({"refused": e.is_some(), "error": e}));
            Ok(())
        }
        "basic" => {
            let mut c = Client::connect(&path, uid, drop_nth).await?;
            eprintln!("hello epoch={} rev={}", c.epoch(), c.tracker.last_rev);
            let mark = c.events.len();
            let r = c.prompt("say hi").await?;
            eprintln!("prompt -> {r}");
            let settled = c.wait_event(mark, 8000, |e| kind_is(e, "agent", "state", "settled")).await?;
            let answered = c.events.iter().any(|e| e["kind"] == "message" && e["data"]["role"] == "assistant" && e["data"]["text"] == "acknowledged");
            let mark = c.events.len();
            let s = c.steer("steer text").await?;
            eprintln!("steer -> {s}");
            c.wait_event(mark, 8000, |e| kind_is(e, "agent", "state", "settled")).await?;
            // a stale epoch is refused
            let stale = c.request(json!({"cmd": "abort", "epoch": "deadbeefdeadbeef"})).await?;
            // refused commands
            let bang = c.prompt("!ls").await?;
            println!("{}", summary(&c, json!({
                "prompt_ok": r["ok"], "steer_ok": s["ok"], "settled_rev": settled["rev"], "assistant_answered": answered,
                "stale_error": stale["error"], "bang_error": bang["error"],
            })));
            Ok(())
        }
        "abort" => {
            let mut c = Client::connect(&path, uid, None).await?;
            let mark = c.events.len();
            let r = c.prompt("run something slow").await?;
            c.wait_event(mark, 8000, |e| kind_is(e, "tool_execution", "phase", "start")).await?;
            let a = c.abort().await?;
            c.wait_event(mark, 10000, |e| kind_is(e, "agent", "state", "settled")).await?;
            println!("{}", summary(&c, json!({"prompt_ok": r["ok"], "abort_ok": a["ok"]})));
            Ok(())
        }
        "resume" => {
            let (old_epoch, old_rev) = (args[2].clone(), args[3].parse::<u64>()?);
            let mut c = Client::connect(&path, uid, None).await?;
            let outcome = c.resume(&old_epoch, old_rev).await?;
            let text = match outcome {
                ResumeOutcome::NewEpoch => "new_epoch".to_string(),
                ResumeOutcome::Gap => "gap".to_string(),
                ResumeOutcome::Replayed(n) => format!("replayed:{n}"),
            };
            println!("{}", summary(&c, json!({"resume": text, "hello_rev": c.hello["rev"]})));
            Ok(())
        }
        other => bail!("unknown scenario {other}"),
    }
}
