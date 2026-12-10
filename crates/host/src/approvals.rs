//! Signed `permission.respond` as `serve` handles it (T41, PROTOCOL "The bridge channel").
//!
//! `serve` is only a pre-filter here. It checks, in the specified order, the schema and sizes, the
//! device (the connection's own, which the caller guarantees is still registered), the `expires`
//! window and the signature over the canonical message with the device's registered approval key
//! and the host fingerprint; a request that fails one is answered at once and never reaches the
//! bridge. It keeps no pending-request state: the bridge holds the request, its nonce and the
//! idempotency keys, verifies everything again against the signed registry, and resolves the
//! request atomically. What it says is forwarded as its verdict.
//!
//! Nothing here logs or formats a signature, a nonce, a digest or a key. Replies are static.
use std::{sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use gentle_remote_pairing::ApprovalKey;
use gentle_remote_phone_request::{Decision, RespondFields, respond_message, verify};
use gentle_remote_protocol::{PermissionRespondRequest, PermissionStatus};
use gentle_remote_shell_client::{
    Error as ShellError, Limits, current_uid, open_session, session_socket_dir,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::{Instant, timeout};

use crate::requests::{Clock, Pending, SKEW_SECS, spki, system_clock};

/// The signed approval method. Provisional, like the rest of this wire.
pub const METHOD_PERMISSION_RESPOND: &str = "permission.respond";
/// How far ahead of the verifier's clock a response's `expires` may be (before the skew).
pub const RESPOND_WINDOW_SECS: u64 = 120;
/// How long the bridge may take to answer before the phone is told `conflict`.
pub const FORWARD_DEADLINE: Duration = Duration::from_secs(5);
/// Added to an `Approvals`' own deadline before `Responder` gives up on it.
const BACKSTOP_GRACE: Duration = Duration::from_millis(500);

/// The bridge's bounds, which `serve` applies first so it forwards nothing the bridge refuses.
const MAX_ID_UNITS: usize = 128;
const MAX_SIG_CHARS: usize = 96;
const MAX_DECISION_CHARS: usize = 32;
const IDEM_BYTES: std::ops::RangeInclusive<usize> = 16..=64;
const MAX_JSON_INT: u64 = (1 << 53) - 1;

/// What the session's bridge made of a forwarded response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The bridge answered with this status.
    Status(PermissionStatus),
    /// The bridge has no trust configuration (it answered `read_only` or `unknown_command`).
    NoTrust,
    /// The bridge does not know the command (`unknown_command`): it is out of date.
    TooOld,
    /// The command was not written to the bridge (no bridge, no connection in time, or a bridge
    /// that failed): nothing can have been resolved, so the phone may retry.
    Failed(Problem),
    /// The command was written and then no answer came: the deadline passed, the socket closed,
    /// or reading failed. The bridge may have resolved the request, so the phone retries the same
    /// `idem`.
    Unanswered,
}

/// What the operator is told when an approval could not be delivered; the class only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Problem {
    /// The bridge answered `read_only`: it has no trust configuration.
    NoTrustConfig,
    /// The bridge answered `unknown_command`: an outdated bridge extension.
    BridgeTooOld,
    /// No live bridge for the session.
    BridgeAbsent,
    /// The bridge did not answer within the deadline.
    BridgeUnavailable,
    /// The bridge failed in any other way.
    BridgeError,
}

impl Problem {
    /// The static name `serve` prints.
    pub fn name(self) -> &'static str {
        match self {
            Self::NoTrustConfig => "bridge_has_no_trust_config",
            Self::BridgeTooOld => "bridge_too_old",
            Self::BridgeAbsent => "bridge_absent",
            Self::BridgeUnavailable => "bridge_unavailable",
            Self::BridgeError => "bridge_error",
        }
    }
}

/// Where a pre-verified response is sent. A seam, so `serve` is tested without a bridge.
pub trait Approvals: Send + Sync {
    /// Forwards `request` to the bridge of `session_id`. `device_fingerprint` is the lowercase hex
    /// SHA-256 of the signing device's 65-byte approval key.
    fn forward(
        &self,
        session_id: &str,
        device_fingerprint: &str,
        request: PermissionRespondRequest,
    ) -> Pending<'_, Verdict>;

    /// How long `forward` may take before the phone is told `conflict` (or `pending`, once the
    /// command was written). `BridgeApprovals` keeps this time itself; `Responder` only adds a
    /// short grace on top as a backstop.
    fn deadline(&self) -> Duration {
        FORWARD_DEADLINE
    }
}

/// The bridge sockets of one agent directory, reached with the same discovery and ADR-0018
/// handshake as `session.subscribe`.
pub struct BridgeApprovals {
    agent_dir: std::path::PathBuf,
    limits: Limits,
    deadline: Duration,
}

impl BridgeApprovals {
    pub fn new(agent_dir: std::path::PathBuf) -> Self {
        Self {
            agent_dir,
            limits: Limits::default(),
            deadline: FORWARD_DEADLINE,
        }
    }

    /// Replaces the discovery limits (tests).
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Replaces the deadline of the whole exchange (tests).
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }
}

impl Approvals for BridgeApprovals {
    fn forward(
        &self,
        session_id: &str,
        device_fingerprint: &str,
        request: PermissionRespondRequest,
    ) -> Pending<'_, Verdict> {
        let (session_id, fingerprint) = (session_id.to_owned(), device_fingerprint.to_owned());
        Box::pin(async move {
            // One budget for the discovery, the handshake and the answer together.
            let started = Instant::now();
            let found = timeout(
                self.deadline,
                open_session(
                    &session_socket_dir(&self.agent_dir),
                    &session_id,
                    self.limits,
                    current_uid(),
                ),
            )
            .await;
            let Ok(found) = found else {
                return Verdict::Failed(Problem::BridgeUnavailable);
            };
            let Some(mut client) = found else {
                return Verdict::Failed(Problem::BridgeAbsent);
            };
            client.set_request_timeout(self.deadline.saturating_sub(started.elapsed()));
            match client.permission_respond(&fingerprint, request).await {
                Ok(status) => Verdict::Status(status),
                // A bridge without a trust configuration serves no approvals at all.
                Err(ShellError::Server { code, .. }) if code == "read_only" => Verdict::NoTrust,
                // A bridge that does not know the command is out of date.
                Err(ShellError::Server { code, .. }) if code == "unknown_command" => {
                    Verdict::TooOld
                }
                // Any failure once the command was written (no answer in time, the socket
                // closed, an I/O or protocol error): the bridge may have resolved the request.
                Err(ShellError::AfterSend(_)) => Verdict::Unanswered,
                Err(ShellError::Timeout(_)) => Verdict::Failed(Problem::BridgeUnavailable),
                Err(_) => Verdict::Failed(Problem::BridgeError),
            }
        })
    }

    fn deadline(&self) -> Duration {
        self.deadline
    }
}

/// Told after every forward: `Some(problem)` when it could not be delivered, `None` when the
/// bridge answered with a status.
pub type TrustNotice = Arc<dyn Fn(Option<Problem>) + Send + Sync>;

/// A response that passed the pre-filter.
pub struct Verified {
    device_fingerprint: String,
    request: PermissionRespondRequest,
}

/// The pre-filter and forwarder of one `serve`.
pub struct Responder {
    host_fingerprint: [u8; 32],
    approvals: Arc<dyn Approvals>,
    clock: Clock,
    notice: Option<TrustNotice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    session_id: String,
    epoch: String,
    revision: u64,
    request_id: String,
    host_nonce: String,
    digest: String,
    decision: String,
    expires: u64,
    idem: String,
    sig: String,
}

struct Parsed {
    request: PermissionRespondRequest,
    nonce: [u8; 32],
    digest: [u8; 32],
    decision: Decision,
    sig: Vec<u8>,
}

/// 64 lowercase hex characters.
fn hex32(text: &str) -> Option<[u8; 32]> {
    if !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

/// Schema and size: exactly the ten fields, each within the bridge's bounds.
fn parse(params: &Value) -> Option<Parsed> {
    let p = Params::deserialize(params).ok()?;
    let id_ok = |s: &str| (1..=MAX_ID_UNITS).contains(&s.encode_utf16().count());
    if !id_ok(&p.session_id)
        || !id_ok(&p.epoch)
        || !id_ok(&p.request_id)
        || p.decision.chars().count() > MAX_DECISION_CHARS
        || !IDEM_BYTES.contains(&p.idem.len())
        || !p.idem.bytes().all(|b| (0x20..=0x7e).contains(&b))
        || p.revision > MAX_JSON_INT
        || p.expires > MAX_JSON_INT
        || p.sig.is_empty()
        || p.sig.len() > MAX_SIG_CHARS
    {
        return None;
    }
    let (nonce, digest) = (hex32(&p.host_nonce)?, hex32(&p.digest)?);
    let decision = Decision::parse(&p.decision).ok()?;
    // Canonical padded Base64: what decodes must encode back to the same text.
    let sig = STANDARD.decode(&p.sig).ok()?;
    (STANDARD.encode(&sig) == p.sig).then_some(Parsed {
        request: PermissionRespondRequest {
            session_id: p.session_id,
            epoch: p.epoch,
            revision: p.revision,
            request_id: p.request_id,
            host_nonce: p.host_nonce,
            digest: p.digest,
            decision: p.decision,
            expires: p.expires,
            idem: p.idem,
            sig: p.sig,
        },
        nonce,
        digest,
        decision,
        sig,
    })
}

fn status_value(status: PermissionStatus) -> Value {
    match status {
        PermissionStatus::Resolved => json!({"result":{"status":"resolved"}}),
        PermissionStatus::AlreadyResolved => json!({"result":{"status":"already_resolved"}}),
        PermissionStatus::Expired => json!({"error":"expired"}),
        PermissionStatus::Invalid => json!({"error":"invalid"}),
        PermissionStatus::Unauthorized => json!({"error":"unauthorized"}),
        // A status this version does not know is a refusal.
        PermissionStatus::Conflict | PermissionStatus::Unknown => json!({"error":"conflict"}),
    }
}

impl Responder {
    /// `host_fingerprint` is the SHA-256 of the host identity public key, the key the phone pinned
    /// at pairing and put into every signed message.
    pub fn new(host_fingerprint: [u8; 32], approvals: Arc<dyn Approvals>) -> Self {
        Self {
            host_fingerprint,
            approvals,
            clock: Arc::new(system_clock),
            notice: None,
        }
    }

    /// Reports what the bridge's trust configuration looks like after every verdict.
    #[must_use]
    pub fn with_notice(mut self, notice: TrustNotice) -> Self {
        self.notice = Some(notice);
        self
    }

    /// Replaces the clock (tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The pre-filter, for the device whose registered approval key is `approval`: `Err` is the
    /// reply to send, and nothing has been forwarded.
    pub fn verify(&self, approval: &ApprovalKey, params: &Value) -> Result<Verified, Value> {
        let Some(parsed) = parse(params) else {
            return Err(json!({"error":"invalid"}));
        };
        let expires = parsed.request.expires;
        let now = (self.clock)();
        // `now - skew <= expires <= now + window + skew`; a far-future expiry is refused so a
        // signer cannot choose its own validity.
        if expires.saturating_add(SKEW_SECS) < now
            || expires > now.saturating_add(RESPOND_WINDOW_SECS + SKEW_SECS)
        {
            return Err(json!({"error":"expired"}));
        }
        let r = &parsed.request;
        let message = respond_message(&RespondFields {
            host_fingerprint: &self.host_fingerprint,
            session_id: &r.session_id,
            epoch: &r.epoch,
            revision: r.revision,
            request_id: &r.request_id,
            host_nonce: &parsed.nonce,
            digest: &parsed.digest,
            decision: parsed.decision,
            expires,
            idem: &r.idem,
        });
        if verify(&message, &spki(approval), &parsed.sig).is_err() {
            return Err(json!({"error":"unauthorized"}));
        }
        Ok(Verified {
            device_fingerprint: hex::encode(Sha256::digest(approval.as_bytes())),
            request: parsed.request,
        })
    }

    /// Forwards a verified response to its session's bridge and maps the verdict to the reply. A
    /// bridge that is absent, failing or silent for [`Approvals::deadline`] is a `conflict`.
    pub async fn forward(&self, verified: Verified) -> Value {
        let Verified {
            device_fingerprint,
            request,
        } = verified;
        let session_id = request.session_id.clone();
        let sent = self
            .approvals
            .forward(&session_id, &device_fingerprint, request);
        let verdict = tokio::time::timeout(self.approvals.deadline() + BACKSTOP_GRACE, sent)
            .await
            .unwrap_or(Verdict::Failed(Problem::BridgeUnavailable));
        if let Some(notice) = &self.notice {
            notice(match verdict {
                Verdict::Status(_) => None,
                Verdict::NoTrust => Some(Problem::NoTrustConfig),
                Verdict::TooOld => Some(Problem::BridgeTooOld),
                Verdict::Failed(problem) => Some(problem),
                Verdict::Unanswered => Some(Problem::BridgeUnavailable),
            });
        }
        match verdict {
            Verdict::Status(status) => status_value(status),
            Verdict::NoTrust | Verdict::TooOld => json!({"error":"unauthorized"}),
            Verdict::Failed(_) => json!({"error":"conflict"}),
            // Retry the same `idem`, as for a prompt whose write is under way.
            Verdict::Unanswered => json!({"error":"pending"}),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const HOST_FP: [u8; 32] = [0xab; 32];

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../docs/vectors/phone-requests.json")).unwrap()
    }

    fn approval() -> ApprovalKey {
        let spki = hex::decode(vectors()["key"]["spki"].as_str().unwrap()).unwrap();
        ApprovalKey::from_sec1(&spki[spki.len() - 65..]).unwrap()
    }

    /// Records what is forwarded and answers `verdict`.
    struct Fake {
        calls: Mutex<Vec<(String, String)>>,
        verdict: Verdict,
    }

    impl Approvals for Fake {
        fn forward(
            &self,
            session_id: &str,
            device_fingerprint: &str,
            _request: PermissionRespondRequest,
        ) -> Pending<'_, Verdict> {
            self.calls
                .lock()
                .unwrap()
                .push((session_id.to_owned(), device_fingerprint.to_owned()));
            Box::pin(std::future::ready(self.verdict))
        }
    }

    fn responder(verdict: Verdict) -> (Responder, Arc<Fake>) {
        let fake = Arc::new(Fake {
            calls: Mutex::new(Vec::new()),
            verdict,
        });
        let responder = Responder::new(HOST_FP, fake.clone()).with_clock(Arc::new(|| NOW));
        (responder, fake)
    }

    /// The request of a `permission.respond` vector, as the phone sends it.
    fn params(case: &Value) -> Value {
        let mut params = case["input"].clone();
        params["host_nonce"] = vectors()["host_nonce"].clone();
        params["digest"] = case["digest"].clone();
        let sig = hex::decode(case["signature"].as_str().unwrap()).unwrap();
        params["sig"] = json!(STANDARD.encode(sig));
        params
    }

    fn respond_cases() -> Vec<Value> {
        let all = vectors()["valid"].as_array().unwrap().clone();
        let cases: Vec<Value> = all
            .into_iter()
            .filter(|c| c["method"] == "permission.respond")
            .collect();
        assert!(cases.len() >= 3);
        cases
    }

    #[tokio::test]
    async fn the_valid_vectors_pass_and_are_forwarded_with_the_hashed_device_key() {
        for case in respond_cases() {
            let (responder, fake) = responder(Verdict::Status(PermissionStatus::Resolved));
            let verified = responder
                .verify(&approval(), &params(&case))
                .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            let reply = responder.forward(verified).await;
            assert_eq!(reply, json!({"result":{"status":"resolved"}}));
            let key = hex::encode(Sha256::digest(approval().as_bytes()));
            let session = case["input"]["session_id"].as_str().unwrap().to_owned();
            assert_eq!(*fake.calls.lock().unwrap(), [(session, key)]);
        }
    }

    #[test]
    fn the_negative_signatures_and_decisions_are_refused_before_any_forward() {
        let (responder, fake) = responder(Verdict::Failed(Problem::BridgeError));
        let base = respond_cases().remove(0);
        let negatives = vectors()["negative_signatures"].as_array().unwrap().clone();
        let valid_sigs: Vec<Value> = respond_cases()
            .iter()
            .map(|c| c["signature"].clone())
            .collect();
        let mut refused = 0;
        for negative in negatives.iter().filter(|n| {
            !valid_sigs.contains(&n["signature"])
                && !n["name"].as_str().unwrap().starts_with("prompt")
        }) {
            // The vector's signature in place of the valid one: it covers other bytes, uses
            // another key, or is badly encoded, so it never verifies for this message.
            let mut request = params(&base);
            let sig = hex::decode(negative["signature"].as_str().unwrap()).unwrap();
            request["sig"] = json!(STANDARD.encode(sig));
            let reply = responder.verify(&approval(), &request).err();
            assert_eq!(
                reply,
                Some(json!({"error":"unauthorized"})),
                "{}",
                negative["name"]
            );
            refused += 1;
        }
        assert!(refused >= 6, "{refused}");
        // A valid signature over a message with any one signed field changed.
        for (field, value) in [
            ("decision", json!("deny")),
            ("request_id", json!("req-other")),
            ("digest", json!("ab".repeat(32))),
            ("host_nonce", json!("ab".repeat(32))),
            ("session_id", json!("sess-2")),
            ("epoch", json!("epoch-b")),
            ("revision", json!(1)),
            ("expires", json!(NOW + 121)),
            ("idem", json!("idem-resp-tool-0002")),
        ] {
            let mut request = params(&base);
            request[field] = value;
            let reply = responder.verify(&approval(), &request).err();
            assert_eq!(reply, Some(json!({"error":"unauthorized"})), "{field}");
        }
        // A decision of a form no verifier accepts is a schema error.
        for negative in vectors()["negative_decisions"].as_array().unwrap() {
            let decision = negative["decision"].as_str().unwrap();
            if Decision::parse(decision).is_err() {
                let mut request = params(&base);
                request["decision"] = json!(decision);
                let reply = responder.verify(&approval(), &request).err();
                assert_eq!(reply, Some(json!({"error":"invalid"})), "{decision}");
            }
        }
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn schema_window_and_signature_are_checked_in_that_order() {
        let (responder, _fake) = responder(Verdict::Failed(Problem::BridgeError));
        let valid = params(&respond_cases()[0]);
        let reply = |request: &Value| responder.verify(&approval(), request).err();
        // Schema first, even when the window and the signature are also wrong.
        let mut request = valid.clone();
        request["extra"] = json!(1);
        request["expires"] = json!(5);
        assert_eq!(reply(&request), Some(json!({"error":"invalid"})));
        // Then the window, before the signature.
        let mut request = valid.clone();
        request["decision"] = json!("deny");
        for expires in [NOW - 31, NOW + RESPOND_WINDOW_SECS + SKEW_SECS + 1] {
            request["expires"] = json!(expires);
            assert_eq!(
                reply(&request),
                Some(json!({"error":"expired"})),
                "{expires}"
            );
        }
        // The edges of the window are inside it; the signature then decides.
        for expires in [NOW - SKEW_SECS, NOW + RESPOND_WINDOW_SECS + SKEW_SECS] {
            request["expires"] = json!(expires);
            assert_eq!(reply(&request), Some(json!({"error":"unauthorized"})));
        }
        // The unchanged vector passes (its expiry is `NOW + 120`).
        assert!(responder.verify(&approval(), &valid).is_ok());
    }

    #[tokio::test]
    async fn each_status_maps_to_its_reply_and_a_failed_bridge_is_a_conflict() {
        let cases = [
            (
                Verdict::Status(PermissionStatus::Resolved),
                json!({"result":{"status":"resolved"}}),
            ),
            (
                Verdict::Status(PermissionStatus::AlreadyResolved),
                json!({"result":{"status":"already_resolved"}}),
            ),
            (
                Verdict::Status(PermissionStatus::Conflict),
                json!({"error":"conflict"}),
            ),
            (
                Verdict::Status(PermissionStatus::Expired),
                json!({"error":"expired"}),
            ),
            (
                Verdict::Status(PermissionStatus::Invalid),
                json!({"error":"invalid"}),
            ),
            (
                Verdict::Status(PermissionStatus::Unauthorized),
                json!({"error":"unauthorized"}),
            ),
            (
                Verdict::Status(PermissionStatus::Unknown),
                json!({"error":"conflict"}),
            ),
            (Verdict::NoTrust, json!({"error":"unauthorized"})),
            (Verdict::TooOld, json!({"error":"unauthorized"})),
            (
                Verdict::Failed(Problem::BridgeAbsent),
                json!({"error":"conflict"}),
            ),
            (Verdict::Unanswered, json!({"error":"pending"})),
        ];
        for (verdict, expected) in cases {
            let (responder, _fake) = responder(verdict);
            let verified = responder
                .verify(&approval(), &params(&respond_cases()[0]))
                .unwrap();
            assert_eq!(responder.forward(verified).await, expected, "{verdict:?}");
        }
    }

    /// Never answers.
    struct Hung;

    impl Approvals for Hung {
        fn forward(&self, _: &str, _: &str, _: PermissionRespondRequest) -> Pending<'_, Verdict> {
            Box::pin(std::future::pending())
        }

        fn deadline(&self) -> Duration {
            Duration::from_millis(100)
        }
    }

    #[tokio::test]
    async fn a_bridge_that_never_answers_is_a_conflict_at_the_deadline() {
        let responder = Responder::new(HOST_FP, Arc::new(Hung)).with_clock(Arc::new(|| NOW));
        let verified = responder
            .verify(&approval(), &params(&respond_cases()[0]))
            .unwrap();
        assert_eq!(
            responder.forward(verified).await,
            json!({"error":"conflict"})
        );
    }
}
