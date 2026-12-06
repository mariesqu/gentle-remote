//! Test-only attestation stub. Real challenge and activation, but no attestation chain.
use super::{Channel, Duration, STANDARD, Socket};
use base64::Engine;
use gentle_remote_attestation::{ChallengeStore, SystemClock};
use gentle_remote_pairing::{
    ApprovalKey, ClaimedSecurityLevel, DeviceLabel, METHOD_REGISTER_APPROVAL_KEY, PendingDevices,
    RegistrationRequest,
};
use gentle_remote_registration::ALGORITHM;
use p256::{PublicKey, pkcs8::DecodePublicKey};
use serde_json::json;
use std::sync::Arc;

pub(super) fn register(
    channel: &mut Channel,
    socket: &mut Socket,
    pending: &mut PendingDevices,
    transcript: &[u8; 32],
) -> ApprovalKey {
    assert!(pending.is_pending(transcript));
    let session = STANDARD.encode(transcript);
    let challenges = ChallengeStore::new(Arc::new(SystemClock), Duration::from_secs(5), 1).unwrap();
    let challenge = challenges.issue(&session, &session).unwrap();
    channel.send(socket, json!({"challenge":STANDARD.encode(challenge)}));

    let call = channel.read(socket);
    assert_eq!(call["method"], METHOD_REGISTER_APPROVAL_KEY);
    assert_eq!(call["algorithm"], ALGORITHM);
    let evidence = STANDARD
        .decode(call["challenge"].as_str().unwrap())
        .unwrap();
    challenges.consume(&session, &session, &evidence).unwrap();
    let der = STANDARD.decode(call["spki"].as_str().unwrap()).unwrap();
    let public = PublicKey::from_public_key_der(&der).unwrap();
    let approval = ApprovalKey::from_sec1(public.to_sec1_bytes().as_ref()).unwrap();
    let unverified = RegistrationRequest::unverified(
        approval.clone(),
        ClaimedSecurityLevel::TrustedEnvironment,
        DeviceLabel::new("interop fixture").unwrap(),
    );
    pending.register(transcript, unverified).unwrap();
    approval
}
