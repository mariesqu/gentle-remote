//! One invite, one E2EE transcript, and no route from pending pairing into sessions.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use gentle_remote_attestation::{ChallengeStore, ExpectedApp, SystemClock, Verifier};
use gentle_remote_e2ee::{Established, Kind, Opener, Sealer, Transport, host_channel, respond};
use gentle_remote_pairing::{
    AdmitError, Clock, DeviceState, InviteStore, METHOD_HOST_INFO, PendingDevices, gate,
};
use gentle_remote_registration::{
    Registrar,
    provisional::{RegistrationCall, RegistrationReply},
};
use gentle_remote_relay::{HostIdentity, control::DataSocket};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use crate::pair_wire::{self, MAX_REQUEST, Request};

pub struct PairSession {
    pending: Arc<Mutex<PendingDevices>>,
    registrar: Registrar,
    head: Value,
}

impl PairSession {
    pub fn new(
        verifier: Arc<Verifier>,
        expected: ExpectedApp,
        counter: u64,
        digest: &[u8; 32],
    ) -> Result<Self, &'static str> {
        let pending = Arc::new(Mutex::new(PendingDevices::new(1)));
        let challenges = ChallengeStore::new(Arc::new(SystemClock), Duration::from_secs(120), 1)
            .map_err(|_| "invalid pairing challenge policy")?;
        let registrar = Registrar::new(verifier, Arc::new(challenges), expected, pending.clone())
            .map_err(|_| "could not start pairing registrar")?;
        Ok(Self {
            pending,
            registrar,
            head: json!({
                "versions": ["pairing-provisional-1"],
                "features": gentle_remote_registration::capabilities(),
                "head": {"counter": counter, "digest": hex::encode(digest)},
            }),
        })
    }

    /// Return only after both keys are verified. The registration stays pending in `self`.
    pub async fn attest<C: Clock>(
        &mut self,
        data: &mut DataSocket,
        first: Message,
        host: &HostIdentity,
        invites: &mut InviteStore<C>,
    ) -> Result<[u8; 32], &'static str> {
        let channel = host.relay_host_id();
        let transport = Transport::Relay(channel.to_owned());
        let Established {
            ready_json,
            transcript_hash,
            keys,
            ..
        } = respond(host, &first.into_data(), &transport)
            .map_err(|_| "secure pairing handshake rejected")?;
        let (mut seal, mut open) = host_channel(keys);
        data.send(Message::text(ready_json))
            .await
            .map_err(|_| "pairing connection closed")?;
        let invite = recv(data, &mut open).await?;
        let token = std::str::from_utf8(&invite).map_err(|_| "invite invalid")?;
        let grant = invites
            .consume(token, &transport, transcript_hash)
            .map_err(|_| "invite invalid")?;
        self.pending
            .lock()
            .map_err(|_| "pending pairing state unavailable")?
            .admit(grant)
            .map_err(|error| match error {
                AdmitError::Full(_) => "too many pending devices",
                AdmitError::Duplicate => "session already has a pending device",
            })?;
        send(data, &mut seal, json!({"result": {"status": "admitted"}})).await?;

        let mut bound = false;
        loop {
            let bytes = recv(data, &mut open).await?;
            let request: Request<'_> =
                serde_json::from_slice(&bytes).map_err(|_| "invalid pairing request")?;
            let mut done = false;
            let result = if gate(DeviceState::Pending, request.method).is_err() {
                None
            } else if request.method == METHOD_HOST_INFO {
                Some(self.head.clone())
            } else {
                match pair_wire::call(request.params) {
                    Some(call)
                        if bound
                            == matches!(
                                call,
                                RegistrationCall::Challenge | RegistrationCall::Register { .. }
                            ) =>
                    {
                        self.registrar
                            .handle(&transcript_hash, channel, call)
                            .await
                            .ok()
                            .map(|reply| {
                                bound |= reply == RegistrationReply::ConnectionBound;
                                done = matches!(reply, RegistrationReply::Pending { .. });
                                pair_wire::reply(reply)
                            })
                    }
                    _ => None,
                }
            };
            let reply = match result {
                Some(result) => json!({"result": result}),
                None => json!({"error": "unauthorized"}),
            };
            send(data, &mut seal, reply).await?;
            if done {
                return Ok(transcript_hash);
            }
        }
    }
}

async fn recv(
    data: &mut DataSocket,
    open: &mut Opener,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    loop {
        match data.next().await {
            Some(Ok(Message::Binary(frame))) if frame.len() <= MAX_REQUEST => {
                return open
                    .open(Kind::Binary, &frame)
                    .map(Zeroizing::new)
                    .map_err(|_| "encrypted pairing frame rejected");
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                return Err("invalid encrypted pairing frame");
            }
            _ => return Err("pairing connection closed"),
        }
    }
}

async fn send(data: &mut DataSocket, seal: &mut Sealer, reply: Value) -> Result<(), &'static str> {
    let bytes = Zeroizing::new(reply.to_string());
    let frame = seal
        .seal(Kind::Binary, bytes.as_bytes())
        .map_err(|_| "could not seal pairing reply")?;
    data.send(Message::binary(frame))
        .await
        .map_err(|_| "pairing connection closed")
}
