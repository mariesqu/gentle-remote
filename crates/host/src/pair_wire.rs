//! Bounded slice-2 pairing envelope; EPIC-5 owns the final schema.
use base64::{Engine, engine::general_purpose::STANDARD};
use gentle_remote_registration::provisional::{RegistrationCall, RegistrationReply};
use serde::Deserialize;
use serde_json::{Value, json};

pub const MAX_REQUEST: usize = 256 * 1024;

#[derive(Deserialize)]
pub struct Request<'a> {
    pub method: &'a str,
    #[serde(default)]
    pub params: Value,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Params {
    ConnectionChallenge,
    BindConnection {
        spki_der: String,
        proof_der: String,
        chain_der: Vec<String>,
    },
    Challenge,
    Register {
        algorithm: String,
        spki_der: String,
        chain_der: Vec<String>,
        label: String,
    },
}

pub fn call(params: Value) -> Option<RegistrationCall> {
    let decode = |value: String| STANDARD.decode(value).ok();
    let chain = |values: Vec<String>| values.into_iter().map(decode).collect::<Option<Vec<_>>>();
    Some(match serde_json::from_value(params).ok()? {
        Params::ConnectionChallenge => RegistrationCall::ConnectionChallenge,
        Params::BindConnection {
            spki_der,
            proof_der,
            chain_der,
        } => RegistrationCall::BindConnection {
            spki_der: decode(spki_der)?,
            proof_der: decode(proof_der)?,
            chain_der: chain(chain_der)?,
        },
        Params::Challenge => RegistrationCall::Challenge,
        Params::Register {
            algorithm,
            spki_der,
            chain_der,
            label,
        } => RegistrationCall::Register {
            algorithm,
            spki_der: decode(spki_der)?,
            chain_der: chain(chain_der)?,
            label,
        },
    })
}

pub fn reply(reply: RegistrationReply) -> Value {
    match reply {
        RegistrationReply::ConnectionChallenge(bytes) | RegistrationReply::Challenge(bytes) => {
            json!({"challenge": STANDARD.encode(bytes)})
        }
        RegistrationReply::ConnectionBound => json!({"status": "connection_bound"}),
        RegistrationReply::Pending { fingerprint } => {
            json!({"status": "pending", "fingerprint": fingerprint.to_string()})
        }
    }
}
