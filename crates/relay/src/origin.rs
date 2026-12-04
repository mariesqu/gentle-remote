//! Transport policy: which origins may be dialled, and how long a token fetch may take.
use std::{net::IpAddr, time::Duration};

use tokio_util::sync::CancellationToken;

use crate::{
    RelayError,
    identity::{TokenError, TokenProvider},
};

/// Transport rules shared by `/v1/assign`, the control dial and token fetches.
///
/// Production origins must be `https://` (bearer tokens and the lease travel in the clear
/// otherwise). Plain `http://` (and so `ws://`) is accepted only when `allow_insecure_loopback` is
/// set **and** the host is a loopback address; it exists for tests against a local relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportPolicy {
    /// Test-only: permit `http://` origins whose host is `localhost` or a loopback IP.
    pub allow_insecure_loopback: bool,
    /// Upper bound for one token fetch (the provider may call the network).
    pub token_timeout: Duration,
}

impl Default for TransportPolicy {
    fn default() -> Self {
        Self {
            allow_insecure_loopback: false,
            token_timeout: Duration::from_secs(10),
        }
    }
}

fn host_of(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default();
    }
    authority.split(':').next().unwrap_or_default()
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Accepts `https://host[:port]` and, under the loopback test option, `http://` to a loopback host.
/// The string is only inspected, never rewritten (S8: origins are compared by exact bytes).
pub(crate) fn check_origin(origin: &str, policy: &TransportPolicy) -> Result<(), RelayError> {
    if origin.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RelayError::Protocol("origin contains whitespace"));
    }
    let (secure, rest) = if let Some(r) = origin.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = origin.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(RelayError::Protocol("origin is not http(s)"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(RelayError::Protocol("origin has no valid authority"));
    }
    if secure {
        return Ok(());
    }
    if policy.allow_insecure_loopback && is_loopback(host_of(authority)) {
        return Ok(());
    }
    Err(RelayError::InsecureOrigin(origin.to_owned()))
}

/// One token fetch, bounded by `policy.token_timeout` and raced with cancellation.
pub(crate) async fn fetch_token<P: TokenProvider>(
    provider: &P,
    policy: &TransportPolicy,
    cancel: &CancellationToken,
) -> Result<String, RelayError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(RelayError::Cancelled),
        r = tokio::time::timeout(policy.token_timeout, provider.token()) => match r {
            Err(_) => Err(RelayError::Token(TokenError("token fetch timed out".into()))),
            Ok(r) => r.map_err(RelayError::from),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(o: &str, allow: bool) -> bool {
        let p = TransportPolicy {
            allow_insecure_loopback: allow,
            ..TransportPolicy::default()
        };
        check_origin(o, &p).is_ok()
    }

    #[test]
    fn https_always_and_http_only_to_loopback_under_the_test_option() {
        for o in [
            "https://relay.example.test",
            "https://relay.example.test:8443",
        ] {
            assert!(ok(o, false) && ok(o, true), "{o}");
        }
        for o in [
            "http://127.0.0.1:8080",
            "http://localhost:1",
            "http://[::1]:9",
            "http://127.1.2.3",
        ] {
            assert!(!ok(o, false) && ok(o, true), "{o}");
        }
        for o in [
            "http://relay.example.test",
            "http://localhost.evil.test",
            "http://127.0.0.1.evil.test",
            "http://10.0.0.1",
            "http://[2001:db8::1]",
            "http://127.0.0.1@evil.test",
            "ws://127.0.0.1",
            "ftp://x",
            "https://",
            "https://u@host",
            "https://a b",
        ] {
            assert!(!ok(o, true), "{o}");
        }
    }
}
