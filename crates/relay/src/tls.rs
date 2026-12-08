//! TLS for every relay connection (WSS control and data legs).
//!
//! Trust comes from the operating system (macOS keychain, Windows store, Linux system roots) via
//! `rustls-platform-verifier`, never from a built-in list. A TLS-inspecting proxy whose root the
//! OS trusts (corporate Zscaler and similar) therefore does not break pairing. Verification is
//! never disabled and nothing is pinned here. HTTPS calls use reqwest's `rustls` feature, which
//! already verifies through the same platform verifier.

use std::sync::{Arc, Mutex};

use rustls::{ClientConfig, crypto::aws_lc_rs};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio_tungstenite::Connector;

use crate::RelayError;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn base() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, String> {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())
}

/// Production builds only the platform verifier; no custom verifier path exists outside tests.
fn build() -> Result<Arc<ClientConfig>, String> {
    Ok(Arc::new(
        base()?
            .with_platform_verifier()
            .map_err(|e| e.to_string())?
            .with_no_client_auth(),
    ))
}

/// Returns the cached value, or builds and caches it. A failed build is never cached, so the
/// next dial retries (the trust store may appear later).
fn cached(
    slot: &Mutex<Option<Arc<ClientConfig>>>,
    build: impl FnOnce() -> Result<Arc<ClientConfig>, String>,
) -> Result<Arc<ClientConfig>, String> {
    let lock = || {
        slot.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if let Some(c) = lock().as_ref() {
        return Ok(Arc::clone(c));
    }
    // Built outside the lock, so a slow or failing build never blocks other dials.
    let c = build()?;
    Ok(Arc::clone(lock().get_or_insert(c)))
}

/// The shared client configuration, built once on success: OS trust store, no client auth.
pub(crate) fn client_config() -> Result<Arc<ClientConfig>, RelayError> {
    #[cfg(test)]
    if let Some(r) = testkit::OVERRIDE.with(|o| o.borrow().clone()) {
        return r.map_err(unavailable);
    }
    static CONFIG: Mutex<Option<Arc<ClientConfig>>> = Mutex::new(None);
    cached(&CONFIG, build).map_err(unavailable)
}

fn unavailable(e: String) -> RelayError {
    RelayError::TrustStore(e)
}

/// The error for a failed WebSocket dial: a certificate rejected by the verifier keeps its
/// cause through `rejected` (the leg's certificate variant); anything else is the caller's `other`.
pub(crate) fn dial_error(
    e: &tokio_tungstenite::tungstenite::Error,
    other: impl FnOnce(String) -> RelayError,
    rejected: fn(String) -> RelayError,
) -> RelayError {
    use tokio_tungstenite::tungstenite::Error;
    let is_cert = match e {
        Error::Io(io) => io
            .get_ref()
            .and_then(|i| i.downcast_ref::<rustls::Error>())
            .is_some_and(|r| matches!(r, rustls::Error::InvalidCertificate(_))),
        _ => false,
    };
    if is_cert {
        rejected(e.to_string())
    } else {
        other(e.to_string())
    }
}

/// The connector every WebSocket dial passes to `connect_async_tls_with_config`.
pub(crate) fn connector() -> Result<Connector, RelayError> {
    Ok(Connector::Rustls(client_config()?))
}

/// Test support: private CAs, a local `wss` server, and the connector injection seam.
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls_platform_verifier::Verifier;
    use std::cell::RefCell;
    use tokio::net::TcpListener;

    thread_local! {
        /// Per-thread (each `#[tokio::test]` runs on its own thread) replacement for the shared
        /// configuration; `client_config` honours it only under `cfg(test)`.
        pub(crate) static OVERRIDE: RefCell<Option<Result<Arc<ClientConfig>, String>>> =
            const { RefCell::new(None) };
    }

    /// Installs `config` as the shared configuration for this thread until dropped.
    pub(crate) struct Injected;

    impl Injected {
        pub(crate) fn new(config: Result<Arc<ClientConfig>, String>) -> Self {
            OVERRIDE.with(|o| *o.borrow_mut() = Some(config));
            Self
        }
    }

    impl Drop for Injected {
        fn drop(&mut self) {
            OVERRIDE.with(|o| *o.borrow_mut() = None);
        }
    }

    /// A visible skip, or a failure when `GENTLE_REMOTE_REQUIRE_PLATFORM_TLS=1` (CI sets it).
    pub(crate) fn skip(why: &str) {
        assert!(
            std::env::var_os("GENTLE_REMOTE_REQUIRE_PLATFORM_TLS").is_none_or(|v| v != "1"),
            "platform TLS required but unavailable: {why}"
        );
        eprintln!("SKIPPED: {why}");
    }

    /// The OS trust store plus `roots`. `None` (with a message) when the platform verifier cannot
    /// be built here, e.g. a minimal CI image with no system CA bundle.
    pub(crate) fn config_with_extra_roots(
        roots: Vec<CertificateDer<'static>>,
    ) -> Option<Arc<ClientConfig>> {
        let v = match Verifier::new_with_extra_roots(roots, provider()) {
            Ok(v) => v,
            Err(e) => {
                skip(&format!("platform verifier unavailable on this host: {e}"));
                return None;
            }
        };
        Some(Arc::new(
            base()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(v))
                .with_no_client_auth(),
        ))
    }

    /// An unsigned JWT-shaped token provider; dials under test never get past TLS.
    pub(crate) struct TokenStub;

    impl crate::identity::TokenProvider for TokenStub {
        async fn token(&self) -> Result<String, crate::identity::TokenError> {
            use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
            let enc = |v: &str| URL_SAFE_NO_PAD.encode(v);
            Ok(format!(
                "{}.{}.sig",
                enc(r#"{"alg":"ES256"}"#),
                enc(r#"{"sub":"s","prof":"p","exp":4102444800}"#)
            ))
        }
    }

    pub(crate) struct Ca {
        params: CertificateParams,
        pair: KeyPair,
    }

    pub(crate) fn new_ca(name: &str) -> Ca {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        Ca {
            params,
            pair: KeyPair::generate().unwrap(),
        }
    }

    impl Ca {
        pub(crate) fn root(&self) -> CertificateDer<'static> {
            self.params.self_signed(&self.pair).unwrap().der().clone()
        }
    }

    /// Serves one WSS handshake on localhost with a leaf signed by `ca`; returns the port.
    pub(crate) async fn wss_server(ca: &Ca) -> u16 {
        wss_server_seen(ca).await.0
    }

    /// Like [`wss_server`], plus a flag set once a TLS handshake and WebSocket upgrade completed.
    pub(crate) async fn wss_server_seen(ca: &Ca) -> (u16, Arc<std::sync::atomic::AtomicBool>) {
        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&seen);
        let issuer = rcgen::Issuer::new(ca.params.clone(), &ca.pair);
        let leaf_pair = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&leaf_pair, &issuer)
            .unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pair.serialize_der())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(tls) = acceptor.accept(tcp).await
                && tokio_tungstenite::accept_async(tls).await.is_ok()
            {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        (port, seen)
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use tokio_tungstenite::connect_async_tls_with_config;

    async fn dial(port: u16, config: Arc<ClientConfig>) -> Result<(), String> {
        let url = format!("wss://localhost:{port}/");
        connect_async_tls_with_config(url, None, true, Some(Connector::Rustls(config)))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[tokio::test]
    async fn ca_outside_the_public_list_is_accepted_when_the_verifier_trusts_it() {
        let ca = new_ca("Inspecting Proxy Test CA");
        let Some(config) = config_with_extra_roots(vec![ca.root()]) else {
            return;
        };
        let port = wss_server(&ca).await;
        dial(port, config)
            .await
            .expect("trusted private CA must be accepted");
    }

    #[tokio::test]
    async fn untrusted_ca_is_rejected() {
        let ca = new_ca("Untrusted Test CA");
        let other = new_ca("Some Other Trusted CA");
        // A verifier that trusts only an unrelated CA refuses; the production configuration is
        // checked too wherever the host can build it.
        let mut configs = vec![config_with_extra_roots(vec![other.root()])];
        configs.push(client_config().ok());
        let mut asserted = 0;
        for config in configs.into_iter().flatten() {
            let port = wss_server(&ca).await;
            let err = dial(port, config).await.expect_err("must be rejected");
            assert!(err.to_lowercase().contains("certificate"), "{err}");
            asserted += 1;
        }
        if asserted == 0 {
            skip("no TLS verifier could be built on this host");
        }
    }

    fn empty_config() -> Arc<ClientConfig> {
        Arc::new(
            base()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    #[test]
    fn a_failed_build_is_retried_and_only_success_is_cached() {
        let slot = Mutex::new(None);
        let mut builds = 0;
        let mut get = |fail: bool| {
            cached(&slot, || {
                builds += 1;
                if fail {
                    Err("no trust store".to_owned())
                } else {
                    Ok(empty_config())
                }
            })
        };
        assert!(get(true).is_err());
        assert!(get(false).is_ok(), "the next dial must retry the build");
        assert!(get(true).is_ok(), "a built configuration is cached");
        assert_eq!(builds, 2);
    }
}
