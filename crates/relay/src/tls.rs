//! TLS for every relay connection (WSS control and data legs).
//!
//! Trust comes from the operating system (macOS keychain, Windows store, Linux system roots) via
//! `rustls-platform-verifier`, never from a built-in list. A TLS-inspecting proxy whose root the
//! OS trusts (corporate Zscaler and similar) therefore does not break pairing. Verification is
//! never disabled and nothing is pinned here. HTTPS calls use reqwest's `rustls` feature, which
//! already verifies through the same platform verifier.

use std::sync::{Arc, OnceLock};

use rustls::{ClientConfig, crypto::aws_lc_rs};
use rustls_platform_verifier::{BuilderVerifierExt, Verifier};
use tokio_tungstenite::Connector;

use crate::RelayError;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn build(verifier: Option<Verifier>) -> Result<Arc<ClientConfig>, String> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let config = match verifier {
        Some(v) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(v))
            .with_no_client_auth(),
        None => builder
            .with_platform_verifier()
            .map_err(|e| e.to_string())?
            .with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

/// The shared client configuration, built once: OS trust store, no client authentication.
pub(crate) fn client_config() -> Result<Arc<ClientConfig>, RelayError> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| build(None))
        .clone()
        .map_err(|e| RelayError::Dial(format!("TLS trust store unavailable: {e}")))
}

/// The connector every WebSocket dial passes to `connect_async_tls_with_config`.
pub(crate) fn connector() -> Result<Connector, RelayError> {
    Ok(Connector::Rustls(client_config()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_tungstenite::connect_async_tls_with_config;

    /// Test constructor: the OS trust store plus `roots` (a CA that is in no public list).
    fn connector_with_extra_roots(roots: Vec<CertificateDer<'static>>) -> Connector {
        let v = Verifier::new_with_extra_roots(roots, provider()).expect("verifier");
        Connector::Rustls(build(Some(v)).expect("config"))
    }

    struct Ca {
        params: CertificateParams,
        pair: KeyPair,
    }

    fn new_ca(name: &str) -> Ca {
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
        fn root(&self) -> CertificateDer<'static> {
            self.params.self_signed(&self.pair).unwrap().der().clone()
        }
    }

    /// Serves one WSS handshake on localhost with a leaf signed by `ca`; returns the port.
    async fn wss_server(ca: &Ca) -> u16 {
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
            {
                let _ = tokio_tungstenite::accept_async(tls).await;
            }
        });
        port
    }

    async fn dial(port: u16, connector: Connector) -> Result<(), String> {
        let url = format!("wss://localhost:{port}/");
        connect_async_tls_with_config(url, None, true, Some(connector))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[tokio::test]
    async fn ca_outside_the_public_list_is_accepted_when_the_verifier_trusts_it() {
        let ca = new_ca("Inspecting Proxy Test CA");
        let port = wss_server(&ca).await;
        dial(port, connector_with_extra_roots(vec![ca.root()]))
            .await
            .expect("trusted private CA must be accepted");
    }

    #[tokio::test]
    async fn untrusted_ca_is_rejected() {
        let ca = new_ca("Untrusted Test CA");
        let other = new_ca("Some Other Trusted CA");
        // The production connector and a verifier trusting only an unrelated CA both refuse.
        for connector in [
            connector().unwrap(),
            connector_with_extra_roots(vec![other.root()]),
        ] {
            let port = wss_server(&ca).await;
            let err = dial(port, connector).await.expect_err("must be rejected");
            assert!(err.to_lowercase().contains("certificate"), "{err}");
        }
    }
}
