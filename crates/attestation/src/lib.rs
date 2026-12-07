//! Android key attestation chain verification (EPIC-3 T18; ADR-0016 Q4).
//!
//! Verifies the certificate chain to a pinned Google root, checks every serial against Google's
//! revocation status list (24 h in-memory cache, fail closed) and matches the attested challenge
//! against a host-issued, single-use one. The authorization-list checks (T19) are in `authz`.

// `Verifier::with_roots` trusts arbitrary roots: a release build must never carry it.
// Deliberate: release-profile tests that enable test-support fail to compile by design (this
// repository has no CI or release-profile test job); run tests in the debug profile.
// Limit: the guard keys on `debug_assertions`, so a profile that sets `debug-assertions = true`
// in a release build would bypass it. No such profile exists in this workspace; do not add one.
// `test-support` exposes only `with_roots`; it cannot create an `Attested` or a `VerifiedKey`.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is for tests only");

mod authz;
mod chain;
mod challenge;
mod revocation;
mod roots;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::SystemTime;

pub use authz::{
    AuthzError, ExpectedApp, KeyProperties, SecurityLevel, VerifiedKey, verify_key_properties,
};
use challenge::connection_device;
pub use challenge::{ChallengeError, ChallengeStore};
pub use revocation::{
    HttpRevocationSource, REVOCATION_URL, RevocationCache, RevocationList, RevocationSource,
};

/// Injectable time source; production uses [`SystemClock`].
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
}

/// The wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A source's error message: kept for server-side logging, hidden from `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Detail(String);

impl std::fmt::Debug for Detail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl From<String> for Detail {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Detail {
    fn from(s: &str) -> Self {
        Self(s.into())
    }
}

/// Why verification failed. Every variant means: register nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("attestation chain is empty or longer than {}", chain::MAX_CHAIN)]
    BadChainLength,
    #[error("certificate {0} cannot be parsed")]
    Parse(usize),
    #[error("certificate {0} issuer does not match the next certificate's subject")]
    IssuerMismatch(usize),
    #[error("certificate {0} signature is invalid or its algorithm is unsupported")]
    BadSignature(usize),
    #[error("certificate {0} is outside its validity period")]
    NotValid(usize),
    #[error("certificate {0} is not a valid CA (basicConstraints, keyUsage or pathLen)")]
    NotCa(usize),
    #[error("the chain does not end at a pinned Google attestation root")]
    UntrustedRoot,
    #[error("certificate {0} is listed in the revocation status list")]
    Revoked(usize),
    /// Display is static on purpose; the source's own message is only in [`Error::detail`].
    #[error("no fresh revocation list")]
    NoFreshRevocationList { detail: Detail },
    #[error("a revocation source called back into its own cache")]
    RevocationReentrant,
    #[error("revocation status list fetch failed moments ago; retry shortly")]
    RevocationBackoff,
    #[error("the leaf has no well-formed key attestation extension")]
    NoAttestation,
    #[error("the key attestation extension appears more than once in the chain")]
    MultipleAttestation,
    #[error(
        "the key attestation extension is not in the certificate right after the provisioning information one"
    )]
    ProvisioningMismatch,
    #[error("certificate {0} has a critical extension this verifier does not understand")]
    UnknownCriticalExtension(usize),
    #[error("attestation challenge rejected: {0}")]
    Challenge(#[from] ChallengeError),
}

impl Error {
    /// Source-provided detail for server-side logging; never shown to clients.
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::NoFreshRevocationList { detail } => Some(&detail.0),
            _ => None,
        }
    }
}

/// A chain that passed every T18 check; T19 evaluates `extension` and `leaf_spki_der`.
///
/// The fields are private and there is no public constructor: only chain verification inside this
/// crate creates one, so no other crate can build it from bytes of its choosing.
///
/// ```compile_fail,E0451
/// let _ = gentle_remote_attestation::Attested {
///     extension: Vec::new(),
///     leaf_spki_der: Vec::new(),
/// };
/// ```
///
/// Rustdoc on stable does not enforce the pinned error code (a wrong code still passes), so the
/// snippet above must have privacy as its only possible error. This sibling compiles the same
/// items (the public type, the `Vec` fields' types and the public accessors) without the literal:
///
/// ```
/// fn _same_items(a: &gentle_remote_attestation::Attested) -> (Vec<u8>, Vec<u8>) {
///     (a.extension().to_vec(), a.leaf_spki_der().to_vec())
/// }
/// let _: (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Attested {
    extension: Vec<u8>,
    leaf_spki_der: Vec<u8>,
}

impl Attested {
    /// The raw DER of the key attestation extension value (KeyDescription).
    pub fn extension(&self) -> &[u8] {
        &self.extension
    }

    /// The DER SubjectPublicKeyInfo of the certificate that carries the attestation extension
    /// (the attested key; the leaf in every genuine chain, but not assumed to be).
    /// Google: <https://developer.android.com/privacy-and-security/security-key-attestation>.
    pub fn leaf_spki_der(&self) -> &[u8] {
        &self.leaf_spki_der
    }
}

/// Prints lengths only: the attestation bytes identify a device and never belong in logs.
impl std::fmt::Debug for Attested {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attested")
            .field(
                "extension",
                &format_args!("<{} bytes>", self.extension.len()),
            )
            .field(
                "leaf_spki_der",
                &format_args!("<{} bytes>", self.leaf_spki_der.len()),
            )
            .finish_non_exhaustive()
    }
}

/// A connection-key chain and live challenge verified for this pairing transcript.
pub struct AttestedConnection {
    attested: Attested,
    session: [u8; 32],
}

/// A connection-key attestation that passed the connection policy, not the approval policy.
pub struct VerifiedConnectionKey {
    spki: Vec<u8>,
    session: [u8; 32],
}

impl AttestedConnection {
    pub fn verify_key_properties(
        self,
        expected: &ExpectedApp,
        proof_spki: &[u8],
    ) -> Result<VerifiedConnectionKey, AuthzError> {
        authz::verify_connection_properties(&self.attested, expected, proof_spki)?;
        Ok(VerifiedConnectionKey {
            spki: self.attested.leaf_spki_der,
            session: self.session,
        })
    }
}

impl VerifiedConnectionKey {
    /// Accept only the exact attested SPKI and the transcript that owned its challenge.
    pub fn matches(&self, session: &[u8; 32], proof_spki: &[u8]) -> bool {
        &self.session == session && self.spki == proof_spki
    }
}

/// Chain verifier bound to a set of trusted roots and a revocation cache.
pub struct Verifier {
    roots: Vec<chain::PinnedRoot>,
    revocation: RevocationCache,
    clock: Arc<dyn Clock>,
}

impl Verifier {
    /// Production constructor: trusts only the pinned Google roots.
    pub fn new(source: Box<dyn RevocationSource>, clock: Arc<dyn Clock>) -> Self {
        // Only the RSA root (subject SERIALNUMBER=f92009e853b6b045) anchors factory-provisioned
        // keys whose expired certificates Google says to keep trusting; the ECDSA root never does.
        let roots = vec![
            (chain::pem_to_der(roots::GOOGLE_RSA_ROOT_PEM), true),
            (chain::pem_to_der(roots::GOOGLE_ECDSA_ROOT_PEM), false),
        ];
        Self::from_roots(roots, source, clock)
    }

    /// Test-only: how many roots were parsed and kept.
    #[cfg(test)]
    pub(crate) fn root_count(&self) -> usize {
        self.roots.len()
    }

    /// Test-only: the factory-legacy flag of each kept root.
    #[cfg(test)]
    pub(crate) fn legacy_flags(&self) -> Vec<bool> {
        self.roots
            .iter()
            .map(chain::PinnedRoot::factory_legacy)
            .collect()
    }

    /// Test-only: trust arbitrary DER roots. Compiled only for this crate's tests or with the
    /// `test-support` feature, which only a `[dev-dependencies]` entry may enable; never part of a
    /// production build.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_roots(
        roots: Vec<Vec<u8>>,
        source: Box<dyn RevocationSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let roots = roots.into_iter().map(|r| (r, false)).collect();
        Self::from_roots(roots, source, clock)
    }

    /// Test-only: like `with_roots`, but every root is marked factory-legacy (G2).
    #[cfg(test)]
    pub(crate) fn with_legacy_roots(
        roots: Vec<Vec<u8>>,
        source: Box<dyn RevocationSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let roots = roots.into_iter().map(|r| (r, true)).collect();
        Self::from_roots(roots, source, clock)
    }

    fn from_roots(
        roots: Vec<(Vec<u8>, bool)>,
        source: Box<dyn RevocationSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let revocation = RevocationCache::new(source, clock.clone());
        Self {
            // Parsed once here; an unparsable root is dropped, which can only reduce trust.
            roots: roots
                .into_iter()
                .filter_map(|(der, legacy)| chain::PinnedRoot::new(der, legacy))
                .collect(),
            revocation,
            clock,
        }
    }

    /// Verify the chain and consume a connection-key challenge, not an approval challenge.
    pub fn verify_connection(
        &self,
        chain_der: &[Vec<u8>],
        session: &[u8; 32],
        channel: &str,
        challenges: &ChallengeStore,
    ) -> Result<AttestedConnection, Error> {
        let attested =
            self.verify_registration(chain_der, &connection_device(session), channel, challenges)?;
        Ok(AttestedConnection {
            attested,
            session: *session,
        })
    }

    /// Verify the chain (leaf first, DER) and consume the host-issued challenge for
    /// `device` and `channel`. The challenge is consumed only after the chain verified.
    pub fn verify_registration(
        &self,
        chain_der: &[Vec<u8>],
        device: &str,
        channel: &str,
        challenges: &ChallengeStore,
    ) -> Result<Attested, Error> {
        let list = self.revocation.current()?;
        let attested = chain::verify(chain_der, &self.roots, &list, self.clock.now())?;
        let challenge = chain::attested_challenge(&attested.extension)?;
        challenges.consume(device, channel, &challenge)?;
        Ok(attested)
    }
}
