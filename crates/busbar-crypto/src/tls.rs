// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLS through the linked backend's provider (CRYPTO-SEAM §2.3 rules). The provider never leaves this
//! module and is never installed as the rustls process default: the only way to get a config or a
//! verifier is a function here, so the backend's approval runs inside the only constructor.

use core::fmt;
use std::sync::{Arc, OnceLock};

use busbar_crypto_backend as b;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ClientCertVerifierBuilder, WebPkiClientVerifier};
use rustls::{ClientConfig, ConfigBuilder, DigitallySignedStruct, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm};

use crate::BACKEND;

mod tickets;
pub mod write_progress;
pub use tickets::{ListenerTickets, TICKET_MAX_AGE};

/// The backend refused a TLS config or component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRefused {
    /// Why.
    pub reason: &'static str,
    /// The backend that refused ([`BACKEND`]).
    pub backend: &'static str,
}

impl fmt::Display for TlsRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "crypto backend {} refused the TLS configuration: {}",
            self.backend, self.reason
        )
    }
}

impl std::error::Error for TlsRefused {}

/// Why a TLS config or verifier was not built.
#[derive(Debug)]
pub enum TlsError {
    /// The backend refused it.
    Refused(TlsRefused),
    /// rustls refused it (bad certificate, key or option).
    Rustls(rustls::Error),
    /// The verifier could not be built from these roots.
    Verifier(rustls::client::VerifierBuilderError),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(r) => r.fmt(f),
            Self::Rustls(e) => e.fmt(f),
            Self::Verifier(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for TlsError {}

impl From<rustls::Error> for TlsError {
    fn from(e: rustls::Error) -> Self {
        Self::Rustls(e)
    }
}

impl From<TlsRefused> for TlsError {
    fn from(r: TlsRefused) -> Self {
        Self::Refused(r)
    }
}

fn refused(e: b::Error) -> TlsRefused {
    let reason = match e {
        b::Error::Refused { reason, .. } => reason,
        b::Error::ProviderUnavailable => "the crypto provider is unavailable",
        b::Error::Rng => "the random number generator failed",
        b::Error::Invalid(w) | b::Error::SelfTest(w) => w,
        b::Error::Mismatch => "verification failed",
    };
    TlsRefused {
        reason,
        backend: BACKEND,
    }
}

fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(b::tls_provider())).clone()
}

/// A builder for a client config, protocol versions already set.
pub type ClientBuilder = ConfigBuilder<ClientConfig, rustls::WantsVerifier>;
/// A builder for a server config, protocol versions already set.
pub type ServerBuilder = ConfigBuilder<ServerConfig, rustls::WantsVerifier>;

/// A client config: `build` finishes the builder (verifier, client auth, options), then the
/// backend approves the result, which is returned frozen.
pub fn client_config(
    build: impl FnOnce(ClientBuilder) -> Result<ClientConfig, rustls::Error>,
) -> Result<Arc<ClientConfig>, TlsError> {
    crate::power_on::gate();
    let builder =
        ClientConfig::builder_with_provider(provider()).with_protocol_versions(b::TLS_VERSIONS)?;
    let config = build(builder)?;
    b::approve_client_config(&config).map_err(refused)?;
    Ok(Arc::new(config))
}

/// A server config, built and approved like [`client_config`].
pub fn server_config(
    build: impl FnOnce(ServerBuilder) -> Result<ServerConfig, rustls::Error>,
) -> Result<Arc<ServerConfig>, TlsError> {
    crate::power_on::gate();
    let builder =
        ServerConfig::builder_with_provider(provider()).with_protocol_versions(b::TLS_VERSIONS)?;
    let config = build(builder)?;
    b::approve_server_config(&config).map_err(refused)?;
    Ok(Arc::new(config))
}

/// The webpki server-certificate verifier for `roots`.
pub fn server_verifier(roots: Arc<RootCertStore>) -> Result<Arc<WebPkiServerVerifier>, TlsError> {
    crate::power_on::gate();
    WebPkiServerVerifier::builder_with_provider(roots, provider())
        .build()
        .map_err(TlsError::Verifier)
}

/// The webpki client-certificate verifier for `roots`; `options` sets CRLs, anonymous clients
/// and the like.
pub fn client_verifier(
    roots: Arc<RootCertStore>,
    options: impl FnOnce(ClientCertVerifierBuilder) -> ClientCertVerifierBuilder,
) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
    crate::power_on::gate();
    options(WebPkiClientVerifier::builder_with_provider(
        roots,
        provider(),
    ))
    .build()
    .map_err(TlsError::Verifier)
}

/// The handshake signature algorithms, for custom verifiers.
#[must_use]
pub fn signature_algorithms() -> WebPkiSupportedAlgorithms {
    crate::power_on::gate();
    provider().signature_verification_algorithms
}

/// Verify a TLS 1.2 handshake signature (for custom verifiers).
pub fn verify_tls12_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    crate::power_on::gate();
    rustls::crypto::verify_tls12_signature(message, cert, dss, &signature_algorithms())
}

/// Verify a TLS 1.3 handshake signature (for custom verifiers).
pub fn verify_tls13_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    crate::power_on::gate();
    rustls::crypto::verify_tls13_signature(message, cert, dss, &signature_algorithms())
}

/// The webpki certificate signature algorithms.
#[must_use]
pub fn webpki_algs() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    crate::power_on::gate();
    b::webpki_algs()
}

/// Whether `e` is the verifier refusing a CA certificate (CA:TRUE) presented as the end entity.
#[must_use]
pub fn ca_used_as_end_entity(e: &rustls::Error) -> bool {
    b::ca_used_as_end_entity(e)
}

/// A private key loaded through the provider (for certificate resolvers).
pub fn signing_key(
    key: &rustls_pki_types::PrivateKeyDer<'_>,
) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
    crate::power_on::gate();
    provider().key_provider.load_private_key(key.clone_key())
}

/// Whether `key` is the private key of the leaf certificate `leaf`: the key, loaded through the provider, states
/// exactly the leaf's SubjectPublicKeyInfo (rustls' `CertifiedKey::keys_match`). `Err` when the key does not load,
/// the leaf does not parse, the provider cannot state the key's public half, or the two differ, so a client
/// identity whose key is not its certificate's is never presented. The error carries no byte of the key.
pub fn identity_keys_match(
    leaf: &CertificateDer<'_>,
    key: &rustls_pki_types::PrivateKeyDer<'_>,
) -> Result<(), rustls::Error> {
    crate::power_on::gate();
    rustls::sign::CertifiedKey::new(vec![leaf.clone().into_owned()], signing_key(key)?).keys_match()
}

/// How long before its `notBefore` a trust anchor is already held in force: five minutes of clock skew, the trust
/// store's tolerance (BUSBAR-3137: "not yet valid (more than five minutes before `notBefore`)").
pub const ANCHOR_NOT_BEFORE_TOLERANCE: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// THE TRUST-ANCHOR RULE: whether the DER certificate `der`, configured by an operator as a root, can serve as one
/// at `now`. It must be an X.509 v3 certificate in force (`notBefore`, with [`ANCHOR_NOT_BEFORE_TOLERANCE`], to
/// `notAfter`), and either a CA (`basicConstraints CA:TRUE`, `keyCertSign` when `keyUsage` is present, taken by
/// rustls as an anchor) or a self-signed certificate that verifies as its own root (a server's own `CA:FALSE`
/// certificate configured as its root: the documented self-signed-upstream recipe). A leaf another CA issued can
/// verify nothing and is refused. Err = why, in words that never repeat the certificate.
pub fn check_trust_anchor(der: &[u8], now: std::time::SystemTime) -> Result<(), String> {
    crate::power_on::gate();
    use x509_cert::der::Decode as _;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| format!("it is not an X.509 certificate: {e}"))?;
    let tbs = cert.tbs_certificate();
    if tbs.version() != x509_cert::Version::V3 {
        return Err("it is not an X.509 v3 certificate".into());
    }
    let secs = |t: x509_cert::time::Time| t.to_unix_duration().as_secs();
    let not_before = secs(tbs.validity().not_before);
    let not_after = secs(tbs.validity().not_after);
    let at = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if not_before > at.saturating_add(ANCHOR_NOT_BEFORE_TOLERANCE.as_secs()) {
        return Err(format!("it is not valid yet (notBefore {not_before})"));
    }
    if at >= not_after {
        return Err(format!("it has expired (notAfter {not_after})"));
    }
    let ca = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|e| format!("its basicConstraints do not parse: {e}"))?
        .is_some_and(|(_, bc)| bc.ca);
    let anchor = CertificateDer::from(der);
    let mut roots = RootCertStore::empty();
    roots
        .add(anchor.clone())
        .map_err(|e| format!("rustls does not accept it as a trust anchor: {e}"))?;
    if ca {
        if let Some((_, ku)) = tbs
            .get_extension::<KeyUsage>()
            .map_err(|e| format!("its keyUsage does not parse: {e}"))?
        {
            if !ku.key_cert_sign() {
                return Err("it is a CA whose keyUsage does not include keyCertSign".into());
            }
        }
        return Ok(());
    }
    // Not a CA: only a certificate that is its own issuer verifies anything as a root. Judged in force at `now`,
    // or at its notBefore when that is within the tolerance ahead.
    let parsed = rustls::server::ParsedCertificate::try_from(&anchor)
        .map_err(|e| format!("it does not parse as a certificate: {e}"))?;
    let when = rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        at.max(not_before),
    ));
    rustls::client::verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &roots,
        &[],
        when,
        webpki_algs(),
    )
    .map_err(|_| {
        "it is neither a CA certificate (basicConstraints CA:TRUE) nor a self-signed certificate that \
         verifies as its own root: list the CA that issued it"
            .to_owned()
    })
}
