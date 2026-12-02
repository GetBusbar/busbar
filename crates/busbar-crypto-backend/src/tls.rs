// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rustls provider, the webpki algorithms and the TLS approval hooks. Only `busbar-crypto`
//! calls these; the provider never becomes the rustls process default.

use std::sync::Arc;

use crate::Error;

/// The protocol versions every config is built with.
pub static TLS_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// The rustls provider: AWS-LC's, with ECDH P-521 after its default key exchange groups.
///
/// P-521 is FIPS-approved (SP 800-56A rev3) and served by AWS-LC in and out of its FIPS module;
/// it is the one FIPS curve the defaults leave out (owner ruling, 2 Dec: FIPS curves only, so no
/// X448). TLSfuzzer test-tls13-obsolete-curves "secp521r1 in supported_groups and key_share".
#[must_use]
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups.push(SECP521R1);
    provider
}

/// Ephemeral ECDH on secp521r1 over AWS-LC (rustls's aws-lc-rs provider has P-256 and P-384 only).
/// Only the stable rustls key exchange API, so a plugin building this backend against any rustls
/// 0.23 builds it.
static SECP521R1: &dyn rustls::crypto::SupportedKxGroup = &P521;

#[derive(Debug)]
struct P521;

impl rustls::crypto::SupportedKxGroup for P521 {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let priv_key =
            aws_lc_rs::agreement::EphemeralPrivateKey::generate(&aws_lc_rs::agreement::ECDH_P521, &rng)
                .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)?
            .as_ref()
            .to_vec();
        Ok(Box::new(P521Exchange { priv_key, pub_key }))
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }

    fn fips(&self) -> bool {
        aws_lc_rs::try_fips_mode().is_ok()
    }
}

struct P521Exchange {
    priv_key: aws_lc_rs::agreement::EphemeralPrivateKey,
    pub_key: Vec<u8>,
}

impl rustls::crypto::ActiveKeyExchange for P521Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        // An uncompressed point only (RFC 8446 4.2.8.2), as rustls holds P-256 and P-384 to.
        if peer.first() != Some(&0x04) {
            return Err(rustls::PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer_key =
            aws_lc_rs::agreement::UnparsedPublicKey::new(&aws_lc_rs::agreement::ECDH_P521, peer);
        aws_lc_rs::agreement::agree_ephemeral(self.priv_key, &peer_key, (), |secret| {
            Ok(rustls::crypto::SharedSecret::from(secret))
        })
        .map_err(|()| rustls::PeerMisbehaved::InvalidKeyShare.into())
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }
}

/// A session-ticket producer (AES-256-GCM tickets under a rotating key).
pub fn ticketer() -> Result<Arc<dyn rustls::server::ProducesTickets>, Error> {
    rustls::crypto::aws_lc_rs::Ticketer::new().map_err(|_| Error::Rng)
}

static WEBPKI_ALGS: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
    webpki::aws_lc_rs::ECDSA_P256_SHA384,
    webpki::aws_lc_rs::ECDSA_P384_SHA256,
    webpki::aws_lc_rs::ECDSA_P384_SHA384,
    webpki::aws_lc_rs::ED25519,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512,
    webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
];

/// The signature algorithms webpki verifies certificates with.
#[must_use]
pub fn webpki_algs() -> &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm] {
    WEBPKI_ALGS
}

/// Whether `e` is the verifier refusing a CA certificate (CA:TRUE) presented as the end entity.
#[must_use]
pub fn ca_used_as_end_entity(e: &rustls::Error) -> bool {
    matches!(
        e,
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))
            if matches!(
                other.0.downcast_ref::<webpki::Error>(),
                Some(webpki::Error::CaUsedAsEndEntity)
            )
    )
}

/// Whether a built client config may be used. The software backend approves every config.
pub fn approve_client_config(config: &rustls::ClientConfig) -> Result<(), Error> {
    let _ = config;
    Ok(())
}

/// Whether a built server config may be used. The software backend approves every config.
pub fn approve_server_config(config: &rustls::ServerConfig) -> Result<(), Error> {
    let _ = config;
    Ok(())
}
