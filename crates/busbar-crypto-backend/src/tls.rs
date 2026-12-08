// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rustls provider, the webpki algorithms and the TLS approval hooks. Only `busbar-crypto`
//! calls these; the provider never becomes the rustls process default.

use std::sync::Arc;

use crate::Error;

/// The protocol versions every config is built with.
pub static TLS_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// The rustls provider: AWS-LC's, with the post-quantum hybrids first and the classical groups
/// after them as the fallback.
///
/// Key exchange order (owner ruling, 4 Dec 2026): X25519MLKEM768, SecP256r1MLKEM768,
/// SecP384r1MLKEM1024, then X25519, P-256, P-384 and P-521. X25519MLKEM768 first is the most
/// compatible hybrid: almost every PQ-capable server takes its key share with no HelloRetryRequest,
/// so every outbound connection negotiates post-quantum key exchange. The
/// client also sends a plain X25519 share alongside it (rustls's hybrid component share), so a
/// classical-only X25519 server needs no extra round trip either; any other classical server gets
/// a HelloRetryRequest for a group it has. As a server, rustls takes the client's order.
///
/// P-521 is FIPS-approved (SP 800-56A rev3) and served by AWS-LC in and out of its FIPS module;
/// it is listed here because rustls's aws-lc-rs provider has none (owner ruling, 2 Dec: FIPS
/// curves only, so no X448). TLSfuzzer test-tls13-obsolete-curves "secp521r1 in supported_groups
/// and key_share".
#[must_use]
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        SECP384R1MLKEM1024,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
        SECP521R1,
    ];
    provider
}

/// SecP384r1MLKEM1024 (0x11ED, draft-ietf-tls-ecdhe-mlkem): P-384 and ML-KEM-1024, the classical
/// element first in both key shares and in the shared secret. rustls ships no such group, so it is
/// composed here from rustls's own aws-lc-rs P-384 and ML-KEM-1024 groups (only the stable rustls
/// key exchange API, like P-521 below).
static SECP384R1MLKEM1024: &dyn rustls::crypto::SupportedKxGroup = &EcdhMlKem {
    classical: rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    post_quantum: rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
    code: 0x11ed,
    classical_len: 97,
    post_quantum_client_len: 1568,
    post_quantum_server_len: 1568,
};

/// A hybrid group with the ECDH element first (the SecP*MLKEM* layout): the client share is the
/// ECDH point then the ML-KEM encapsulation key, the server share the ECDH point then the ML-KEM
/// ciphertext, and the shared secret the ECDH secret then the ML-KEM secret.
#[derive(Debug)]
struct EcdhMlKem {
    classical: &'static dyn rustls::crypto::SupportedKxGroup,
    post_quantum: &'static dyn rustls::crypto::SupportedKxGroup,
    /// The codepoint, made a `NamedGroup` at each use (`NamedGroup::from`), so a later rustls 0.23
    /// that names it still matches the parsed group.
    code: u16,
    classical_len: usize,
    post_quantum_client_len: usize,
    post_quantum_server_len: usize,
}

/// `share` split into its ECDH and ML-KEM parts, when it is exactly `classical_len + pq_len` long.
fn split_share(
    share: &[u8],
    classical_len: usize,
    pq_len: usize,
) -> Result<(&[u8], &[u8]), rustls::Error> {
    if share.len() == classical_len + pq_len {
        Ok(share.split_at(classical_len))
    } else {
        Err(rustls::PeerMisbehaved::InvalidKeyShare.into())
    }
}

impl rustls::crypto::SupportedKxGroup for EcdhMlKem {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        let classical = self.classical.start()?;
        let post_quantum = self.post_quantum.start()?;
        let pub_key = [classical.pub_key(), post_quantum.pub_key()].concat();
        Ok(Box::new(EcdhMlKemExchange {
            classical,
            post_quantum,
            code: self.code,
            classical_len: self.classical_len,
            post_quantum_server_len: self.post_quantum_server_len,
            pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
        let (classical_share, pq_share) = split_share(
            client_share,
            self.classical_len,
            self.post_quantum_client_len,
        )?;
        let classical = self.classical.start_and_complete(classical_share)?;
        let post_quantum = self.post_quantum.start_and_complete(pq_share)?;
        Ok(rustls::crypto::CompletedKeyExchange {
            group: rustls::NamedGroup::from(self.code),
            pub_key: [
                classical.pub_key.as_slice(),
                post_quantum.pub_key.as_slice(),
            ]
            .concat(),
            secret: rustls::crypto::SharedSecret::from(
                [
                    classical.secret.secret_bytes(),
                    post_quantum.secret.secret_bytes(),
                ]
                .concat(),
            ),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(self.code)
    }

    /// SP 800-56C rev2 section 2: in a hybrid secret Z' = Z || T the element that comes first (here
    /// the ECDH secret Z) controls approval (draft-ietf-tls-ecdhe-mlkem).
    fn fips(&self) -> bool {
        self.classical.fips()
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}

struct EcdhMlKemExchange {
    classical: Box<dyn rustls::crypto::ActiveKeyExchange>,
    post_quantum: Box<dyn rustls::crypto::ActiveKeyExchange>,
    code: u16,
    classical_len: usize,
    post_quantum_server_len: usize,
    pub_key: Vec<u8>,
}

impl rustls::crypto::ActiveKeyExchange for EcdhMlKemExchange {
    fn complete(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        let (classical_share, pq_share) =
            split_share(peer, self.classical_len, self.post_quantum_server_len)?;
        let classical = self.classical.complete(classical_share)?;
        let post_quantum = self.post_quantum.complete(pq_share)?;
        Ok(rustls::crypto::SharedSecret::from(
            [classical.secret_bytes(), post_quantum.secret_bytes()].concat(),
        ))
    }

    /// The ECDH share alone may be offered and selected as its own group (one ClientHello carries
    /// both, as rustls does for its own hybrids). rustls sends it only for the first group offered,
    /// which this group is not in tls_provider(); kept so the group stays correct in any order.
    fn hybrid_component(&self) -> Option<(rustls::NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        self.classical.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::from(self.code)
    }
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
        let priv_key = aws_lc_rs::agreement::EphemeralPrivateKey::generate(
            &aws_lc_rs::agreement::ECDH_P521,
            &rng,
        )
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
    fn complete(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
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
