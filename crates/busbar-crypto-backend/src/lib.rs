// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! busbar's public software crypto backend (CRYPTO-SEAM §2.2-2.3), over AWS-LC through aws-lc-rs, the one
//! crypto and TLS provider (decision 229). Only `busbar-crypto` may depend on this crate; every other crate
//! reaches it as `busbar_contract::crypto`. A private build swaps a crate of the same name and API in with
//! `[patch]` (decision 152); `busbar-crypto`'s contract assertion fails to compile against a backend that
//! misses an item or changes a signature.
//!
//! This backend refuses nothing: `supports` is `true` for every algorithm and the `approve_*` hooks always
//! succeed. The error type is still fallible everywhere a backend may refuse (FIPS findings F1-F3).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod aead;
#[cfg(feature = "tls")]
mod dtls;
mod ecdh;
mod hash;
mod legacy_impl;
mod mac;
mod rand;
mod sig;
mod weak;

#[cfg(feature = "tls")]
mod tls;

pub use aead::{aes_block_encrypt, aes_cbc, aes_ctr, Aes128Gcm, Aes256Gcm};
#[cfg(feature = "tls")]
pub use dtls::{dtls_provider, dtls_self_signed, DtlsCert};
pub use ecdh::ecdh_p256;
pub use hash::{sha256, sha256_checked, sha384, sha512, Sha256State, Sha384State, Sha512State};
pub use mac::{ct_eq, hmac_sha256, hmac_sha256_verify, hmac_sha384, hmac_sha512, HmacSha256Key};
pub use rand::{fill, hkdf_sha256, pbkdf2_hmac_sha256, pbkdf2_hmac_sha512, u64};
pub use sig::{ecdsa_p256, ecdsa_p384, ed25519, mldsa65, rsa};
#[cfg(feature = "tls")]
pub use tls::{
    approve_client_config, approve_server_config, ca_used_as_end_entity, ticketer, tls_provider,
    webpki_algs, TLS_VERSIONS,
};

/// The backend contract version `busbar-crypto` asserts. Raised on any breaking change to this API.
/// 8 (PQ-LAYER2): API 7 plus FIPS 204 ML-DSA-65 signing and verification ([`mldsa65`]).
/// 7 (RCGEN-OUT): API 6 plus ECDSA P-384 signing and ASN.1 verification ([`ecdsa_p384`]) and
/// RSA-2048 key generation ([`rsa::generate_pkcs8_2048`]); removes `testing::rcgen`.
/// 6 (core 2.2 host crypto): API 5 plus PBKDF2-HMAC-SHA512 ([`pbkdf2_hmac_sha512`]) and raw
/// AES-256-CBC ([`aes_cbc`]), the algorithms a legacy database login (Oracle O5LOGON) needs.
/// 5 (the 1.6.0 contract, rc.2 HOSTDIGEST): API 4 plus the incremental SHA-384 and SHA-512
/// ([`Sha384State`], [`Sha512State`]) a plugin digest stream runs on.
/// 4 (the 1.6.0 contract): API 3 without the DTLS provider and certificate (`dtls_provider`,
/// `dtls_self_signed`, `DtlsCert`; core #288: the DTLS crate drew record nonces, its cookie secret
/// and the handshake Random outside this backend), and the backend's own root config section
/// ([`CONFIG_SECTION`], [`accept_section`]). 3: the checked operations bound to a
/// verification authority, and [`VALIDATION`]. 2 (MIN-3 H0b): `EXTERNAL_PLUGINS`, `hmac_sha384`,
/// `aes_ctr::apply`, `ecdsa_p384`, the SPKI verification forms and
/// `ed25519::SigningKey::from_pkcs8`.
pub const API: u32 = 8;

/// The DTLS growth beside the backend contract (not part of [`API`]): this backend's
/// [`dtls_provider`], [`dtls_self_signed`] and [`DtlsCert`], on forked dimpl, whose every random
/// byte is drawn through the provider's `SecureRandom`, which this backend backs with its DRBG
/// (core #288). Only the facade's `dtls` feature reads it (its own pinned contract block); a backend
/// without DTLS states nothing and builds the facade without that feature.
/// 1: the provider, the per-session certificate and its `der` and `handle`.
/// 2: the same items on dimpl 0.9.0 (1 was on dimpl 0.7.6).
#[cfg(feature = "tls")]
pub const DTLS_API: u32 = 2;

/// Whether a plugin that brings its own crypto (stamp `crypto = "external"`) may load under this
/// backend. Required, with no default (IF §5.2 round 13): a backend that never states it fails the
/// facade's contract, so none admits by omission. The software backend admits them.
pub const EXTERNAL_PLUGINS: bool = true;

/// This backend's validation statement: a certificate reference for a validated module, or `None`.
/// Required, with no default (the admin API 1.6 design §10.1, E-17): the facade derives
/// `validated_mode` from this and nothing else, never from [`NAME`], a feature, an entitlement or
/// configuration. The software backend states no validation.
pub const VALIDATION: Option<&'static str> = None;

/// This backend's name: `[a-z0-9-]`, 1..=8 bytes. Shown in `--version`, `/healthz` and the audit stamp.
pub const NAME: &str = "software";

/// The ONE root config section this backend owns, or `None`. Required, with no default: core
/// admits that top-level key only when a backend names it here, hands its block to
/// [`accept_section`] and never reads, logs or shows it. The software backend owns none, so the
/// root schema is unchanged.
pub const CONFIG_SECTION: Option<&'static str> = None;

/// Judge this backend's [`CONFIG_SECTION`] block, as JSON text (`None`: the document has no such
/// block). Core calls it after the configuration is read and before any listener binds, on
/// `--validate` and on every reload candidate; `Err(Error::SelfTest(code))` refuses that boot,
/// validation or reload and is printed verbatim. The software backend owns no section, so it is
/// only ever handed `None`, and accepts.
pub fn accept_section(block: Option<&str>) -> Result<(), Error> {
    match block {
        None => Ok(()),
        Some(_) => Err(Error::Invalid(
            "the software backend owns no config section",
        )),
    }
}

/// A backend failure, as a plain value. `busbar-crypto` maps it with an exhaustive match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// This backend does not provide `alg`; `reason` says why, in a sentence with no material in it.
    Refused {
        /// The algorithm or parameter refused (`"MD5"`, `"HMAC-SHA256"`, ...).
        alg: &'static str,
        /// Why it is refused.
        reason: &'static str,
    },
    /// The random number generator failed.
    Rng,
    /// Malformed input: a wrong length, an unparsable key, an out-of-range parameter.
    Invalid(&'static str),
    /// A MAC, tag or signature did not verify.
    Mismatch,
    /// A start-up self-test failed.
    SelfTest(&'static str),
    /// The selected provider cannot perform the operation.
    ProviderUnavailable,
}

/// The module identity: `/healthz` `crypto_module` and the boot log.
#[must_use]
pub fn module_version() -> &'static str {
    concat!("software ", env!("CARGO_PKG_VERSION"))
}

/// Whether this backend provides `alg` (one of `busbar-crypto`'s `alg::*` names). The software
/// backend provides every algorithm.
#[must_use]
pub fn supports(alg: &str) -> bool {
    let _ = alg;
    true
}

/// Whether a signer outside this process (`external`, operator-`attested` or not) may sign audit
/// stamps under this backend. The software backend accepts every signer.
pub fn approve_signer(external: bool, attested: bool) -> Result<(), Error> {
    let _ = (external, attested);
    Ok(())
}

/// The backend's start-up checks: AWS-LC initialises, the RNG draws, and one SHA-256 known answer.
pub fn self_test() -> Result<(), Error> {
    let mut probe = [0_u8; 16];
    rand::fill(&mut probe)
        .map_err(|_| Error::SelfTest("the random number generator does not draw"))?;
    // FIPS 180-4 example: SHA-256("abc").
    const ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    if sha256(b"abc") != ABC {
        return Err(Error::SelfTest("SHA-256 known answer"));
    }
    Ok(())
}

/// The audit-link hash (SEALING-FIX §3): SHA-256 through AWS-LC, one recipe on every backend.
pub mod link {
    /// The recipe this backend's `Hasher` writes into each link.
    pub const RECIPE: &str = "busbar.audit.link.v1";

    /// A link hash in progress.
    #[derive(Clone, Debug, Default)]
    pub struct Hasher(super::Sha256State);

    impl Hasher {
        /// A hasher for `RECIPE`.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// A hasher that recomputes a link written under `recipe`, or `None` when this backend
        /// cannot recompute that recipe.
        #[must_use]
        pub fn verifier(recipe: &str) -> Option<Self> {
            (recipe == RECIPE).then(Self::new)
        }

        /// Absorb `data`.
        pub fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        /// The 32-byte link.
        #[must_use]
        pub fn finish(self) -> [u8; 32] {
            self.0.finish()
        }
    }
}

/// Legacy algorithms, for protocol use only (MD5, RSA-OAEP with SHA-1 password exchange,
/// SHA-1 and HMAC-SHA1 signatures). Always available in this backend.
pub mod legacy {
    pub use crate::legacy_impl::{
        hmac_sha1, md5, rsa_oaep_public_key_check, rsa_oaep_sha1_encrypt, sha1,
    };
}
