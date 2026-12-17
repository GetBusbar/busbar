// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer's crypto over busbar-crypto, as rc1 wires `oauth-as`: the provider (no backend of the library's own,
//! decision 228), the ES256 signing key and the ES256 and PS256 verifiers.

use busbar_crypto::{ecdsa_p256, rsa};
use busbar_plugin_sdk::codec;
use oauth_as::crypto::{CryptoError, CryptoProvider};
use oauth_as::jwt::{EcCurve, Jwk, JwsAlg, JwsSignature, JwsSigner, JwsVerifier, SignerError};

/// `oauth-as`'s crypto, every primitive the facade's.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Facade;

static ES256: Es256Verifier = Es256Verifier;
static PS256: Ps256Verifier = Ps256Verifier;

impl CryptoProvider for Facade {
    fn validate(&self) -> Result<(), CryptoError> {
        busbar_crypto::self_test().map_err(|e| match e {
            busbar_crypto::Error::Unsupported(u) => CryptoError::UnsupportedAlgorithm(u.alg),
            _ => CryptoError::MissingProvider,
        })
    }

    busbar_engine::impl_one! { fn sha256(&self, input: &[u8]) -> [u8; 32] { busbar_crypto::sha256(input) } }

    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> [u8; 32] {
        match busbar_crypto::hmac_sha256(key, message) {
            Ok(tag) => tag,
            Err(e) => panic!(
                "crypto backend {} refused HMAC-SHA256: {e}",
                busbar_crypto::BACKEND
            ),
        }
    }

    fn fill_random(&self, output: &mut [u8]) -> Result<(), CryptoError> {
        busbar_crypto::fill(output).map_err(|_| CryptoError::EntropyUnavailable)
    }

    busbar_engine::impl_one! { fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool { busbar_crypto::ct_eq(a, b) } }

    fn verifier(&self, alg: JwsAlg) -> Option<&dyn JwsVerifier> {
        match alg {
            JwsAlg::Es256 => Some(&ES256),
            JwsAlg::Ps256 => Some(&PS256),
            _ => None,
        }
    }
}

/// The issuer's ES256 key and its public JWK.
pub(crate) struct Es256Key {
    pair: ecdsa_p256::KeyPair,
    jwk: Jwk,
}

impl Es256Key {
    /// The key a PKCS#8 P-256 document holds, published under `kid`; rc1's words when it is not one.
    pub(crate) fn from_pkcs8_der(kid: &str, der: &[u8]) -> Result<Self, String> {
        let pair = ecdsa_p256::from_pkcs8(der).map_err(|e| {
            format!("the authorization server's signing key is not a PKCS#8 P-256 private key: {e}")
        })?;
        let point = pair.public_key();
        let (x, y) = (point.get(1..33), point.get(33..65));
        let (Some(x), Some(y), Some(4)) = (x, y, point.first().copied()) else {
            return Err(format!(
                "the crypto backend returned a {}-byte public key where an uncompressed P-256 point is 65",
                point.len()
            ));
        };
        let jwk = Jwk::Ec {
            crv: EcCurve::P256,
            x: codec::base64url_encode(x),
            y: codec::base64url_encode(y),
            kid: Some(kid.to_owned()),
        };
        Ok(Self { pair, jwk })
    }

    /// A new PKCS#8 P-256 document.
    pub(crate) fn generate_pkcs8() -> Result<Vec<u8>, String> {
        ecdsa_p256::generate_pkcs8()
            .map_err(|e| format!("the platform random number generator failed: {e}"))
    }
}

impl JwsSigner for Es256Key {
    busbar_engine::impl_one! { fn alg(&self) -> JwsAlg { JwsAlg::Es256 } }

    fn sign(
        &self,
        signing_input: &[u8],
    ) -> impl std::future::Future<Output = Result<JwsSignature, SignerError>> + Send {
        let signed = self
            .pair
            .sign_fixed(signing_input)
            .map(JwsSignature::Es256)
            .map_err(|_| SignerError::new("the platform random number generator failed"));
        async move { signed }
    }

    busbar_engine::impl_one! { fn public_jwk(&self) -> Jwk { self.jwk.clone() } }
}

/// ES256 (P-256, fixed-width `r || s`) over the facade.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Es256Verifier;

impl JwsVerifier for Es256Verifier {
    busbar_engine::impl_one! { fn alg(&self) -> JwsAlg { JwsAlg::Es256 } }

    fn verify(&self, key: &Jwk, signing_input: &[u8], signature: &[u8]) -> bool {
        let Jwk::Ec {
            crv: EcCurve::P256,
            x,
            y,
            ..
        } = key
        else {
            return false;
        };
        let decode = codec::base64url_decode;
        let (Some(x), Some(y)) = (decode(x.as_bytes()), decode(y.as_bytes())) else {
            return false;
        };
        if signature.len() != 64 || x.len() != 32 || y.len() != 32 {
            return false;
        }
        let mut point = Vec::with_capacity(65);
        point.push(0x04);
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        ecdsa_p256::verify_fixed(&point, signing_input, signature).is_ok()
    }
}

/// PS256 (RSASSA-PSS SHA-256) over the facade.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Ps256Verifier;

impl JwsVerifier for Ps256Verifier {
    busbar_engine::impl_one! { fn alg(&self) -> JwsAlg { JwsAlg::Ps256 } }

    fn verify(&self, key: &Jwk, signing_input: &[u8], signature: &[u8]) -> bool {
        let Jwk::Rsa { n, e, .. } = key else {
            return false;
        };
        let decode = codec::base64url_decode;
        let (Some(n), Some(e)) = (decode(n.as_bytes()), decode(e.as_bytes())) else {
            return false;
        };
        rsa::verify_components(rsa::Scheme::PssSha256, &n, &e, signing_input, signature).is_ok()
    }
}
