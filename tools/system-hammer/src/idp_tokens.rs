// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! A scenario's IdP bearer tokens (`jwt:`), minted for the run: no token, signature or key is committed. Each key
//! is a fresh RSA-2048 key (rcgen over AWS-LC, the hammer's one crypto provider); the minting is the conformance
//! runner's `jwt.rs`, included by path (one implementation).
//!
//! ```yaml
//! jwt:
//!   - { name: valid, claims: '{"iss":"https://idp.example.com","aud":"api://busbar","sub":"u","exp":1900000000}' }
//!   - { name: tampered, claims: '...', tamper: signature }
//!   - { name: stale, key: k9, claims: '...' }      # a key the mock does not serve: keys-stale
//! ```
//!
//! Each token is the variable `{jwt:<name>}` and each key's JWKS (`{"keys":[...]}`) the variable `{jwks:<key>}`,
//! filled like every other placeholder.

#[path = "../../../crates/busbar-plugin-conformance/src/jwt.rs"]
mod jwt;

use serde::Deserialize;
use std::collections::BTreeMap;

/// One `jwt:` entry: the conformance `[[jwt]]` keys.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtSpec {
    pub name: String,
    /// The signing key (default `k1`).
    #[serde(default)]
    pub key: Option<String>,
    /// The protected header, verbatim JSON (default `{"alg":"RS256","typ":"JWT","kid":"<key>"}`).
    #[serde(default)]
    pub header: Option<String>,
    /// The claims, verbatim JSON.
    pub claims: String,
    /// `signature`: the signature does not verify.
    #[serde(default)]
    pub tamper: Option<String>,
}

fn draw(name: &str) -> Result<jwt::Key, String> {
    use aws_lc_rs::signature::KeyPair as _;
    let pair = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .map_err(|e| format!("jwt key `{name}`: {e}"))?;
    let key = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&pair.serialize_der())
        .map_err(|e| format!("jwt key `{name}`: {e}"))?;
    Ok(jwt::Key {
        public_pkcs1: key.public_key().as_ref().to_vec(),
        sign_rs256: Box::new(move |msg: &[u8]| -> Result<Vec<u8>, String> {
            let mut sig = vec![0; key.public_modulus_len()];
            key.sign(
                &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                &aws_lc_rs::rand::SystemRandom::new(),
                msg,
                &mut sig,
            )
            .map_err(|e| format!("RS256: {e}"))?;
            Ok(sig)
        }),
    })
}

/// The variables of `specs`: `jwt:<name>` per token and `jwks:<key>` per key, from keys drawn now.
pub fn vars(
    specs: &[JwtSpec],
    replies: &mut BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    if specs.is_empty() && replies.is_empty() {
        return Ok(out);
    }
    let mut parsed = Vec::with_capacity(specs.len());
    for s in specs {
        parsed.push(jwt::Spec {
            name: s.name.clone(),
            key: s.key.clone().unwrap_or_else(|| "k1".into()),
            header: s.header.clone(),
            claims: s.claims.clone(),
            tamper: jwt::Tamper::parse(s.tamper.as_deref())
                .map_err(|e| format!("jwt {}: {e}", s.name))?,
        });
    }
    let mut served = Vec::new();
    for template in replies.values() {
        let keys = jwt::served_keys(template)?;
        if keys.is_empty() || template != &format!("{{jwks:{}}}", keys.join(",")) {
            return Err("a mock JWKS reply must name its public keys".to_owned());
        }
        served.extend(keys);
    }
    let minted = jwt::mint(&parsed, &served, &mut draw)?;
    for template in replies.values_mut() {
        *template = jwt::render(template, &minted)?;
    }
    for s in &parsed {
        let token = minted.token(&s.name).ok_or("a minted token is missing")?;
        out.insert(format!("jwt:{}", s.name), token.to_owned());
        if let std::collections::btree_map::Entry::Vacant(slot) =
            out.entry(format!("jwks:{}", s.key))
        {
            slot.insert(minted.jwks(&[s.key.as_str()])?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn spec(name: &str, key: Option<&str>, tamper: Option<&str>) -> JwtSpec {
        JwtSpec {
            name: name.into(),
            key: key.map(Into::into),
            header: None,
            claims: r#"{"iss":"https://idp.example.com","sub":"u","exp":1900000000}"#.into(),
            tamper: tamper.map(Into::into),
        }
    }

    fn verifies(token: &str, jwks: &str) -> bool {
        let d = |s: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .unwrap()
        };
        let field = |k: &str| {
            let at = jwks.find(&format!(r#""{k}":""#)).unwrap() + k.len() + 4;
            d(&jwks[at..at + jwks[at..].find('"').unwrap()])
        };
        let (input, sig) = token.rsplit_once('.').unwrap();
        aws_lc_rs::signature::RsaPublicKeyComponents {
            n: field("n"),
            e: field("e"),
        }
        .verify(
            &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
            input.as_bytes(),
            &d(sig),
        )
        .is_ok()
    }

    #[test]
    fn tokens_verify_under_their_keys_jwks_and_tampered_or_foreign_ones_do_not() {
        let mut replies = BTreeMap::from([("/jwks".to_owned(), "{jwks:k1}".to_owned())]);
        let v = vars(
            &[
                spec("valid", None, None),
                spec("bad", None, Some("signature")),
                spec("stale", Some("k9"), None),
            ],
            &mut replies,
        )
        .unwrap();
        let k1 = &replies["/jwks"];
        assert!(verifies(&v["jwt:valid"], k1));
        assert!(!verifies(&v["jwt:bad"], k1));
        assert!(!verifies(&v["jwt:stale"], k1));
        assert!(verifies(&v["jwt:stale"], &v["jwks:k9"]));
        assert_eq!(
            crate::scenario::fill("Bearer {jwt:valid}", &v),
            format!("Bearer {}", v["jwt:valid"])
        );
    }

    #[test]
    fn no_specs_no_vars_and_a_bad_tamper_is_an_error() {
        assert!(vars(&[], &mut BTreeMap::new()).unwrap().is_empty());
        assert!(vars(&[spec("x", None, Some("header"))], &mut BTreeMap::new()).is_err());
    }
}
