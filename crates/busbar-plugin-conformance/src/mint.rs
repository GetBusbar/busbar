// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `[[jwt]]`: the bearer tokens a cases file states by their claims, minted for each run (`jwt.rs`), so a file
//! commits no token, signature or key. Each key is a fresh RSA-2048 key drawn through the engine's crypto
//! (busbar-crypto; rcgen over the same backend for the key generation); its private half lives only in this
//! process. The file's text is rendered once, before it is read: every `{jwt:<name>}` becomes the token and every
//! `{jwks:<keys>}` the JWKS serving those keys.
//!
//! ```toml
//! [[jwt]]
//! name = "valid"                  # {jwt:valid}
//! key = "k1"                      # the signing key (default "k1"); the header's kid unless `header` is stated
//! claims = '{"iss":"https://idp.example.com","aud":"api://busbar","sub":"user-1","exp":1900000000}'
//! header = '{"alg":"RS256","kid":"k1","crit":["exp"]}'   # optional: the protected header, verbatim
//! tamper = "signature"            # optional: the signature does not verify
//! ```

use busbar_contract::crypto::rsa::SigningKey;
use busbar_contract::crypto::testing::rcgen;

use crate::jwt::{self, Key, Spec, Tamper};
use crate::node::{error, index, join, Error, Node};

/// The top-level key this module reads.
pub const TOP: &str = "jwt";

/// A fresh RSA-2048 signing key.
fn draw(name: &str) -> Result<Key, String> {
    let pair = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .map_err(|e| format!("key `{name}`: {e}"))?;
    let key =
        SigningKey::from_pkcs8(&pair.serialize_der()).map_err(|e| format!("key `{name}`: {e}"))?;
    Ok(Key {
        public_pkcs1: key.public_key(),
        sign_rs256: Box::new(move |msg: &[u8]| -> Result<Vec<u8>, String> {
            key.sign_pkcs1_sha256(msg)
                .map_err(|e| format!("RS256: {e}"))
        }),
    })
}

/// The `[[jwt]]` specs of a parsed file.
fn specs(root: &Node) -> Result<Vec<Spec>, Error> {
    let Some(v) = root.get(TOP) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (i, n) in v.as_array(TOP)?.iter().enumerate() {
        let at = index(TOP, i);
        if !matches!(n, Node::Table(_)) {
            return Err(error(&at, "must be a table"));
        }
        n.only(&at, &["name", "key", "claims", "header", "tamper"])?;
        let text = |key: &str| -> Result<Option<String>, Error> {
            n.get(key)
                .map(|v| v.as_str(&join(&at, key)).map(str::to_owned))
                .transpose()
        };
        out.push(Spec {
            name: text("name")?.ok_or_else(|| error(&join(&at, "name"), "missing"))?,
            key: text("key")?.unwrap_or_else(|| "k1".to_owned()),
            claims: text("claims")?.ok_or_else(|| error(&join(&at, "claims"), "missing"))?,
            header: text("header")?,
            tamper: Tamper::parse(text("tamper")?.as_deref())
                .map_err(|e| error(&join(&at, "tamper"), e))?,
        });
    }
    Ok(out)
}

/// `text` with its `{jwt:..}` and `{jwks:..}` placeholders rendered from fresh keys; `None` when it states none
/// (the file is read as written).
pub fn expand(text: &str) -> Result<Option<String>, Error> {
    if !text.contains("{jwt:") && !text.contains("{jwks:") && !text.contains("[[jwt]]") {
        return Ok(None);
    }
    let root = crate::node::parse(text)?;
    let specs = specs(&root)?;
    let served = jwt::served_keys(text).map_err(|e| error(TOP, e))?;
    let minted = jwt::mint(&specs, &served, &mut draw).map_err(|e| error(TOP, e))?;
    jwt::render(text, &minted)
        .map(Some)
        .map_err(|e| error(TOP, e))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use busbar_contract::crypto::rsa::{verify_components, Scheme};

    use super::*;

    const FILE: &str = r#"
[[jwt]]
name = "valid"
claims = '{"iss":"https://idp.example.com","sub":"user-1","exp":1900000000}'

[[jwt]]
name = "tampered"
claims = '{"iss":"https://idp.example.com","sub":"user-1","exp":1900000000}'
tamper = "signature"

[[jwt]]
name = "stale"
key = "k9"
claims = '{"sub":"u"}'

[x]
body = '{jwks:k1}'
ok = "Bearer {jwt:valid}"
bad = "Bearer {jwt:tampered}"
stale = "Bearer {jwt:stale}"
"#;

    fn b64d(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .unwrap()
    }

    /// The JWKS key's n and e, read back out of the rendered text.
    fn served(text: &str) -> (Vec<u8>, Vec<u8>) {
        let field = |k: &str| {
            let at = text.find(&format!(r#""{k}":""#)).unwrap() + k.len() + 4;
            b64d(&text[at..at + text[at..].find('"').unwrap()])
        };
        (field("n"), field("e"))
    }

    fn verifies(token: &str, n: &[u8], e: &[u8]) -> bool {
        let (input, sig) = token.rsplit_once('.').unwrap();
        verify_components(Scheme::Pkcs1Sha256, n, e, input.as_bytes(), &b64d(sig)).is_ok()
    }

    fn token<'t>(text: &'t str, key: &str) -> &'t str {
        let at = text.find(&format!("{key} = \"Bearer ")).unwrap() + key.len() + 11;
        &text[at..at + text[at..].find('"').unwrap()]
    }

    #[test]
    fn minted_tokens_verify_against_the_served_jwks_and_tampered_or_stale_ones_do_not() {
        let out = expand(FILE).unwrap().expect("the file states tokens");
        assert!(!out.contains("{jwt:") && !out.contains("{jwks:"), "{out}");
        let (n, e) = served(&out);
        assert_eq!(n.len(), 256, "RSA-2048");
        assert_eq!(e, [1, 0, 1]);
        assert!(verifies(token(&out, "ok"), &n, &e));
        assert!(!verifies(token(&out, "bad"), &n, &e));
        let stale = token(&out, "stale");
        assert!(!verifies(stale, &n, &e), "k9 is not the served key");
        assert!(String::from_utf8(b64d(stale.split('.').next().unwrap()))
            .unwrap()
            .contains(r#""kid":"k9""#));
        let body = out.lines().find(|l| l.starts_with("body = ")).unwrap();
        assert_eq!(
            body.matches(r#""kid":"#).count(),
            1,
            "one key served: {body}"
        );
        assert!(
            body.contains(r#""kid":"k1""#),
            "k1 is served, k9 never: {body}"
        );
    }

    #[test]
    fn each_run_draws_fresh_keys() {
        let a = expand(FILE).unwrap().unwrap();
        let b = expand(FILE).unwrap().unwrap();
        assert_ne!(served(&a).0, served(&b).0);
    }

    #[test]
    fn a_file_without_tokens_is_read_as_written_and_bad_specs_name_their_key() {
        assert!(expand("format = \"x\"\n").unwrap().is_none());
        let missing = expand("[[jwt]]\nname = \"a\"\n").unwrap_err();
        assert!(missing.to_string().contains("jwt[0].claims"), "{missing}");
        let unknown =
            expand("[[jwt]]\nname = \"a\"\nclaims = '{}'\nalg = \"HS256\"\n").unwrap_err();
        assert!(unknown.to_string().contains("jwt[0]"), "{unknown}");
        let tamper = expand("[[jwt]]\nname = \"a\"\nclaims = '{}'\ntamper = \"x\"\n").unwrap_err();
        assert!(tamper.to_string().contains("jwt[0].tamper"), "{tamper}");
        let undeclared = expand("x = \"{jwt:nope}\"\n").unwrap_err();
        assert!(
            undeclared.to_string().contains("no token is named `nope`"),
            "{undeclared}"
        );
    }
}
