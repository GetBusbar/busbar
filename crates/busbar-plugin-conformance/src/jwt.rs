// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test bearer tokens minted at run time: RS256 JWTs and the JWKS that verifies them, from keys drawn fresh for
//! the run. A fixture states each token's claims and which key signs it; no token, signature or key is committed.
//!
//! The case reader supplies the public key and signing function for each fixture key.
//!
//! Text placeholders, replaced by [`render`]:
//! - `{jwt:<name>}`: the compact JWS of the token named `<name>`.
//! - `{jwks:<key>[,<key>...]}`: a JWKS JSON document (`{"keys":[...]}`) with the public halves of the named keys,
//!   in that order. A key a token names but no `{jwks:..}` serves is how a fixture states an unknown signer
//!   (keys-stale).

use std::collections::BTreeMap;

use base64::Engine as _;

/// The RSASSA-PKCS1-v1_5 SHA-256 signer of one key, over the host's crypto.
pub type SignRs256 = Box<dyn Fn(&[u8]) -> Result<Vec<u8>, String>>;

/// One RS256 signing key the host drew for this run: its public half and its signer (a concrete type, not a trait:
/// each host has exactly one key kind).
pub struct Key {
    /// The PKCS#1 `RSAPublicKey` DER of the public half.
    pub public_pkcs1: Vec<u8>,
    /// The RS256 signature of a message under the private half.
    pub sign_rs256: SignRs256,
}

/// How a minted token is spoiled after signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    /// A valid signature.
    None,
    /// The signature's last byte flipped: well formed, and it does not verify.
    Signature,
}

impl Tamper {
    /// `"signature"`, or none when absent.
    pub fn parse(text: Option<&str>) -> Result<Self, String> {
        match text {
            None => Ok(Self::None),
            Some("signature") => Ok(Self::Signature),
            Some(other) => Err(format!("tamper: `{other}` is not one of: signature")),
        }
    }
}

/// One token a fixture states.
#[derive(Debug, Clone)]
pub struct Spec {
    /// The name `{jwt:<name>}` refers to: `[A-Za-z0-9_-]+`, unique in the fixture.
    pub name: String,
    /// The key that signs it (drawn on first use): `[A-Za-z0-9_-]+`.
    pub key: String,
    /// The protected header, verbatim JSON; `None` is `{"alg":"RS256","typ":"JWT","kid":"<key>"}`.
    pub header: Option<String>,
    /// The claims, verbatim JSON (an object).
    pub claims: String,
    pub tamper: Tamper,
}

/// The run's minted tokens and the keys that signed them.
pub struct Minted {
    tokens: BTreeMap<String, String>,
    keys: BTreeMap<String, Key>,
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn object_ok(json: &str) -> bool {
    let t = json.trim();
    t.len() >= 2 && t.starts_with('{') && t.ends_with('}')
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Every key name a `{jwks:..}` placeholder in `text` serves, in order of first appearance.
pub fn served_keys(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for list in placeholders(text, "{jwks:")? {
        for k in list.split(',') {
            if !name_ok(k) {
                return Err(format!(
                    "{{jwks:{list}}}: `{k}` is not a key name ([A-Za-z0-9_-]+)"
                ));
            }
            if !out.iter().any(|o| o == k) {
                out.push(k.to_owned());
            }
        }
    }
    Ok(out)
}

/// The bodies of every `<open>...}` placeholder in `text`.
fn placeholders<'t>(text: &'t str, open: &str) -> Result<Vec<&'t str>, String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(open) {
        let after = &rest[at + open.len()..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("a `{open}` placeholder has no closing `}}`"))?;
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    Ok(out)
}

/// Mint every token of `specs`, drawing each key the tokens or `served` name once through `draw`.
pub fn mint(
    specs: &[Spec],
    served: &[String],
    draw: &mut dyn FnMut(&str) -> Result<Key, String>,
) -> Result<Minted, String> {
    let mut keys: BTreeMap<String, Key> = BTreeMap::new();
    let mut tokens = BTreeMap::new();
    for name in served.iter().chain(specs.iter().map(|s| &s.key)) {
        if !name_ok(name) {
            return Err(format!("`{name}` is not a key name ([A-Za-z0-9_-]+)"));
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = keys.entry(name.clone()) {
            slot.insert(draw(name)?);
        }
    }
    for s in specs {
        if !name_ok(&s.name) {
            return Err(format!("`{}` is not a token name ([A-Za-z0-9_-]+)", s.name));
        }
        if !object_ok(&s.claims) {
            return Err(format!("{}: claims must be a JSON object", s.name));
        }
        let header = match &s.header {
            Some(h) if !object_ok(h) => {
                return Err(format!("{}: header must be a JSON object", s.name));
            }
            Some(h) => h.trim().to_owned(),
            None => format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{}"}}"#, s.key),
        };
        let input = format!(
            "{}.{}",
            b64(header.as_bytes()),
            b64(s.claims.trim().as_bytes())
        );
        let key = keys
            .get(&s.key)
            .ok_or_else(|| format!("{}: key `{}` was not drawn", s.name, s.key))?;
        let mut sig = (key.sign_rs256)(input.as_bytes())?;
        if s.tamper == Tamper::Signature {
            let last = sig
                .last_mut()
                .ok_or_else(|| format!("{}: the signer returned no signature", s.name))?;
            *last ^= 0x01;
        }
        if tokens
            .insert(s.name.clone(), format!("{input}.{}", b64(&sig)))
            .is_some()
        {
            return Err(format!("`{}` names two tokens", s.name));
        }
    }
    Ok(Minted { tokens, keys })
}

impl std::fmt::Debug for Minted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Minted")
            .field("tokens", &self.tokens.keys().collect::<Vec<_>>())
            .field("keys", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Minted {
    /// The compact JWS of the token `name`.
    pub fn token(&self, name: &str) -> Option<&str> {
        self.tokens.get(name).map(String::as_str)
    }

    /// The JWKS document serving `keys`, in order.
    pub fn jwks(&self, keys: &[&str]) -> Result<String, String> {
        let mut out = String::from(r#"{"keys":["#);
        for (i, name) in keys.iter().enumerate() {
            let key = self
                .keys
                .get(*name)
                .ok_or_else(|| format!("{{jwks:..}}: key `{name}` was not drawn"))?;
            let (n, e) = pkcs1_components(&key.public_pkcs1)?;
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"kty":"RSA","kid":"{name}","use":"sig","alg":"RS256","n":"{}","e":"{}"}}"#,
                b64(n),
                b64(e)
            ));
        }
        out.push_str("]}");
        Ok(out)
    }
}

/// `text` with every `{jwt:<name>}` and `{jwks:<keys>}` replaced from `minted`. An unknown name is an error.
pub fn render(text: &str, minted: &Minted) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let jwt = rest.find("{jwt:");
        let jwks = rest.find("{jwks:");
        let (at, open) = match (jwt, jwks) {
            (None, None) => break,
            (Some(a), None) => (a, "{jwt:"),
            (None, Some(b)) => (b, "{jwks:"),
            (Some(a), Some(b)) if a < b => (a, "{jwt:"),
            (_, Some(b)) => (b, "{jwks:"),
        };
        out.push_str(&rest[..at]);
        let after = &rest[at + open.len()..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("a `{open}` placeholder has no closing `}}`"))?;
        let body = &after[..end];
        if open == "{jwt:" {
            out.push_str(
                minted
                    .token(body)
                    .ok_or_else(|| format!("{{jwt:{body}}}: no token is named `{body}`"))?,
            );
        } else {
            let keys: Vec<&str> = body.split(',').collect();
            out.push_str(&minted.jwks(&keys)?);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// The big-endian modulus and exponent of a PKCS#1 `RSAPublicKey` DER (`SEQUENCE { INTEGER n, INTEGER e }`),
/// without the sign byte DER prefixes to a high-bit integer.
pub fn pkcs1_components(der: &[u8]) -> Result<(&[u8], &[u8]), String> {
    fn tlv(at: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
        let bad = || format!("an RSAPublicKey DER: expected tag {tag:#04x}");
        let (&t, rest) = at.split_first().ok_or_else(bad)?;
        if t != tag {
            return Err(bad());
        }
        let (&first, rest) = rest.split_first().ok_or_else(bad)?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return Err(bad());
            }
            let (bytes, rest) = rest.split_at(n);
            (
                bytes
                    .iter()
                    .fold(0usize, |acc, &b| (acc << 8) | usize::from(b)),
                rest,
            )
        };
        if rest.len() < len {
            return Err(bad());
        }
        Ok(rest.split_at(len))
    }
    fn unsigned(int: &[u8]) -> &[u8] {
        match int {
            [0, rest @ ..] if !rest.is_empty() => rest,
            other => other,
        }
    }
    let (seq, _) = tlv(der, 0x30)?;
    let (n, rest) = tlv(seq, 0x02)?;
    let (e, _) = tlv(rest, 0x02)?;
    Ok((unsigned(n), unsigned(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in signer: a fixed public key and a "signature" that is the message's length and last byte, enough
    /// to see the structure; the hosts' tests verify real RS256 signatures over their own backends. The DER is
    /// SEQUENCE { INTEGER 0x00c3 (high bit, sign-prefixed), INTEGER 0x010001 }.
    const FAKE_DER: [u8; 11] = [
        0x30, 0x09, 0x02, 0x02, 0x00, 0xc3, 0x02, 0x03, 0x01, 0x00, 0x01,
    ];

    fn fake() -> Key {
        Key {
            public_pkcs1: FAKE_DER.to_vec(),
            sign_rs256: Box::new(|msg: &[u8]| -> Result<Vec<u8>, String> {
                Ok(vec![msg.len() as u8, *msg.last().unwrap_or(&0)])
            }),
        }
    }

    fn spec(name: &str, key: &str, tamper: Tamper) -> Spec {
        Spec {
            name: name.into(),
            key: key.into(),
            header: None,
            claims: r#"{"sub":"u"}"#.into(),
            tamper,
        }
    }

    fn draw_count(n: &mut usize) -> impl FnMut(&str) -> Result<Key, String> + '_ {
        move |_| {
            *n += 1;
            Ok(fake())
        }
    }

    #[test]
    fn a_token_is_header_claims_and_signature_and_each_key_is_drawn_once() {
        let mut drawn = 0;
        let specs = [
            spec("good", "k1", Tamper::None),
            spec("bad", "k1", Tamper::Signature),
            spec("stale", "k9", Tamper::None),
        ];
        let m = mint(&specs, &["k1".into()], &mut draw_count(&mut drawn)).unwrap();
        assert_eq!(drawn, 2, "k1 and k9, once each");
        let good = m.token("good").unwrap();
        let parts: Vec<&str> = good.split('.').collect();
        assert_eq!(parts.len(), 3);
        let dec = |s: &str| {
            String::from_utf8(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(s)
                    .unwrap(),
            )
            .unwrap()
        };
        assert_eq!(dec(parts[0]), r#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#);
        assert_eq!(dec(parts[1]), r#"{"sub":"u"}"#);
        let bad = m.token("bad").unwrap();
        assert_eq!(
            bad.rsplit_once('.').unwrap().0,
            good.rsplit_once('.').unwrap().0
        );
        assert_ne!(bad, good, "a tampered signature differs");
        assert!(dec(m.token("stale").unwrap().split('.').next().unwrap()).contains(r#""kid":"k9""#));
    }

    #[test]
    fn render_fills_tokens_and_the_served_keys_only() {
        let text = r#"body = '{jwks:k1}' header = "Bearer {jwt:good}""#;
        let served = served_keys(text).unwrap();
        assert_eq!(served, ["k1"]);
        let mut drawn = 0;
        let m = mint(
            &[
                spec("good", "k1", Tamper::None),
                spec("stale", "k9", Tamper::None),
            ],
            &served,
            &mut draw_count(&mut drawn),
        )
        .unwrap();
        let out = render(text, &m).unwrap();
        assert!(out.contains(r#"{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"ww","e":"AQAB"}]}"#), "{out}");
        assert!(out.contains(&format!("Bearer {}", m.token("good").unwrap())));
        assert!(
            !out.contains("k9"),
            "k9 signs a token but no placeholder serves it"
        );
    }

    #[test]
    fn unknown_names_and_bad_fixtures_are_errors() {
        let mut drawn = 0;
        let m = mint(
            &[spec("good", "k1", Tamper::None)],
            &[],
            &mut draw_count(&mut drawn),
        )
        .unwrap();
        assert!(render("{jwt:nope}", &m)
            .unwrap_err()
            .contains("no token is named `nope`"));
        assert!(render("{jwks:k2}", &m)
            .unwrap_err()
            .contains("key `k2` was not drawn"));
        assert!(render("{jwt:good", &m).unwrap_err().contains("no closing"));
        let mut twice = vec![spec("a", "k1", Tamper::None), spec("a", "k1", Tamper::None)];
        assert!(mint(&twice, &[], &mut draw_count(&mut drawn))
            .unwrap_err()
            .contains("names two tokens"));
        twice[1].name = "b".into();
        twice[1].claims = "[1]".into();
        assert!(mint(&twice, &[], &mut draw_count(&mut drawn))
            .unwrap_err()
            .contains("claims must be a JSON object"));
        assert!(Tamper::parse(Some("header")).is_err());
        assert!(served_keys("{jwks:k 1}").is_err());
    }

    #[test]
    fn an_rsa_public_key_der_gives_its_unsigned_modulus_and_exponent() {
        let der = FAKE_DER;
        let (n, e) = pkcs1_components(&der).unwrap();
        assert_eq!(n, [0xc3]);
        assert_eq!(e, [0x01, 0x00, 0x01]);
        assert!(pkcs1_components(&der[..5]).is_err());
        assert!(pkcs1_components(&[0x31, 0x00]).is_err());
    }
}
