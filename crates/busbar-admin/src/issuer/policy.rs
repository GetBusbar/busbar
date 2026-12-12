// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Who may hold a `client_id` (rc1's `policy`, `confusables` and `issuer.clients`): open RFC 7591 registration that
//! refuses a client naming itself as the deployment or asking for an unsafe redirect, and the operator-provisioned
//! `private_key_jwt` clients the block declares.

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::yaml::prelude::*;
use oauth_as::client::{Client, ClientAuth, ClientId};
use oauth_as::client_assertion::AssertionKeys;
use oauth_as::grant::GrantType;
use oauth_as::jwt::{EcCurve, Jwk, JwsAlg};
use oauth_as::registration::{RegistrationAttempt, RegistrationDecision, RegistrationPolicy};
use oauth_as::scope::ScopeSet;

/// rc1's open registration: any client may register, except one whose name reads as the deployment's, or one
/// naming a redirect a browser could be sent off-site or in the clear by.
pub(super) struct OpenRegistration;

impl RegistrationPolicy for OpenRegistration {
    fn authorize(&self, attempt: &RegistrationAttempt<'_>) -> RegistrationDecision {
        let meta = attempt.metadata;
        let named = meta.client_name.as_deref().is_some_and(impersonates);
        if named || !meta.redirect_uris.iter().all(|uri| safe_redirect(uri)) {
            return RegistrationDecision::Deny;
        }
        RegistrationDecision::Allow
    }
}

/// Whether `name`'s skeleton (NFKD, confusables to their prototype, marks and invisibles dropped, lowercased)
/// contains `busbar`.
pub(super) fn impersonates(name: &str) -> bool {
    use unicode_normalization::char::is_combining_mark;
    use unicode_normalization::UnicodeNormalization as _;
    let mut skeleton = String::with_capacity(name.len());
    for c in name.nfkd() {
        if let Some(prototype) = prototype(c) {
            skeleton.push_str(prototype);
            continue;
        }
        if is_combining_mark(c) || draws_nothing(c) {
            continue;
        }
        for lower in c.to_lowercase() {
            match prototype(lower) {
                Some(prototype) => skeleton.push_str(prototype),
                None => skeleton.push(lower),
            }
        }
    }
    skeleton.contains("busbar")
}

fn prototype(c: char) -> Option<&'static str> {
    PROTOTYPES
        .iter()
        .find(|(_, sources)| sources.contains(c))
        .map(|(prototype, _)| *prototype)
}

/// A character that draws nothing (default-ignorable): skipped in a skeleton.
fn draws_nothing(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// rc1's safe redirect: https anywhere, http only to a loopback IP (RFC 8252), never with userinfo; or a private-use
/// scheme in reverse-domain form.
pub(super) fn safe_redirect(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once(':') else {
        return false;
    };
    let (https, plain) = (
        scheme.eq_ignore_ascii_case("https"),
        scheme.eq_ignore_ascii_case("http"),
    );
    if https || plain {
        let Some(authority) = value
            .parse::<http::Uri>()
            .ok()
            .and_then(|u| u.authority().cloned())
        else {
            return false;
        };
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let loopback = host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        return !authority.as_str().contains('@') && !host.is_empty() && (https || loopback);
    }
    scheme.contains('.')
        && scheme.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// One `issuer.clients:` entry, judged.
pub(super) struct Provisioned {
    client_id: String,
    redirect_uris: Vec<String>,
    device: bool,
    alg: JwsAlg,
    keys: Vec<Jwk>,
}

const CLIENT_FIELDS: [&str; 4] = ["client_id", "redirect_uris", "device_authorization", "jwks"];

/// `issuer.clients:` as written, each entry judged in rc1's words (`AsCfgError::StaticClient`).
pub(super) fn clients(value: Option<&Value>) -> Result<Vec<Provisioned>, String> {
    let mut out: Vec<Provisioned> = Vec::new();
    let Some(entries) = value.filter(|v| !v.is_null()) else {
        return Ok(out);
    };
    let entries = entries
        .as_sequence()
        .ok_or_else(|| "issuer.clients: invalid type, expected a sequence".to_owned())?;
    for entry in entries {
        for (key, _) in entry.as_mapping().into_iter().flatten() {
            let name = key.as_str().unwrap_or_default();
            if !CLIENT_FIELDS.contains(&name) {
                return Err(format!(
                    "issuer.clients: unknown field `{name}`, expected one of `client_id`, `redirect_uris`, \
                     `device_authorization`, `jwks`"
                ));
            }
        }
        let client_id = entry
            .get("client_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let refuse = |why: &str| format!("issuer.clients entry `{client_id}`: {why}");
        if client_id.is_empty() {
            return Err(refuse("client_id is empty"));
        }
        if out.iter().any(|c| c.client_id == client_id) {
            return Err(refuse("the client_id is declared twice"));
        }
        let redirect_uris: Vec<String> = entry
            .get("redirect_uris")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .map(|u| u.as_str().unwrap_or_default().to_owned())
            .collect();
        let device = entry
            .get("device_authorization")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if redirect_uris.is_empty() && !device {
            return Err(refuse(
                "redirect_uris is empty; the authorization code has nowhere to go",
            ));
        }
        if redirect_uris
            .iter()
            .any(|u| !absolute(u) || u.contains('#'))
        {
            return Err(refuse(
                "every redirect_uri must be an absolute http(s) URL with no fragment",
            ));
        }
        let jwks = entry
            .get("jwks")
            .and_then(|j| j.get("keys"))
            .and_then(Value::as_sequence);
        let jwks: Vec<&Value> = jwks.into_iter().flatten().collect();
        let Some(first) = jwks.first().copied() else {
            return Err(refuse(
                "jwks.keys is empty; a private_key_jwt client needs a key",
            ));
        };
        let field =
            |key: &Value, name: &str| key.get(name).and_then(Value::as_str).map(str::to_owned);
        let kty = field(first, "kty").unwrap_or_default();
        let mut keys = Vec::new();
        for key in jwks.iter().copied() {
            if field(key, "kty").as_deref() != Some(kty.as_str()) {
                return Err(refuse(
                    "a client's keys must share one algorithm: all EC (ES256) or all RSA (PS256)",
                ));
            }
            if key.get("d").is_some() {
                return Err(refuse(
                    "a jwks key carries `d`, a PRIVATE key. Configure the public half only; the private key stays \
                     with the client",
                ));
            }
            keys.push(public_jwk(&kty, &|name| field(key, name)).map_err(refuse)?);
        }
        let alg = if kty == "RSA" {
            JwsAlg::Ps256
        } else {
            JwsAlg::Es256
        };
        out.push(Provisioned {
            client_id: client_id.to_owned(),
            redirect_uris,
            device,
            alg,
            keys,
        });
    }
    Ok(out)
}

/// An absolute `http(s)` URL with a host.
fn absolute(uri: &str) -> bool {
    let scheme = uri.split_once("://").map(|(s, _)| s);
    matches!(scheme, Some("http" | "https"))
        && !uri.contains('\\')
        && uri
            .parse::<http::Uri>()
            .ok()
            .and_then(|u| u.host().map(str::is_empty))
            == Some(false)
}

/// One PUBLIC key: EC P-256 for ES256 or RSA (2048 bits at least) for PS256, rc1's checks and words.
fn public_jwk(kty: &str, field: &dyn Fn(&str) -> Option<String>) -> Result<Jwk, &'static str> {
    let decoded = |name: &str| field(name).and_then(|v| codec::base64url_decode(v.as_bytes()));
    let kid = field("kid");
    match kty {
        "EC" => {
            if field("crv").as_deref() != Some("P-256") {
                return Err("an EC key must be P-256 (ES256)");
            }
            if field("alg").is_some_and(|alg| alg != "ES256") {
                return Err("an EC key's `alg`, when given, must be ES256");
            }
            let coordinate = |c: &str| decoded(c).is_some_and(|b| b.len() == 32);
            if !coordinate("x") || !coordinate("y") {
                return Err("a P-256 coordinate (`x`, `y`) is 32 bytes of unpadded base64url");
            }
            Ok(Jwk::Ec {
                crv: EcCurve::P256,
                x: field("x").unwrap_or_default(),
                y: field("y").unwrap_or_default(),
                kid,
            })
        }
        "RSA" => {
            if field("alg").is_some_and(|alg| alg != "PS256") {
                return Err("an RSA key's `alg`, when given, must be PS256");
            }
            let modulus = decoded("n").map(|n| n.to_vec()).unwrap_or_default();
            let significant: &[u8] = match modulus.iter().position(|b| *b != 0) {
                Some(at) => modulus.get(at..).unwrap_or_default(),
                None => &[],
            };
            let bits = significant.first().map_or(0, |top| {
                significant.len() * 8 - top.leading_zeros() as usize
            });
            if bits < 2048 {
                return Err(
                    "an RSA modulus (`n`) must be at least 2048 bits of unpadded base64url",
                );
            }
            if decoded("e").is_none_or(|e| e.iter().all(|b| *b == 0)) {
                return Err("an RSA key carries its public exponent (`e`)");
            }
            Ok(Jwk::Rsa {
                n: field("n").unwrap_or_default(),
                e: field("e").unwrap_or_default(),
                kid,
            })
        }
        _ => Err("only EC P-256 (ES256) and RSA (PS256) keys are accepted"),
    }
}

/// The provisioned clients as the library holds them: confidential `private_key_jwt`, granted at most `ceiling`.
pub(super) fn provisioned(clients: &[Provisioned], ceiling: &ScopeSet) -> Vec<Client> {
    clients
        .iter()
        .map(|c| {
            let mut grants = vec![GrantType::RefreshToken];
            if !c.redirect_uris.is_empty() {
                grants.push(GrantType::AuthorizationCode);
            }
            if c.device {
                grants.push(GrantType::DeviceCode);
            }
            Client {
                client_id: ClientId::new(&c.client_id),
                auth: ClientAuth::ConfidentialAssertion {
                    keys: AssertionKeys::PublicKeys {
                        alg: c.alg,
                        keys: c.keys.clone(),
                    },
                },
                grant_types: grants,
                redirect_uris: c.redirect_uris.clone(),
                allowed_scopes: ceiling.clone(),
                default_scopes: ceiling.clone(),
                name: Some(c.client_id.clone()),
                registration: None,
            }
        })
        .collect()
}

/// The confusables whose prototype can spell `busbar` (Unicode TR39 `confusables.txt`, rc1's table): each prototype
/// and every source character that reads as it.
const PROTOTYPES: [(&str, &str); 12] = [
    (
        "b",
        "\u{0184}\u{0392}\u{0412}\u{042C}\u{07D5}\u{13CF}\u{13F4}\u{1472}\u{15AF}\u{15F7}\
         \u{212C}\u{2C82}\u{A4D0}\u{A557}\u{A7B4}\u{FF22}\u{FF42}\u{10282}\u{102A1}\u{10301}\
         \u{1031C}\u{16EB6}\u{1CCD7}\u{1D207}\u{1D401}\u{1D41B}\u{1D435}\u{1D44F}\u{1D469}\u{1D483}\
         \u{1D4B7}\u{1D4D1}\u{1D4EB}\u{1D505}\u{1D51F}\u{1D539}\u{1D553}\u{1D56D}\u{1D587}\u{1D5A1}\
         \u{1D5BB}\u{1D5D5}\u{1D5EF}\u{1D609}\u{1D623}\u{1D63D}\u{1D657}\u{1D671}\u{1D68B}\u{1D6A9}\
         \u{1D6E3}\u{1D71D}\u{1D757}\u{1D791}",
    ),
    (
        "r",
        "\u{01A6}\u{024C}\u{0433}\u{13A1}\u{13D2}\u{1587}\u{1D26}\u{211B}\u{211C}\u{211D}\
         \u{2C85}\u{A4E3}\u{AB47}\u{AB48}\u{AB81}\u{FF32}\u{FF52}\u{104B4}\u{16A19}\u{16F35}\
         \u{1CCE7}\u{1D216}\u{1D411}\u{1D42B}\u{1D445}\u{1D45F}\u{1D479}\u{1D493}\u{1D4C7}\u{1D4E1}\
         \u{1D4FB}\u{1D52F}\u{1D563}\u{1D57D}\u{1D597}\u{1D5B1}\u{1D5CB}\u{1D5E5}\u{1D5FF}\u{1D619}\
         \u{1D633}\u{1D64D}\u{1D667}\u{1D681}\u{1D69B}",
    ),
    (
        "s",
        "\u{01BD}\u{0405}\u{0455}\u{054F}\u{0D1F}\u{10BD}\u{10FD}\u{13D5}\u{13DA}\u{1CBD}\
         \u{A4E2}\u{A576}\u{A731}\u{ABAA}\u{FF33}\u{FF53}\u{10296}\u{10420}\u{10448}\u{118C1}\
         \u{16AD6}\u{16F3A}\u{1CCE8}\u{1D412}\u{1D42C}\u{1D446}\u{1D460}\u{1D47A}\u{1D494}\u{1D4AE}\
         \u{1D4C8}\u{1D4E2}\u{1D4FC}\u{1D516}\u{1D530}\u{1D54A}\u{1D564}\u{1D57E}\u{1D598}\u{1D5B2}\
         \u{1D5CC}\u{1D5E6}\u{1D600}\u{1D61A}\u{1D634}\u{1D64E}\u{1D668}\u{1D682}\u{1D69C}",
    ),
    (
        "a",
        "\u{0251}\u{0391}\u{03B1}\u{0410}\u{0430}\u{13AA}\u{15C5}\u{237A}\u{A4EE}\u{AB64}\
         \u{FF21}\u{FF41}\u{102A0}\u{16F40}\u{1CCD6}\u{1D400}\u{1D41A}\u{1D434}\u{1D44E}\u{1D468}\
         \u{1D482}\u{1D49C}\u{1D4B6}\u{1D4D0}\u{1D4EA}\u{1D504}\u{1D51E}\u{1D538}\u{1D552}\u{1D56C}\
         \u{1D586}\u{1D5A0}\u{1D5BA}\u{1D5D4}\u{1D5EE}\u{1D608}\u{1D622}\u{1D63C}\u{1D656}\u{1D670}\
         \u{1D68A}\u{1D6A8}\u{1D6C2}\u{1D6E2}\u{1D6FC}\u{1D71C}\u{1D736}\u{1D756}\u{1D770}\u{1D790}\
         \u{1D7AA}\u{1DF5A}\u{1DF6A}",
    ),
    (
        "u",
        "\u{028B}\u{03C5}\u{054D}\u{057D}\u{1200}\u{144C}\u{1D1C}\u{222A}\u{22C3}\u{A4F4}\
         \u{A79F}\u{AB4E}\u{AB52}\u{FF35}\u{FF55}\u{104CE}\u{104F6}\u{118B8}\u{118D8}\u{16F42}\
         \u{1CCEA}\u{1D414}\u{1D42E}\u{1D448}\u{1D462}\u{1D47C}\u{1D496}\u{1D4B0}\u{1D4CA}\u{1D4E4}\
         \u{1D4FE}\u{1D518}\u{1D532}\u{1D54C}\u{1D566}\u{1D580}\u{1D59A}\u{1D5B4}\u{1D5CE}\u{1D5E8}\
         \u{1D602}\u{1D61C}\u{1D636}\u{1D650}\u{1D66A}\u{1D684}\u{1D69E}\u{1D6D6}\u{1D710}\u{1D74A}\
         \u{1D784}\u{1D7BE}",
    ),
    ("rs", "\u{20A8}"),
    ("au", "\u{3373}\u{A736}\u{A737}"),
    ("bar", "\u{3374}"),
    ("sr", "\u{33DB}"),
    ("aa", "\u{A732}\u{A733}"),
    ("ar", "\u{1F707}"),
    ("sss", "\u{1F75C}"),
];
