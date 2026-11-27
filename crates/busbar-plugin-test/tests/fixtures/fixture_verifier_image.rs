// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE FIXTURE VERIFIER: a neutral token-verifying `kind: auth` image for the engine's own tests. Core's admin,
//! custody and mint tests need *some* admitted identity provider that answers a verified subject, its groups, an
//! expiry and an audience; they prove core's behaviour (role bindings, admin scope, custody, ceilings), never a
//! vendor's. This image is that stand-in, and nothing more: it has no cryptography and no network, and it names no
//! product. It is never a row of dist/default and never in a release build (`busbar-ci-checks test-libs` builds it,
//! `BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB`).
//!
//! The credential is the `authorization` Bearer, in one of two forms (the engine-side builder is
//! `crates/busbar/src/tests/fixture_verifier.rs`):
//! - the line form `fixture.<hex>`, where `<hex>` is the lowercase hex of the UTF-8 text
//!   `issuer \n subject \n audience \n exp \n group \n group ...` (one field per line; `exp` in whole seconds);
//! - the structured form, for tests of core's own bearer readers (the audience pre-filter and the key-binding check
//!   read a three-segment JWS shape, never its signature): `<b64url header>.<b64url claims>.<anything>`, the header
//!   `{"typ":"fixture"}`, the claims `iss`, `sub`, `aud`, `exp`, `groups` and any other claim core reads (a `cnf`).
//!   The third segment is never checked: there is no signature to check.
//!
//! Settings (all text): `issuer`, `audience`, and optionally `outage`. The verdict, in the order a real verifier
//! decides it:
//! - no single Bearer, or one in neither form, or one naming another issuer: NOT_MINE (more than one
//!   Bearer: BAD_CREDENTIAL);
//! - `outage` set: KEYS_STALE (the verifier cannot reach what it judges with, so it gives no verdict);
//! - a malformed body or another audience: BAD_CREDENTIAL; an `exp` in the past (60 s skew): EXPIRED;
//! - otherwise the identity `fixture-v1:<hex of issuer>:<subject>`, its groups, and the expiry and audience facts.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use busbar_plugin_sdk::auth::{self, tag as atag, AuthReq};
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag, Out, Writer};
use busbar_plugin_sdk::Auth;

/// The scheme prefix of the Bearer's token.
const TOKEN_PREFIX: &str = "fixture.";
/// The clock-skew tolerance on `exp`, in seconds.
const SKEW_SECS: u64 = 60;

/// One open instance: the issuer and audience it judges by, and whether it is in outage.
pub struct FixtureVerifier {
    issuer: String,
    audience: String,
    outage: bool,
}

fn read(config: &[u8]) -> Result<FixtureVerifier, Fail> {
    let refuse = || {
        Fail::refused_because(
            R_CONFIG,
            "settings must be {\"issuer\": text, \"audience\": text, \"outage\"?: text}",
        )
    };
    let mut bag =
        busbar_contract::json::parse::<HashMap<String, String>>(config).map_err(|_| refuse())?;
    match (bag.remove("issuer"), bag.remove("audience")) {
        (Some(issuer), Some(audience))
            if !issuer.is_empty() && !audience.is_empty() && bag.keys().all(|k| k == "outage") =>
        {
            Ok(FixtureVerifier {
                issuer,
                audience,
                outage: bag.contains_key("outage"),
            })
        }
        _ => Err(refuse()),
    }
}

fn unhex(text: &str) -> Option<String> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let bytes: Option<Vec<u8>> = text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect();
    String::from_utf8(bytes?).ok()
}

fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

/// A field value as header text: visible ASCII, space or tab.
fn header_text(value: &[u8]) -> Option<&str> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    std::str::from_utf8(value).ok()
}

/// The Bearer token of an `authorization` value, the scheme matched case-insensitively.
fn bearer_of_text(text: &str) -> Option<&str> {
    let (scheme, token) = text.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

impl Open for FixtureVerifier {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(read)
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_VERIFY).schema(
            r#"{"type":"object","required":["issuer","audience"],"additionalProperties":false,"properties":{"issuer":{"type":"string","minLength":1},"audience":{"type":"string","minLength":1},"outage":{"type":"string"}}}"#,
        );
        d.item_pod_nested(
            atag::D_CARRIER,
            &auth::CarrierRec {
                place: auth::CF_HEADER,
                flags: 0,
            },
            |carrier| {
                carrier.put_text(atag::DC_FIELD, "authorization")?;
                carrier.put_text(atag::DC_SCHEME, "Bearer")
            },
        );
    }
}

/// The `typ` a structured token's header names: the one header this fixture reads as its own.
const STRUCTURED_TYP: &str = "fixture";

/// What a presented token states, read but not yet judged: its issuer, subject, audience, `exp`
/// (`None` when it does not read as whole seconds) and groups.
struct Stated {
    issuer: String,
    subject: String,
    audience: String,
    exp: Option<u64>,
    groups: Vec<String>,
}

/// What reading a presented token comes to, before any judgement.
enum Reading {
    /// Not this fixture's credential.
    NotMine,
    /// This fixture's shape, but not readable as one.
    Malformed,
    /// Its statements.
    Stated(Stated),
}

/// The base64url (no padding) decoding of `text`, as a JWS segment is encoded.
fn unbase64url(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in text.bytes() {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The line form: `fixture.<hex of "issuer\nsubject\naudience\nexp\ngroup...">`.
fn read_lines(body: &str) -> Reading {
    let Some(text) = unhex(body) else {
        return Reading::NotMine;
    };
    let mut lines = text.split('\n');
    let (Some(issuer), Some(subject), Some(audience), Some(exp)) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Reading::Malformed;
    };
    Reading::Stated(Stated {
        issuer: issuer.to_owned(),
        subject: subject.to_owned(),
        audience: audience.to_owned(),
        exp: exp.parse::<u64>().ok(),
        groups: lines.map(str::to_owned).collect(),
    })
}

/// The structured form: a three-segment JWS shape `<header>.<claims>.<anything>`, each of the first
/// two base64url JSON, whose header names `"typ": "fixture"`. The claims are `iss`, `sub`, `aud` (one
/// text), `exp` (whole seconds) and `groups` (texts); any other claim (a `cnf`, say) is carried for
/// core to read and ignored here. The third segment is never checked: this fixture has no
/// cryptography, and it is the shape alone that core's own bearer readers (the audience pre-filter,
/// the key-binding check) look at.
fn read_structured(token: &str) -> Reading {
    use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Reading::NotMine;
    };
    let ours = unbase64url(header)
        .and_then(|bytes| json::parse_typed(&bytes).ok())
        .is_some_and(|header| header.get("typ").and_then(|t| t.as_str()) == Some(STRUCTURED_TYP));
    if !ours {
        return Reading::NotMine;
    }
    let Some(claims) = unbase64url(claims).and_then(|bytes| json::parse_typed(&bytes).ok()) else {
        return Reading::Malformed;
    };
    let text = |name: &str| claims.get(name).and_then(|v| v.as_str()).map(str::to_owned);
    let (Some(issuer), Some(subject), Some(audience)) = (text("iss"), text("sub"), text("aud"))
    else {
        return Reading::Malformed;
    };
    let mut groups = Vec::new();
    if let Some(listed) = claims.get("groups") {
        let Some(items) = listed.as_array() else {
            return Reading::Malformed;
        };
        for item in items.iter() {
            let Some(group) = item.as_str() else {
                return Reading::Malformed;
            };
            groups.push(group.to_owned());
        }
    }
    Reading::Stated(Stated {
        issuer,
        subject,
        audience,
        exp: claims.get("exp").and_then(|v| v.as_u64()),
        groups,
    })
}

impl Auth for FixtureVerifier {
    fn verify(&self, _h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let mut found: Option<&str> = None;
        for pair in req.headers.get() {
            if !pair.name.get().eq_ignore_ascii_case("authorization") {
                continue;
            }
            let Some(token) = header_text(pair.value.get()).and_then(bearer_of_text) else {
                continue;
            };
            if found.replace(token).is_some() {
                return Err(Fail::refused(auth::BAD_CREDENTIAL));
            }
        }
        let Some(token) = found else {
            return Err(Fail::refused(auth::NOT_MINE));
        };
        let reading = match token.strip_prefix(TOKEN_PREFIX) {
            Some(body) => read_lines(body),
            None => read_structured(token),
        };
        let stated = match reading {
            Reading::NotMine => return Err(Fail::refused(auth::NOT_MINE)),
            Reading::Malformed => return Err(Fail::refused(auth::BAD_CREDENTIAL)),
            Reading::Stated(stated) => stated,
        };
        if stated.issuer != self.issuer {
            return Err(Fail::refused(auth::NOT_MINE));
        }
        if self.outage {
            return Err(Fail::refused(auth::KEYS_STALE));
        }
        let Some(exp) = stated.exp else {
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        };
        if stated.subject.is_empty() || stated.audience != self.audience {
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        }
        if exp.saturating_add(SKEW_SECS) <= req.now_s {
            return Err(Fail::refused(auth::EXPIRED));
        }
        out.put_text(
            tag::ID_SUBJECT,
            &format!("fixture-v1:{}:{}", hex(&stated.issuer), stated.subject),
        )
        .map_err(Fail::from)?;
        for group in &stated.groups {
            out.put_text(tag::ID_GROUP, group).map_err(Fail::from)?;
        }
        out.put_fact(auth::F_EXPIRES_AT_S, exp)
            .map_err(Fail::from)?;
        out.put_fact(auth::VF_LIVE_UNTIL, exp).map_err(Fail::from)?;
        out.put_fact_text(auth::VF_AUDIENCE, &stated.audience)
            .map_err(Fail::from)?;
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Auth, FixtureVerifier, former_names: "claims-fixture", name: "fixture-verifier");
busbar_plugin_sdk::export!(PLUGIN);
