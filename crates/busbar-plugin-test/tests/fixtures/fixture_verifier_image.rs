// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE FIXTURE VERIFIER: a neutral token-verifying `kind: auth` image for the engine's own tests. Core's admin,
//! custody and mint tests need *some* admitted identity provider that answers a verified subject, its groups, an
//! expiry and an audience; they prove core's behaviour (role bindings, admin scope, custody, ceilings), never a
//! vendor's. This image is that stand-in, and nothing more: it has no cryptography and no network, and it names no
//! product. It is never a row of dist/default and never in a release build (`scripts/test-libs.sh` builds it,
//! `BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB`).
//!
//! The credential is the `authorization` Bearer `fixture.<hex>`, where `<hex>` is the lowercase hex of the UTF-8 text
//! `issuer \n subject \n audience \n exp \n group \n group ...` (one field per line; `exp` in whole seconds). The
//! engine-side builder is `crates/busbar/src/tests/fixture_verifier.rs`.
//!
//! Settings (all text): `issuer`, `audience`, and optionally `outage`. The verdict, in the order a real verifier
//! decides it:
//! - no single Bearer, or one that does not start `fixture.`, or names another issuer: NOT_MINE (more than one
//!   Bearer: BAD_CREDENTIAL);
//! - `outage` set: KEYS_STALE (the verifier cannot reach what it judges with, so it gives no verdict);
//! - a malformed body or another audience: BAD_CREDENTIAL; an `exp` in the past (60 s skew): EXPIRED;
//! - otherwise the identity `fixture-v1:<hex of issuer>:<subject>`, its groups, and the expiry and audience facts.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use busbar_plugin_abi::auth::{self, tag as atag, AuthReq};
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag, Out, Writer};
use busbar_plugin_abi::Auth;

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
    if text.len() % 2 != 0 {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let bytes: Option<Vec<u8>> = text
        .as_bytes()
        .chunks_exact(2)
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
        let Some(body) = found.and_then(|token| token.strip_prefix(TOKEN_PREFIX)) else {
            return Err(Fail::refused(auth::NOT_MINE));
        };
        let Some(text) = unhex(body) else {
            return Err(Fail::refused(auth::NOT_MINE));
        };
        let mut lines = text.split('\n');
        let (Some(issuer), Some(subject), Some(audience), Some(exp)) =
            (lines.next(), lines.next(), lines.next(), lines.next())
        else {
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        };
        if issuer != self.issuer {
            return Err(Fail::refused(auth::NOT_MINE));
        }
        if self.outage {
            return Err(Fail::refused(auth::KEYS_STALE));
        }
        let Ok(exp) = exp.parse::<u64>() else {
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        };
        if subject.is_empty() || audience != self.audience {
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        }
        if exp.saturating_add(SKEW_SECS) <= req.now_s {
            return Err(Fail::refused(auth::EXPIRED));
        }
        out.put_text(
            tag::ID_SUBJECT,
            &format!("fixture-v1:{}:{subject}", hex(issuer)),
        )
        .map_err(Fail::from)?;
        for group in lines {
            out.put_text(tag::ID_GROUP, group).map_err(Fail::from)?;
        }
        out.put_fact(auth::F_EXPIRES_AT_S, exp)
            .map_err(Fail::from)?;
        out.put_fact(auth::VF_LIVE_UNTIL, exp).map_err(Fail::from)?;
        out.put_fact_text(auth::VF_AUDIENCE, audience)
            .map_err(Fail::from)?;
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Auth, FixtureVerifier, former_names: "claims-fixture", name: "fixture-verifier");
busbar_plugin_abi::export!(PLUGIN);
