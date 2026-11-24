// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE I/O AUTH (D-AUTH-VERIFY-IO): the smallest image that verifies with `verify_io` (M_VERIFY_IO), the
//! method the shipping enterprise images implement (busbar-auth-scim, busbar-auth-entra,
//! busbar-auth-google-workspace). It holds the host to the verify_io request exactly: Q_METHOD, Q_PATH, Q_QUERY,
//! Q_AUTHORITY, PAIR* (headers), Q_PEER, Q_TLS_CERT, Q_BODY, Q_ISSUED? (only on the second call after an
//! ISSUED_WANTED lookup), then FACT(F_NOW_S), in that order and nothing else. A request out of that order is
//! REFUSED SECURITY_CHECK, so a host that drops, reorders or adds a record fails every identity case.
//!
//! The scheme. No `authorization` header: REFUSED NOT_MINE. `Bearer <token>` equal to the configured token: an
//! identity whose subject spells every request field the image read (`subject|method|authority|path|query|peer|
//! <tls bytes>|<body bytes>|now_s`), so the one subject proves each record arrived where it belongs.
//! `Issued <id>:<secret>`: without Q_ISSUED, ISSUED_WANTED `<id>`; with Q_ISSUED, the subject `issued:<id>` when
//! the looked-up credential equals `<secret>`, else REFUSED BAD_CREDENTIAL. Anything else: REFUSED BAD_CREDENTIAL.

use std::collections::HashMap;

use busbar_plugin_abi::auth::{self, IssuedShapeRec};
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{ct_eq, Host};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag as record, FactRec, Full, Nested, Records, Reply, Writer};
use busbar_plugin_abi::Auth;

/// The issued-credential kind this image may look up.
pub const KIND: &str = "ref-io-key";

/// The reference I/O auth: one bearer token, one subject.
pub struct RefAuthIo {
    token: Vec<u8>,
    subject: String,
}

fn read(config: &[u8]) -> Result<(Vec<u8>, String), Fail> {
    let mut bag =
        busbar_contract::json::parse::<HashMap<String, String>>(config).map_err(|_| {
            Fail::refused_because(
                R_CONFIG,
                "config must be {\"token\": text, \"subject\": text}",
            )
        })?;
    match (bag.remove("token"), bag.remove("subject")) {
        (Some(token), Some(subject))
            if !token.is_empty() && !subject.is_empty() && bag.is_empty() =>
        {
            Ok((token.into_bytes(), subject))
        }
        _ => Err(Fail::refused_because(
            R_CONFIG,
            "config must be {\"token\": text, \"subject\": text}, both non-empty",
        )),
    }
}

fn shape_texts(w: &mut Nested<'_>) -> Result<(), Full> {
    for text in [
        "RIO",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    ] {
        w.put_text(record::TEXT, text)?;
    }
    Ok(())
}

/// One verify_io request, read in the order the contract states.
#[derive(Default)]
struct Request<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    authority: &'a str,
    authorization: Option<&'a [u8]>,
    peer: &'a str,
    tls_len: usize,
    body_len: usize,
    issued: Option<&'a [u8]>,
    now_s: u64,
}

/// The position of each record in the verify_io request; PAIR may repeat at its place, Q_ISSUED may be absent.
fn place(tag: u16) -> Option<u8> {
    Some(match tag {
        auth::tag::Q_METHOD => 0,
        auth::tag::Q_PATH => 1,
        auth::tag::Q_QUERY => 2,
        auth::tag::Q_AUTHORITY => 3,
        record::PAIR => 4,
        auth::tag::Q_PEER => 5,
        auth::tag::Q_TLS_CERT => 6,
        auth::tag::Q_BODY => 7,
        auth::tag::Q_ISSUED => 8,
        record::FACT => 9,
        _ => return None,
    })
}

fn parse(bytes: &[u8]) -> Result<Request<'_>, Fail> {
    let out_of_order = || Fail::refused(auth::SECURITY_CHECK);
    let mut req = Request::default();
    let mut at: Option<u8> = None;
    let mut seen = [false; 10];
    for rec in Records::new(bytes) {
        let rec = rec.map_err(|_| out_of_order())?;
        let here = place(rec.tag).ok_or_else(out_of_order)?;
        // Strictly increasing, except PAIR after PAIR.
        if at.is_some_and(|before| here < before || (here == before && here != 4)) {
            return Err(out_of_order());
        }
        at = Some(here);
        seen[usize::from(here)] = true;
        match rec.tag {
            auth::tag::Q_METHOD => req.method = rec.text()?,
            auth::tag::Q_PATH => req.path = rec.text()?,
            auth::tag::Q_QUERY => req.query = rec.text()?,
            auth::tag::Q_AUTHORITY => req.authority = rec.text()?,
            record::PAIR => {
                let (name, value) = rec.pair()?;
                if name.eq_ignore_ascii_case("authorization") {
                    req.authorization = Some(value);
                }
            }
            auth::tag::Q_PEER => req.peer = rec.text()?,
            auth::tag::Q_TLS_CERT => req.tls_len = rec.body.len(),
            auth::tag::Q_BODY => req.body_len = rec.body.len(),
            auth::tag::Q_ISSUED => req.issued = Some(rec.body),
            _ => {
                let fact = rec.pod::<FactRec>()?;
                if fact.key != auth::F_NOW_S {
                    return Err(out_of_order());
                }
                req.now_s = fact.value;
            }
        }
    }
    // Every record but the repeatable PAIR and the optional Q_ISSUED is present, and FACT(F_NOW_S) closes it.
    let required = [0, 1, 2, 3, 5, 6, 7, 9];
    if !required.iter().all(|&p| seen[p]) || at != Some(9) {
        return Err(out_of_order());
    }
    Ok(req)
}

impl Open for RefAuthIo {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (token, subject) = config.with(read)?;
        Ok(RefAuthIo { token, subject })
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(
            r#"{"type":"object","required":["token","subject"],"additionalProperties":false,"properties":{"token":{"type":"string","minLength":1},"subject":{"type":"string","minLength":1}}}"#,
        );
        d.methods(auth::M_VERIFY_IO);
        d.facts(auth::FB_NEEDS_BODY);
        d.item_pod_nested(
            auth::tag::D_CARRIER,
            &auth::CarrierRec {
                place: auth::CF_HEADER,
                flags: 0,
            },
            |nested| nested.put_text(auth::tag::DC_FIELD, "authorization"),
        );
        d.item_text(auth::tag::D_ISSUED_KIND, KIND);
        d.item_pod_nested(
            auth::tag::D_ISSUED_SHAPE,
            &IssuedShapeRec {
                id_len: 20,
                secret_len: 32,
            },
            shape_texts,
        );
    }
}

impl Auth for RefAuthIo {
    async fn verify_io(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        req.with(|bytes| {
            let req = parse(bytes)?;
            let Some(presented) = req.authorization else {
                return Err(Fail::refused(auth::NOT_MINE));
            };
            let mut out = Reply::new();
            if let Some(token) = presented.strip_prefix(b"Bearer ") {
                if !ct_eq(token, &self.token) {
                    return Err(Fail::refused(auth::BAD_CREDENTIAL));
                }
                let subject = format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}|{}",
                    self.subject,
                    req.method,
                    req.authority,
                    req.path,
                    req.query,
                    req.peer,
                    req.tls_len,
                    req.body_len,
                    req.now_s
                );
                out.put_text(record::ID_SUBJECT, &subject)?;
                out.put_text(auth::tag::STRIP, "authorization")?;
                return Ok(out);
            }
            let Some(issued) = presented.strip_prefix(b"Issued ") else {
                return Err(Fail::refused(auth::BAD_CREDENTIAL));
            };
            let text =
                core::str::from_utf8(issued).map_err(|_| Fail::refused(auth::BAD_CREDENTIAL))?;
            let Some((id, secret)) = text.split_once(':') else {
                return Err(Fail::refused(auth::BAD_CREDENTIAL));
            };
            match req.issued {
                None => out.put_text(auth::tag::ISSUED_WANTED, id)?,
                Some(found) if ct_eq(found, secret.as_bytes()) => {
                    out.put_text(record::ID_SUBJECT, &format!("issued:{id}"))?;
                }
                Some(_) => return Err(Fail::refused(auth::BAD_CREDENTIAL)),
            }
            Ok(out)
        })
    }
}

busbar_plugin_abi::plugin!(Auth, RefAuthIo, former_names: "ref-auth-io", name: "reference-auth-io");
