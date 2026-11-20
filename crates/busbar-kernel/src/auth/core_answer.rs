// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's own answer to a refusal: one shape, written by core, for every row of the refusal table
//! whose body core writes and for any row a plane could not render. The 401 is the one answer an
//! unverified caller receives on every route and on none: the same status, the same body bytes,
//! and a `WWW-Authenticate` header (HTTP requires one on a 401). A route whose plane declares it
//! renders every refusal there (D_REFUSAL_ENVELOPE) has the body in its dialect ([`in_dialect`]),
//! still one body for every unverified caller of that route. Only that header's text can
//! differ: where a route's record declares the challenge its protocol's specification requires,
//! and, on a Bearer challenge, by RFC 6750 §3.1's `error="invalid_token"` when a credential was
//! presented and rejected (never which check rejected it).

use busbar_contract::route::{
    METHOD_DELETE, METHOD_GET, METHOD_HEAD, METHOD_PATCH, METHOD_POST, METHOD_PUT,
};

use super::admission_table::{Refusal, Row, TEXT_UNVERIFIED};
use crate::plane_driver::port_session::ToClient;
use crate::plane_driver::HeadFields;

/// The challenge of a 401 on a route that declares none, and on no route.
pub const GENERIC_CHALLENGE: &str = "Bearer";

const CONTENT_TYPE: &[u8] = b"content-type";
const JSON: &[u8] = b"application/json";
const WWW_AUTHENTICATE: &[u8] = b"www-authenticate";
const RETRY_AFTER: &[u8] = b"retry-after";
const ALLOW: &[u8] = b"allow";

/// A status, its head fields and its body, ready to be written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreAnswer {
    pub status: u16,
    pub fields: HeadFields,
    pub body: Vec<u8>,
}

impl CoreAnswer {
    /// The client items of this answer: its head, its body, the end.
    pub fn into_items(self) -> Vec<ToClient> {
        vec![
            ToClient::Head {
                status: self.status,
                fields: self.fields,
            },
            ToClient::Body(self.body),
            ToClient::End,
        ]
    }
}

/// The word a refusal carries in the body's `error.code`. It names the row's meaning, never which
/// check found it: a missing and a wrong credential share one word, as they share the body.
pub const fn word(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::GatewayFull
        | Refusal::Draining
        | Refusal::VerifierUnavailable
        | Refusal::MoneyUnavailable => "unavailable",
        Refusal::Unverified { .. } | Refusal::DigestMismatch => "authentication_required",
        Refusal::KeyDisabled => "key_disabled",
        Refusal::NoRoute => "not_found",
        Refusal::WrongMethod { .. } => "method_not_allowed",
        Refusal::BodyTooLarge => "request_too_large",
        Refusal::Trailers | Refusal::NotAnUpgrade | Refusal::Unpriced => "invalid_request",
        Refusal::ScopeDenied => "permission_denied",
        Refusal::GroupFrozen | Refusal::GroupUnknown => "policy",
        Refusal::InFlight | Refusal::Window { .. } => "rate_limited",
        Refusal::BudgetSpent { .. } => "budget_exhausted",
        Refusal::Replayed => "replayed",
        Refusal::NoUpgradeTransport => "unsupported",
    }
}

/// `text` as the inside of a JSON string.
fn escape_into(out: &mut Vec<u8>, text: &str) {
    for byte in text.bytes() {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0x0f)]);
            }
            _ => out.push(byte),
        }
    }
}

/// `{"error":{"code":"<word>","message":"<text>"}}`: the envelope the admin API already answers
/// in, so core has one error shape.
pub fn body(word: &str, text: &str) -> Vec<u8> {
    let mut out = b"{\"error\":{\"code\":\"".to_vec();
    out.reserve(24 + word.len() + text.len());
    escape_into(&mut out, word);
    out.extend_from_slice(b"\",\"message\":\"");
    escape_into(&mut out, text);
    out.extend_from_slice(b"\"}}");
    out
}

/// The `Allow` value of a methods mask: the methods it holds, in the vocabulary's order.
pub fn allow_value(methods: u32) -> Vec<u8> {
    let mut names = [
        (METHOD_GET, "GET"),
        (METHOD_HEAD, "HEAD"),
        (METHOD_POST, "POST"),
        (METHOD_PUT, "PUT"),
        (METHOD_PATCH, "PATCH"),
        (METHOD_DELETE, "DELETE"),
    ]
    .into_iter()
    .filter(|(bit, _)| methods & bit != 0)
    .map(|(_, name)| name);
    let Some(first) = names.next() else {
        return Vec::new();
    };
    let mut out = first.as_bytes().to_vec();
    for name in names {
        out.extend_from_slice(b", ");
        out.extend_from_slice(name.as_bytes());
    }
    out
}

/// The RFC 6750 §3.1 auth-param of a Bearer challenge to a request whose presented credential was
/// rejected. One code for every rejection, so it never says which check failed.
const INVALID_TOKEN: &[u8] = b"error=\"invalid_token\"";

/// Whether `refusal` answers a credential that was presented and rejected (RFC 6750 §3.1
/// `invalid_token`), as opposed to a request that presented none (no `error` at all).
const fn rejected(refusal: Refusal) -> bool {
    matches!(
        refusal,
        Refusal::Unverified { presented: true } | Refusal::DigestMismatch
    )
}

/// The `WWW-Authenticate` value of a 401: the declared challenge (core's generic one where the
/// route declares none). Where a presented credential was rejected and the challenge's scheme is
/// Bearer, `error="invalid_token"` is written as that challenge's first auth-param, ahead of the
/// declared ones (`resource_metadata`), so it belongs to the Bearer challenge however many the
/// text holds. A declared challenge never states a check itself (`route_record` refuses one that
/// does), so the parameter is never doubled. The `error` is the Bearer scheme's alone (RFC 6750
/// §3): a challenge in any other scheme is sent as declared.
fn challenge_value(declared: &str, rejected: bool) -> Vec<u8> {
    let (scheme, params) = declared.split_once(' ').unwrap_or((declared, ""));
    if !rejected || !scheme.eq_ignore_ascii_case("Bearer") {
        return declared.as_bytes().to_vec();
    }
    let params = params.trim_start_matches(' ');
    let mut out = scheme.as_bytes().to_vec();
    out.reserve(INVALID_TOKEN.len() + params.len() + 3);
    out.push(b' ');
    out.extend_from_slice(INVALID_TOKEN);
    if !params.is_empty() {
        out.extend_from_slice(b", ");
        out.extend_from_slice(params.as_bytes());
    }
    out
}

/// Core's answer to `refusal`. `text`: the row's own text when it has one, else the text built
/// where the row was decided (the group and window of a limit). `challenge`: the route's declared
/// challenge; used only by a row that sends one.
pub fn answer(refusal: Refusal, row: &Row, text: &str, challenge: Option<&str>) -> CoreAnswer {
    let mut fields: HeadFields = vec![(CONTENT_TYPE.to_vec(), JSON.to_vec())];
    if row.challenge {
        fields.push((
            WWW_AUTHENTICATE.to_vec(),
            challenge_value(challenge.unwrap_or(GENERIC_CHALLENGE), rejected(refusal)),
        ));
    }
    if let Some(seconds) = row.retry_after_s {
        fields.push((RETRY_AFTER.to_vec(), seconds.to_string().into_bytes()));
    }
    if let Some(methods) = row.allow {
        fields.push((ALLOW.to_vec(), allow_value(methods)));
    }
    CoreAnswer {
        status: row.status,
        fields,
        body: body(word(refusal), row.text.unwrap_or(text)),
    }
}

/// The one answer to a caller that is not verified. `presented` changes what core records and,
/// on a Bearer challenge, adds RFC 6750's `error="invalid_token"`; never the status or the body.
pub fn unverified(presented: bool, challenge: Option<&str>) -> CoreAnswer {
    let refusal = Refusal::Unverified { presented };
    answer(refusal, &refusal.row(false), TEXT_UNVERIFIED, challenge)
}

/// The record a plane renders for `refusal`, decided before its caller was verified, on a route
/// whose plane renders every refusal there (D_REFUSAL_ENVELOPE). A rejected credential is handed
/// over as an absent one: the plane is never told which check failed, so it cannot say it.
pub fn record_before_verification(refusal: Refusal) -> crate::refusal::ClientRefusal {
    let refusal = match refusal {
        Refusal::Unverified { .. } | Refusal::DigestMismatch => {
            Refusal::Unverified { presented: false }
        }
        other => other,
    };
    client_refusal(&refusal.row(false), "")
}

/// `core` with its body in a route's dialect: `rendered` is the route's plane rendering the same
/// row (D_REFUSAL_ENVELOPE). Only the body and its content type are the plane's; the status, the
/// challenge and the headers the row fixes stay core's, so every unverified caller of the route
/// is given one answer whoever writes the body. A rendering of another status, with no body, or
/// holding anything but its head, body pieces and the end is not used: `core` is returned as is.
#[must_use]
pub fn in_dialect(core: CoreAnswer, rendered: Vec<ToClient>) -> CoreAnswer {
    let mut items = rendered.into_iter();
    let Some(ToClient::Head { status, fields }) = items.next() else {
        return core;
    };
    if status != core.status {
        return core;
    }
    // The first body piece is the buffer the rest are appended to.
    let mut body: Option<Vec<u8>> = None;
    for item in items {
        match item {
            ToClient::Body(piece) => match body.as_mut() {
                Some(joined) => joined.extend_from_slice(&piece),
                None => body = Some(piece),
            },
            ToClient::End => {}
            ToClient::Head { .. } | ToClient::Msg { .. } | ToClient::Trailers(_) => return core,
        }
    }
    let Some(body) = body.filter(|joined| !joined.is_empty()) else {
        return core;
    };
    let content_type = fields
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(CONTENT_TYPE))
        .map(|(_, value)| value);
    let mut answer = core;
    if let Some(content_type) = content_type {
        if let Some((_, value)) = answer
            .fields
            .iter_mut()
            .find(|(name, _)| name.as_slice() == CONTENT_TYPE)
        {
            *value = content_type;
        }
    }
    answer.body = body;
    answer
}

/// The `ClientRefusal` a row records and hands a plane to render.
pub fn client_refusal(row: &Row, text: &str) -> crate::refusal::ClientRefusal {
    crate::refusal::ClientRefusal {
        status: row.status,
        code: row.code,
        text: match row.text {
            Some(fixed) => fixed.into(),
            None => text.to_owned().into(),
        },
    }
}
