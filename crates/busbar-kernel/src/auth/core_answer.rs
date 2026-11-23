// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's own answer to a refusal: one shape, written by core, for every row of the refusal table
//! whose body core writes and for any row a plane could not render. The 401 is the one answer an
//! unverified caller receives on every route and on none: the same status, the same body bytes,
//! and a `WWW-Authenticate` header (HTTP requires one on a 401). A route whose plane declares it
//! renders every refusal there (D_REFUSAL_ENVELOPE) has the body in its wire format ([`in_wire_format`]),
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

pub(crate) const CONTENT_TYPE: &[u8] = b"content-type";
pub(crate) const JSON: &[u8] = b"application/json";
pub(crate) const WWW_AUTHENTICATE: &[u8] = b"www-authenticate";
pub(crate) const RETRY_AFTER: &[u8] = b"retry-after";
pub(crate) const ALLOW: &[u8] = b"allow";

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
        Refusal::ScopeDenied => "insufficient_scope",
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
    let mut out = Vec::with_capacity(40 + word.len() + text.len());
    out.extend_from_slice(b"{\"error\":{\"code\":\"");
    escape_into(&mut out, word);
    out.extend_from_slice(b"\",\"message\":\"");
    escape_into(&mut out, text);
    out.extend_from_slice(b"\"}}");
    out
}

/// The `Allow` value of a methods mask: the methods it holds, in the vocabulary's order.
pub fn allow_value(methods: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for (bit, name) in [
        (METHOD_GET, "GET"),
        (METHOD_HEAD, "HEAD"),
        (METHOD_POST, "POST"),
        (METHOD_PUT, "PUT"),
        (METHOD_PATCH, "PATCH"),
        (METHOD_DELETE, "DELETE"),
    ] {
        if methods & bit != 0 {
            if !out.is_empty() {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(name.as_bytes());
        }
    }
    out
}

/// Whether `refusal` answers a credential that was presented and rejected (RFC 6750 §3.1
/// `invalid_token`), as opposed to a request that presented none (no `error` at all).
pub(crate) const fn rejected(refusal: Refusal) -> bool {
    matches!(
        refusal,
        Refusal::Unverified { presented: true } | Refusal::DigestMismatch
    )
}

/// Core's answer to `refusal`. `text`: the row's own text when it has one, else the text built
/// where the row was decided (the group and window of a limit). `challenge`: the route's declared
/// challenge; used only by a row that sends one. Written out of line: an answer is only ever a
/// refusal (`cold::auth::answer`).
pub fn answer(refusal: Refusal, row: &Row, text: &str, challenge: Option<&str>) -> CoreAnswer {
    crate::cold::auth::answer::core_answer(refusal, row, text, challenge)
}

/// The `WWW-Authenticate` value core answers `refusal` with on a route whose declared challenge is
/// `challenge`, whoever writes the body: `None` when its row sends none. A plane-rendered 403 for
/// a key without the grant carries these bytes, the same as core's own answer.
pub fn challenge_field(refusal: Refusal, challenge: Option<&str>) -> Option<Vec<u8>> {
    crate::cold::auth::answer::challenge_field(refusal, &refusal.row(true), challenge)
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

/// `core` (core's answer to `refusal`) in a route's wire format: `rendered` is the route's plane
/// rendering the same row (D_REFUSAL_ENVELOPE). The body, its content type and the wire format's own
/// head fields are the plane's; the challenge and every header the row fixes stay core's, so every
/// unverified caller of the route is given one answer whoever writes the body. The status is
/// core's, except that an unverified caller's refusal wears the status its wire format documents for
/// one when that is a 4xx (one upstream API's 403): the refusal stays a refusal, decided by core. A
/// rendering of any other status, with no body, or holding anything but its head, body pieces and
/// the end is not used: `core` is returned as is.
#[must_use]
pub fn in_wire_format(core: CoreAnswer, refusal: Refusal, rendered: Vec<ToClient>) -> CoreAnswer {
    let mut items = rendered.into_iter();
    let Some(ToClient::Head { status, fields }) = items.next() else {
        return core;
    };
    let unverified = matches!(
        refusal,
        Refusal::Unverified { .. } | Refusal::DigestMismatch
    );
    if status != core.status && !(unverified && (400..500).contains(&status)) {
        return core;
    }
    let mut body = Vec::new();
    for item in items {
        match item {
            ToClient::Body(piece) => body.extend_from_slice(&piece),
            ToClient::End => {}
            ToClient::Head { .. } | ToClient::Msg { .. } | ToClient::Trailers(_) => return core,
        }
    }
    if body.is_empty() {
        return core;
    }
    let mut answer = core;
    for (name, value) in fields {
        match answer
            .fields
            .iter_mut()
            .find(|(fixed, _)| fixed.eq_ignore_ascii_case(&name))
        {
            // The body's content type is the plane's; every other header the row fixes is core's.
            Some((fixed, fixed_value)) if fixed.eq_ignore_ascii_case(CONTENT_TYPE) => {
                *fixed_value = value;
            }
            Some(_) => {}
            None => answer.fields.push((name, value)),
        }
    }
    answer.status = status;
    answer.body = body;
    answer
}

/// The `ClientRefusal` a row records and hands a plane to render. `text`: the words of a row that
/// has none of its own, fixed in the program like the row's own, so the record copies neither.
pub fn client_refusal(row: &Row, text: &'static str) -> crate::refusal::ClientRefusal {
    crate::refusal::ClientRefusal {
        status: row.status,
        code: row.code,
        text: std::borrow::Cow::Borrowed(row.text.unwrap_or(text)),
    }
}
