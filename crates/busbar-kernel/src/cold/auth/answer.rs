// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code for `auth::core_answer`: core's own answer to a refusal, its head fields and body,
//! written only when a request is refused.

use crate::auth::admission_table::{Refusal, Row};
use crate::auth::core_answer::{
    escape_into, rejected, word, CoreAnswer, ALLOW, CONTENT_TYPE, GENERIC_CHALLENGE, JSON,
    RETRY_AFTER, WWW_AUTHENTICATE,
};
use crate::plane_driver::port_session::ToClient;
use crate::plane_driver::HeadFields;
use busbar_contract::route::{
    METHOD_DELETE, METHOD_GET, METHOD_HEAD, METHOD_PATCH, METHOD_POST, METHOD_PUT,
};

/// The RFC 6750 §3.1 auth-param of a Bearer challenge to a request whose presented credential was
/// rejected. One code for every rejection, so it never says which check failed.
const INVALID_TOKEN: &[u8] = b"error=\"invalid_token\"";

/// The RFC 6750 §3.1 auth-param of a Bearer challenge to a verified key that holds no grant for
/// what the request names (row 10, owner rule 42).
const INSUFFICIENT_SCOPE: &[u8] = b"error=\"insufficient_scope\"";

/// The `error` auth-param `refusal`'s Bearer challenge carries, if any.
#[cold]
#[inline(never)]
const fn error_param(refusal: Refusal) -> Option<&'static [u8]> {
    if matches!(refusal, Refusal::ScopeDenied) {
        Some(INSUFFICIENT_SCOPE)
    } else if rejected(refusal) {
        Some(INVALID_TOKEN)
    } else {
        None
    }
}

/// The `WWW-Authenticate` value of a refusal whose row sends one: the declared challenge (core's
/// generic one where the route declares none). Where the refusal names an RFC 6750 §3.1 error (a
/// presented credential rejected: `invalid_token`; a verified key without the grant:
/// `insufficient_scope`) and the challenge's scheme is Bearer, that `error` is written as the
/// challenge's first auth-param, ahead of the declared ones (`resource_metadata`), so it belongs
/// to the Bearer challenge however many the text holds. A declared challenge never states a check
/// itself (`route_record` refuses one that does), so the parameter is never doubled. The `error`
/// is the Bearer scheme's alone (RFC 6750 §3): a 401 in any other scheme is sent as declared, and
/// a 403 in any other scheme sends no challenge (`None`), since that scheme names no
/// `insufficient_scope`.
#[cold]
#[inline(never)]
pub(crate) fn challenge_value(declared: &str, refusal: Refusal) -> Option<Vec<u8>> {
    let (scheme, params) = declared.split_once(' ').unwrap_or((declared, ""));
    let bearer = scheme.eq_ignore_ascii_case("Bearer");
    let error = match error_param(refusal) {
        Some(_) if !bearer && matches!(refusal, Refusal::ScopeDenied) => return None,
        Some(error) if bearer => error,
        _ => return Some(declared.as_bytes().to_vec()),
    };
    let params = params.trim_start_matches(' ');
    let mut out = Vec::with_capacity(declared.len() + error.len() + 3);
    out.extend_from_slice(scheme.as_bytes());
    out.push(b' ');
    out.extend_from_slice(error);
    if !params.is_empty() {
        out.extend_from_slice(b", ");
        out.extend_from_slice(params.as_bytes());
    }
    Some(out)
}

/// The `WWW-Authenticate` value `refusal` is answered with on a route whose declared challenge is
/// `challenge` (`auth::core_answer::challenge_field`): `None` when its row sends none.
#[cold]
#[inline(never)]
pub(crate) fn challenge_field(
    refusal: Refusal,
    row: &Row,
    challenge: Option<&str>,
) -> Option<Vec<u8>> {
    if !row.challenge {
        return None;
    }
    challenge_value(challenge.unwrap_or(GENERIC_CHALLENGE), refusal)
}

/// Core's answer to `refusal` (`auth::core_answer::answer`): the row's status, its head fields
/// (the JSON content type, the challenge where the row sends one, `Retry-After` and `Allow` where
/// it fixes them) and core's one body.
#[cold]
#[inline(never)]
pub(crate) fn core_answer(
    refusal: Refusal,
    row: &Row,
    text: &str,
    challenge: Option<&str>,
) -> CoreAnswer {
    let retry_after_s = match refusal {
        // Row 2a (ruling 16:09): the open auth provider's remaining cooldown, read here only.
        Refusal::VerifierUnavailable => {
            crate::auth::data_auth_wait(crate::auth::open_auth_cooldown())
        }
        _ => row.retry_after_s,
    };
    core_answer_after(refusal, row, text, challenge, retry_after_s)
}

/// [`core_answer`] with its `Retry-After` seconds decided (`None`: no field).
pub(crate) fn core_answer_after(
    refusal: Refusal,
    row: &Row,
    text: &str,
    challenge: Option<&str>,
    retry_after_s: Option<u32>,
) -> CoreAnswer {
    let mut fields: HeadFields = Vec::with_capacity(3);
    fields.push((CONTENT_TYPE.to_vec(), JSON.to_vec()));
    if let Some(value) = challenge_field(refusal, row, challenge) {
        fields.push((WWW_AUTHENTICATE.to_vec(), value));
    }
    if let Some(seconds) = retry_after_s {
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

/// `{"error":{"code":"<word>","message":"<text>"}}`: the envelope the admin API already answers
/// in, so core has one error shape.
#[cold]
#[inline(never)]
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
#[cold]
#[inline(never)]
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

/// `core` in its route's wire format (`auth::core_answer::in_wire_format`): the body, content type and
/// head fields of `rendered` are the plane's, the rest stays core's. Written out of line:
/// it runs only on a refusal.
#[cold]
#[inline(never)]
pub(crate) fn in_wire_format(
    core: CoreAnswer,
    refusal: Refusal,
    rendered: Vec<ToClient>,
) -> CoreAnswer {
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
    let only_body = items
        .try_for_each(|item| match item {
            ToClient::Body(piece) => {
                body.extend_from_slice(&piece);
                Some(())
            }
            ToClient::End => Some(()),
            ToClient::Head { .. } | ToClient::Msg { .. } | ToClient::Trailers(_) => None,
        })
        .is_some();
    if !only_body || body.is_empty() {
        return core;
    }
    let mut answer = core;
    fields.into_iter().for_each(|(name, value)| {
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
    });
    answer.status = status;
    answer.body = body;
    answer
}

/// Normalize the cold refusal's allocation before `Bytes` hides its capacity, so the native
/// listener's length-based storage credit accounts for the complete retained allocation.
#[cold]
pub(crate) fn into_items(answer: CoreAnswer) -> Vec<ToClient> {
    vec![
        ToClient::Head {
            status: answer.status,
            fields: answer.fields,
        },
        ToClient::Body(bytes::Bytes::from(answer.body.into_boxed_slice())),
        ToClient::End,
    ]
}
