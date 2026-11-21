// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code for `auth::core_answer`: core's own answer to a refusal, its head fields and body,
//! written only when a request is refused.

use crate::auth::admission_table::{Refusal, Row};
use crate::auth::core_answer::{
    allow_value, body, rejected, word, CoreAnswer, ALLOW, CONTENT_TYPE, GENERIC_CHALLENGE, JSON,
    RETRY_AFTER, WWW_AUTHENTICATE,
};
use crate::plane_driver::HeadFields;

/// The RFC 6750 §3.1 auth-param of a Bearer challenge to a request whose presented credential was
/// rejected. One code for every rejection, so it never says which check failed.
const INVALID_TOKEN: &[u8] = b"error=\"invalid_token\"";

/// The RFC 6750 §3.1 auth-param of a Bearer challenge to a verified key that holds no grant for
/// what the request names (row 10, owner rule 42).
const INSUFFICIENT_SCOPE: &[u8] = b"error=\"insufficient_scope\"";

/// The `error` auth-param `refusal`'s Bearer challenge carries, if any.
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
    let mut fields: HeadFields = Vec::with_capacity(3);
    fields.push((CONTENT_TYPE.to_vec(), JSON.to_vec()));
    if let Some(value) = challenge_field(refusal, row, challenge) {
        fields.push((WWW_AUTHENTICATE.to_vec(), value));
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

/// `auth::core_answer::client_refusal`: the `ClientRefusal` a row records and hands a plane to
/// render: the row's own text when it has one, else `text`, owned for the record.
#[cold]
#[inline(never)]
pub(crate) fn client_refusal(row: &Row, text: &str) -> crate::refusal::ClientRefusal {
    crate::refusal::ClientRefusal {
        status: row.status,
        code: row.code,
        text: match row.text {
            Some(fixed) => fixed.into(),
            None => text.to_owned().into(),
        },
    }
}
