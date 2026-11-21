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

/// The `WWW-Authenticate` value of a 401: the declared challenge (core's generic one where the
/// route declares none). Where a presented credential was rejected and the challenge's scheme is
/// Bearer, `error="invalid_token"` is written as that challenge's first auth-param, ahead of the
/// declared ones (`resource_metadata`), so it belongs to the Bearer challenge however many the
/// text holds. A declared challenge never states a check itself (`route_record` refuses one that
/// does), so the parameter is never doubled. The `error` is the Bearer scheme's alone (RFC 6750
/// §3): a challenge in any other scheme is sent as declared.
#[cold]
#[inline(never)]
pub(crate) fn challenge_value(declared: &str, rejected: bool) -> Vec<u8> {
    let (scheme, params) = declared.split_once(' ').unwrap_or((declared, ""));
    if !rejected || !scheme.eq_ignore_ascii_case("Bearer") {
        return declared.as_bytes().to_vec();
    }
    let params = params.trim_start_matches(' ');
    let mut out = Vec::with_capacity(declared.len() + INVALID_TOKEN.len() + 3);
    out.extend_from_slice(scheme.as_bytes());
    out.push(b' ');
    out.extend_from_slice(INVALID_TOKEN);
    if !params.is_empty() {
        out.extend_from_slice(b", ");
        out.extend_from_slice(params.as_bytes());
    }
    out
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
