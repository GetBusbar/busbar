// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code for `auth::core_answer`: the head fields and the recorded text of core's answer to a
//! refusal, spelled only when a request is refused.

use crate::auth::admission_table::Row;
use crate::plane_driver::HeadFields;

const CONTENT_TYPE: &[u8] = b"content-type";
const JSON: &[u8] = b"application/json";
const WWW_AUTHENTICATE: &[u8] = b"www-authenticate";
const RETRY_AFTER: &[u8] = b"retry-after";
const ALLOW: &[u8] = b"allow";

/// The RFC 6750 §3.1 auth-param of a Bearer challenge to a request whose presented credential was
/// rejected. One code for every rejection, so it never says which check failed.
const INVALID_TOKEN: &[u8] = b"error=\"invalid_token\"";

/// `auth::core_answer::answer`: the head fields of a refused request's answer: the JSON content
/// type, then (where the row sends them) the challenge, `Retry-After` and `Allow`. `challenge` is
/// the declared challenge, `rejected` whether a presented credential was rejected, and `allow`
/// the row's `Allow` value, already written.
#[cold]
pub(crate) fn refusal_fields(
    row: &Row,
    challenge: &str,
    rejected: bool,
    allow: Option<Vec<u8>>,
) -> HeadFields {
    let mut fields: HeadFields = Vec::with_capacity(3);
    fields.push((CONTENT_TYPE.to_vec(), JSON.to_vec()));
    if row.challenge {
        fields.push((
            WWW_AUTHENTICATE.to_vec(),
            challenge_value(challenge, rejected),
        ));
    }
    if let Some(seconds) = row.retry_after_s {
        fields.push((RETRY_AFTER.to_vec(), seconds.to_string().into_bytes()));
    }
    if let Some(methods) = allow {
        fields.push((ALLOW.to_vec(), methods));
    }
    fields
}

/// `auth::core_answer`: the `WWW-Authenticate` value of a 401: the declared challenge (core's
/// generic one where the route declares none). Where a presented credential was rejected and the
/// challenge's scheme is Bearer, `error="invalid_token"` is written as that challenge's first
/// auth-param, ahead of the declared ones (`resource_metadata`), so it belongs to the Bearer
/// challenge however many the text holds. A declared challenge never states a check itself
/// (`route_record` refuses one that does), so the parameter is never doubled. The `error` is the
/// Bearer scheme's alone (RFC 6750 §3): a challenge in any other scheme is sent as declared.
#[cold]
fn challenge_value(declared: &str, rejected: bool) -> Vec<u8> {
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

/// `auth::core_answer::client_refusal`: the `ClientRefusal` a row records and hands a plane to
/// render: the row's own text when it has one, else `text`, owned for the record.
#[cold]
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
