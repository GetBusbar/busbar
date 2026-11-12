// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What every admin answer shares on the wire: the refusal envelope (from the served document's
//! `x-busbar-reasons`), path-segment decoding and the request's own ids.

use std::sync::LazyLock;

use busbar_engine::audit::RequestIds;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::records::Records;

use crate::{header, hex, opt_quote, quote, Answer};

/// One reason of the served document at one HTTP status.
struct Reason {
    name: String,
    http: u16,
    code: String,
    retryable: bool,
}

static REASONS: LazyLock<Vec<Reason>> = LazyLock::new(|| {
    let mut out = Vec::new();
    let Ok(doc) = json::parse_value(crate::openapi::document().as_bytes()) else {
        return out;
    };
    let table = doc
        .get("components")
        .and_then(|c| c.get("x-busbar-reasons"))
        .and_then(|t| t.as_object());
    for (name, row) in table.into_iter().flat_map(|t| t.iter()) {
        let retryable = row.get("retryable").and_then(|v| v.as_bool()) == Some(true);
        let also = row.get("also").and_then(|v| v.as_array());
        for entry in std::iter::once(row).chain(also.into_iter().flatten()) {
            let http = entry
                .get("http")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok());
            let code = entry.get("code").and_then(|v| v.as_str());
            if let (Some(http), Some(code)) = (http, code) {
                out.push(Reason {
                    name: name.to_string(),
                    http,
                    code: code.to_owned(),
                    retryable,
                });
            }
        }
    }
    out
});

busbar_engine::impl_one! {
    /// The code, reason and message of an answer that states no reason of its own.
    fn by_status(status: u16) -> (&'static str, &'static str, &'static str) { match status { 401 => ("unauthorized", "credential_invalid", "missing or invalid admin credential (Bearer)"), 403 => ("forbidden", "insufficient_scope", "the credential's admin scope does not allow this request"), 404 => ("not_found", "unknown_resource", "resource not found"), 405 => ("method_not_allowed", "method_not_allowed", "this path does not take this method"), 409 => ("conflict", "state_conflict", "the request conflicts with the current state"), 410 => ("invalid_request", "cursor_expired", "cursor is no longer retained"), 413 => ("request_too_large", "request_too_large", "the request body is over the admin listener's limit (limits.request_body_max_bytes)"), 428 => ("invalid_request", "precondition_required", "a precondition the request must state is missing"), 429 => ("rate_limited", "mutation_budget", "rate_limited"), 501 => ("not_implemented", "not_implemented", "this engine does not serve this operation"), 503 | 504 => ("unavailable", "service_unavailable", "the request could not be served now; retry"), 400..=499 => ("invalid_request", "malformed_body", "the request body is not a valid JSON object for this resource"), _ => ("internal", "", "internal error"), } }
    /// The diagnostics catalog's code for an error `code`.
    fn catalog(code: &str) -> &'static str { match code { "not_found" => "BUSBAR-8101", "unauthorized" => "BUSBAR-8102", "method_not_allowed" => "BUSBAR-8103", "forbidden" => "BUSBAR-8104", "invalid_request" | "precondition_required" => "BUSBAR-8105", "version_conflict" => "BUSBAR-8106", "conflict" => "BUSBAR-8107", "rate_limited" => "BUSBAR-8108", "internal" => "BUSBAR-8109", "unavailable" => "BUSBAR-8110", "unpriced_class" => "BUSBAR-8111", "request_too_large" => "BUSBAR-8112", _ => "BUSBAR-8199", } }
    /// The error envelope of a refused `answer`: its reason decides the code, its body (when it has one) is `details`.
    pub(crate) fn refusal(answer: &Answer, id: &str) -> String { let (default_code, default_reason, default_message) = by_status(answer.status); let (reason, message) = answer.refusal.as_deref().map_or((default_reason, default_message), |(r, m)| {
    // The ledger's own word for the served reason `unpriced`.
    (if *r == "unpriced_class" { "unpriced" } else { *r }, m.as_str(),) }); let known = REASONS.iter().find(|k| k.name == reason && k.http == answer.status); let code = known.map_or(default_code, |k| k.code.as_str()); let retryable = known.is_some_and(|k| k.retryable) || matches!(code, "unavailable" | "rate_limited"); let details = match answer.body.as_ref() { "" if reason == "insufficient_scope" => r#"{"required_scope":"full","required_verb":null}"#, "" => "{}", stated => stated, }; format!(r#"{{"code":"{}","error":{{"code":{},"reason":{},"message":{},"request_id":{},"retryable":{retryable},"details":{details}}}}}"#, catalog(code), quote(code), opt_quote((!reason.is_empty()).then_some(reason)), quote(message), quote(id)) }
    /// `route` with each path segment percent-decoded once. Refused: an invalid escape, text that is not UTF-8, a control
    /// character, and an encoded `/` anywhere but in a hook attachment target, where a member set's name may hold one.
    pub(crate) fn decoded(route: &str) -> Result<String, Answer> { if !route.contains('%') { return Ok(route.to_owned()); } let bad = |why: &str| Answer::bad("invalid_request", format!("invalid path: {why}")); let attaching = route.strip_prefix("/hooks/").and_then(|rest| rest.split_once("/attachments/")).is_some_and(|(name, _)| !name.contains('/')); let mut out: Vec<String> = Vec::new(); for (at, segment) in route.split('/').enumerate() { let text = percent_decoded(segment).ok_or_else(|| bad("malformed percent-encoding"))?; if text.chars().any(char::is_control) { return Err(bad("a segment holds a control character")); }
    // `/hooks/{name}/attachments/{target}`: the target starts at the fifth piece.
    if text.contains('/') && !(attaching && at >= 4) { return Err(bad("a segment holds an encoded `/`")); } out.push(text); } Ok(out.join("/")) }
    fn percent_decoded(segment: &str) -> Option<String> { let mut out = Vec::with_capacity(segment.len()); let mut bytes = segment.bytes(); while let Some(b) = bytes.next() { if b == b'%' { let hi = char::from(bytes.next()?).to_digit(16)?; let lo = char::from(bytes.next()?).to_digit(16)?; out.push(u8::try_from(hi * 16 + lo).ok()?); } else { out.push(b); } } String::from_utf8(out).ok() }
}

/// A client's own `X-Request-Id`, when it is 1 to 128 of `[A-Za-z0-9._:-]`.
pub(crate) fn client_request_id(head: Records<'_>) -> Option<&str> {
    header(head, "x-request-id").filter(|v| is_token(v))
}

fn is_token(v: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-');
    (1..=128).contains(&v.len()) && v.bytes().all(ok)
}

busbar_engine::impl_one! {
    /// The trace id and flags of a valid W3C `traceparent`.
    pub(crate) fn trace(head: Records<'_>) -> Option<(&str, &str)> { let lower_hex = |s: &str| { s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }; let mut parts = header(head, "traceparent")?.trim().split('-'); let (version, trace, span, flags) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?); let shaped = version.len() == 2 && trace.len() == 32 && span.len() == 16 && flags.len() == 2; let stands = [version, trace, span, flags].iter().all(|p| lower_hex(p)) && version != "ff" && trace.bytes().any(|b| b != b'0') && span.bytes().any(|b| b != b'0'); (shaped && stands).then_some((trace, flags)) }
}

/// The ids every audit row of the request `id` carries.
pub(crate) fn ids_of(head: Records<'_>, id: &str) -> RequestIds {
    let key = header(head, "idempotency-key").filter(|v| is_token(v));
    RequestIds::new(id, key)
}

busbar_engine::impl_one! {
    /// The header fields that echo a request's own ids: `X-Client-Request-Id`, and `traceparent` naming this answer's span.
    pub(crate) fn echoed(head: Records<'_>, id: &str) -> Vec<(String, Vec<u8>)> { let mut out = Vec::new(); if let Some(own) = client_request_id(head) { out.push(("x-client-request-id".to_owned(), own.as_bytes().to_vec())); }; if let Some((trace, flags)) = trace(head) { let span = hex(&busbar_crypto::sha256(format!("{trace}\0{id}").as_bytes())[..8]); let line = format!("00-{trace}-{span}-{flags}"); out.push(("traceparent".to_owned(), line.into_bytes())); } out }
}
