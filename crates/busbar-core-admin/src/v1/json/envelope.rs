// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::AdminError;

pub fn ok_json<T: Serialize>(status: StatusCode, view: &T) -> Response {
    ok_body(status, serde_json::to_string(view).ok())
}

/// [`ok_json`] through `busbar_contract::json`'s writer, for a view that carries a
/// `busbar_contract::json::Value`: its numbers keep their lexemes only through this writer. Every
/// other member is written as [`ok_json`] writes it (same escapes, same number text, same order).
pub fn ok_exact_json<T: Serialize>(status: StatusCode, view: &T) -> Response {
    ok_body(status, busbar_contract::json::to_string(view).ok())
}

fn ok_body(status: StatusCode, body: Option<String>) -> Response {
    match body {
        Some(body) => (
            status,
            [(CONTENT_TYPE, busbar_contract::protocol::APPLICATION_JSON)],
            body,
        )
            .into_response(),
        None => busbar_kernel::admin::gate::admin_error_envelope(
            StatusCode::INTERNAL_SERVER_ERROR.into(),
            "internal",
            "response serialization failed",
        ),
    }
}

pub fn err_json(e: &AdminError) -> Response {
    err_json_tagged(e, None)
}

pub fn err_json_cond(e: &AdminError, cond: Cond) -> Response {
    err_json_tagged(e, Some(cond))
}

/// The most characters of a plugin's own words [`scrubbed`] keeps.
const MAX_CHARS: usize = 512;

/// A plugin's own words, bounded and stripped of control characters and the bidirectional format
/// characters (U+061C, U+200E/F, U+202A-202E, U+2066-2069: an operator console prints this text,
/// and these reorder what it shows), for `details.text`. The one scrub of every plugin text.
pub(super) fn scrubbed(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !is_bidi_format(*c))
        .take(MAX_CHARS)
        .collect()
}

const fn is_bidi_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// The typed `details` of one error (section 1.2): the scope a refusal needed, or a plugin's text
/// (`PluginTextDetails`, section 1.3), else the empty object.
fn details_of(e: &AdminError, reason: Option<&str>) -> busbar_contract::json::Value {
    match e {
        AdminError::Forbidden { needed } => {
            busbar_kernel::admin::gate::scope_details(needed.as_str())
        }
        AdminError::PluginText {
            cond,
            text,
            plugin_diag,
            condition,
        } => {
            let mut details = busbar_contract::json::json!({
                "text": text.as_deref().map(scrubbed),
                "plugin_diag": plugin_diag.as_deref().map(scrubbed),
            });
            if *cond == Cond::PluginRejected {
                details["condition"] = busbar_contract::json::json!(condition);
            }
            details
        }
        AdminError::CandidateRefused { cause, detail } => {
            busbar_contract::json::json!({ "cause": cause, "detail": scrubbed(detail) })
        }
        _ if matches!(reason, Some("hook_no_ack" | "plugin_rejected")) => {
            busbar_contract::json::json!({ "text": null, "plugin_diag": null })
        }
        _ => busbar_contract::json::json!({}),
    }
}

fn err_json_tagged(e: &AdminError, cond: Option<Cond>) -> Response {
    // A condition the raiser declared is the finer one: it wins over the responder's.
    let (e, cond) = match e {
        AdminError::Declared { cond, error } => (error.bare(), Some(*cond)),
        _ => (e, cond),
    };
    let cond = match e {
        AdminError::PluginText { cond, .. } => Some(*cond),
        AdminError::CandidateRefused { .. } => Some(Cond::ConfigCandidateRefused),
        _ => cond,
    };
    let reason = cond.map(Cond::reason);
    let details = details_of(e, reason);
    let mut resp = busbar_kernel::admin::gate::admin_error_envelope_with(
        e.http_status(),
        e.code(),
        reason,
        &e.message(),
        &details,
    );
    if let AdminError::RetryLater { retry_after_s, .. } = e {
        resp.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from(*retry_after_s),
        );
    }
    if let AdminError::Forbidden { needed } = e {
        resp = busbar_kernel::admin::gate::with_insufficient_scope_challenge(resp, needed.as_str());
    }
    tagged(resp, e, cond)
}

/// Test builds tag the envelope with the declared kind and condition the contract tests read back.
#[cfg(test)]
fn tagged(mut resp: Response, e: &AdminError, cond: Option<Cond>) -> Response {
    if let Some(kind) = crate::v1::contract::taxonomy::err_kind_of(e) {
        resp.extensions_mut()
            .insert(crate::v1::contract::taxonomy::observed::Tag { kind, cond });
    }
    resp
}

/// Production envelopes carry no test tag.
#[cfg(not(test))]
fn tagged(resp: Response, _: &AdminError, _: Option<Cond>) -> Response {
    resp
}

#[cfg(test)]
mod scrub_tests {
    use super::{scrubbed, MAX_CHARS};

    /// LIM-MAX_CHARS: a plugin text of exactly MAX_CHARS characters is kept whole.
    #[test]
    fn lim_max_chars_at_limit_accepted() {
        let text = "é".repeat(MAX_CHARS);
        assert_eq!(scrubbed(&text), text, "a text of exactly the bound is kept");
    }

    /// LIM-MAX_CHARS: a plugin text of MAX_CHARS + 1 characters is cut to MAX_CHARS characters.
    #[test]
    fn lim_max_chars_over_limit_refused() {
        let text = "é".repeat(MAX_CHARS + 1);
        let kept = scrubbed(&text);
        assert_eq!(kept.chars().count(), MAX_CHARS, "cut at the bound");
        assert_eq!(kept, "é".repeat(MAX_CHARS));
    }
}
