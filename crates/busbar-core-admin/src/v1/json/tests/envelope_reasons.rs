// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 §1 (MR1): one error envelope with closed reasons.

use axum::http::StatusCode;
use axum::response::Response;

use crate::v1::contract::AdminError;
use crate::v1::json::err_json_cond;

async fn parts(resp: Response) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    use http_body_util::BodyExt;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).expect("body is JSON");
    (status, headers, body)
}

fn assert_envelope(
    status: StatusCode,
    headers: &axum::http::HeaderMap,
    body: &serde_json::Value,
    what: &str,
) {
    let error = body["error"]
        .as_object()
        .unwrap_or_else(|| panic!("{what}: no error object"));
    let keys: std::collections::BTreeSet<&str> = error.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        std::collections::BTreeSet::from([
            "code",
            "details",
            "message",
            "reason",
            "request_id",
            "retryable"
        ]),
        "{what}: the envelope's keys"
    );
    let request_id = error["request_id"].as_str().unwrap_or_default();
    assert!(
        request_id.starts_with("r_"),
        "{what}: request_id {request_id:?}"
    );
    assert_eq!(
        headers.get("x-request-id").and_then(|v| v.to_str().ok()),
        Some(request_id),
        "{what}: X-Request-Id equals request_id"
    );
    assert!(error["details"].is_object(), "{what}: details is an object");
    assert!(error["retryable"].is_boolean(), "{what}: retryable");
    let _ = status;
}

#[tokio::test]
async fn algorithmic_errors_carry_the_envelope() {
    let (status, headers, body) = parts(err_json(&AdminError::Internal)).await;
    assert_envelope(status, &headers, &body, "internal");
    assert!(
        body["error"]["reason"].is_null(),
        "internal's reason is null"
    );
    assert_eq!(body["error"]["retryable"], false);
    let (status, headers, body) = parts(err_json(&AdminError::RateLimited)).await;
    assert_envelope(status, &headers, &body, "rate_limited");
    assert_eq!(body["error"]["retryable"], true);
    assert!(body["error"]["reason"].is_string());
    let (status, headers, body) = parts(err_json(&AdminError::Unavailable("x".into()))).await;
    assert_envelope(status, &headers, &body, "unavailable");
    assert_eq!(body["error"]["retryable"], true);
    assert!(body["error"]["reason"].is_string());
}

/// DES-443 r3: a plugin inspection that is busy, past its deadline or at its cap is a 503 `unavailable`, retryable,
/// with a numeric `Retry-After`; 409 stays for state conflicts. The kernel admission's `Refusal::Unavailable`
/// carries the delay.
#[tokio::test]
async fn a_retry_later_refusal_is_a_503_with_retry_after() {
    let refused = busbar_kernel::admission::Refusal::Unavailable {
        text: "another plugin inspection is loading an image; retry when it finishes".into(),
        retry_after_s: 10,
    };
    let error = crate::v1::service::admission_refused(refused);
    let (status, headers, body) = parts(err_json(&error)).await;
    assert_envelope(status, &headers, &body, "unavailable");
    assert_eq!(status.as_u16(), 503);
    assert_eq!(body["error"]["retryable"], true);
    let retry_after = headers
        .get(axum::http::header::RETRY_AFTER)
        .expect("Retry-After is present")
        .to_str()
        .expect("Retry-After is text");
    assert_eq!(
        retry_after.parse::<u32>().expect("Retry-After is numeric"),
        10
    );
    assert!(body["error"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("another plugin inspection")));
}

#[tokio::test]
async fn kernel_gate_401_carries_reason() {
    use busbar_kernel::admin::gate::{err_json as gate_err, ApiError};
    let (status, headers, body) = parts(gate_err(&ApiError::Unauthorized)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_envelope(status, &headers, &body, "gate 401");
    assert_eq!(body["error"]["code"], "unauthorized");
    assert_eq!(body["error"]["reason"], "credential_invalid");
    assert_eq!(body["error"]["retryable"], false);
    let (status, headers, body) = parts(gate_err(&ApiError::NotFound)).await;
    assert_envelope(status, &headers, &body, "gate 404");
    assert_eq!(body["error"]["reason"], "unknown_resource");
}

#[tokio::test]
async fn a_hook_refusal_text_rides_in_details() {
    use crate::v1::contract::taxonomy::Cond;
    let e = AdminError::plugin_text(
        Cond::HookNoAck,
        Some("PLUGIN-SECRET-WORDS".into()),
        Some("plugin-diag-1".into()),
        None,
    );
    let (status, headers, body) = parts(err_json(&e)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_envelope(status, &headers, &body, "hook_no_ack");
    assert_eq!(body["error"]["code"], "invalid_request");
    assert_eq!(body["error"]["reason"], "hook_no_ack");
    assert!(!body["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("PLUGIN-SECRET-WORDS"));
    assert_eq!(body["error"]["details"]["text"], "PLUGIN-SECRET-WORDS");
    assert_eq!(body["error"]["details"]["plugin_diag"], "plugin-diag-1");
    assert!(
        body["error"]["details"].get("condition").is_none(),
        "condition is present only on plugin_rejected"
    );
}

#[tokio::test]
async fn forbidden_names_the_scope_it_needed() {
    let e = AdminError::Forbidden {
        needed: crate::v1::contract::Scope::Full,
    };
    let (status, headers, body) = parts(err_json(&e)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_envelope(status, &headers, &body, "forbidden");
    assert_eq!(body["error"]["reason"], "insufficient_scope");
    assert_eq!(body["error"]["details"]["required_scope"], "full");
    assert_eq!(
        headers
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some(r#"Bearer error="insufficient_scope", scope="full""#),
        "RFC 6750 §3.1: the 403 carries the insufficient_scope challenge"
    );
}

/// #307: every production error the admin surface raises is the one envelope. The provisioning
/// guard's errors were `{"error":{"message":...}}` alone.
#[tokio::test]
async fn provisioning_guard_errors_carry_the_envelope() {
    use crate::provision::GuardAdminError;
    use axum::response::IntoResponse;
    for (error, status, code) in [
        (GuardAdminError::UnknownInstance, 404, "not_found"),
        (GuardAdminError::Invalid, 400, "invalid_request"),
        (GuardAdminError::Unavailable, 503, "unavailable"),
    ] {
        let (got, headers, body) = parts(error.into_response()).await;
        assert_eq!(got.as_u16(), status, "{code}");
        assert_envelope(got, &headers, &body, code);
        assert_eq!(body["error"]["code"], code);
    }
}

/// S-PLANE-ADMIN-TEXT point 1: a plane's refusal status is mapped through core's closed table. The
/// listed 4xx keep their status; a 401 or 407 is never passed (only core's gate says
/// unauthenticated) and every other 4xx becomes 400; 503 stays; every other 5xx becomes 500.
#[test]
fn a_plane_admin_refusal_status_is_mapped_closed() {
    use crate::v1::json::plane_admin_answer;
    let kept = [400u16, 403, 404, 409, 412, 413, 415, 422, 429];
    let to_400 = [401u16, 402, 405, 407, 410, 418, 428, 451, 499];
    let to_500 = [500u16, 501, 502, 504, 507, 599];
    let cases = kept
        .iter()
        .map(|s| (*s, *s))
        .chain(to_400.iter().map(|s| (*s, 400)))
        .chain(to_500.iter().map(|s| (*s, 500)))
        .chain([(503, 503)]);
    for (plane, want) in cases {
        let got = plane_admin_answer(plane, Vec::new(), b"plane words".to_vec()).status();
        assert_eq!(got.as_u16(), want, "a plane {plane} answers {want}");
    }
}

#[tokio::test]
async fn a_plane_admin_refusal_text_rides_in_details() {
    use crate::v1::json::plane_admin_answer;
    for status in [400u16, 404, 409, 500, 503] {
        let plane_body = br#"{"error":{"message":"PLUGIN-SECRET-WORDS"}}"#.to_vec();
        let (got, headers, body) = parts(plane_admin_answer(
            status,
            vec![(b"x-plane".to_vec(), b"PLUGIN-SECRET-WORDS".to_vec())],
            plane_body,
        ))
        .await;
        assert_envelope(got, &headers, &body, "plane admin refusal");
        assert!(got.is_client_error() || got.is_server_error());
        let message = body["error"]["message"].as_str().expect("message");
        assert!(
            !message.contains("PLUGIN-SECRET-WORDS"),
            "the message carries plane text: {message}"
        );
        assert!(
            body["error"]["details"]["text"]
                .as_str()
                .expect("details.text")
                .contains("PLUGIN-SECRET-WORDS"),
            "status {status}"
        );
        assert!(body["error"]["details"]["plugin_diag"].is_null());
        assert!(headers.get("x-plane").is_none());
    }
}

#[tokio::test]
async fn a_plane_admin_refusal_text_is_bounded_and_escaped() {
    use crate::v1::json::plane_admin_answer;
    let long = format!("a\u{1b}[31m\n{}", "z".repeat(2000));
    let (_, _, body) = parts(plane_admin_answer(400, Vec::new(), long.into_bytes())).await;
    let text = body["error"]["details"]["text"].as_str().expect("text");
    assert!(text.chars().count() <= 512);
    assert!(!text.chars().any(char::is_control));
}

#[tokio::test]
async fn a_plane_admin_success_passes_unchanged() {
    use crate::v1::json::plane_admin_answer;
    use http_body_util::BodyExt;
    let resp = plane_admin_answer(
        200,
        vec![(b"content-type".to_vec(), b"text/plain".to_vec())],
        b"PLUGIN-SECRET-WORDS ok".to_vec(),
    );
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "text/plain");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], b"PLUGIN-SECRET-WORDS ok");
}

/// S-PLANE-ADMIN-TEXT point 4: one case per status of the closed map. The status is core's, the code
/// is core's code for it, the message is core's text, the plane's words are only in `details.text`.
#[tokio::test]
async fn every_status_of_the_plane_refusal_map_answers_core_words() {
    use crate::v1::json::plane_admin_answer;
    const REJECTED: &str =
        "a plugin refused the request in its own words (its text is in `details`)";
    let cases: &[(u16, u16, &str, Option<&str>)] = &[
        (400, 400, "invalid_request", Some("plugin_rejected")),
        (403, 403, "forbidden", Some("plugin_rejected")),
        (404, 404, "not_found", Some("plugin_rejected")),
        (409, 409, "conflict", Some("plugin_rejected")),
        (412, 412, "invalid_request", Some("plugin_rejected")),
        (413, 413, "request_too_large", Some("plugin_rejected")),
        (415, 415, "invalid_request", Some("plugin_rejected")),
        (422, 422, "invalid_request", Some("plugin_rejected")),
        (429, 429, "rate_limited", Some("plugin_rejected")),
        (401, 400, "invalid_request", Some("plugin_rejected")),
        (407, 400, "invalid_request", Some("plugin_rejected")),
        (418, 400, "invalid_request", Some("plugin_rejected")),
        (503, 503, "unavailable", Some("service_unavailable")),
        (500, 500, "internal", None),
        (502, 500, "internal", None),
    ];
    for &(plane, want, code, reason) in cases {
        let (got, headers, body) = parts(plane_admin_answer(
            plane,
            vec![(b"www-authenticate".to_vec(), b"Bearer realm=plane".to_vec())],
            b"PLUGIN-WORDS".to_vec(),
        ))
        .await;
        assert_envelope(got, &headers, &body, "plane refusal");
        assert_eq!(got.as_u16(), want, "plane {plane}: status");
        assert_eq!(body["error"]["code"], code, "plane {plane}: code");
        assert_eq!(body["error"]["reason"].as_str(), reason, "plane {plane}");
        let message = body["error"]["message"].as_str().expect("message");
        assert!(
            !message.contains("PLUGIN-WORDS"),
            "plane {plane}: {message}"
        );
        if reason == Some("plugin_rejected") {
            assert_eq!(message, REJECTED, "plane {plane}: core's message");
        }
        assert_eq!(body["error"]["details"]["text"], "PLUGIN-WORDS");
        assert!(headers.get("www-authenticate").is_none(), "plane {plane}");
    }
}

/// S-PLANE-ADMIN-TEXT point 2: on 429 and 503 core writes its own `Retry-After` from the plane's
/// value only when that is a whole number of seconds from 1 to 300; otherwise no header. No other
/// status carries one.
#[tokio::test]
async fn a_plane_refusal_retry_after_is_core_written_and_bounded() {
    use crate::v1::json::plane_admin_answer;
    let retry = |status: u16, value: &str| {
        plane_admin_answer(
            status,
            vec![(b"Retry-After".to_vec(), value.as_bytes().to_vec())],
            b"busy".to_vec(),
        )
    };
    for (status, value) in [(429u16, "1"), (429, "30"), (503, "300"), (503, "120")] {
        let resp = retry(status, value);
        assert_eq!(resp.status().as_u16(), status);
        assert_eq!(
            resp.headers().get("retry-after").map(|v| v.as_bytes()),
            Some(value.as_bytes()),
            "{status} {value}: accepted"
        );
    }
    for value in [
        "0",
        "301",
        "86400",
        "soon",
        "1.5",
        "-5",
        "+5",
        " 30",
        "030",
        "Wed, 21 Oct 2026 07:28:00 GMT",
        "",
    ] {
        for status in [429u16, 503] {
            assert!(
                retry(status, value).headers().get("retry-after").is_none(),
                "{status} {value:?}: dropped"
            );
        }
    }
    for status in [400u16, 404, 500, 502] {
        assert!(
            retry(status, "30").headers().get("retry-after").is_none(),
            "{status}: no Retry-After"
        );
    }
}

/// S-PLANE-ADMIN-TEXT point 3: `details.text` drops the bidirectional format characters an operator
/// console would render (U+061C, U+200E/F, U+202A-202E, U+2066-2069), not only control characters.
#[tokio::test]
async fn a_plane_refusal_text_drops_bidi_format_characters() {
    use crate::v1::json::plane_admin_answer;
    const BIDI: &[char] = &[
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    let mut plane = String::from("ok");
    for c in BIDI {
        plane.push(*c);
        plane.push('x');
    }
    let (_, _, body) = parts(plane_admin_answer(400, Vec::new(), plane.into_bytes())).await;
    let text = body["error"]["details"]["text"].as_str().expect("text");
    assert!(!text.chars().any(|c| BIDI.contains(&c)), "{text:?}");
    assert_eq!(text, format!("ok{}", "x".repeat(BIDI.len())));
}

/// S-PLANE-ADMIN-TEXT point 3, every `details.text`: a plugin's words carried by `PluginText` (hook
/// and op refusals) drop the bidirectional format characters too, through the one scrub.
#[tokio::test]
async fn a_plugin_text_detail_drops_bidi_format_characters() {
    let error = AdminError::PluginText {
        cond: crate::v1::contract::taxonomy::Cond::PluginRejected,
        text: Some("a\u{202E}b\u{2066}c\u{200F}d\u{061C}e".to_owned()),
        plugin_diag: Some("D\u{202D}IAG".to_owned()),
        condition: None,
    };
    let (_, _, body) = parts(err_json(&error)).await;
    assert_eq!(body["error"]["details"]["text"], "abcde");
    assert_eq!(body["error"]["details"]["plugin_diag"], "DIAG");
}
