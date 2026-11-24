// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Owner rule 42 (CONSOLE-API-GAPS #15): an admin credential that authenticated and does not hold
//! the scope a call needs is answered with the spec code `insufficient_scope` (RFC 6750 §3.1), in
//! the `WWW-Authenticate` challenge and in the error body, and a missing `If-Match` the deployment
//! requires is `428 precondition_required` (RFC 6585 §3).

use super::*;
use busbar_contract::json::{self, JsonValueTrait as _};

async fn body_of(response: Response) -> json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("the envelope is read whole");
    json::parse_value(&bytes).expect("the envelope is JSON")
}

#[tokio::test]
async fn typed_error_uses_one_request_id_outside_a_request_scope() {
    let details = json::json!({ "field": "groups" });
    let response = admin_error_envelope_details(400, "invalid_request", None, "invalid", &details);
    let header_id = response.headers()[HEADER_REQUEST_ID]
        .to_str()
        .unwrap()
        .to_owned();
    let body = body_of(response).await;
    assert_eq!(
        body["error"]["request_id"].as_str(),
        Some(header_id.as_str())
    );
    assert_eq!(body["error"]["details"]["field"].as_str(), Some("groups"));
}

#[tokio::test]
async fn an_under_scoped_admin_call_answers_insufficient_scope_with_a_bearer_challenge() {
    let response = scope_insufficient_for("full", Some("post_keys"));
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some(r#"Bearer error="insufficient_scope", scope="full""#),
        "RFC 6750 §3.1: the challenge names the error and the scope that would have sufficed"
    );
    let body = body_of(response).await;
    let error = &body["error"];
    assert_eq!(error["code"].as_str(), Some("forbidden"), "{body}");
    assert_eq!(
        error["reason"].as_str(),
        Some("insufficient_scope"),
        "{body}"
    );
    assert_eq!(error["details"]["required_scope"].as_str(), Some("full"));
    assert_eq!(
        error["details"]["required_verb"].as_str(),
        Some("post_keys")
    );
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|message| message.contains("`full`")),
        "a readable message naming the scope: {body}"
    );
}

#[tokio::test]
async fn an_under_scoped_read_names_read_only_and_no_verb() {
    let response = scope_insufficient("read-only");
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some(r#"Bearer error="insufficient_scope", scope="read-only""#)
    );
    let body = body_of(response).await;
    assert_eq!(
        body["error"]["details"]["required_scope"].as_str(),
        Some("read-only")
    );
    assert!(
        body["error"]["details"]["required_verb"].is_null(),
        "{body}"
    );
}

#[test]
fn the_reason_table_names_the_spec_codes() {
    let scope = super::super::reasons::row("insufficient_scope")
        .expect("insufficient_scope is a closed reason");
    assert_eq!((scope.code, scope.http), ("forbidden", 403));
    assert!(
        scope.details_schema.contains("\"required_scope\""),
        "{}",
        scope.details_schema
    );
    assert!(
        super::super::reasons::row("scope_insufficient").is_none(),
        "the pre-release spelling is gone, not kept beside the spec one"
    );
    assert_eq!(
        super::super::reasons::default_reason("forbidden"),
        Some("insufficient_scope")
    );
    let if_match =
        super::super::reasons::row("if_match_required").expect("if_match_required is a reason");
    assert_eq!(
        (if_match.code, if_match.http),
        ("precondition_required", 428)
    );
    assert_eq!(
        super::super::reasons::default_reason("precondition_required"),
        Some("if_match_required")
    );
}
