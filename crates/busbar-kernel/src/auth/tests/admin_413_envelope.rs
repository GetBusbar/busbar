// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An admin request body over the cap is answered in the published admin envelope
//! (docs/admin-api.md: `request_too_large`, 413) and names its request by `X-Request-Id`.

use crate::auth::admission_table::Refusal;
use crate::auth::core_answer::admin_body_too_large;
use busbar_contract::json;

#[test]
fn an_admin_body_over_the_cap_is_the_admin_envelope_with_its_request_id() {
    let refusal = Refusal::BodyTooLarge;
    let id = "r_00000000000000ab";
    let unit = 0xab;
    let answer = admin_body_too_large(&refusal.row(false), unit);
    assert_eq!(answer.status, 413);
    let body = json::parse_value(&answer.body).expect("the body is JSON");
    assert_eq!(body["code"], "BUSBAR-8112");
    assert_eq!(body["error"]["code"], "request_too_large");
    assert_eq!(body["error"]["reason"], "request_too_large");
    assert_eq!(body["error"]["retryable"], false);
    assert_eq!(body["error"]["request_id"], id);
    assert_eq!(body["error"]["details"], json::json!({}));
    assert!(answer
        .fields
        .iter()
        .any(|(name, value)| name == b"x-request-id" && value == id.as_bytes()));
}
