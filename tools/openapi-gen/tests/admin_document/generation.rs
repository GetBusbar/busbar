// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-OPS-IDEMPOTENT and SW-1 as the generated document publishes them: the instance-edit
//! `Idempotency-Key` header and the `GET /operations/{key}` owner rule. Moved with the generator
//! from busbar-core-admin (src/v1/json/generation_tests.rs); the reply-against-document tests stay
//! there, read against the committed document the product serves.

use busbar_contract::json::JsonValueTrait as _;
use busbar_core_admin::valid_idempotency_key;

#[test]
fn settings_openapi_declares_the_actual_instance_edit_idempotency_header() {
    let doc = busbar_openapi_gen::openapi_doc();
    let operation = &doc["paths"]["/api/v1/admin/config/settings"]["put"];
    let headers: Vec<_> = operation["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|parameter| parameter["in"] == "header" && parameter["name"] == "Idempotency-Key")
        .collect();
    assert_eq!(headers.len(), 1);
    let header = headers[0];
    assert_eq!(
        header["required"], false,
        "other settings modes retain optional replay"
    );
    assert_eq!(header["schema"]["minLength"], 1);
    assert_eq!(header["schema"]["maxLength"], 128);
    assert_eq!(header["schema"]["pattern"], "^[A-Za-z0-9._:-]+$");
    assert!(header["description"]
        .as_str()
        .unwrap()
        .contains("instance_edit"));
    assert_eq!(
        operation["x-busbar-instance-edit"]["idempotency"],
        "required_exact_method_path_query_body"
    );
    for valid in ["a", "Aa09._:-", &"a".repeat(128)] {
        assert!(valid_idempotency_key(valid));
    }
    for invalid in ["", "two words", "slash/value", "é", &"a".repeat(129)] {
        assert!(!valid_idempotency_key(invalid));
    }
}

/// The generated admin API document, as a tree (this process seats no plane: the kind-level one).
fn served_document() -> busbar_contract::json::Value {
    let text = busbar_openapi_gen::openapi_doc().to_string();
    busbar_contract::json::parse_value(text.as_bytes()).unwrap()
}

/// SW-1: the served document states the rule `GET /operations/{key}` enforces. Only the principal
/// that sent an operation reads it, at every scope: the description never offers another
/// principal's operation to the `full` scope, the operation lists the 403 it answers for a
/// `principal` naming anyone else, and that answer's reason is in the closed reason table as a
/// `forbidden` 403.
#[test]
fn the_operation_read_documents_the_foreign_principal_refusal_it_answers() {
    let document = served_document();
    let operation = document
        .get("paths")
        .and_then(|paths| paths.get("/api/v1/admin/operations/{key}"))
        .and_then(|item| item.get("get"))
        .expect("the served document has GET /operations/{key}");
    let description = operation
        .get("description")
        .and_then(|value| value.as_str())
        .expect("the operation is described");
    assert!(
        !description.contains("reads another principal's operation"),
        "the document offers another principal's operation, which no scope reads: {description}"
    );
    assert!(
        description.contains("`foreign_principal`"),
        "the description states the refusal: {description}"
    );
    let refused = operation
        .get("responses")
        .and_then(|responses| responses.get("403"))
        .and_then(|response| response.get("description"))
        .and_then(|value| value.as_str())
        .expect("the operation lists the 403 it answers");
    assert!(
        refused.contains("`foreign_principal`") && refused.contains("`full`"),
        "the 403 names its reason and that a `full` credential is refused too: {refused}"
    );
    let reason = document
        .get("components")
        .and_then(|components| components.get("x-busbar-reasons"))
        .and_then(|reasons| reasons.get("foreign_principal"))
        .expect("foreign_principal is in the closed reason table");
    assert_eq!(
        reason.get("code").and_then(|value| value.as_str()),
        Some("forbidden")
    );
    assert_eq!(
        reason.get("http").and_then(|value| value.as_u64()),
        Some(403)
    );
    assert_eq!(
        reason.get("retryable").and_then(|value| value.as_bool()),
        Some(false)
    );
}
