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

/// H1 (reviewer 2B, Console batch 17): `PUT /hooks/{name}` honours `Idempotency-Key` through the
/// router's preconditions layer (busbar-core-admin src/v1/json/generation.rs `preconditions`: every
/// non-read admin route that is not self-idempotent retains a keyed write and replays it), so the
/// document declares the header there, with the grammar THE ONE predicate enforces. A client that
/// admits only declared headers (the Console's protocol check) must not need a one-route exception.
#[test]
fn put_hooks_name_declares_the_idempotency_key_its_layer_honours() {
    let doc = busbar_openapi_gen::openapi_doc();
    let operation = &doc["paths"]["/api/v1/admin/hooks/{name}"]["put"];
    let headers: Vec<_> = operation["parameters"]
        .as_array()
        .expect("PUT /hooks/{name} declares parameters")
        .iter()
        .filter(|parameter| parameter["in"] == "header" && parameter["name"] == "Idempotency-Key")
        .collect();
    assert_eq!(
        headers.len(),
        1,
        "PUT /hooks/{{name}} must declare the Idempotency-Key header its layer honours, once"
    );
    let header = headers[0];
    assert_eq!(
        header["required"], false,
        "the key is optional on this write"
    );
    assert_eq!(header["schema"]["type"], "string");
    assert_eq!(header["schema"]["minLength"], 1);
    assert_eq!(header["schema"]["maxLength"], 128);
    assert_eq!(header["schema"]["pattern"], "^[A-Za-z0-9._:-]+$");
    let description = header["description"].as_str().unwrap();
    for named in ["idempotency_mismatch", "idempotency_in_flight"] {
        assert!(
            description.contains(named),
            "the header names the {named} refusal: {description}"
        );
    }
    assert!(
        operation["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|parameter| parameter["in"] == "header" && parameter["name"] == "If-Match"),
        "the If-Match declaration stays"
    );
}

/// IDEMPOTENCY-FROM-ROUTER (2A-sec ruling on H1): every write the router's preconditions layer
/// retains and replays under `Idempotency-Key` declares the header, with THE ONE grammar, once.
/// The set is the router's own rule (`busbar_core_admin::verb::VerbRow::layer_idempotent`, the
/// predicate `preconditions` applies), never a list kept beside it.
#[test]
fn every_write_the_router_layer_replays_declares_the_idempotency_key() {
    let doc = busbar_openapi_gen::openapi_doc();
    // A legacy verb always reaches the router (the root hands it to the codec), so every legacy
    // write that keeps no key of its own is one the layer replays.
    for row in busbar_core_admin::verb::LEGACY_VERBS {
        if !matches!(row.method, "GET" | "HEAD") && !row.self_idempotent {
            assert!(
                row.layer_idempotent(),
                "{} {} reaches the router's preconditions layer",
                row.method,
                row.path
            );
        }
    }
    let declares_the_key = |row: &busbar_core_admin::verb::VerbRow| {
        let method = row.method.to_ascii_lowercase();
        let operation = &doc["paths"][row.path][method.as_str()];
        let keys: Vec<_> = operation["parameters"]
            .as_array()
            .map(|parameters| {
                parameters
                    .iter()
                    .filter(|parameter| {
                        parameter["in"] == "header" && parameter["name"] == "Idempotency-Key"
                    })
                    .collect()
            })
            .unwrap_or_default();
        keys.len() == 1
            && keys[0]["required"] == false
            && keys[0]["schema"]["type"] == "string"
            && keys[0]["schema"]["minLength"] == 1
            && keys[0]["schema"]["maxLength"] == 128
            && keys[0]["schema"]["pattern"] == "^[A-Za-z0-9._:-]+$"
    };
    let replayed: Vec<_> = busbar_core_admin::verb::admin_rows()
        .filter(|row| row.layer_idempotent())
        .collect();
    assert!(
        !replayed.is_empty(),
        "the router's layer replays some admin write"
    );
    let undeclared: Vec<String> = replayed
        .iter()
        .filter(|row| !declares_the_key(**row))
        .map(|row| format!("{} {} ({})", row.method, row.path, row.name))
        .collect();
    assert!(
        undeclared.is_empty(),
        "every write the router's preconditions layer replays declares one optional \
         Idempotency-Key (1..128 of A-Z a-z 0-9 . _ : -); {} of {} do not: {undeclared:#?}",
        undeclared.len(),
        replayed.len()
    );
}

/// PT2 CHAIN-REOPEN-IDEMPOTENCY (2A-sec ruling 25 Nov 02:30): chain-break and the plugin reopen are
/// replayed by the root's replay wrapper, as the trust decisions are, so each declares the one
/// optional `Idempotency-Key` with THE ONE grammar the wrapper checks (`valid_idempotency_key`),
/// and says what a replay answers.
#[test]
fn chain_break_and_reopen_declare_the_key_the_root_replays() {
    let doc = busbar_openapi_gen::openapi_doc();
    for path in [
        "/api/v1/admin/chain-break",
        "/api/v1/admin/plugins/{kind}/{name}/reopen",
    ] {
        let operation = &doc["paths"][path]["post"];
        let keys: Vec<_> = operation["parameters"]
            .as_array()
            .map(|parameters| {
                parameters
                    .iter()
                    .filter(|parameter| {
                        parameter["in"] == "header" && parameter["name"] == "Idempotency-Key"
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(keys.len(), 1, "{path} declares one Idempotency-Key");
        let key = keys[0];
        assert_eq!(key["required"], false, "{path}: the key is optional");
        assert_eq!(key["schema"]["minLength"], 1, "{path}");
        assert_eq!(key["schema"]["maxLength"], 128, "{path}");
        assert_eq!(key["schema"]["pattern"], "^[A-Za-z0-9._:-]+$", "{path}");
        let said = key["description"].as_str().unwrap_or_default();
        assert!(
            said.contains("idempotent-replayed") && said.contains("idempotency_mismatch"),
            "{path}: the key says what a replay and a mismatch answer: {said}"
        );
        assert!(
            operation["responses"]["200"]["headers"]
                .get("x-busbar-trust-effect")
                .is_none()
                && operation["responses"]["204"]["headers"]
                    .get("x-busbar-trust-effect")
                    .is_none(),
            "{path} is no trust decision: it carries no trust-effect header"
        );
    }
}
