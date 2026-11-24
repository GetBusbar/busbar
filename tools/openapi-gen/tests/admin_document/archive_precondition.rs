// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The archive preconditions and the restart fence as the generated document publishes them: the
//! document half of busbar-core-admin's `archive_preconditions_and_restart_fence_are_additive_and_typed`
//! (src/v1/json/handlers.rs; the body-parsing half stays there) and the installed-schema lookup,
//! moved with the generator.

use serde_json::json;

#[test]
fn archive_preconditions_and_restart_fence_are_additive_and_typed() {
    let doc = busbar_openapi_gen::openapi_doc();
    let schema = &doc["components"]["schemas"]["PluginRollbackReq"];
    assert_eq!(
        schema["properties"]["expected_archive_sha256"]["type"],
        "string"
    );
    assert!(!schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|field| field == "expected_archive_sha256"));
    let delete = &doc["paths"]["/api/v1/admin/plugins/{file}"]["delete"];
    assert!(delete["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "expected_archive_sha256"
            && p["in"] == "query"
            && p["required"] == false));
    assert!(delete["responses"].get("409").is_some());
    let restart = &doc["paths"]["/api/v1/admin/restart"]["post"];
    assert!(restart["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "If-Match"));
    assert!(restart["responses"].get("409").is_some());
    let plugin = &doc["components"]["schemas"]["PluginView"];
    assert!(!plugin["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|field| field == "archive_sha256"));
}
#[test]
fn installed_schema_lookup_contract_is_hash_bound_and_optional() {
    let doc = busbar_openapi_gen::openapi_doc();
    let operation = &doc["paths"]["/api/v1/admin/plugins/{file}/schema"]["get"];
    let parameters = operation["parameters"].as_array().unwrap();
    assert!(parameters.iter().any(|p| p["name"] == "source"
        && p["schema"]["enum"] == json!(["installed_archive", "linked_statement"])));
    assert!(parameters
        .iter()
        .any(|p| p["name"] == "expected_archive_sha256" && p["required"] == false));
    assert!(operation["responses"].get("400").is_some());
    assert!(operation["responses"].get("409").is_some());
    let schema = &doc["components"]["schemas"]["PluginSchemaView"];
    for field in ["file", "archive_sha256", "schema_state"] {
        assert!(schema["properties"].get(field).is_some());
        assert!(!schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == field));
    }
}
