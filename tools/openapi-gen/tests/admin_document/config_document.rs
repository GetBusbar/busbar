// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The document mode of `PUT /config/settings` as the generated document publishes it: the
//! document half of busbar-core-admin's `document_mode_schema_and_generic_route_are_published`
//! (src/v1/json/config_document.rs; the body-parsing half stays there), moved with the generator.

use serde_json::json;

#[test]
fn document_mode_schema_and_generic_route_are_published() {
    let schema = busbar_openapi_gen::openapi_doc();
    let path = &schema["paths"]["/api/v1/admin/config/settings"];
    let body = &path["put"]["requestBody"]["content"][busbar_contract::protocol::APPLICATION_JSON]
        ["schema"];
    assert!(body.to_string().contains("document_patch"));
    assert!(body.to_string().contains("reset_document_paths"));
    assert!(
        busbar_openapi_gen::config_document_request_schema()["properties"]
            .get("persist")
            .is_none()
    );
    assert_eq!(body["oneOf"][0]["type"], "object");
    assert_eq!(body["oneOf"][0]["additionalProperties"], false);
    assert!(body["oneOf"][0].get("allOf").is_none());
    let validator = jsonschema::validator_for(body).unwrap();
    for good in [
        json!({}),
        json!({"admin_require_mtls": true, "limits": {"request_body_max_bytes": 4096}}),
        json!({"listen": null}),
        json!({"document_patch": {"set": {"/limits/request_body_max_bytes": 4096}}}),
    ] {
        assert!(validator.is_valid(&good), "{good}");
    }
    for bad in [
        json!({"persist": true}),
        json!({"retired_section": {}}),
        json!({"document_patch": null}),
        json!({"document_patch": {}, "listen": "127.0.0.1:8080"}),
        json!({"document_patch": {}, "persist": false}),
        json!({"admin_require_mtls": "true"}),
    ] {
        assert!(!validator.is_valid(&bad), "{bad}");
    }
    // The rate card and fee are the plane block's (ROOT-TERM-CUT): the wire schema names
    // neither (a stored overlay's are still read, and `put_config_settings` refuses a request
    // naming one).
    for retired in [json!({"per_request_fee": 42}), json!({"rate_card": {}})] {
        assert!(!validator.is_valid(&retired), "{retired}");
    }
    assert!(
        schema["components"]["schemas"]["ConfigSettingsView"]["properties"]
            .get("configuration")
            .is_some()
    );
}
