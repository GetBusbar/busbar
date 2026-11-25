// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The core-owned instance edit mode of the config document transaction, as the generated
//! document publishes it. Moved with the generator from busbar-core-admin
//! (src/v1/json/instance_settings.rs).

use busbar_core_admin::v1::json::instance_settings::request_schema;
use serde_json::json;

#[test]
fn instance_contract_matches_compiled_operation_and_closed_request_schema() {
    let doc = busbar_openapi_gen::openapi_doc();
    let op = &doc["paths"]["/api/v1/admin/config/settings"]["put"];
    assert_eq!(op["operationId"], "PutConfigSettings");
    assert_eq!(op["x-busbar-verb"], "put_config_settings");
    assert_eq!(op["x-busbar-required-scope"], "full");
    assert!(
        op["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
            .as_array()
            .unwrap()
            .contains(&request_schema())
    );
    let request = jsonschema::validator_for(&request_schema()).unwrap();
    assert!(request.is_valid(&json!({"instance_edit":{
        "kind":"hook","id":"h","target_revision":"r","edit":{"set":{"exact":9007199254740993u64},"remove":[]}
    }})));
    assert!(!request.is_valid(&json!({"instance_edit":{
        "kind":"hook","id":"h","target_revision":"r","edit":{"settings":{}}
    }})));
    // The generator's response post-pass marks every unmarked response enum extensible
    // (52583cf032, #308) and serves it open (CONSOLE-API-GAPS #3): the served `reason` is the
    // source schema plus that mark, as an open string listing its known values.
    let mut management = busbar_openapi_gen::management_schema();
    management["properties"]["reason"]["x-busbar-extensible-enum"] = json!(true);
    if let Some(reason) = management["properties"]["reason"].as_object_mut() {
        busbar_openapi_gen::open_extensible_enum(reason);
    }
    assert_eq!(
        doc["components"]["schemas"]["Describe"]["properties"]["management"],
        management
    );
    assert_eq!(
        doc["components"]["schemas"]["Describe"]["properties"]["actions"]["items"],
        busbar_openapi_gen::action_schema()
    );
}
