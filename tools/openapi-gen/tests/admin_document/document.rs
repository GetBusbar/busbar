// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin document's own tests, moved with the generator from busbar-core-admin
//! (src/v1/json/tests/tests.rs): this process seats no plane, so the document is the kind-level one.

use busbar_core_admin::v1::contract::AdminError;
use serde_json::json;

const OAS_OPERATION_STATUSES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/busbar-core-admin/tests/fixtures/openapi_operation_statuses_key.txt"
))
.trim_ascii();

#[test]
fn openapi_doc_is_31_and_v1_prefixed() {
    let doc = busbar_openapi_gen::openapi_doc();
    assert!(
        doc["openapi"].as_str().unwrap().starts_with("3.1"),
        "discovery doc is OpenAPI 3.1"
    );
    assert_eq!(doc["info"]["version"], env!("CARGO_PKG_VERSION"));
    let prefix = format!("{}/", busbar_core_admin::v1::contract::ADMIN_PREFIX);
    // The surfaces the admin listener answers beside the prefix are operations of the document
    // too (CONSOLE-API-GAPS #2): its probes and its metrics, mounted unprefixed. No other path
    // leaves the prefix.
    let listener_surfaces = std::collections::BTreeSet::from([
        busbar_kernel::auth::HEALTHZ_PATH,
        busbar_kernel::auth::LIVEZ_PATH,
        busbar_kernel::auth::READYZ_PATH,
        "/metrics",
        "/metrics/hooks",
    ]);
    let mut unprefixed = std::collections::BTreeSet::new();
    for path in doc["paths"].as_object().unwrap().keys() {
        if !path.starts_with(&prefix) {
            unprefixed.insert(path.as_str());
        }
    }
    assert_eq!(
        unprefixed, listener_surfaces,
        "only the listener's probes and metrics escape the frozen {prefix} prefix"
    );
}

/// O2 / C5: a document member built from a declared plane word is omitted where no plane declares
/// one. This crate's test process seats no plane, so its document must still name no member "" and
/// require none: the whole document, not one form.
#[test]
fn openapi_document_names_no_empty_member_where_no_plane_is_seated() {
    fn walk(at: &str, value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(members) => {
                for (key, member) in members {
                    if key.is_empty() {
                        found.push(format!("{at}/\"\""));
                    }
                    if key == "required"
                        && member
                            .as_array()
                            .is_some_and(|items| items.iter().any(|item| item.as_str() == Some("")))
                    {
                        found.push(format!("{at}/required names \"\""));
                    }
                    walk(&format!("{at}/{key}"), member, found);
                }
            }
            serde_json::Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(&format!("{at}/{index}"), item, found);
                }
            }
            _ => {}
        }
    }
    let doc = busbar_openapi_gen::openapi_doc();
    let mut found = Vec::new();
    walk("", &doc, &mut found);
    assert!(
        found.is_empty(),
        "the document names an empty member where no plane declares its word: {found:#?}"
    );
}

#[test]
fn emit_openapi_artifact() {
    // The kind-level document: this process seats no plane, so it is NOT the committed
    // dist/default/openapi.json (whose planes' words, kinds and member-set tables come from the
    // seated planes: dist/default's `emit_openapi_artifact` writes that one, and its
    // `served_openapi_equals_committed_file` pins it; O2 / C5). The fixture plane's sum `tokens` is
    // declared so the limit and budget forms list a unit.
    busbar_kernel::governance::units::install_fixture_plane_units();
    let doc = busbar_openapi_gen::openapi_doc();
    assert!(
        doc["openapi"]
            .as_str()
            .unwrap_or_default()
            .starts_with("3.1"),
        "OpenAPI document must be 3.1"
    );
    if let Ok(path) = std::env::var("BUSBAR_EMIT_OPENAPI") {
        let json = serde_json::to_string_pretty(&doc).expect("serialize OpenAPI document");
        if let Some(dir) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(dir)
                .unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
        }
        std::fs::write(&path, json).unwrap_or_else(|e| panic!("write {path}: {e}"));
    }
}

#[test]
fn openapi_paths_annotate_required_scope() {
    fn expected_scope(method: &str, path: &str) -> &'static str {
        use busbar_core_admin::v1::contract::{
            ADMIN_PREFIX, PATH_CONFIG_VALIDATE, PATH_PLUGINS_INSPECT,
        };
        if method == "get" || method == "head" {
            return "read-only";
        }
        let rel = path.strip_prefix(ADMIN_PREFIX).unwrap_or(path);
        if rel == PATH_CONFIG_VALIDATE || rel == PATH_PLUGINS_INSPECT {
            return "read-only";
        }

        "full"
    }

    let doc = busbar_openapi_gen::openapi_doc();
    let paths = doc["paths"].as_object().expect("paths object");
    assert!(!paths.is_empty());
    let mut checked = 0usize;
    for (path, methods) in paths {
        for (method, op) in methods.as_object().expect("methods") {
            match method.as_str() {
                "get" | "post" | "put" | "patch" | "delete" => {}

                ext if ext.starts_with("x-") => continue,
                other => panic!("unexpected method {other} on {path}"),
            };
            // The listener's probes take no credential, so they require no scope; nothing else
            // is anonymous.
            if op["security"] == serde_json::json!([]) {
                assert!(
                    [
                        busbar_kernel::auth::HEALTHZ_PATH,
                        busbar_kernel::auth::LIVEZ_PATH,
                        busbar_kernel::auth::READYZ_PATH,
                    ]
                    .contains(&path.as_str())
                        && method == "get"
                        && op.get("x-busbar-required-scope").is_none(),
                    "{method} {path} takes no credential but is no probe"
                );
                continue;
            }
            let annotated = op["x-busbar-required-scope"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path} missing scope annotation"));
            let golden = expected_scope(method, path);
            assert_eq!(
                annotated, golden,
                "{method} {path} annotation drifted from the independently-derived golden scope"
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no operations were checked");
}

#[test]
fn openapi_never_emits_a_boolean_items_subschema() {
    fn walk(v: &serde_json::Value, path: &str, offenders: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(map) => {
                if let Some(items) = map.get("items") {
                    if items.is_boolean() {
                        offenders.push(format!("{path}/items = {items}"));
                    }
                }
                for (k, vv) in map {
                    walk(vv, &format!("{path}/{k}"), offenders);
                }
            }
            serde_json::Value::Array(arr) => {
                for (i, vv) in arr.iter().enumerate() {
                    walk(vv, &format!("{path}[{i}]"), offenders);
                }
            }
            _ => {}
        }
    }
    let doc = busbar_openapi_gen::openapi_doc();
    let mut offenders = Vec::new();
    walk(&doc, "", &mut offenders);
    assert!(
        offenders.is_empty(),
        "boolean `items` sub-schema(s) found — fatal to kin-openapi/oapi-codegen: {offenders:?}"
    );
}

#[test]
fn openapi_error_enum_matches_admin_error_codes() {
    use std::collections::BTreeSet;
    let doc = busbar_openapi_gen::openapi_doc();
    let enum_codes: BTreeSet<String> = doc["components"]["schemas"]["Error"]["properties"]["error"]
        ["properties"]["code"]["x-busbar-known-values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    let actual_codes: BTreeSet<String> = [
        AdminError::not_found(""),
        AdminError::Unauthorized,
        AdminError::Forbidden {
            needed: busbar_core_admin::v1::contract::Scope::Full,
        },
        AdminError::MethodNotAllowed,
        AdminError::Validation(String::new()),
        AdminError::VersionConflict(String::new()),
        AdminError::Conflict(String::new()),
        AdminError::RateLimited,
        AdminError::Internal,
        AdminError::UnpricedClass {
            lane: String::new(),
            class: None,
        },
    ]
    .iter()
    .map(|e| e.code().to_string())
    .chain([
        "unavailable".to_string(),
        // The generation check's 428 (`auth.require_if_match`, RFC 6585 §3): raised before a
        // handler runs, never an AdminError.
        "precondition_required".to_string(),
        busbar_contract::protocol::ERR_TYPE_REQUEST_TOO_LARGE.to_string(),
        "idempotency_mismatch".to_string(),
        "mutation_applied".to_string(),
        "action_in_flight".to_string(),
    ])
    .collect();
    assert_eq!(
        enum_codes, actual_codes,
        "openapi error-code enum drifted from AdminError::code"
    );
}

#[test]
fn openapi_documents_the_loops_503_on_every_operation_it_walks() {
    let doc = busbar_openapi_gen::openapi_doc();
    let codes = &doc["components"]["schemas"]["Error"]["properties"]["error"]["properties"]["code"]
        ["x-busbar-known-values"];
    assert!(
        codes
            .as_array()
            .is_some_and(|c| c.iter().any(|v| v == "unavailable")),
        "the Error code enum must name `unavailable`: {codes}"
    );
    let mut walked = 0usize;
    for (path, item) in doc["paths"].as_object().expect("paths") {
        for (method, op) in item.as_object().expect("path item") {
            if method.starts_with("x-") {
                continue;
            }
            let loop_walks =
                busbar_core_admin::admin_codec::verbs::resolve(&method.to_ascii_uppercase(), path)
                    .is_some();
            let documented = &op[OAS_OPERATION_STATUSES]["503"];
            if loop_walks {
                walked += 1;
                let expected_schema = if method == "post"
                    && path == &format!("{}/adjust", busbar_core_admin::v1::contract::ADMIN_PREFIX)
                {
                    // The durable adjustment profile also returns a typed action outcome.
                    // Its pre-admission refusal still uses the ordinary Error envelope.
                    json!({"anyOf": [
                        {"$ref": "#/components/schemas/Error"},
                        {"$ref": "#/components/schemas/AdjustmentActionView"},
                        {"$ref": "#/components/schemas/AdjustmentActionInFlightError"}
                    ]})
                } else {
                    json!({"$ref": "#/components/schemas/Error"})
                };
                assert_eq!(
                    documented["content"]["application/json"]["schema"], expected_schema,
                    "{method} {path}: the loop can answer `503 unavailable`, so the operation \
                     documents the Error envelope alongside any durable action outcomes"
                );
            } else if method == "get" && ["/metrics", "/metrics/hooks"].contains(&path.as_str()) {
                // The metrics handlers are mounted beside the codec (CONSOLE-API-GAPS #2) and
                // answer their own `503 unavailable` (`telemetry_disabled`, not ready, over budget).
                assert_eq!(
                    documented["content"]["application/json"]["schema"],
                    json!({"$ref": "#/components/schemas/Error"}),
                    "{method} {path}: the metrics handler's 503 is the Error envelope"
                );
            } else if op["security"] == json!([]) {
                // A probe the loop does not walk answers its own `503` text when it judges the
                // process not serving or not ready (CONSOLE-API-GAPS #2), never the Error envelope.
                assert!(
                    [
                        busbar_kernel::auth::HEALTHZ_PATH,
                        busbar_kernel::auth::LIVEZ_PATH,
                        busbar_kernel::auth::READYZ_PATH,
                    ]
                    .contains(&path.as_str())
                        && method == "get",
                    "{method} {path} takes no credential but is no probe"
                );
                if !documented.is_null() {
                    assert_eq!(
                        documented["content"],
                        json!({"text/plain": documented["content"]["text/plain"].clone()}),
                        "{method} {path}: a probe's 503 is its text body alone"
                    );
                    assert_eq!(
                        documented["content"]["text/plain"]["schema"]["type"], "string",
                        "{method} {path}: a probe's 503 is text"
                    );
                }
            } else {
                assert!(
                    documented.is_null(),
                    "{method} {path} is neither loop-walked nor a plane operation but documents a 503"
                );
            }
        }
    }
    assert!(
        walked >= 66,
        "only {walked} loop-walked operations were checked"
    );
}

#[test]
fn trust_decision_operations_document_receipt_recovery() {
    let doc = busbar_openapi_gen::openapi_doc();
    for path in ["/api/v1/admin/trust/approve", "/api/v1/admin/trust/revoke"] {
        let op = &doc["paths"][path]["post"];
        let statuses = &op[OAS_OPERATION_STATUSES];
        for description in [&op["description"], &statuses["503"]["description"]] {
            let text = description.as_str().expect("trust replay description");
            for guidance in [
                "same Idempotency-Key and identical request bytes",
                "200 when the decision is in force",
                "409 `outcome_not_applied` when the store proves it never applied",
                "original 503 while neither outcome can be proved",
                "cannot read the receipt",
                "stop replaying the request and inspect the key with `GET /trust`",
                "Replay never makes a new decision",
                "Never retry automatically with a new key",
            ] {
                assert!(text.contains(guidance), "{path} omits {guidance:?}: {text}");
            }
            assert!(!text.contains("do not re-submit with this key"), "{path}");
        }
        assert!(statuses["200"]["description"]
            .as_str()
            .unwrap()
            .contains("original decision took effect"));
        assert!(statuses["409"]["description"]
            .as_str()
            .unwrap()
            .contains("`outcome_not_applied`"));
    }
}

#[test]
fn openapi_hook_escalation_endpoints_document_403() {
    let doc = busbar_openapi_gen::openapi_doc();
    let cases = [
        ("/api/v1/admin/hooks", "post"),
        ("/api/v1/admin/hooks/{name}", "put"),
        ("/api/v1/admin/hooks/{name}", "delete"),
        ("/api/v1/admin/hooks/{name}/settings", "patch"),
    ];
    for (path, method) in cases {
        assert!(
            doc["paths"][path][method][OAS_OPERATION_STATUSES]["403"].is_object(),
            "{method} {path} can 403 on escalation but its openapi omits it"
        );
    }
}

#[test]
fn restart_unreachable_is_documented_on_every_restart_scoped_route() {
    let doc = busbar_openapi_gen::openapi_doc();
    // The `/export/{name}` writes left with `/export` (ADMIN-API-1.6 §0.2, CON-6): an export section
    // is written through `/config/settings`, which carries the refusal.
    let (path, method) = ("/api/v1/admin/config/settings", "put");
    let description = doc["paths"][path][method]["responses"]["409"]["description"]
        .as_str()
        .unwrap_or_else(|| panic!("{method} {path} documents a 409"));
    assert!(
        description.contains("restart-only change on an in-memory Store"),
        "{method} {path} 409 names the in-memory Store refusal: {description}"
    );
}

#[test]
fn restart_request_body_is_documented_optional() {
    let doc = busbar_openapi_gen::openapi_doc();
    let required = &doc["paths"]["/api/v1/admin/restart"]["post"]["requestBody"]["required"];
    assert_eq!(
        required.as_bool(),
        Some(false),
        "POST /restart's body must be documented optional, matching the handler's \
         absent-body-is-default() behavior; got: {required:?}"
    );
}

fn typed_success_response_counts(doc: &serde_json::Value) -> (usize, usize) {
    let schemas = doc["components"]["schemas"].as_object().expect("schemas");
    let paths = doc["paths"].as_object().expect("paths");
    let mut op_count = 0usize;
    let mut with_body = 0usize;
    for (path, methods) in paths {
        for (method, op) in methods.as_object().expect("methods") {
            if !matches!(
                method.as_str(),
                "get" | "put" | "post" | "delete" | "options" | "head" | "patch" | "trace"
            ) {
                continue;
            }
            op_count += 1;
            let by_status = op[OAS_OPERATION_STATUSES]
                .as_object()
                .expect("documented statuses");
            let mut has_success = false;
            let mut has_body = false;
            for (status, response) in by_status.iter().filter(|(s, _)| s.starts_with('2')) {
                has_success = true;
                // HEAD and the no-content statuses promise no response body.
                if method == "head" || matches!(status.as_str(), "204" | "205") {
                    continue;
                }
                has_body = true;
                let content = response["content"]
                    .as_object()
                    .filter(|content| !content.is_empty())
                    .unwrap_or_else(|| panic!("{method} {path} {status} declares no body"));
                for (media, entry) in content {
                    let schema = &entry["schema"];
                    // Check every advertised representation, including negotiated metrics text.
                    if media != "application/json" && media != "text/event-stream" {
                        assert!(
                            (media.starts_with("text/") || media == "application/openmetrics-text")
                                && schema["type"] == "string",
                            "{method} {path} {status} {media} is neither JSON nor a typed text body"
                        );
                        continue;
                    }
                    if path.ends_with("/openapi.json") && media == "application/json" {
                        assert_eq!(
                            schema["type"], "object",
                            "{method} {path} {status} must at least declare an object body"
                        );
                        continue;
                    }
                    let reference = schema["$ref"].as_str().unwrap_or_else(|| {
                        panic!("{method} {path} {status} {media} has no $ref response schema")
                    });
                    let name = reference
                        .strip_prefix("#/components/schemas/")
                        .unwrap_or_else(|| {
                            panic!("{method} {path} {status} {media} is not a component ref: {reference}")
                        });
                    assert!(
                        schemas.contains_key(name),
                        "{method} {path} {status} {media} references undefined schema {name}"
                    );
                }
            }
            assert!(has_success, "{method} {path} has no 2xx success response");
            with_body += usize::from(has_body);
        }
    }
    (op_count, with_body)
}

#[test]
fn openapi_every_operation_has_a_typed_response_schema() {
    let (op_count, with_body) = typed_success_response_counts(&busbar_openapi_gen::openapi_doc());
    assert!(op_count >= 30, "unexpectedly few operations: {op_count}");
    assert!(
        with_body >= 28,
        "too few operations with a response body: {with_body}/{op_count}"
    );
}

#[test]
fn response_schema_guard_checks_later_successes_and_all_representations() {
    let valid = serde_json::json!({
        "components": {"schemas": {"Item": {"type": "object"}}},
        "paths": {"/items": {"post": {"responses": {
            "200": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Item"}
            }}},
            "201": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Item"}
            }}},
            "204": {"description": "No content"},
            "205": {"description": "Reset content"}
        }}}}
    });
    assert_eq!(typed_success_response_counts(&valid), (1, 1));
    for broken in [
        serde_json::json!({"description": "Created"}),
        serde_json::json!({"content": {"application/json": {}}}),
        serde_json::json!({"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/Missing"}
        }}}),
    ] {
        let mut doc = valid.clone();
        doc["paths"]["/items"]["post"]["responses"]["201"] = broken;
        assert!(
            std::panic::catch_unwind(|| typed_success_response_counts(&doc)).is_err(),
            "a valid 200 must not hide an untyped or dangling 201"
        );
    }
    let mut streamed = valid.clone();
    streamed["paths"]["/items"]["post"]["responses"]["201"]["content"] = serde_json::json!({"text/event-stream": {
        "schema": {"$ref": "#/components/schemas/Item"}
    }});
    assert_eq!(typed_success_response_counts(&streamed), (1, 1));
    let mut negotiated = valid.clone();
    let content = &mut negotiated["paths"]["/items"]["post"]["responses"]["200"]["content"];
    content["text/plain"] = serde_json::json!({"schema": {"type": "string"}});
    content["application/openmetrics-text"] = serde_json::json!({"schema": {"type": "string"}});
    assert_eq!(typed_success_response_counts(&negotiated), (1, 1));
    negotiated["paths"]["/items"]["post"]["responses"]["200"]["content"]["text/plain"] =
        serde_json::json!({});
    assert!(std::panic::catch_unwind(|| typed_success_response_counts(&negotiated)).is_err());
    let bodyless = serde_json::json!({
        "components": {"schemas": {}},
        "paths": {"/items": {
            "head": {"responses": {"200": {"description": "Headers only"}}},
            "delete": {"responses": {"204": {"description": "No content"}}},
            "post": {"responses": {"205": {"description": "Reset content"}}}
        }}
    });
    assert_eq!(typed_success_response_counts(&bodyless), (3, 0));
}

#[test]
fn openapi_summaries_do_not_advertise_forbidden_body_fields() {
    let doc = busbar_openapi_gen::openapi_doc();
    let schemas = doc["components"]["schemas"].as_object().expect("schemas");
    let paths = doc["paths"].as_object().expect("paths");

    let mut known: Vec<String> = Vec::new();
    for schema in schemas.values() {
        if schema["additionalProperties"] != serde_json::Value::Bool(false) {
            continue;
        }
        if let Some(props) = schema["properties"].as_object() {
            known.extend(props.keys().cloned());
        }
    }
    known.sort();
    known.dedup();
    let mut advertised: Vec<String> = Vec::new();

    for (path, methods) in paths {
        for (method, op) in methods.as_object().expect("methods") {
            if method.starts_with("x-") {
                continue;
            }
            let Some(reference) = op["requestBody"]["content"]["application/json"]["schema"]
                ["$ref"]
                .as_str()
                .and_then(|r| r.strip_prefix("#/components/schemas/"))
            else {
                continue;
            };
            let schema = &schemas[reference];
            if schema["additionalProperties"] != serde_json::Value::Bool(false) {
                continue;
            }
            let declared: Vec<&str> = schema["properties"]
                .as_object()
                .map(|p| p.keys().map(String::as_str).collect())
                .unwrap_or_default();
            let summary = op["summary"].as_str().unwrap_or("");
            // Restart applies these already-stored config fields; they are not body keys.
            // Exclude only that exact lifecycle clause, retaining every other field check.
            let summary = if reference == "RestartReq" {
                summary.replace(
                    "restart-scoped settings (listen, admin_listen, tls, admin_tls, admin_require_mtls, store)",
                    "",
                )
            } else if reference == "PutAuthBody" {
                // "at runtime" is the lifecycle clause (live now, not at the next boot); `runtime` is also
                // a field of an unrelated config form. Exclude only that exact clause.
                summary.replace("admin_auth chain at runtime,", "admin_auth chain,")
            } else {
                summary.to_owned()
            };
            for name in &known {
                if declared.contains(&name.as_str()) {
                    continue;
                }

                let named = summary
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|w| w == name);
                if named {
                    advertised.push(format!(
                        "{method} {path} summary advertises `{name}`, which {reference} forbids: {summary}"
                    ));
                }
            }
        }
    }
    assert!(advertised.is_empty(), "{}", advertised.join("\n"));
}

/// The two named-definition view schemas as the document generator emits them (same generator
/// settings). `busbar_openapi_gen::openapi_doc()` only carries them when a plane with a named-definition list is
/// installed, and the generating test binary installs none.
fn named_view_schemas() -> serde_json::Value {
    let mut generator = schemars::generate::SchemaSettings::draft2020_12()
        .with(|s| {
            s.definitions_path = "/components/schemas".into();
            s.meta_schema = None;
        })
        .for_serialize()
        .into_generator();
    generator.subschema_for::<busbar_core_admin::v1::contract::NamedDefView>();
    generator.subschema_for::<busbar_core_admin::v1::json::named_map::MutatedDefView>();
    serde_json::Value::Object(generator.definitions().clone())
}

#[test]
fn openapi_existing_sdk_routes_named_mutations_include_restart_metadata() {
    let doc = busbar_openapi_gen::openapi_doc();
    let schemas = &named_view_schemas();
    // The per-kind admin routes of identity-providers and export are gone (ADMIN-API-1.6: /kinds);
    // the sections that still route are the planes'.
    for section in busbar_core_admin::v1::json::named_map::routed_sections() {
        let root = section.path_root();
        for (suffix, method, expected) in [
            // GET reports the same installed definition/restart metadata as mutations.
            ("/{name}", "get", "MutatedDefView"),
            ("/{name}", "put", "MutatedDefView"),
            ("/{name}/settings", "patch", "MutatedDefView"),
        ] {
            let path = format!("/api/v1/admin{root}{suffix}");
            assert_eq!(
                doc["paths"][&path][method][OAS_OPERATION_STATUSES]["200"]["content"]
                    ["application/json"]["schema"]["$ref"],
                format!("#/components/schemas/{expected}"),
                "{method} {path}"
            );
        }
    }
    let mutation = &schemas["MutatedDefView"];
    for field in ["reload_to_apply", "note"] {
        assert!(mutation["properties"].get(field).is_some(), "{field}");
        assert!(!mutation["required"]
            .as_array()
            .unwrap()
            .contains(&json!(field)));
    }
    // Flattened post-state still includes every definition field.
    for field in schemas["NamedDefView"]["properties"]
        .as_object()
        .unwrap()
        .keys()
    {
        assert!(mutation["properties"].get(field).is_some(), "{field}");
    }
}

#[test]
fn openapi_existing_sdk_routes_cache_flush_accepts_absent_body() {
    let doc = busbar_openapi_gen::openapi_doc();
    let body = &doc["paths"]["/api/v1/admin/auth/cache/flush"]["post"]["requestBody"];
    assert_eq!(body["required"], false);
    assert_eq!(
        body["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/FlushCacheReq"
    );
    let request = &doc["components"]["schemas"]["FlushCacheReq"];
    assert!(request["properties"].get("module").is_some());
    assert!(request["required"]
        .as_array()
        .is_none_or(|fields| fields.is_empty()));
    // The neighboring body-taking endpoint still requires its configuration.
    assert_eq!(
        doc["paths"]["/api/v1/admin/admin-auth"]["put"]["requestBody"]["required"],
        true
    );
}

#[test]
fn openapi_existing_sdk_routes_money_describes_each_wire_representation() {
    let doc = busbar_openapi_gen::openapi_doc();
    let schemas = &doc["components"]["schemas"];
    assert_eq!(
        schemas["KeyMeteringView"]["properties"]["spend_cents"]["type"],
        "integer"
    );
    assert_eq!(
        schemas["UsageBreakdown"]["properties"]["spend_micros"]["type"],
        "integer"
    );
    assert_eq!(schemas["Amount"]["type"], "string");
    let money = doc["info"]["x-busbar-marks"]["money"].as_str().unwrap();
    assert!(money.contains("Amount values are decimal-integer JSON strings"));
    assert!(money.contains("spend_micros are JSON integers"));
}

/// ADMIN-API-1.6-ONE-MODEL §6.4 (Console M-31): `RestartView.supervisor_detected` is a mechanism
/// detail the restart answer does not carry; the confirm gate stays.
#[test]
fn restart_answer_does_not_carry_supervisor_detected() {
    let doc = busbar_openapi_gen::openapi_doc();
    let view = &doc["components"]["schemas"]["RestartView"];
    assert!(view.is_object(), "RestartView is documented");
    assert!(
        view["properties"].get("supervisor_detected").is_none(),
        "RestartView still documents supervisor_detected: {view:?}"
    );
}

/// NO-STORE-BACKUP-RESTORE (owner, 24 Nov): the engine has no store backup or restore. The
/// operator backs up and restores the store with the database's own tools; the engine only detects
/// a restored store at boot (#331). The document publishes no restore operation, no request body
/// for one and no audit action only that operation wrote.
#[test]
fn the_admin_document_publishes_no_store_restore() {
    let doc = busbar_openapi_gen::openapi_doc();
    assert!(
        doc["paths"].get("/api/v1/admin/store-restore").is_none(),
        "the document still publishes POST /store-restore"
    );
    assert!(
        doc["components"]["schemas"]
            .get("StoreRestoreReq")
            .is_none(),
        "the document still publishes the store-restore request body"
    );
    assert!(
        doc["components"]["x-busbar-audit-actions"]
            .get("store_restore")
            .is_none(),
        "the document still publishes the store_restore audit action"
    );
    assert!(
        doc["components"]["x-busbar-audit-actions"]
            .get("store.restored")
            .is_some(),
        "the detected restore's audit action stays published"
    );
}

/// A-33c (owner-locked row: adjust verbs removed from 1.6.0; 1.5.5 never had one): the document
/// publishes no `POST /adjust`, none of the bodies only that operation read or answered, no
/// `adjust` audit action and no `adjust` admin verb.
#[test]
fn the_admin_document_publishes_no_adjust() {
    let doc = busbar_openapi_gen::openapi_doc();
    assert!(
        doc["paths"].get("/api/v1/admin/adjust").is_none(),
        "the document still publishes POST /adjust"
    );
    for schema in [
        "AdjustReq",
        "AdjustView",
        "ExactAdjustReq",
        "AdjustmentActionView",
        "AdjustmentActionInFlightError",
        "AdjustmentResponse",
    ] {
        assert!(
            doc["components"]["schemas"].get(schema).is_none(),
            "the document still publishes the adjust schema {schema}"
        );
    }
    assert!(
        doc["components"]["x-busbar-audit-actions"]
            .get("adjust")
            .is_none(),
        "the document still publishes the adjust audit action"
    );
    let text = serde_json::to_string(&doc).expect("the document serializes");
    assert!(
        !text.contains("\"x-busbar-verb\":\"adjust\""),
        "an operation still names the adjust verb"
    );
}
