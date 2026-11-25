// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Additive contract metadata for implemented admin semantics; no runtime parsing policy here.
use crate::RESPONSES_KEY;
use serde_json::{json, Map, Value};

pub(super) fn number_profile() -> Value {
    json!({
        "profile":"lossless-number-token-v1",
        "client_requirement":"Parse raw JSON numeric tokens as exact integers or decimals before any binary64 conversion. A browser-facing adapter carries exact quantities as decimal strings. Never recover precision from an already rounded number.",
        "legacy_wire":"Existing Count, u64 and signed integer fields remain JSON numbers. Metadata does not negotiate or change their wire types.",
        "count":{"representation":"json-number-token","mantissa_bits":128,"signed":true,"scale":6,
            "minimum":"-170141183460469231731687303715884.105728","maximum":"170141183460469231731687303715884.105727",
            "unit":"field-defined usage units","quantum":"0.000001"},
        "u64":{"representation":"json-integer-token","minimum":"0","maximum":"18446744073709551615"},
        "units":{"spend_cents":"cents","spend_micros":"millionths of the rate-card cost unit; use response denomination when present","ledger_amount":"ledger nano-units; decimal integer string","duration":"the seconds/milliseconds/nanoseconds suffix on the field"},
        "new_exact_fields":"New exact quantities use decimal strings with explicit unit, range, sign and scale; legacy fields retain their existing representation.",
        "examples":["9007199254740993","9007199254.740993","-0.000001"]
    })
}

pub(super) fn group_patch_schema() -> Value {
    json!({"type":"object","additionalProperties":false,
        "description":"Omitted and null legacy fields preserve their current value. Non-null limits and child_default replace the entire value. clear explicitly removes parent or child_default; do not also set that field. An empty child_default is a present empty template, not removal.",
        "properties":{
            "parent":{"type":["string","null"]},"enabled":{"type":["boolean","null"]},
            "limits":{"anyOf":[{"type":"array","items":crate::config_forms::core_reference("Limit")},{"type":"null"}]},
            "child_default":{"anyOf":[crate::config_forms::core_reference("ChildDefault"),{"type":"null"}]},
            "clear":{"type":"array","items":{"enum":["parent","child_default"]},"default":[]}
        },
        "x-busbar-runtime-validation":["a field cannot be both set to a non-null value and named in clear","tree and member set references; canonical current-policy checks; If-Match"]
    })
}

pub(super) fn hook_settings_schema() -> Value {
    let mut schema = crate::named_map_doc::settings_request_schema();
    schema["additionalProperties"] = json!(true);
    schema["description"] = json!(
        "Select exactly one mode. settings replaces the entire bag, dropping omitted keys. edit applies explicit top-level set/remove and preserves every unmentioned key, including hidden secrets. Null setting values are values; remove is explicit. Both modes use the existing runtime configure acknowledgement before config commit and the same conflict/outcome semantics. Never submit redacted readback as replacement settings."
    );
    schema["x-busbar-runtime-validation"] = json!([
        "set/remove key overlap is invalid",
        "module schema and SecretRef resolution",
        "runtime acknowledgement; config generation must remain unchanged during the push"
    ]);
    schema
}

/// The closed top-level grammar of RootSettings. Nested section grammars stay with
/// their parsers; unlike the old free-form branch, unknown mode keys cannot match.
pub(super) fn root_settings_schema() -> Value {
    let section = |description: &str| {
        json!({
            "anyOf": [{"type":"object","additionalProperties":true}, {"type":"array","items":{}}, {"type":"null"}],
            "description": description,
            "x-busbar-runtime-validation": "The owning section parser validates field names, types and positional forms."
        })
    };
    json!({
        "title": "ConfigSettingsReplacement",
        "type": "object",
        "additionalProperties": false,
        "description": "Replace named root settings sections, merging omitted sections with the existing overlay. Null preserves a section. A mutable configuration stores changes through its configured Store; a locked configuration refuses changes. Listen, TLS and Store changes require restart. Unknown or retired fields, including persist, are refused. Nested section parsers and normal configuration validation remain authoritative.",
        "properties": {
            "listen": {"type":["string","null"]},
            "tls": section("Inbound TLS: cert and key SecretRefs, plus optional client_ca."),
            "admin_listen": {"type":["string","null"]},
            "admin_tls": section("Admin listener TLS: cert and key SecretRefs, plus optional client_ca."),
            "admin_require_mtls": {"type":["boolean","null"]},
            "store": section("Store selection: module and module-owned settings; requires restart."),
            "security": section("Per-field SecurityPatch; omitted or null members preserve their value."),
            "limits": section("Per-field LimitsPatch; omitted or null members preserve their value."),
            "advanced": section("Per-field AdvancedPatch; omitted or null members preserve their value."),
            "health": section("Per-field HealthPatch; omitted or null members preserve their value."),
            "routing": section("Per-field RoutingPatch; omitted or null members preserve their value.")
        }
    })
}

pub(super) fn complete(paths: &mut Map<String, Value>, schemas: &mut Map<String, Value>) {
    let prefix = busbar_core_admin::v1::contract::ADMIN_PREFIX;
    let error = json!({"application/json":{"schema":{"$ref":"#/components/schemas/Error"}}});
    for (path, methods) in paths.iter_mut() {
        let Some(methods) = methods.as_object_mut() else {
            continue;
        };
        for method in ["get", "post", "put", "patch", "delete", "head"] {
            let Some(op) = methods.get_mut(method) else {
                continue;
            };
            let extracts_request = op.get("requestBody").is_some()
                || op["parameters"].as_array().is_some_and(|parameters| {
                    parameters
                        .iter()
                        .any(|parameter| matches!(parameter["in"].as_str(), Some("path" | "query")))
                });
            let responses = op[RESPONSES_KEY]
                .as_object_mut()
                .expect("operation responses");
            if extracts_request {
                responses.entry("400").or_insert_with(|| json!({"description":"Malformed admin request path, query or body (invalid_request). Request values and parser diagnostics are not echoed.","content":error}));
            }
            responses.entry("413").or_insert_with(||json!({"description":"Admin request exceeds the listener body limit (request_too_large)","content":error}));
            // Ordinary admin write admission is shared by core and kernel verbs.
            if !matches!(method, "get" | "head") {
                responses.entry("429").or_insert_with(||json!({"description":"Per-principal administrative budget exhausted (rate_limited)","content":error}));
            }
            responses.entry("default").or_insert_with(||json!({"description":"Other typed administrative refusal. Branch on known codes while preserving unknown strings; retry depends on operation semantics.","content":error}));
            for status in ["429", "503"] {
                if let Some(response) = responses.get_mut(status) {
                    response["headers"]["Retry-After"] = json!({"description":"Delay in seconds when supplied by the listener's rate/backpressure refusal; absence makes no retry promise.","schema":{"type":"integer","minimum":0}});
                }
            }
            if method == "post"
                && [
                    "/keys",
                    "/keys/{id}/rotate",
                    "/plane-record-write",
                    "/commit-upgrade",
                    "/ledger/amend-rate-history",
                ]
                .iter()
                .any(|suffix| path == &format!("{prefix}{suffix}"))
            {
                let parameter = json!({"name":"Idempotency-Key","in":"header","required":false,"schema":{"type":"string"},"description":"Optional replay action identity scoped to authenticated actor, operation and target. Retained about 10 minutes. Exact request bytes must match. Credential secret replay is process-local; a durable applied receipt survives restart without retaining the secret. See operation recovery semantics before retrying."});
                if let Some(parameters) = op.get_mut("parameters").and_then(Value::as_array_mut) {
                    parameters.push(parameter)
                } else {
                    op["parameters"] = json!([parameter])
                }
            }
        }
    }
    if let Some(code) = schemas
        .get_mut("Error")
        .and_then(|error| error.pointer_mut("/properties/error/properties/code"))
    {
        // Preserve the legacy enum shape and publish the reader compatibility requirement.
        let mut known = code.get("enum").cloned().unwrap_or_else(|| json!([]));
        let value = "request_too_large";
        if !known.as_array().unwrap().contains(&json!(value)) {
            known.as_array_mut().unwrap().push(json!(value));
        }
        *code = json!({"type":"string","enum":known,"x-busbar-extensible-enum":true,"description":"Known server codes; forward-compatible readers preserve unknown code strings instead of failing the whole response."});
    }
    if let Some(schema) = schemas.get_mut("UpdateKeyReq") {
        schema["properties"]["enabled"]["description"] =
            json!("Omitted or null preserves enabled; a boolean sets it.");
        schema["properties"]["group"]["description"] = json!(
            "Omitted preserves binding; null explicitly unbinds; a string rebinds to an existing group."
        );
    }
    for methods in paths.values_mut() {
        if let Some(operation) = methods.get_mut("patch") {
            if let Some(schema) =
                operation.pointer_mut("/requestBody/content/application~1json/schema")
            {
                if schema.pointer("/oneOf/0/properties/edit").is_some() {
                    schema["description"] = json!(
                        "settings replaces the entire bag, dropping omitted keys; edit explicitly sets/removes top-level keys and preserves all others. Null setting values are values. A setting cannot appear in both set and remove. Never reconstruct a replacement from redacted readback."
                    );
                }
            }
        }
    }
    // Referenced object branches avoid generators processing nested inline schemas
    // twice when this union appears as a standalone component.
    let mut hook_settings = hook_settings_schema();
    for (index, name) in ["SettingsReplacement", "SettingsModification"]
        .into_iter()
        .enumerate()
    {
        let branch = std::mem::replace(
            &mut hook_settings["oneOf"][index],
            json!({"$ref":format!("#/components/schemas/{name}")}),
        );
        schemas.insert(name.into(), branch);
    }
    schemas.insert("PatchSettingsReq".into(), hook_settings);
    // Omission is allowed, but the custom runtime deserializer rejects JSON null.
    // Schemars derives the Option default independently of the String wire override.
    if let Some(field) = schemas
        .get_mut("PluginRollbackReq")
        .and_then(|schema| schema.pointer_mut("/properties/expected_archive_sha256"))
        .and_then(Value::as_object_mut)
    {
        field.remove("default");
    }
    crate::replay_metadata::complete(paths, schemas);
    etag_responses(paths);
    for methods in paths.values_mut().filter_map(Value::as_object_mut) {
        for operation in methods.values_mut() {
            if let Some(responses) = operation
                .get_mut(RESPONSES_KEY)
                .and_then(Value::as_object_mut)
            {
                for (status, response) in responses.iter_mut() {
                    // RFC 6750 §3: the Bearer challenge of a refused admin credential. A 403 is an
                    // authenticated credential below the scope the operation needs (owner rule 42).
                    match status.as_str() {
                        "401" => {
                            response["headers"]["WWW-Authenticate"] = json!({"description":"The Bearer challenge (RFC 6750 §3): `Bearer`.","schema":{"type":"string"}});
                        }
                        "403" => {
                            response["headers"]["WWW-Authenticate"] = json!({"description":"Present when the error reason is `insufficient_scope`: `Bearer error=\"insufficient_scope\", scope=\"<required_scope>\"` (RFC 6750 §3.1), naming the scope `details.required_scope` names.","schema":{"type":"string"}});
                        }
                        _ => {}
                    }
                    response["headers"]["Cache-Control"] = json!({"description":"Administrative responses, including credential issuance and replay, must not be stored.","schema":{"type":"string","const":"no-store"}});
                    // The admin API 1.6 single-shape design, section 7: the correlation every answer carries.
                    response["headers"]["X-Request-Id"] = json!({"description":"The request id the engine minted for this request; equals request_id in an error body and on the request's audit rows. A client X-Request-Id never replaces it.","schema":{"type":"string"}});
                    response["headers"]["X-Client-Request-Id"] = json!({"description":"The client's own X-Request-Id, echoed when it was 1 to 128 of [A-Za-z0-9._:-] (kept on the request's audit rows as client_request_id); absent otherwise.","schema":{"type":"string","pattern":"^[A-Za-z0-9._:-]{1,128}$"}});
                    response["headers"]["traceparent"] = json!({"description":"W3C Trace Context: present when the request carried a valid traceparent; the same trace id and flags, naming the admin span.","schema":{"type":"string","pattern":"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$"}});
                }
            }
        }
    }
    for schema in schemas.values_mut() {
        exact_metadata(schema);
    }
}

/// The actual successful handlers which return the configuration generation.
/// Key ETags use a separate resource version and must never be interchanged with it.
fn etag_responses(paths: &mut Map<String, Value>) {
    let prefix = busbar_core_admin::v1::contract::ADMIN_PREFIX;
    let config = json!({
        "description": "Quoted configuration generation for If-Match on configuration mutations. Preserve the header verbatim; re-read after a version conflict.",
        "schema": {"type": "string", "pattern": "^\"dep_[0-9a-f]{32}\\.[0-9]+\"$"}
    });
    fn add(paths: &mut Map<String, Value>, path: &str, methods: &[&str], header: &Value) {
        for method in methods {
            let Some(responses) = paths
                .get_mut(path)
                .and_then(|item| item.get_mut(*method))
                .and_then(|operation| operation.get_mut(RESPONSES_KEY))
                .and_then(Value::as_object_mut)
            else {
                continue;
            };
            for (status, response) in responses {
                if status.starts_with('2') {
                    response["headers"]["ETag"] = header.clone();
                }
            }
        }
    }
    for (path, methods) in [
        ("/hooks", &["get", "post"][..]),
        ("/hooks/{name}", &["get", "put", "delete"][..]),
        ("/hooks/{name}/settings", &["patch"][..]),
        ("/groups", &["get", "post"][..]),
        ("/groups/{name}", &["get", "put", "patch", "delete"][..]),
        ("/admin-auth", &["get", "put"][..]),
        ("/config", &["get"][..]),
        ("/config/settings", &["get", "put"][..]),
        ("/config/apply", &["post"][..]),
        ("/config/reload", &["post"][..]),
        ("/config/rollback", &["post"][..]),
        ("/plugins/rollback", &["post"][..]),
        ("/overlay/{section}", &["delete"][..]),
    ] {
        add(paths, &format!("{prefix}{path}"), methods, &config);
    }
    for section in busbar_kernel::config::named_map::NamedMapSection::sections() {
        let root = format!("{prefix}{}", section.path_root());
        add(paths, &root, &["get"], &config);
        add(
            paths,
            &format!("{root}/{{name}}"),
            &["get", "put", "delete"],
            &config,
        );
        add(
            paths,
            &format!("{root}/{{name}}/settings"),
            &["patch"],
            &config,
        );
    }
    add(
        paths,
        &format!("{prefix}/keys/{{id}}"),
        &["get"],
        &json!({
            "description": "Quoted key version for If-Match on this key's patch or delete operation. Re-read this key after mutation; this is not a configuration-generation ETag.",
            "schema": {"type": "string", "pattern": "^\"[0-9a-f]{16}\"$"}
        }),
    );
}

fn exact_metadata(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if map.get("x-busbar-count-scale").is_some() {
                map.remove("format");
                map.insert(
                    "x-busbar-exact-number".into(),
                    number_profile()["count"].clone(),
                );
            } else if map
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|format| {
                    matches!(format, "uint64" | "int64" | "uint" | "int128" | "uint128")
                })
            {
                let format = map["format"].as_str().unwrap().to_string();
                // Input forms already declare their exact sign and width. A conventional
                // generator format supplements that contract; it must not replace it.
                map.entry("x-busbar-exact-number")
                    .or_insert_with(|| json!({"representation":"json-integer-token","integer_format":format,"client":"lossless-number-token-v1; preserve raw token before binary64 conversion"}));
            }
            for child in map.values_mut() {
                exact_metadata(child);
            }
        }
        Value::Array(array) => {
            for child in array {
                exact_metadata(child);
            }
        }
        _ => {}
    }
}

/// The plane grants a key body carries (the architecture rulings, 8): `allowed_<root term>` of a loaded
/// plane, a list of item names (`["*"]` every item, `[]` none). The mint lifts them before its
/// closed body is read (`keys::lift_plane_grants`); every key view serves them back.
pub(super) const PLANE_GRANT_PATTERN: &str = "^allowed_[a-z][a-z0-9_]*$";

/// Declare the plane grants on the key mint, the key PATCH and every key view (CONSOLE-API-GAPS #2):
/// `update_key` lifts them before its closed body is read, as `create_key` does.
pub(super) fn plane_grants(schemas: &mut Map<String, Value>) {
    let grant = json!({
        "type": ["array", "null"],
        "items": {"type": "string"},
        "description": "A plane grant, `allowed_<root term>` of a loaded plane (the root term as the plane declares it, never pluralised; `/kinds` names it as a plane row's `grant_field`): the items of that plane's kinds this key reaches. `[\"*\"]` is every item, `[]` or absent none. A spelling no loaded plane declares is refused on mint and on PATCH."
    });
    for name in [
        "CreateKeyReq",
        "UpdateKeyReq",
        "KeyView",
        "CreatedKeyView",
        "RotatedKeyView",
    ] {
        if let Some(schema) = schemas.get_mut(name) {
            schema["patternProperties"] = json!({ PLANE_GRANT_PATTERN: grant.clone() });
        }
    }
    // BYOK K1: the caller-credential grant, the role binding's own one word, on the mint body, the
    // PATCH body and every key view (lifted with the plane grants: `keys::lift_plane_grants`).
    let caller = json!({
        "type": ["array", "null"],
        "items": {"type": "string"},
        "description": CALLER_GRANT_DESCRIPTION
    });
    for name in [
        "CreateKeyReq",
        "UpdateKeyReq",
        "KeyView",
        "CreatedKeyView",
        "RotatedKeyView",
    ] {
        if let Some(schema) = schemas.get_mut(name) {
            schema["properties"][busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL] =
                caller.clone();
        }
    }
}

/// The OpenAPI description of a key's `allow_caller_credential` (BYOK K1, K3, K4).
const CALLER_GRANT_DESCRIPTION: &str = "The passthrough member sets (`upstream_credentials: passthrough`) this key may use bringing its own upstream key on the carrier those members read: the role binding's own `allow_caller_credential`. A list = those sets, `[\"*\"]` = every such set, `[]` or absent none; no `allowed_<root term>` grant reaches such a set. Each name is a passthrough member set of the running configuration or `*`, else the mint or PATCH is refused 400 (BUSBAR-3188); a minter holding a mint ceiling may mint only what the ceiling's `allow_caller_credential` states. A view states `[]` on a key that holds none and `null` on a key that states no grant list.";

/// The administrative metrics the admin listener answers beside `/api/v1/admin`
/// (CONSOLE-API-GAPS #2): admin credential, `read-only`, in the representation `Accept` selects.
/// They pass the admin gate as every `/api/v1/admin` operation does (its body limit, its envelope
/// refusals, its response headers), so they are operations before [`complete`] declares those.
pub(super) fn metrics_operations(paths: &mut Map<String, Value>) {
    let error = |description: &str| json!({"description": description, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}});
    for (path, summary) in [
        (
            "/metrics",
            "Every metric family of the registry: core's and the plugins'",
        ),
        (
            "/metrics/hooks",
            "The metric families the hooks reported through their declared METRIC records",
        ),
    ] {
        let scope = busbar_core_admin::v1::contract::required_scope(&axum::http::Method::GET, path);
        let mut operation = json!({
            "summary": format!("{summary}, in the representation `Accept` selects: text exposition 0.0.4 (absent, `*/*`, `text/plain` or nothing recognised), OpenMetrics text, or JSON"),
            "security": [{"bearerAuth": []}],
            "x-busbar-required-scope": scope.as_str(),
            RESPONSES_KEY: {
                "200": {
                    "description": "The families",
                    "headers": {
                        "Cache-Control": {"schema": {"type": "string", "const": "no-store"}},
                        "Vary": {"schema": {"type": "string", "const": "Accept"}}
                    },
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/MetricsDocument"}},
                        "text/plain": {"schema": {"type": "string", "description": "Text exposition format 0.0.4 (OpenMetrics-compatible)"}},
                        "application/openmetrics-text": {"schema": {"type": "string", "description": "OpenMetrics text format 1.0.0"}}
                    }
                },
                "401": error("Missing/invalid admin credential (error code `unauthorized`)"),
                "403": error(&format!("Authenticated but under-scoped: requires `{}` (error code `forbidden`)", scope.as_str())),
                "500": error("Internal failure (error code `internal`); the detail is logged server-side, never returned"),
                "503": error("The registry cannot be read: `telemetry_disabled` when `telemetry.enabled: false`, not ready, or its answer does not fit the request's output budget (error code `unavailable`)"),
                "default": error("Other typed administrative refusal. Branch on known codes while preserving unknown strings; retry depends on operation semantics.")
            }
        });
        if let Some(verb) = busbar_core_admin::admin_codec::verbs::name_at("GET", path) {
            operation["x-busbar-verb"] = json!(verb);
        }
        paths.insert(path.to_owned(), json!({ "get": operation }));
    }
}

/// The liveness and readiness probes the admin listener answers beside `/api/v1/admin`
/// (CONSOLE-API-GAPS #2), and the metrics document's components. A probe takes no credential and
/// no body (an anonymous line has no size gate) and answers text, never the admin envelope, so
/// the probes are inserted after [`complete`] declared the admin gate's refusals and headers.
pub(super) fn listener_surfaces(paths: &mut Map<String, Value>, schemas: &mut Map<String, Value>) {
    let text = |description: &str, schema: Value| json!({"description": description, "content": {"text/plain": {"schema": schema}}});
    let probe = |summary: &str, responses: Value| json!({"get": {"summary": summary, "security": [], RESPONSES_KEY: responses}});
    paths.insert(
        busbar_kernel::auth::HEALTHZ_PATH.to_owned(),
        probe(
            "Serving health: judged from the live seats of this generation, every plane alike. No credential",
            json!({
                "200": text("Serving: a member some seat walks is usable, or no seat walks a member and every configured plane is open", json!({"type": "string", "const": "ok"})),
                "503": text("Not serving: `no usable lanes` (every member a seat walks is suppressed by its breaker), or `plane '<key>' configured but not open`", json!({"type": "string"})),
            }),
        ),
    );
    paths.insert(
        busbar_kernel::auth::LIVEZ_PATH.to_owned(),
        probe(
            "Process liveness, independent of readiness and of shutdown deregistration. No credential",
            json!({"200": text("The process is live", json!({"type": "string", "const": "ok"}))}),
        ),
    );
    paths.insert(
        busbar_kernel::auth::READYZ_PATH.to_owned(),
        probe(
            "Admission readiness: the process admits new work (not stopping, the money journal accepts, every configured plane opened, a walked member usable). No credential",
            json!({
                "200": text("Ready", json!({"type": "string", "const": "ok"})),
                "503": text("Not ready", json!({"type": "string", "const": "not ready"})),
            }),
        ),
    );
    let labels = json!({"type": "object", "additionalProperties": {"type": "string"}, "description": "The series' label pairs"});
    let number = json!({"type": ["number", "null"], "description": "The recorded value; null when it is not a finite number"});
    schemas.insert(
        "MetricsDocument".to_owned(),
        json!({
            "type": "object",
            "description": "`GET /metrics` and `GET /metrics/hooks` as JSON: every family in one answer.",
            "required": ["families", "cursor"],
            "properties": {
                "families": {"type": "array", "items": {"$ref": "#/components/schemas/MetricFamily"}},
                "cursor": {"type": ["string", "null"], "description": "Always null: every series is in the one answer"}
            }
        }),
    );
    schemas.insert(
        "MetricFamily".to_owned(),
        json!({
            "type": "object",
            "required": ["name", "type", "labels", "help", "owner", "series"],
            "properties": {
                "name": {"type": "string"},
                "type": {"enum": ["counter", "gauge", "histogram", "summary", "untyped"]},
                "labels": {"type": "array", "items": {"type": "string"}, "description": "The label names its series use, in first-seen order (`le` is a histogram bucket coordinate, not a label)"},
                "help": {"type": "string"},
                "owner": {"enum": ["core", "plugin"], "description": "`core` for core's own `busbar_*` families; `plugin` for what reached the registry from a plugin"},
                "series": {"type": "array", "items": {"anyOf": [
                    {"$ref": "#/components/schemas/MetricSample"},
                    {"$ref": "#/components/schemas/MetricHistogram"}
                ]}}
            }
        }),
    );
    schemas.insert(
        "MetricSample".to_owned(),
        json!({
            "type": "object",
            "description": "One series of a counter, gauge, summary or untyped family.",
            "required": ["labels", "value"],
            "properties": {
                "name": {"type": "string", "description": "Present when the series' name is not its family's (a summary's `_sum` and `_count`)"},
                "labels": labels,
                "value": number
            }
        }),
    );
    schemas.insert(
        "MetricHistogram".to_owned(),
        json!({
            "type": "object",
            "description": "One series of a histogram family: its cumulative buckets, then sum and count.",
            "required": ["labels", "buckets", "sum", "count"],
            "properties": {
                "labels": labels,
                "buckets": {"type": "array", "items": {
                    "type": "object",
                    "required": ["le", "count"],
                    "properties": {"le": {"type": "string"}, "count": number}
                }},
                "sum": number,
                "count": number
            }
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_request_alternatives_keep_exclusivity_and_null_refusals() {
        let schema = crate::named_map_doc::settings_request_schema();
        let validator = jsonschema::validator_for(&schema).unwrap();
        for good in [
            json!({"settings": {}}),
            json!({"settings": {"nullable": null}}),
            json!({"edit": {}}),
            json!({"edit": {"set": {"nullable": null}, "remove": ["retired"]}}),
        ] {
            assert!(validator.is_valid(&good), "{good}");
        }
        for bad in [
            json!({}),
            json!({"settings": {}, "edit": {}}),
            json!({"settings": null}),
            json!({"edit": null}),
            json!({"settings": {}, "edit": null}),
            json!({"settings": null, "edit": {}}),
            json!({"edit": {"sets": {"typo": true}}}),
        ] {
            assert!(!validator.is_valid(&bad), "{bad}");
        }
        for alternative in schema["oneOf"].as_array().unwrap() {
            assert_eq!(alternative["type"], "object");
            assert!(alternative["properties"].is_object());
            assert!(alternative.get("not").is_none());
            assert!(
                alternative.get("title").is_none(),
                "inline branch names must be scoped by their operation or component"
            );
        }
        let document = crate::doc::openapi_doc();
        let schemas = &document["components"]["schemas"];
        for (index, name) in ["SettingsReplacement", "SettingsModification"]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                schemas["PatchSettingsReq"]["oneOf"][index]["$ref"],
                format!("#/components/schemas/{name}")
            );
            assert_eq!(schemas[name], schema["oneOf"][index]);
        }
    }

    #[test]
    fn concurrency_headers_describe_real_versions_and_do_not_promise_mutation_key_etags() {
        let doc = crate::doc::openapi_doc();
        let response = busbar_core_admin::v1::json::with_config_etag(
            axum::response::Response::new(axum::body::Body::empty()),
            u64::MAX,
        );
        assert_eq!(response.headers()["etag"], "\"18446744073709551615\"");
        for (path, method, status) in [
            ("/config", "get", "200"),
            ("/config/settings", "get", "200"),
            ("/config/settings", "put", "200"),
            ("/groups/{name}", "get", "200"),
            ("/groups/{name}", "delete", "204"),
            ("/hooks", "post", "201"),
        ] {
            let header = &doc["paths"][format!("/api/v1/admin{path}")][method][RESPONSES_KEY]
                [status]["headers"]["ETag"];
            assert_eq!(header["schema"]["type"], "string", "{method} {path}");
            assert_eq!(
                header["schema"]["pattern"],
                "^\"dep_[0-9a-f]{32}\\.[0-9]+\"$"
            );
        }
        let key = &doc["paths"]["/api/v1/admin/keys/{id}"];
        assert_eq!(
            key["get"][RESPONSES_KEY]["200"]["headers"]["ETag"]["schema"]["pattern"],
            "^\"[0-9a-f]{16}\"$"
        );
        assert!(key["patch"][RESPONSES_KEY]["200"]["headers"]
            .get("ETag")
            .is_none());
        assert!(
            doc["paths"]["/api/v1/admin/restart"]["post"][RESPONSES_KEY]["202"]["headers"]
                .get("ETag")
                .is_none()
        );
    }

    #[test]
    fn rollback_digest_schema_matches_omission_but_rejects_null() {
        use busbar_core_admin::v1::json::PluginRollbackReq;
        let doc = crate::doc::openapi_doc();
        let schema = &doc["components"]["schemas"]["PluginRollbackReq"];
        let digest = &schema["properties"]["expected_archive_sha256"];
        assert_eq!(digest["type"], "string");
        assert!(digest.get("default").is_none());
        assert!(!schema["required"]
            .as_array()
            .unwrap()
            .contains(&json!("expected_archive_sha256")));
        assert!(
            serde_json::from_value::<PluginRollbackReq>(json!({"file":"plugin.tar.gz"})).is_ok()
        );
        assert!(serde_json::from_value::<PluginRollbackReq>(
            json!({"file":"plugin.tar.gz", "expected_archive_sha256":null})
        )
        .is_err());
        assert!(serde_json::from_value::<PluginRollbackReq>(
            json!({"file":"plugin.tar.gz", "expected_archive_sha256":"a".repeat(64)})
        )
        .is_ok());
    }

    #[test]
    fn published_contract_declares_group_pages_refusals_and_replay_headers() {
        let doc = crate::doc::openapi_doc();
        let paths = doc["paths"].as_object().unwrap();
        let groups = &paths["/api/v1/admin/groups"]["get"];
        let params = groups["parameters"].as_array().unwrap();
        let limit = params.iter().find(|p| p["name"] == "limit").unwrap();
        assert_eq!(
            limit["schema"],
            json!({"type":"integer","default":200,"minimum":1,"maximum":1000})
        );
        assert!(params.iter().any(|p| p["name"] == "cursor"));
        assert!(groups[RESPONSES_KEY].get("400").is_some());
        let probes = [
            busbar_kernel::auth::HEALTHZ_PATH,
            busbar_kernel::auth::LIVEZ_PATH,
            busbar_kernel::auth::READYZ_PATH,
        ];
        for (path, methods) in paths.iter() {
            for method in ["get", "post", "put", "patch", "delete"] {
                let Some(op) = methods.get(method) else {
                    continue;
                };
                // A probe takes no credential and no body (an anonymous line has no size gate)
                // and answers its text bodies only: it declares no admin envelope refusal.
                if probes.contains(&path.as_str()) {
                    assert_eq!(op["security"], json!([]), "{method} {path}");
                    assert_eq!(op[RESPONSES_KEY].get("413"), None, "{method} {path}");
                    assert_eq!(op[RESPONSES_KEY].get("default"), None, "{method} {path}");
                    continue;
                }
                assert!(op[RESPONSES_KEY].get("413").is_some());
                assert!(op[RESPONSES_KEY].get("default").is_some());
                if !matches!(method, "get") {
                    assert!(op[RESPONSES_KEY]["429"]["headers"]
                        .get("Retry-After")
                        .is_some());
                }
            }
        }
        for path in [
            "/keys",
            "/keys/{id}/rotate",
            "/plane-record-write",
            "/commit-upgrade",
            "/ledger/amend-rate-history",
        ] {
            assert!(paths[&format!("/api/v1/admin{path}")]["post"]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "Idempotency-Key" && p["in"] == "header"));
        }
        let codes = &doc["components"]["schemas"]["Error"]["properties"]["error"]["properties"]
            ["code"]["x-busbar-known-values"];
        assert!(codes.as_array().unwrap().contains(&json!(
            busbar_contract::protocol::ERR_TYPE_REQUEST_TOO_LARGE
        )));
    }

    #[test]
    fn authoring_refs_resolve_and_count_schemas_preserve_numeric_wire_without_double() {
        let doc = crate::doc::openapi_doc();
        let schemas = &doc["components"]["schemas"];
        for name in ["Group", "Limit", "ChildDefault", "Hook", "HookDefinition"] {
            assert!(schemas.get(format!("ConfigInput{name}")).is_some());
        }
        fn check(value: &Value, doc: &Value, count: &mut usize) {
            if let Some(reference) = value.get("$ref").and_then(Value::as_str) {
                if reference.starts_with("#/components/") {
                    assert!(doc.pointer(&reference[1..]).is_some(), "{reference}");
                }
            }
            if value.get("x-busbar-count-scale").is_some() {
                *count += 1;
                assert_eq!(value["type"], "number");
                assert!(value.get("format").is_none());
                assert_eq!(value["x-busbar-exact-number"]["mantissa_bits"], 128);
            }
            match value {
                Value::Object(map) => {
                    for child in map.values() {
                        check(child, doc, count)
                    }
                }
                Value::Array(values) => {
                    for child in values {
                        check(child, doc, count)
                    }
                }
                _ => {}
            }
        }
        for name in ["ConfigSettingsView", "ConfigDocumentMutationView"] {
            let version = &schemas[name]["properties"]["config_version"];
            assert_eq!(version["type"], "integer", "{name}");
            assert_eq!(version["format"], "uint64", "{name}");
            assert_eq!(
                version["x-busbar-exact-number"]["integer_format"], "uint64",
                "{name} must preserve the same exact config generation in both mutation arms"
            );
        }
        let mut count = 0;
        check(&doc["components"], &doc, &mut count);
        assert!(count > 0);
        let count: busbar_contract::count::Count =
            serde_json::from_str("9007199254.740993").unwrap();
        assert_eq!(serde_json::to_string(&count).unwrap(), "9007199254.740993");
        let integer: u64 = serde_json::from_str("9007199254740993").unwrap();
        assert_eq!(serde_json::to_string(&integer).unwrap(), "9007199254740993");
    }
}
