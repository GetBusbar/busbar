// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The documented shapes of the four discovery reads (the generated OpenAPI document), moved out of
//! busbar-core-admin's `v1::json::kinds`.

use busbar_core_admin::v1::json::kinds::{CATEGORIES, CORE_STATE_TRUST};

/// The `core/trust` component schemas (TRUST-ADMIN-PRODUCER-DESIGN r3 §3.3), generated from the
/// Rust types the read surface serializes, under the names Describe and the views cite.
pub(crate) const TRUST_COMPONENTS: [&str; 4] = [
    CORE_STATE_TRUST,
    "CoreView_trust_subjects",
    "CoreView_trust_items",
    "CoreView_trust_rulings",
];

/// Register [`TRUST_COMPONENTS`] in `gen`'s definitions: each type's own definition, renamed.
pub(crate) fn trust_components(gen: &mut schemars::SchemaGenerator) {
    use busbar_core_admin::trust_inventory::{ItemRow, RulingViewRow, SubjectRow, TrustState};
    let generated = [
        ("TrustState", gen.subschema_for::<TrustState>()),
        ("SubjectRow", gen.subschema_for::<SubjectRow>()),
        ("ItemRow", gen.subschema_for::<ItemRow>()),
        ("RulingViewRow", gen.subschema_for::<RulingViewRow>()),
    ];
    for ((type_name, _), component) in generated.into_iter().zip(TRUST_COMPONENTS) {
        let definitions = gen.definitions_mut();
        let schema = definitions
            .remove(type_name)
            .expect("a struct's schema is registered as its own definition");
        definitions.insert(component.to_string(), schema);
    }
}

/// The parameter objects of `names`, as the generated document carries them.
pub(crate) fn query<T: serde::de::DeserializeOwned>(names: &[&str]) -> Vec<T> {
    names
        .iter()
        .filter_map(|name| {
            if *name == "category" {
                let parameter = busbar_contract::json::json!({
                    "name": "category",
                    "in": "query",
                    "required": false,
                    "schema": {"type": "string", "enum": CATEGORIES},
                    "description": "Only the kinds of this category."
                });
                let bytes = busbar_contract::json::to_vec(&parameter).ok()?;
                return busbar_contract::json::parse_foreign(&bytes).ok();
            }
            let text = match *name {
                "cursor" => r#"{"name":"cursor","in":"query","required":false,"schema":{"type":"string"},"description":"Opaque continuation cursor from `next_cursor`."}"#,
                "limit" => r#"{"name":"limit","in":"query","required":false,"schema":{"type":"integer","minimum":1,"maximum":1000},"description":"Page size (default 200, max 1000)."}"#,
                "from_ms" => r#"{"name":"from_ms","in":"query","required":false,"schema":{"type":"integer","minimum":0},"description":"Window start, Unix milliseconds."}"#,
                "to_ms" => r#"{"name":"to_ms","in":"query","required":false,"schema":{"type":"integer","minimum":0},"description":"Window end, Unix milliseconds."}"#,
                "step_s" => r#"{"name":"step_s","in":"query","required":false,"schema":{"type":"integer","minimum":0},"description":"Bucket width in seconds, one of the view's `step_options`."}"#,
                "filter" => r#"{"name":"filter","in":"query","required":false,"schema":{"type":"string","pattern":"^[^:]+:.*$"},"description":"`<field>:<value>`, repeatable: an exact match on a dimension or id field."}"#,
                _ => return None,
            };
            busbar_contract::json::parse_foreign(text.as_bytes()).ok()
        })
        .collect()
}

macro_rules! documented {
    ($name:ident, $schema:tt) => {
        pub(crate) struct $name;

        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!($schema)
            }
        }
    };
}

documented!(KindsPage, {
    "type": "object",
    "required": ["items", "next_cursor"],
    "properties": {
        "items": {"type": "array", "items": {
            "type": "object",
            "required": ["kind", "category", "display", "instance_count", "views", "record_attributes", "descriptors_uniform", "etag"],
            "properties": {
                "kind": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,31}$"},
                "category": {"enum": CATEGORIES},
                "plane": {"type": "string", "description": "A plane kind only: the plane's registry key as declared, which `kind` folds to the kind grammar. Absent on any other kind"},
                "root_term": {"type": "string", "description": "A plane kind only: the one root config term its image declared (its configuration section). Absent on any other kind"},
                "grant_field": {"type": ["string", "null"], "description": "A plane kind only: the key member that grants it, `allowed_<root term>` (POST /keys, role bindings); null when the plane declares no kind a grant can name. Absent on any other kind"},
                "served": {"type": "boolean", "description": "A plane kind only: whether the document writes its root term's section; a linked plane whose section is absent is listed but not opened. Absent on any other kind"},
                "display": {"type": "object", "required": ["label", "plural", "description"], "properties": {"label": {"type": "string"}, "plural": {"type": "string"}, "description": {"type": "string"}}},
                "instance_count": {"type": "integer", "minimum": 0},
                "views": {"type": "array", "items": {"type": "object", "description": "A view descriptor"}},
                "record_attributes": {"type": "object", "description": "JSON Schema of the facts a record of this kind carries"},
                "descriptors_uniform": {"type": "boolean"},
                "etag": {"type": "string"}
            }
        }},
        "next_cursor": {"type": ["string", "null"]}
    }
});

documented!(InstancesPage, {
    "type": "object",
    "required": ["items", "next_cursor"],
    "properties": {
        "items": {"type": "array", "items": {
            "type": "object",
            "required": ["id", "name", "plugin", "state", "labels", "etag"],
            "properties": {
                "id": {"type": "string"},
                "name": {"type": "string"},
                "plugin": {"type": ["object", "null"], "properties": {"name": {"type": "string"}, "version": {"type": ["string", "null"]}, "publisher": {"type": ["string", "null"]}, "key_fingerprint": {"type": ["string", "null"]}}},
                "state": {"type": "object", "required": ["status", "since", "reason"], "properties": {
                    "status": {"enum": ["ok", "degraded", "failed", "disabled", "starting"]},
                    "since": {"type": "integer", "minimum": 0},
                    "reason": {"type": ["object", "null"]}
                }},
                "labels": {"type": "object", "additionalProperties": {"type": "string"}},
                "etag": {"type": "string"}
            }
        }},
        "next_cursor": {"type": ["string", "null"]}
    }
});

/// Describe's `runtime`: the members core writes for a plugin instance, `plane` declared.
fn runtime_schema() -> busbar_contract::json::Value {
    let core_written = busbar_contract::json::json!({
        "description": "Core-written; null where it does not apply"
    });
    busbar_contract::json::json!({
        "type": ["object", "null"],
        "description": "Closed and core-written for a plugin instance: settings, watchdog, crossings, dispatch, open, records, scrub, plane (each null where it does not apply); null for a core instance",
        "properties": {
            "settings": core_written.clone(),
            "watchdog": core_written.clone(),
            "crossings": core_written.clone(),
            "dispatch": core_written.clone(),
            "open": core_written.clone(),
            "records": core_written.clone(),
            "scrub": core_written,
            "plane": {
                "type": ["object", "null"],
                "description": "A plane instance: what core holds about it; null on any other instance",
                "required": ["facts", "routes", "data_routes", "last_refresh"],
                "properties": {
                    "facts": plane_facts_schema(),
                    "routes": plane_routes_schema(),
                    "data_routes": plane_data_routes_schema(),
                    "last_refresh": {"type": ["object", "null"], "description": "Its last provider-catalog refresh report; null before one"}
                }
            }
        }
    })
}

/// `runtime.plane.routes`: one row per admin route, as `plane_routes` serves it.
fn plane_routes_schema() -> busbar_contract::json::Value {
    busbar_contract::json::json!({
        "type": "array",
        "description": "The ROUTE_ADMIN routes its seats mount: the route id, the path under the admin mount and the methods its mask admits",
        "items": {
            "type": "object",
            "required": ["route", "path", "methods"],
            "properties": {
                "route": {"type": "integer", "minimum": 0},
                "path": {"type": "string"},
                "methods": {"type": "array", "items": {"type": "string"}}
            }
        }
    })
}

/// `runtime.plane.data_routes`: the rows `plane_runtime` serves (`declared_routes`).
fn plane_data_routes_schema() -> busbar_contract::json::Value {
    busbar_contract::json::json!({
        "type": "array",
        "description": "The data and upgrade routes it declares for the data listeners: the route id, its surface, the methods it declares, its path pattern as declared and the auth classes it runs under; empty when no seat of the instance is served",
        "items": {
            "type": "object",
            "required": ["route", "surface", "methods", "path", "auth"],
            "properties": {
                "route": {"type": "integer", "minimum": 0},
                "surface": {"type": "string", "enum": ["data", "upgrade"]},
                "methods": {"type": "array", "items": {"type": "string"}},
                "path": {"type": "string"},
                "auth": {"type": "array", "items": {"type": "string"}}
            }
        }
    })
}

/// `runtime.plane.facts`: the plane's declaration, as `plane_facts` serves it.
fn plane_facts_schema() -> busbar_contract::json::Value {
    let words = busbar_contract::json::json!({"type": "array", "items": {"type": "string"}});
    busbar_contract::json::json!({
        "type": "object",
        "description": "The plane's declaration",
        "properties": {
            "plane": {"type": "string", "description": "Its registry key"},
            "fallback": {"type": "boolean", "description": "Whether the unqualified 1.5.5 lanes are its"},
            "config_section": {"type": "string", "description": "The configuration section it declares"},
            "root_term": {"type": "string", "description": "Its one root config term (the section it declares)"},
            "owned_config_sections": words.clone(),
            "scope_kinds": {"type": "array", "items": {"type": "string"}, "description": "The kinds its grant (`allowed_<root term>`) reaches"},
            "subject_noun": {"type": "string"},
            "admin_noun": {"type": "string"},
            "audit_kind": {"type": "string"},
            "signing": {"type": "boolean", "description": "Whether it signs with a domain of its own"},
            "billable_classes": {"type": "array", "items": {
                "type": "object", "required": ["class", "family"],
                "properties": {"class": {"type": "string"}, "family": {"type": "string"}}
            }},
            "unit_sums": {"type": "array", "description": "The sums it declared over its own classes, in declared order: each a unit named by `name`, counting its member `classes` together", "items": {
                "type": "object", "required": ["name", "classes"],
                "properties": {"name": {"type": "string"}, "classes": words.clone()}
            }},
            "units": {"type": "array", "items": {"type": "string"}, "description": "Every name a rate card, a limit and a budget accept for it: its classes that are not fee units, then its sums"},
            "fee_units": words.clone(),
            "metric_families": {"type": "array", "items": {
                "type": "object", "required": ["name", "kind", "label_keys"],
                "properties": {"name": {"type": "string"}, "kind": {"type": "string"}, "label_keys": words.clone()}
            }},
            "served_op_classes": {"type": "array", "items": {
                "type": "object", "required": ["op", "name"],
                "properties": {"op": {"type": "string"}, "name": {"type": "string"}}
            }},
            "record_kinds": words
        }
    })
}

/// Describe's `health`: one row per check core holds.
fn health_schema() -> busbar_contract::json::Value {
    busbar_contract::json::json!({"type": "array", "items": {
        "type": "object",
        "required": ["check", "status", "observed_at", "detail", "text", "plugin_diag"],
        "properties": {
            "check": {"type": "string", "description": "What was checked"},
            "status": {"type": "string", "description": "`ok` or `failed`"},
            "observed_at": {"type": "integer", "minimum": 0, "description": "When it was observed, Unix seconds"},
            "detail": {"description": "What core read"},
            "text": {"description": "The plugin's own words; null when it gave none"},
            "plugin_diag": {"description": "The plugin's diagnostic; null when it gave none"}
        }
    }})
}

documented!(Describe, {
    "type": "object",
    "required": ["id", "name", "plugin", "labels", "etag", "config", "config_schema", "state", "state_schema", "runtime", "health", "links", "views", "actions", "management"],
    "properties": {
        "id": {"type": "string"},
        "name": {"type": "string"},
        "plugin": {"type": ["object", "null"]},
        "labels": {"type": "object", "additionalProperties": {"type": "string"}},
        "etag": {"type": "string"},
        "config": {"description": "The instance's configuration under the secret rule: a secret position is {set, secret_ref}"},
        "config_schema": {"type": ["object", "null"]},
        "state": {"description": "The instance's own state answer; null before it has one"},
        "state_schema": {"type": ["object", "null"]},
        "runtime": runtime_schema(),
        "provider_protocols": {"type": "array", "items": {"type": "string"}, "description": "A plane instance only: the words a provider entry's `protocol` names this plane by, as the plane's image states them (its protocol words, in describe order), each once; empty when it states none. A word two planes state is listed on both. Absent on any other instance"},
        "provider_schema": {"type": "object", "additionalProperties": true, "description": "The JSON schema the running plane image declares for its keys in a provider entry. Omitted when the instance has no such declaration."},
        "health": health_schema(),
        "links": {"type": "array", "items": {"type": "object", "required": ["kind", "id"], "properties": {"kind": {"type": "string"}, "id": {"type": "string"}}}},
        "views": {"type": "array", "items": {"type": "object"}},
        "actions": {"type": "array", "maxItems": 1, "items": crate::product_docs::action_schema()},
        "management": crate::product_docs::management_schema()
    }
});

documented!(ViewPage, {
    "type": "object",
    "required": ["fields", "rows", "next_cursor", "as_of"],
    "properties": {
        "fields": {"type": "array", "items": {"type": "object"}},
        "rows": {"type": "array", "items": {"type": "array"}},
        "next_cursor": {"type": ["string", "null"]},
        "as_of": {"type": "integer", "minimum": 0, "description": "Unix milliseconds"}
    }
});

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_contract::json::{json, Value};
    use busbar_core_admin::v1::json::kinds::CATEGORIES;

    #[test]
    fn discovery_category_schemas_match_runtime_categories() {
        let expected = json!([
            "plane",
            "auth",
            "store",
            "secret",
            "export",
            "hook",
            "transport",
            "core"
        ]);
        let parameters: Vec<Value> = query(&["category"]);
        assert_eq!(parameters.len(), 1);
        assert_eq!(parameters[0]["schema"]["enum"], expected);
        assert_eq!(parameters[0]["schema"]["type"], "string");

        let schema = <KindsPage as schemars::JsonSchema>::json_schema(
            &mut schemars::SchemaGenerator::default(),
        );
        let bytes = busbar_contract::json::to_vec(&schema).expect("encode discovery schema");
        let schema: Value = busbar_contract::json::parse(&bytes).expect("parse discovery schema");
        assert_eq!(
            schema["properties"]["items"]["items"]["properties"]["category"]["enum"],
            expected
        );
        assert_eq!(json!(CATEGORIES), expected);
    }

    #[test]
    fn describe_documents_the_provider_schema_as_an_optional_object() {
        let schema = <Describe as schemars::JsonSchema>::json_schema(
            &mut schemars::SchemaGenerator::default(),
        );
        let schema = schema.as_value();
        assert_eq!(schema["properties"]["provider_schema"]["type"], "object");
        assert!(!schema["required"]
            .as_array()
            .expect("required describe members")
            .iter()
            .any(|member| member == "provider_schema"));
    }

    #[test]
    fn provider_deployment_schema_publishes_operator_consent_grammar() {
        let mut schema = crate::config_forms::schema_document();
        schema["$ref"] = "#/$defs/ProviderDeployment".into();
        let properties = &schema["$defs"]["ProviderDeployment"]["properties"];
        assert_eq!(properties["allow_private"]["type"], "boolean");
        assert_eq!(
            properties["insecure_transport"]["anyOf"][0]["$ref"],
            "#/$defs/InsecureTransport"
        );
        let validator = crate::config_forms::validator(&schema);
        for case in [
            r#"{"api_key":"none","allow_private":true}"#,
            r#"{"api_key":"none","allow_private":false}"#,
            r#"{"api_key":"none","insecure_transport":null}"#,
            r#"{"api_key":"none","insecure_transport":{"accept":"plaintext","reason":"local service"}}"#,
            r#"{"api_key":"none","insecure_transport":{"accept":["plaintext","unverified_tls"],"reason":"test lab"}}"#,
        ] {
            // Read as the validator reads a document (the type is the validator's own).
            let case = busbar_contract::json::parse_foreign(case.as_bytes()).expect("a JSON case");
            assert!(validator.is_valid(&case), "valid operator consent: {case}");
        }
        for case in [
            r#"{"api_key":"none","allow_private":"yes"}"#,
            r#"{"api_key":"none","allow_private":null}"#,
            r#"{"api_key":"none","insecure_transport":true}"#,
            r#"{"api_key":"none","insecure_transport":{"accept":"anything"}}"#,
            r#"{"api_key":"none","insecure_transport":{"reason":"missing acceptance"}}"#,
            r#"{"api_key":"none","insecure_transport":{"accept":"plaintext","reason":42}}"#,
        ] {
            let case = busbar_contract::json::parse_foreign(case.as_bytes()).expect("a JSON case");
            assert!(
                !validator.is_valid(&case),
                "invalid operator consent: {case}"
            );
        }
        let catalog = &schema["$defs"]["ProviderCatalogEntry"]["properties"];
        assert!(catalog.get("allow_private").is_none());
        assert!(catalog.get("insecure_transport").is_none());
    }
}
