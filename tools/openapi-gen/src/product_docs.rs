// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The small documented shapes the generator publishes for reads and writes whose owners live in
//! busbar-core-admin: the config tree read, the config document write, and the instance-settings
//! Describe members. Moved out of `config_tree`, `config_document` and `instance_settings`.

use serde_json::{json, Value};

/// The OpenAPI parameter objects of `PARAMS`, as the generated document carries them.
pub(crate) const QUERY_DOC: [&str; 3] = [
    r#"{"name":"view","in":"query","required":false,"schema":{"type":"string","enum":["effective","declared"]},"description":"`effective` (default): the resolved generation. `declared`: the configuration as written."}"#,
    r#"{"name":"layer","in":"query","required":false,"schema":{"type":"string","enum":["base","overlay","merged"]},"description":"With `view=declared`: `base` (the file as written), `overlay` (the Store overlay) or `merged` (both, the default). The effective view is `merged` only."}"#,
    r#"{"name":"section","in":"query","required":false,"schema":{"type":"string","pattern":"^[^.]+(\\.[^.]+)*$"},"description":"A dotted key (`limits.request_body_max_bytes`) narrowing the sections served; `404` when no layer holds it."}"#,
];

/// The documented shape of `GET /config/tree`.
pub(crate) struct ConfigTreeView;

impl schemars::JsonSchema for ConfigTreeView {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ConfigTreeView".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "required": ["view", "layer", "config_version", "config_generation"],
            "properties": {
                "view": {"enum": ["effective", "declared"]},
                "layer": {"enum": ["base", "overlay", "merged"]},
                "config_version": {"type": "integer", "minimum": 0},
                "config_generation": {"type": "integer", "minimum": 0},
                "state": {"type": "string", "description": "effective: `configured`, `restart_pending` or `unavailable`"},
                "meaning": {"type": "string"},
                "unavailable_from_resolved": {"type": "array", "items": {"type": "string"}},
                "reload_to_apply": {"type": "array", "items": {"type": "string"}},
                "sections": {
                    "type": "object",
                    "description": "effective: section name to its projected value; `process.inputs` lists the command-line and environment inputs ({name, source, set, shown, value})",
                    "additionalProperties": {}
                },
                "layers": {
                    "type": "object",
                    "description": "declared: `base` and/or `overlay`, each {state, source, digest, sections} (`overlay` adds `version`), or {state, reason} when not served",
                    "additionalProperties": {"type": "object"}
                },
                "digest": {
                    "type": "object",
                    "description": "AR-20: sha256 over the projected document and each projected section",
                    "properties": {
                        "document": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                        "sections": {"type": "object", "additionalProperties": {"type": "string"}}
                    }
                }
            },
            "x-busbar-secret-position": {
                "type": "object",
                "required": ["set", "secret_ref"],
                "properties": {
                    "set": {"type": "boolean"},
                    "secret_ref": {"type": ["string", "null"], "description": "The reference text (`env:VAR`, `file:/path`, a secret module) when configured as one; null for an inline value"}
                }
            }
        })
    }
}

pub fn config_document_request_schema() -> serde_json::Value {
    json!({
        "title": "ConfigDocumentModification",
        "type": "object", "required": ["document_patch"], "additionalProperties": false,
        "properties": {
            "document_patch": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "set": {"type": "object", "additionalProperties": true},
                    "remove": {"type": "array", "items": {"type": "string"}}
                },
                "description": "Lowest-priority Store overlay over config.yaml, parsed with boot's schema. RFC6901 paths; strict sequence indices replace existing entries, terminal - appends. Within one request, indices name the input snapshot; sets precede descending removals. Each subsequent request addresses the current authored document. Null is a value, removal is explicit. Omitted values including secrets survive. Overlapping paths and edits shadowed by existing typed overlays are refused. Restart-only fields are reported. Patch history is bounded to 4096 total operations and 1 MiB; pointer depth is at most 128. Limit violations reject the transaction."
            },
            "providers_patch": {"type": "object", "additionalProperties": false,
                "properties": {"set": {"type": "object", "additionalProperties": true}, "remove": {"type": "array", "items": {"type": "string"}}},
                "description": "Edits providers.yaml through its boot grammar in the same Store transaction. Paths start with catalog entry names. Deployment overrides that shadow an edit are refused."},
            "reset_providers_paths": {"type": "array", "items": {"type": "string"}, "description": "Forget only these exact prior catalog edits before merging providers_patch."},
            "reset_document_paths": {"type": "array", "items": {"type": "string"}, "description": "Forget only these exact prior document edits before merging the new edit; typed overlays are never removed."}
        }
    })
}

pub fn config_document_response_schema() -> serde_json::Value {
    json!({
        "type": "object", "required": ["applied", "persisted", "config_version", "configuration"],
        "properties": {
            "applied": {"type": "boolean"}, "persisted": {"type": "boolean"},
            "config_version": {"type": "integer", "format": "uint64", "minimum": 0},
            "configuration": {"type": "object", "description": "Sanitized installed configuration, bound to config_version/ETag. Configured values are not an acknowledgement of physical listener, Store, or asynchronous plugin activation."},
            "reload_to_apply": {"type": "array", "items": {"type": "string"}},
            "note": {"type": "string"}
        }
    })
}

pub fn management_schema() -> Value {
    json!({"type":"object",
        "required":["available","reason","plugin_schema_scope"],
        "properties":{
            "available":{"type":"boolean"},
            "reason":{"enum":[null,"source_mapping_unavailable","no_disk_base",
                "source_binding_unavailable","config_locked","schema_unavailable","image_unavailable"]},
            "plugin_schema_scope":{"const":"lifecycle_settings"}
        },
        "description":"Availability describes a source mapping, not permission or guaranteed writability. Lifecycle schema is not the complete raw authoring grammar; source/precedence is revalidated at commit."
    })
}

pub fn action_schema() -> Value {
    json!({"type":"object",
        "required":["id","method","href","operation_id","verb","required_scope","effect",
            "request_mode","etag","target_revision","source","semantics","input_schema","output_schema_ref"],
        "properties":{
            "id":{"const":"settings"},"method":{"const":"PUT"},
            "href":{"const":"/api/v1/admin/config/settings"},
            "operation_id":{"const":"PutConfigSettings"},"verb":{"const":"put_config_settings"},
            "required_scope":{"const":"full"},"effect":{"const":"mutation"},
            "request_mode":{"const":"instance_edit"},"etag":{"type":"string"},
            "target_revision":{"type":"string","pattern":"^[0-9a-f]{64}$"},
            "source":{"type":"object","required":["document","pointer","authority"],
                "properties":{"document":{"const":"config"},"pointer":{"type":"string"},"authority":{"const":"kind_root"}}},
            "semantics":{"const":"explicit_top_level_set_remove"},"input_schema":{"type":"object"},
            "output_schema_ref":{"const":"#/components/schemas/ConfigDocumentMutationView"}
        }
    })
}
