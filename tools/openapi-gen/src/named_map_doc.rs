// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The OpenAPI paths and request schema of the named-map CRUD (`/<section>`, `/<section>/{name}`,
//! `/<section>/{name}/settings`), moved out of busbar-core-admin's `named_map`.

use busbar_core_admin::v1::json::named_map::{item_path, routed_sections, settings_path};
use busbar_kernel::api::ap;
use busbar_kernel::config::named_map::NamedMapSection;

pub(crate) fn settings_request_schema() -> serde_json::Value {
    let properties = serde_json::json!({
            "settings": {"type": "object", "additionalProperties": true},
            "edit": {
                "type": "object",
                "properties": {
                    "set": {"type": "object", "additionalProperties": true},
                    "remove": {"type": "array", "items": {"type": "string"}}
                },
                "additionalProperties": false
            }
    });
    // Complete object alternatives give generators typed request members. Let each
    // operation/component supply the names: shared inline titles collide in SDKs.
    // Both alternatives validate both known fields: null must not evade the
    // non-null rule by becoming an unknown property of the other alternative.
    serde_json::json!({
        "oneOf": [
            {"type": "object", "properties": properties,
             "required": ["settings"]},
            {"type": "object", "properties": properties,
             "required": ["edit"]}
        ]
    })
}

#[cfg(feature = "openapi-schema")]
pub(crate) fn openapi_paths() -> Vec<(String, serde_json::Value)> {
    use crate::RESPONSES_KEY;
    use serde_json::{json, Value};

    fn operation(
        summary: String,
        name_param: Option<&Value>,
        status: &str,
        description: impl Into<Value>,
    ) -> Value {
        let mut op = json!({
            "summary": summary,
            RESPONSES_KEY: { status: {"description": description.into()} }
        });
        if let Some(param) = name_param {
            op["parameters"] = json!([param]);
        }
        op
    }
    let name_param = json!({
        "name": "name", "in": "path", "required": true, "schema": {"type": "string"}
    });
    let name_param = Some(&name_param);

    const OK: &str = "200";
    let mut out = Vec::new();
    for section in routed_sections() {
        let key = section.key();
        let singular = section.singular();
        let mut removal = operation(
            format!(
                "Remove one `{key}:` definition, refused while another config section \
                 still references it by bare name"
            ),
            name_param,
            "204",
            "Removed; fully live removals return no body",
        );
        if section == NamedMapSection::Export {
            removal[RESPONSES_KEY]["200"] = json!({
                "description": "Removed from stored configuration, with `reload_to_apply` and `note` when a boot-opened export instance still requires restart to stop push delivery"
            });
        }
        out.push((
            ap(section.path_root().as_ref()),
            json!({
                "get": operation(
                    format!(
                        "Every `{key}:` DEFINITION (the 1.5.3 named-definition map: name -> \
                         {{module, settings, ...}}, referenced by bare name). Secrets are never \
                         projected"
                    ),
                    None,
                    OK,
                    "OK",
                )
            }),
        ));
        out.push((
            ap(&item_path(section)),
            json!({
                "get": operation(format!("One `{key}:` definition"), name_param, OK, "OK"),
                "put": operation(
                    format!(
                        "Create or REPLACE one `{key}:` definition (upsert), persisted to the \
                         config overlay and applied by an atomic config swap. Boot-bound changes \
                         are reported in `reload_to_apply`; export instance membership, module and \
                         streams/fields projections require restart for push delivery, while \
                         existing same-module settings refresh live. A base-config-defined entry \
                         is 409 (edit config.yaml){}",
                        if section.has_trust_ceiling() {
                            "; RAISING `max_admin_scope` is refused outright (the trust ceiling is \
                             operator file policy)"
                        } else {
                            ""
                        }
                    ),
                    name_param,
                    OK,
                    format!(
                        "The stored {singular} definition. Additionally carries `reload_to_apply` \
                         (+ a `note`) for a new unmounted plugin route, an unopened plane section, \
                         or an export instance whose membership, module or streams/fields \
                         projection differs from boot. New route paths answer 404 until restart; \
                         push exports keep their boot-opened instances and projections. Both fields \
                         are omitted when nothing is pending"
                    ),
                ),
                "delete": removal
            }),
        ));
        out.push((
            ap(&settings_path(section)),
            json!({
                "patch": operation(
                    format!(
                        "Change ONLY the opaque `settings:` bag of one `{key}:` definition. \
                         Supply exactly one mode: `settings` replaces the whole bag (legacy); \
                         `edit` has `set` complete top-level values and `remove` key names, \
                         preserving omitted settings including secrets. A key cannot occur in \
                         both set and remove; null is a value. Other definition fields are unchanged"
                    ),
                    name_param,
                    OK,
                    format!(
                        "The updated {singular} definition (same `reload_to_apply` restart signal as \
                         the PUT; same-module export settings refresh live, while any outstanding \
                         boot-bound export instance or projection remains reported)"
                    ),
                )
            }),
        ));
    }
    out
}
