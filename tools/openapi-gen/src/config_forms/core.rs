// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The actual compact group grammar and the distinct authored/runtime hook wrappers.
use super::{nullable, object, reference, strings};
use busbar_kernel::config::groups::LimitMetric;
use serde_json::{json, Map, Value};

fn unsigned() -> Value {
    json!({"type":"integer","format":"uint64","minimum":0,"maximum":u64::MAX,
        "x-busbar-integer-token":"unsigned","x-busbar-exact-number":{"representation":"json-integer-token","bits":64,"signed":false}})
}

/// A hook's `signals` as the document states it, from the catalog itself: every name parses (an
/// old config still loads), and each retired one ([`busbar_contract::signal::Signal::retired`])
/// is named as dropped at load with a warning.
fn signals_description() -> String {
    let retired: Vec<String> = busbar_contract::signal::Signal::ALL
        .iter()
        .filter(|signal| signal.retired())
        .map(|signal| format!("`{}`", signal.name()))
        .collect();
    format!(
        "Signals the hook asks for. Retired (hook 2.0 sends them to no hook): {}; a config that still names one loads with a warning and the name is dropped.",
        retired.join(", ")
    )
}

/// Every unit of the one list of units, in the registry's order, read from the declarations
/// (`units::each_unit_name`): the names a unit limit and a budget's `of` take.
fn unit_names() -> Vec<&'static str> {
    let mut units = Vec::new();
    busbar_kernel::governance::units::each_unit_name(|unit| units.push(unit));
    units
}

/// The metric keys a limit map takes, in the form's order: core's `requests`, every unit
/// ([`unit_names`]), then core's `budget` and `concurrent`.
fn limit_metrics() -> Vec<&'static str> {
    let mut metrics = selected_metrics();
    metrics.push(LimitMetric::Budget.as_str());
    metrics.push(LimitMetric::Concurrent.as_str());
    metrics
}

/// The metric keys a selected-resource rule takes: core's `requests` or a unit.
fn selected_metrics() -> Vec<&'static str> {
    let mut metrics = vec![LimitMetric::Requests.as_str()];
    metrics.extend(unit_names());
    metrics
}

pub(super) fn definitions(defs: &mut Map<String, Value>) {
    let route = object(json!({
        "auth_instances":{"type":"array","items":{"type":"string"},"minItems":1,"uniqueItems":true},
        "audience":{"type":"string","format":"uri"},
        "allow_unread_output":{"type":"boolean","default":false,
            "description":"Permit explicitly declared unread output on this route. Stated text is still screened; missing OUTPUT without OUTPUT_UNREAD is refused."},
        "media":{"type":"object","additionalProperties":false,"required":["listen"],
            "description":"The route's datagram listener: the address each of its media sessions binds its own UDP port on. Absent: the route opens no media session.",
            "properties":{"listen":{"type":"string",
                "description":"An IP address with no port (each media session binds port 0 on it)."}}}
    }));
    defs.insert("PlaneRoute".into(), route);
    defs.insert("PlaneRoutes".into(), json!({
        "type":"object","propertyNames":{"pattern":"^[0-9]+$"},
        "additionalProperties":{"$ref":"#/$defs/PlaneRoute"},
        "description":"Core-owned routes under each configured plane instance. Permissions apply only to the named instance and route id.",
        "x-busbar-runtime-validation":["route ids fit u32; audiences are absolute http(s) resource indicators without fragments; media.listen is an IP address with no port"]
    }));
    // The compact limit scope key is the kind of core's own member set table, never a literal here.
    // Where no plane declares one (`core_table_kind()` is empty) the forms carry no scope key at all:
    // a key built from a declared kind is omitted, never a member named "".
    let scope = Some(busbar_kernel::endpoints::core_table_kind()).filter(|kind| !kind.is_empty());
    let mut branches = Vec::new();
    let budget = LimitMetric::Budget.as_str();
    let concurrent = LimitMetric::Concurrent.as_str();

    for metric in limit_metrics() {
        let mut properties = json!({metric:unsigned()});
        if metric != concurrent {
            properties["per"] = json!({"enum":["minute","hour","day","month","total"]});
            if let Some(scope) = scope {
                properties[scope] = json!({"type":"string"});
            }
        }
        if metric == budget {
            properties["of"] = json!({"enum":unit_names()});
            properties["on_exhaust"] = json!({"enum":["block","downgrade"]});
            properties["downgrade_to"] = json!({"type":"string"});
            properties["on_exhaustion"] = json!({"const":"finish"});
        }
        let mut branch = object(properties);
        branch["required"] = if metric == concurrent {
            json!([metric])
        } else {
            json!([metric, "per"])
        };
        if metric == budget {
            let downgrade_requires: Vec<&str> = scope.into_iter().chain(["downgrade_to"]).collect();
            branch["allOf"] = json!([
                {"if":{"required":["on_exhaust"],"properties":{"on_exhaust":{"const":"downgrade"}}},"then":{"required":downgrade_requires}},
                {"if":{"required":["downgrade_to"]},"then":{"required":["on_exhaust"],"properties":{"on_exhaust":{"const":"downgrade"}}}}
            ]);
        }
        branches.push(branch);
    }
    for metric in selected_metrics() {
        let mut branch = object(json!({
            metric:unsigned(),
            "per":{"const":"minute"},
            "id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[^\\u0000-\\u001F\\u007F-\\u009F]+$"},
            "upstream_resource":{"type":"string","minLength":3,"maxLength":257,"pattern":"^[^/\\u0000-\\u001F\\u007F-\\u009F]+/[^\\u0000-\\u001F\\u007F-\\u009F]+$"},
            "per_key":{"const":true},
            "enforcement":{"const":"process"}
        }));
        branch["required"] = json!([
            metric,
            "per",
            "id",
            "upstream_resource",
            "per_key",
            "enforcement"
        ]);
        branch["x-busbar-runtime-validation"] = json!([
            "Each id, instance and resource is at most 128 UTF-8 bytes; maxLength counts characters",
            "Instance/resource exists in this generation's actual configured targets",
            "Rule ids are unique within each group across metrics; at most 32 applicable ancestor rows",
            "Selected token rules require admitted attempt accounting and token declarations"
        ]);
        branches.push(branch);
    }
    let mut limit_checks = Vec::new();
    if let Some(scope) = scope {
        limit_checks.push(format!("{scope} references must exist"));
        limit_checks.push(format!("downgrade_to must differ from {scope}"));
    }
    limit_checks.push("enforcement bucket identities must be unambiguous".to_owned());
    defs.insert("Limit".into(), json!({"oneOf":branches,"description":"Exactly one unsigned u64 metric key. Budget is in cents, or in whole units of `of` when it names a unit; other units follow the named metric.","x-busbar-runtime-validation":limit_checks}));
    let limits = json!({"type":"array","items":reference("Limit"),"default":[]});
    defs.insert("ChildDefault".into(), object(json!({"limits":limits})));
    let mut group = object(json!({
        "parent":nullable(json!({"type":"string"})),"enabled":{"type":"boolean","default":true},
        "limits":limits,"child_default":nullable(reference("ChildDefault"))
    }));
    group["x-busbar-runtime-validation"] = json!([
        "parent existence and acyclic tree",
        scope.map_or_else(
            || "downgrade references".to_owned(),
            |scope| format!("{scope} and downgrade references")
        ),
        "canonical configuration validation and current policy"
    ]);
    group["description"] = json!(
        "Complete authored GroupCfg. Null/absent parent and child_default mean absent on full replacement. An empty child_default object is a present empty template and stops ancestor-template lookup. PATCH has separate presence/clear semantics."
    );
    defs.insert("Group".into(), group);

    let phase = json!({"type":"array","items":{"enum":["request","candidate","routing","response","output"]},"default":[]});
    let mut runtime = object(json!({
        "kind":{"enum":["tap","gate"]},"module":{"type":"string"},
        "timeout_ms":unsigned(),"on_error":{"type":"string","description":"Gate failure posture. Absent: reject for a prompt: rw hook (a rewrite must not fail open), nothing for every other grant."},
        "prompt":{"enum":["no","ro","rw"],"default":"no"},"user":{"enum":["no","ro"],"default":"no"},
        "priority":{"type":"integer","minimum":0,"maximum":65535,"x-busbar-integer-token":"unsigned","default":0},
        "on_empty":nullable(json!({"enum":["reject","weighted","first"]})),
        "settings":{"type":"object","default":{},"x-busbar-module-settings":true},
        "signals":{"type":"array","items":{"enum":busbar_contract::signal::Signal::ALL.iter().map(|signal|signal.name()).collect::<Vec<_>>()},"default":[],"description":signals_description()},
        "global":{"type":"boolean","default":false},"default":{"type":"boolean","default":false},
        "groups":strings(),"phase":phase,
        "output_window_bytes":nullable(unsigned())
    }));
    runtime["properties"]["timeout_ms"]["default"] = json!(1);
    runtime["required"] = json!(["kind", "module"]);
    runtime["description"] = json!(
        "Admin hook POST/PUT input. module and phase are the canonical names; use phase:[stage] for a single stage. This differs from the deploy HookDefinition wrapper. Settings may contain hidden values and must never be reconstructed from HookView."
    );
    runtime["x-busbar-runtime-validation"] = json!([
        "module resolves to admitted hook",
        "prompt/user grants immutable after registration; tap cannot use rw",
        "fallback references, cycles, default uniqueness and group references",
        "settings schema applies after SecretRef resolution; explicit settings edit requires runtime acknowledgement",
        "output_window_bytes is 1 to 4194304 and only on an output gate (phase: [output]), as at deploy"
    ]);
    defs.insert("Hook".into(), runtime);
    let mut authored = object(json!({
        "module":{"type":"string"},"settings":{"type":"object","default":{},"x-busbar-module-settings":true},
        "groups":strings(),"phase":phase,"kind":nullable(json!({"enum":["tap","gate"]})),
        "timeout_ms":nullable(unsigned()),"priority":nullable(json!({"type":"integer","minimum":0,"maximum":65535,"x-busbar-integer-token":"unsigned"})),
        "on_empty":nullable(json!({"enum":["reject","weighted","first"]})),"prompt":nullable(json!({"enum":["no","ro","rw"]})),
        "user":nullable(json!({"enum":["no","ro"]})),
        "output_window_bytes":nullable(unsigned()),
        "on_error":nullable(json!({"oneOf":[{"enum":["nothing","weighted","reject","first"]},{"type":"object","properties":{"hook":{"type":"string","pattern":"\\S"}},"required":["hook"],"additionalProperties":false}]}))
    }));
    authored["required"] = json!(["module"]);
    authored["description"] = json!(
        "Actual top-level hooks named-definition input (HookDefCfg). Admin POST/PUT consumes Hook instead. default, signals and global are accepted by admin writes, not by this deploy wrapper."
    );
    authored["x-busbar-runtime-validation"] = json!([
        "module resolution and settings after secret resolution",
        "hook references, prompt/user grants and normal deploy validation",
        "output_window_bytes is 1 to 4194304 and only on an output gate (phase: [output])"
    ]);
    defs.insert("HookDefinition".into(), authored);
}

pub(crate) fn component_reference(name: &str) -> Value {
    json!({"$ref":format!("#/components/schemas/ConfigInput{name}")})
}

pub(crate) fn insert_components(schemas: &mut Map<String, Value>) {
    let mut defs = Map::new();
    definitions(&mut defs);
    fn rewrite(value: &mut Value) {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(reference)) = map.get_mut("$ref") {
                    if let Some(name) = reference.strip_prefix("#/$defs/") {
                        *reference = format!("#/components/schemas/ConfigInput{name}");
                    }
                }
                for child in map.values_mut() {
                    rewrite(child);
                }
            }
            Value::Array(values) => {
                for child in values {
                    rewrite(child);
                }
            }
            _ => {}
        }
    }
    for (name, mut schema) in defs {
        rewrite(&mut schema);
        schemas.insert(format!("ConfigInput{name}"), schema);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn compiled(name: &str) -> jsonschema::Validator {
        let defs = super::super::schema_document()["$defs"].clone();
        super::super::validator(
            &json!({"$schema":"https://json-schema.org/draft/2020-12/schema","x-busbar-settings-profile":"integer-token-v1","$defs":defs,"$ref":format!("#/$defs/{name}")}),
        )
    }

    /// Fails on any member named "", any `required` entry "" and any runtime-validation text that
    /// starts with a blank (a sentence whose leading key word was empty).
    fn assert_no_empty_names(at: &str, value: &Value) {
        match value {
            Value::Object(members) => {
                for (key, member) in members {
                    assert!(!key.is_empty(), "{at} has a member named \"\": {value}");
                    if key == "required" {
                        if let Some(items) = member.as_array() {
                            assert!(
                                items.iter().all(|item| item.as_str() != Some("")),
                                "{at}.required names \"\": {member}"
                            );
                        }
                    }
                    if key == "x-busbar-runtime-validation" {
                        if let Some(items) = member.as_array() {
                            assert!(
                                items.iter().all(|item| !item
                                    .as_str()
                                    .is_some_and(|text| text.starts_with(char::is_whitespace))),
                                "{at}.{key} has a text with an empty leading word: {member}"
                            );
                        }
                    }
                    assert_no_empty_names(&format!("{at}.{key}"), member);
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    assert_no_empty_names(&format!("{at}[{index}]"), item);
                }
            }
            _ => {}
        }
    }

    /// O2 / C5: the compact limit scope key is the kind core's own member set table is judged by
    /// (`endpoints::core_table_kind`), read from the declarations. Where no plane declares one (this
    /// crate's test process seats no plane) the forms carry no scope key at all: a form key built
    /// from a declared kind is omitted, never emitted as a member named "".
    #[test]
    fn limit_forms_omit_the_scope_key_when_no_plane_declares_a_kind() {
        assert_eq!(
            busbar_kernel::endpoints::core_table_kind(),
            "",
            "this test process seats no plane"
        );
        let mut defs = Map::new();
        definitions(&mut defs);
        for name in ["Limit", "Group", "ChildDefault"] {
            assert_no_empty_names(name, &defs[name]);
        }
        let mut components = Map::new();
        insert_components(&mut components);
        for name in ["ConfigInputLimit", "ConfigInputGroup"] {
            assert_no_empty_names(name, &components[name]);
        }
    }

    #[test]
    fn plane_route_unread_output_permission_schema_requires_a_boolean() {
        let route = compiled("PlaneRoute");
        for value in [
            json!({}),
            json!({"allow_unread_output":false}),
            json!({"allow_unread_output":true}),
        ] {
            assert!(route.is_valid(&value), "{value}");
        }
        for value in [
            json!({"allow_unread_output":null}),
            json!({"allow_unread_output":"true"}),
            json!({"allow_unread_output":1}),
        ] {
            assert!(!route.is_valid(&value), "{value}");
        }
    }

    #[test]
    fn compact_group_and_limit_forms_match_owning_parser() {
        // The `tokens` limit key names the fixture plane's sum, which a plane image declares in
        // production: the owning parser accepts it only once it is declared.
        busbar_kernel::governance::units::install_fixture_plane_units();
        let groups = compiled("Group");
        for case in [
            json!({}),
            json!({"parent":null,"child_default":null}),
            json!({"child_default":{}}),
            json!({"enabled":null}),
            json!({"limits":null}),
            json!({"limits":[{"budget":9007199254740993_u64,"per":"month"}]}),
            json!({"child_default":{"limits":[]}}),
            json!({"unknown":true}),
        ] {
            assert_eq!(
                groups.is_valid(&case),
                serde_json::from_value::<busbar_kernel::config::GroupCfg>(case.clone()).is_ok(),
                "{case}"
            );
        }
        let limits = compiled("Limit");
        for case in [
            json!({"requests":1,"per":"minute"}),
            json!({"tokens_cache_write":1,"per":"total","pool":"a"}),
            json!({"concurrent":1}),
            json!({"concurrent":1,"per":"minute"}),
            json!({"concurrent":1,"pool":"a"}),
            json!({"budget":7}),
            json!({"budget":7,"per":"day","on_exhaust":"downgrade"}),
            json!({"budget":7,"per":"day","pool":"a","on_exhaust":"downgrade","downgrade_to":"b"}),
            json!({"budget":7,"per":"day","downgrade_to":"b"}),
            json!({"budget":7,"per":"day","on_exhaustion":"finish"}),
            json!({"budget":7,"per":"day","on_exhaustion":"cut-stream"}),
            json!({"tokens":7,"per":"day","on_exhaustion":"finish"}),
            json!({"requests":1,"per":"day","admission":"exact"}),
            json!({"requests":1,"tokens":1,"per":"day"}),
            json!({"budget":1,"per":"day","admission":null}),
        ] {
            assert_eq!(
                limits.is_valid(&case),
                serde_json::from_value::<busbar_kernel::config::LimitCfg>(case.clone()).is_ok(),
                "{case}"
            );
        }
    }

    /// The form's metric keys and a budget's `of` are the one list of units plus core's own
    /// words, as the parser reads them: a budget of a unit is accepted, `of` beside any other
    /// metric or naming no unit is refused, by both.
    #[test]
    fn limit_form_metrics_and_budget_of_follow_the_unit_list() {
        // The unit list is the admitted planes' declarations; outside the kernel a test installs
        // the fixture plane's sum (`tokens`) itself.
        busbar_kernel::governance::units::install_fixture_plane_units();
        let metrics = limit_metrics();
        let units = unit_names();
        assert!(!units.is_empty(), "the one list names at least one unit");
        assert_eq!(metrics.first(), Some(&LimitMetric::Requests.as_str()));
        assert_eq!(
            metrics[1..=units.len()],
            units[..],
            "then every unit, in order"
        );
        assert_eq!(
            metrics[units.len() + 1..],
            [
                LimitMetric::Budget.as_str(),
                LimitMetric::Concurrent.as_str()
            ]
        );
        let unit = units[0];
        let limits = compiled("Limit");
        for case in [
            json!({"budget":50,"of":unit,"per":"month"}),
            json!({"budget":50,"of":unit,"per":"month","pool":"a","on_exhaust":"downgrade","downgrade_to":"b"}),
            json!({unit:50,"per":"month"}),
            json!({"budget":50,"of":"fw_no_such_unit","per":"month"}),
            json!({"requests":5,"of":unit,"per":"month"}),
            json!({unit:5,"of":unit,"per":"month"}),
            json!({"concurrent":5,"of":unit}),
        ] {
            assert_eq!(
                limits.is_valid(&case),
                serde_json::from_value::<busbar_kernel::config::LimitCfg>(case.clone()).is_ok(),
                "{case}"
            );
        }
        assert!(limits.is_valid(&json!({"budget":50,"of":unit,"per":"month"})));
    }

    #[test]
    fn hook_forms_keep_actual_admin_and_deploy_wrappers_distinct() {
        let runtime = compiled("Hook");
        let authored = compiled("HookDefinition");
        for case in [
            json!({"module":"h"}),
            json!({"module":"h","kind":"gate"}),
            json!({"module":"h","kind":"gate","on_empty":"first","default":true,"signals":["candidate_route_cost"]}),
            json!({"plugin":"legacy","kind":"tap","at":"response"}),
            json!({"module":"h","kind":"tap","at":"response"}),
            json!({"module":"h","kind":"tap","at":"request","phase":["response"]}),
            json!({"module":"h","plugin":"h","kind":"gate"}),
            json!({"module":"h","kind":null}),
            json!({"module":"h","kind":"gate","timeout_ms":null}),
            json!({"module":"h","on_error":{"hook":"fallback"}}),
            json!({"module":"h","on_error":"fallback"}),
            json!({"module":"h","on_error":"nothing"}),
            json!({"module":"h","settings":null}),
            json!({"module":"h","kind":"gate","signals":["unknown"]}),
            json!({"module":"h","kind":"gate","phase":["output"],"output_window_bytes":4096}),
            json!({"module":"h","kind":"gate","output_window_bytes":null}),
            json!({"module":"h","kind":"gate","output_window_bytes":-1}),
            json!({"module":"h","kind":"gate","output_window_bytes":"4096"}),
        ] {
            assert_eq!(
                runtime.is_valid(&case),
                serde_json::from_value::<busbar_kernel::config::HookCfg>(case.clone()).is_ok(),
                "runtime {case}"
            );
            assert_eq!(
                authored.is_valid(&case),
                serde_json::from_value::<busbar_kernel::config::hooks::HookDefCfg>(case.clone())
                    .is_ok(),
                "deploy {case}"
            );
        }
    }

    #[test]
    fn selected_limit_schema_is_reachable_and_preserves_complete_scope() {
        // `tokens` is a selected metric only once a plane declares it: install the fixture
        // plane's sum before the form is built.
        busbar_kernel::governance::units::install_fixture_plane_units();
        let validator = compiled("Limit");
        for metric in ["requests", "tokens"] {
            let valid = json!({"id":"r","upstream_resource":"p/r","per_key":true,"enforcement":"process",metric:1,"per":"minute"});
            assert!(validator.is_valid(&valid));
            assert!(
                serde_json::from_value::<busbar_kernel::config::LimitCfg>(valid.clone()).is_ok()
            );
            for field in ["id", "upstream_resource", "per_key", "enforcement"] {
                let mut incomplete = valid.clone();
                incomplete.as_object_mut().unwrap().remove(field);
                assert!(!validator.is_valid(&incomplete), "{incomplete}");
                assert!(
                    serde_json::from_value::<busbar_kernel::config::LimitCfg>(incomplete).is_err()
                );
            }
        }
    }
}
