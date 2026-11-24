// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The enum rule of the admin API 1.6 single-document design r3.1 §5.2, applied to the generated document (#308).
//! A response enum is extensible by default: every enum on the response side that does not already
//! say what it is gets `x-busbar-extensible-enum: true`. An enum that must stay closed says so at
//! its source with `x-busbar-closed-enum: "<reason>"`, and this pass leaves it alone. The response
//! side is every component a response reaches, every schema inline under a response, and every
//! reason's `details` schema. Request enums are closed and are never marked.

use serde_json::{Map, Value};
use std::collections::BTreeSet;

const SCHEMA_REF: &str = "#/components/schemas/";
const OPERATIONS: [&str; 5] = ["get", "put", "post", "delete", "patch"];
const EXTENSIBLE: &str = "x-busbar-extensible-enum";
const CLOSED: &str = "x-busbar-closed-enum";
/// Members whose value is a map of name to schema.
const SCHEMA_MAPS: [&str; 4] = ["properties", "patternProperties", "$defs", "definitions"];
/// Members whose value is a schema or an array of schemas.
const SCHEMA_CHILDREN: [&str; 11] = [
    "items",
    "prefixItems",
    "additionalProperties",
    "not",
    "if",
    "then",
    "else",
    "contains",
    "oneOf",
    "anyOf",
    "allOf",
];

/// Marks every unmarked response enum of `doc` extensible.
pub(super) fn mark_response_enums(doc: &mut Value) {
    let reached = response_components(doc);
    if let Some(schemas) = doc
        .pointer_mut("/components/schemas")
        .and_then(Value::as_object_mut)
    {
        for (name, schema) in schemas.iter_mut() {
            if reached.contains(name) {
                mark(schema);
            }
        }
    }
    if let Some(paths) = doc.get_mut("paths").and_then(Value::as_object_mut) {
        for item in paths.values_mut() {
            for method in OPERATIONS {
                let Some(responses) = item
                    .get_mut(method)
                    .and_then(|op| op.get_mut(super::RESPONSES_KEY))
                    .and_then(Value::as_object_mut)
                else {
                    continue;
                };
                for response in responses.values_mut() {
                    for carrier in ["content", "headers"] {
                        let Some(entries) =
                            response.get_mut(carrier).and_then(Value::as_object_mut)
                        else {
                            continue;
                        };
                        for entry in entries.values_mut() {
                            if let Some(schema) = entry.get_mut("schema") {
                                mark(schema);
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(reasons) = doc
        .pointer_mut("/components/x-busbar-reasons")
        .and_then(Value::as_object_mut)
    {
        for row in reasons.values_mut() {
            if let Some(schema) = row.get_mut("details_schema") {
                mark(schema);
            }
        }
    }
}

/// The names of every component schema a response reaches, directly or through other components.
fn response_components(doc: &Value) -> BTreeSet<String> {
    let mut todo = Vec::new();
    if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
        for item in paths.values() {
            for method in OPERATIONS {
                if let Some(responses) =
                    item.get(method).and_then(|op| op.get(super::RESPONSES_KEY))
                {
                    refs(responses, &mut todo);
                }
            }
        }
    }
    let schemas = doc
        .pointer("/components/schemas")
        .and_then(Value::as_object);
    let mut reached = BTreeSet::new();
    while let Some(name) = todo.pop() {
        if reached.contains(&name) {
            continue;
        }
        if let Some(schema) = schemas.and_then(|schemas| schemas.get(&name)) {
            refs(schema, &mut todo);
        }
        reached.insert(name);
    }
    reached
}

fn refs(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            for (key, member) in members {
                if key == "$ref" {
                    if let Some(name) = member.as_str().and_then(|r| r.strip_prefix(SCHEMA_REF)) {
                        out.push(name.to_owned());
                    }
                } else {
                    refs(member, out);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| refs(item, out)),
        _ => {}
    }
}

/// An enum site: `enum`, or a `oneOf`/`anyOf` whose every branch is one value (`const` or `enum`).
fn is_enum(schema: &Map<String, Value>) -> bool {
    if schema.contains_key("enum") {
        return true;
    }
    ["oneOf", "anyOf"].iter().any(|key| {
        schema
            .get(*key)
            .and_then(Value::as_array)
            .is_some_and(|branches| {
                !branches.is_empty()
                    && branches.iter().all(|branch| {
                        branch.as_object().is_some_and(|branch| {
                            (branch.contains_key("const") || branch.contains_key("enum"))
                                && !branch.contains_key("properties")
                        })
                    })
            })
    })
}

fn mark(schema: &mut Value) {
    if let Some(items) = schema.as_array_mut() {
        items.iter_mut().for_each(mark);
        return;
    }
    let Some(schema) = schema.as_object_mut() else {
        return;
    };
    if is_enum(schema) {
        if !schema.contains_key(EXTENSIBLE) && !schema.contains_key(CLOSED) {
            schema.insert(EXTENSIBLE.to_owned(), Value::Bool(true));
        }
        return;
    }
    for key in SCHEMA_MAPS {
        if let Some(members) = schema.get_mut(key).and_then(Value::as_object_mut) {
            members.values_mut().for_each(mark);
        }
    }
    for key in SCHEMA_CHILDREN {
        if let Some(child) = schema.get_mut(key) {
            mark(child);
        }
    }
}

/// The known values of an open enum (CONSOLE-API-GAPS #3).
const KNOWN: &str = "x-busbar-known-values";

/// Every extensible enum of `doc`, opened ([`open`]). Runs after [`mark_response_enums`], so every
/// site that rule marks is an open string in the served document.
pub(super) fn open_extensible_enums(doc: &mut Value) {
    match doc {
        Value::Object(members) => {
            if members.get(EXTENSIBLE) == Some(&Value::Bool(true)) {
                open(members);
            }
            members.values_mut().for_each(open_extensible_enums);
        }
        Value::Array(items) => items.iter_mut().for_each(open_extensible_enums),
        _ => {}
    }
}

/// An extensible enum as an open string: the values its `enum` (or its one-value union) listed
/// move to `x-busbar-known-values`, and `type` names the types they have (`null` is a type, never
/// a known value). A client generated from the document keeps a value it does not know instead of
/// refusing the whole body; a closed enum stays an `enum`.
pub(super) fn open(schema: &mut Map<String, Value>) {
    let mut values: Vec<Value> = match schema.remove("enum") {
        Some(Value::Array(listed)) => listed,
        _ => Vec::new(),
    };
    for union in ["oneOf", "anyOf"] {
        let single_valued = schema
            .get(union)
            .and_then(Value::as_array)
            .is_some_and(|branches| !branches.is_empty() && branches.iter().all(one_value));
        if !single_valued {
            continue;
        }
        if let Some(Value::Array(branches)) = schema.remove(union) {
            for branch in branches {
                if let Value::Object(mut branch) = branch {
                    if let Some(value) = branch.remove("const") {
                        values.push(value);
                    }
                    if let Some(Value::Array(listed)) = branch.remove("enum") {
                        values.extend(listed);
                    }
                }
            }
        }
    }
    if values.is_empty() {
        return;
    }
    let mut types: Vec<&str> = Vec::new();
    let mut known = Vec::new();
    for value in values {
        let kind = match &value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(number) if number.is_f64() => "number",
            Value::Number(_) => "integer",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        if !types.contains(&kind) {
            types.push(kind);
        }
        if !value.is_null() && !known.contains(&value) {
            known.push(value);
        }
    }
    // `null` last, as the generator writes a nullable type.
    if let Some(at) = types.iter().position(|kind| *kind == "null") {
        let null = types.remove(at);
        types.push(null);
    }
    let ty = match types.as_slice() {
        [one] => Value::from(*one),
        many => Value::from(many.to_vec()),
    };
    schema.insert("type".to_owned(), ty);
    schema.insert(KNOWN.to_owned(), Value::Array(known));
}

/// A union branch that is one value: `const`, or an `enum`, and no shape of its own.
fn one_value(branch: &Value) -> bool {
    branch.as_object().is_some_and(|branch| {
        (branch.contains_key("const") || branch.contains_key("enum"))
            && !branch.contains_key("properties")
    })
}

/// The unit a time member states (CONSOLE-API-GAPS #16).
const UNIT: &str = "x-busbar-unit";

/// The unit of every time member whose name does not state one, as its producer writes it:
/// `(owner, member, unit)`, the owner a pointer under `components`. A member whose name ends in
/// `_ms`, `_us`, `_s` or `_secs` states its own ([`stated_unit`]). New time members are `_ms`.
pub(super) const UNSTATED_UNITS: &[(&str, &str, &str)] = &[
    ("/schemas/AmendRateHistoryReq", "effective_from", "ms"),
    ("/schemas/AmendRateHistoryReq", "effective_until", "ms"),
    ("/schemas/AmendRateHistoryView", "amended_at", "ms"),
    ("/schemas/AmendRateHistoryView", "effective_from", "ms"),
    ("/schemas/AmendRateHistoryView", "effective_until", "ms"),
    ("/schemas/AuditChainSignedHead", "wall", "s"),
    ("/schemas/AuditEntry", "ts", "s"),
    ("/schemas/BillingEra", "effective_from", "ms"),
    ("/schemas/CommitUpgradeView", "committed_at", "s"),
    ("/schemas/ConfigVersion", "ts", "s"),
    ("/schemas/ConfigVersionDetailView", "ts", "s"),
    ("/schemas/CreateKeyReq", "expires_at", "s"),
    ("/schemas/CreatedKeyView", "created_at", "s"),
    ("/schemas/CreatedKeyView", "deleted_at", "s"),
    ("/schemas/CreatedKeyView", "expires_at", "s"),
    (
        "/schemas/Describe/properties/health/items",
        "observed_at",
        "s",
    ),
    ("/schemas/GroupUsageView", "as_of", "s"),
    ("/schemas/HookStatusView", "as_of", "s"),
    (
        "/schemas/InstancesPage/properties/items/items/properties/state",
        "since",
        "s",
    ),
    ("/schemas/KeyCredentialView", "created_at", "s"),
    ("/schemas/KeyMeteringView", "as_of", "s"),
    ("/schemas/KeyMeteringView", "window_start", "s"),
    ("/schemas/KeyRevocationView", "at", "s"),
    ("/schemas/KeyRotationView", "rotated_at", "s"),
    ("/schemas/KeyView", "created_at", "s"),
    ("/schemas/KeyView", "deleted_at", "s"),
    ("/schemas/KeyView", "expires_at", "s"),
    ("/schemas/LedgerCheckpoint", "wall", "s"),
    ("/schemas/LedgerDiscrepancy", "day", "s"),
    ("/schemas/LedgerMigrationMarker", "sealed_at", "s"),
    ("/schemas/LedgerRefusedBalance", "day", "s"),
    ("/schemas/LedgerTotalsCell", "window", "s"),
    ("/schemas/LedgerTotalsRow", "day", "s"),
    ("/schemas/OperationView", "completed_at", "s"),
    ("/schemas/OperationView", "received_at", "s"),
    ("/schemas/PlaneRecordWriteView", "written_at", "s"),
    ("/schemas/RotatedKeyView", "created_at", "s"),
    ("/schemas/RotatedKeyView", "deleted_at", "s"),
    ("/schemas/RotatedKeyView", "expires_at", "s"),
    ("/schemas/UpdateKeyReq", "expires_at", "s"),
    ("/schemas/UsageView", "as_of", "s"),
    ("/schemas/UsageWindow", "end", "s"),
    ("/schemas/UsageWindow", "start", "s"),
    ("/schemas/VerifySince", "wall", "s"),
    ("/schemas/ViewPage", "as_of", "ms"),
    ("/schemas/WhoamiCredential", "expires_at", "s"),
    (
        "/x-busbar-reasons/outcome_not_applied/details_schema",
        "decided_at",
        "s",
    ),
    (
        "/x-busbar-reasons/service_unavailable/details_schema",
        "decided_at",
        "s",
    ),
];

/// The unit a member's name states: `_ms` milliseconds, `_us` microseconds, `_s` and `_secs`
/// seconds.
pub(super) fn stated_unit(member: &str) -> Option<&'static str> {
    if member.ends_with("_ms") {
        Some("ms")
    } else if member.ends_with("_us") {
        Some("us")
    } else if member.ends_with("_s") || member.ends_with("_secs") {
        Some("s")
    } else {
        None
    }
}

/// Every numeric time member of the wire's components (`schemas`, and each reason's `details`
/// schema) states its unit as `x-busbar-unit`.
pub(super) fn mark_time_units(doc: &mut Value) {
    let Some(components) = doc.get_mut("components").and_then(Value::as_object_mut) else {
        return;
    };
    for section in ["schemas", "x-busbar-reasons"] {
        if let Some(value) = components.get_mut(section) {
            units_under(&format!("/{section}"), value);
        }
    }
}

fn units_under(at: &str, value: &mut Value) {
    match value {
        Value::Object(members) => {
            if let Some(Value::Object(properties)) = members.get_mut("properties") {
                for (name, member) in properties.iter_mut() {
                    if !numeric(member) {
                        continue;
                    }
                    let unit = stated_unit(name).or_else(|| {
                        UNSTATED_UNITS
                            .iter()
                            .find(|(owner, field, _)| *owner == at && *field == name.as_str())
                            .map(|(_, _, unit)| *unit)
                    });
                    if let (Some(unit), Some(member)) = (unit, member.as_object_mut()) {
                        member.insert(UNIT.to_owned(), Value::from(unit));
                    }
                }
            }
            for (key, member) in members.iter_mut() {
                let key = key.replace('~', "~0").replace('/', "~1");
                units_under(&format!("{at}/{key}"), member);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                units_under(&format!("{at}/{index}"), item);
            }
        }
        _ => {}
    }
}

/// Whether `schema` admits a JSON number (its own `type`, or a branch of its union).
fn numeric(schema: &Value) -> bool {
    let typed = |schema: &Value| match schema.get("type") {
        Some(Value::String(one)) => one == "integer" || one == "number",
        Some(Value::Array(many)) => many.iter().any(|t| t == "integer" || t == "number"),
        _ => false,
    };
    typed(schema)
        || ["anyOf", "oneOf"].iter().any(|union| {
            schema
                .get(*union)
                .and_then(Value::as_array)
                .is_some_and(|branches| branches.iter().any(typed))
        })
}
