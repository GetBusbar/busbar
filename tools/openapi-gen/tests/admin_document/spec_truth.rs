// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-SPEC-TRUTH (CONSOLE-API-GAPS #2, #3, #16): the generated document states what the admin
//! wire serves, so a typed client generated from it reads every answer. An extensible enum is an
//! open string with its known values listed (a client keeps a value it does not know), every time
//! field states its unit, the discovery and key bodies declare the members they serve, and the
//! probes and metrics the admin listener answers are operations of the document.

use busbar_contract::json::{self as facade, JsonContainerTrait as _, JsonValueTrait as _, Value};

const OAS_OPERATION_STATUSES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/busbar-core-admin/tests/fixtures/openapi_operation_statuses_key.txt"
))
.trim_ascii();

/// The grant members a key body carries: `allowed_<root term>` (ARCH-DECISIONS 8).
const PLANE_GRANT_PATTERN: &str = "^allowed_[a-z][a-z0-9_]*$";

/// The generated document (`openapi_doc`), which the drift test pins to the committed file the
/// default distribution installs and serves. Core-admin's own test binary installs none, so its
/// served document is the kind-level one.
fn doc() -> Value {
    let text = busbar_openapi_gen::openapi_doc().to_string();
    facade::parse_value(text.as_bytes()).expect("the generated document parses")
}

fn schema<'d>(doc: &'d Value, name: &str) -> &'d Value {
    let schema = &doc["components"]["schemas"][name];
    assert!(schema.is_object(), "the document has no component {name}");
    schema
}

/// Every object of `value` with its JSON pointer.
fn objects<'v>(at: String, value: &'v Value, out: &mut Vec<(String, &'v Value)>) {
    if let Some(members) = value.as_object() {
        out.push((at.clone(), value));
        for (key, member) in members.iter() {
            let key = key.replace('~', "~0").replace('/', "~1");
            objects(format!("{at}/{key}"), member, out);
        }
    } else if let Some(items) = value.as_array() {
        for (index, item) in items.iter().enumerate() {
            objects(format!("{at}/{index}"), item, out);
        }
    }
}

/// An extensible enum is an open string (`type` string, `x-busbar-known-values`), never a closed
/// `enum`: a generated client fails a whole body on a value its `enum` does not list.
#[test]
fn no_extensible_enum_is_a_closed_enum() {
    let doc = doc();
    let mut all = Vec::new();
    objects(String::new(), &doc, &mut all);
    let mut sites = 0usize;
    let mut offenders = Vec::new();
    for (at, schema) in all {
        if schema["x-busbar-extensible-enum"].as_bool() != Some(true) {
            continue;
        }
        sites += 1;
        if !schema["enum"].is_null() {
            offenders.push(format!("{at}: an extensible enum is a closed `enum`"));
        }
        for union in ["oneOf", "anyOf"] {
            if !schema[union].is_null() {
                offenders.push(format!("{at}: an extensible enum is a closed `{union}`"));
            }
        }
        let known = schema["x-busbar-known-values"].as_array();
        if known.is_none_or(|values| values.iter().next().is_none()) {
            offenders.push(format!(
                "{at}: an extensible enum lists no x-busbar-known-values"
            ));
        }
        let types = types_of(schema);
        if !types.contains(&"string") {
            offenders.push(format!("{at}: an extensible enum is not typed `string`"));
        }
        if known.is_some_and(|values| values.iter().any(|value| value.is_null())) {
            offenders.push(format!(
                "{at}: null is a type of the field, not one of its known values"
            ));
        }
    }
    assert!(
        sites >= 36,
        "the document's extensible enums were lost: {sites} sites"
    );
    assert!(
        offenders.is_empty(),
        "{} extensible enum site(s) are closed:\n  {}",
        offenders.len(),
        offenders.join("\n  ")
    );
    let code = &schema(&doc, "Error")["properties"]["error"]["properties"]["code"];
    assert_eq!(code["type"].as_str(), Some("string"));
    assert!(code["x-busbar-known-values"]
        .as_array()
        .is_some_and(|known| known
            .iter()
            .any(|value| value.as_str() == Some("not_found"))));
    let reason = &schema(&doc, "Describe")["properties"]["management"]["properties"]["reason"];
    assert_eq!(types_of(reason), ["string", "null"]);
}

/// The JSON types `schema` names, in its order.
fn types_of(schema: &Value) -> Vec<&str> {
    if let Some(one) = schema["type"].as_str() {
        return vec![one];
    }
    schema["type"]
        .as_array()
        .map(|many| many.iter().filter_map(|t| t.as_str()).collect())
        .unwrap_or_default()
}

fn numeric(schema: &Value) -> bool {
    let typed = |schema: &Value| {
        types_of(schema)
            .iter()
            .any(|t| *t == "integer" || *t == "number")
    };
    typed(schema)
        || ["anyOf", "oneOf"].iter().any(|union| {
            schema[*union]
                .as_array()
                .is_some_and(|branches| branches.iter().any(typed))
        })
}

/// A member name that names a time: an instant or a duration.
fn names_a_time(name: &str) -> bool {
    ["_at", "_ms", "_us", "_s", "_secs", "_start"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || [
            "ts",
            "as_of",
            "since",
            "wall",
            "day",
            "window",
            "start",
            "end",
            "at",
            "effective_from",
            "effective_until",
        ]
        .contains(&name)
}

/// Every time field of the wire (components and reason details) states its unit, `s`, `ms` or
/// `us`; the unsuffixed ones are what their producers write.
#[test]
fn every_time_field_states_its_unit() {
    let doc = doc();
    let mut all = Vec::new();
    for section in ["schemas", "x-busbar-reasons"] {
        objects(
            format!("/components/{section}"),
            &doc["components"][section],
            &mut all,
        );
    }
    let mut checked = 0usize;
    let mut offenders = Vec::new();
    for (at, owner) in all {
        let Some(members) = owner["properties"].as_object() else {
            continue;
        };
        for (name, member) in members.iter() {
            if !numeric(member) || !names_a_time(name) {
                continue;
            }
            checked += 1;
            match member["x-busbar-unit"].as_str() {
                Some("s" | "ms" | "us") => {}
                other => offenders.push(format!("{at}/properties/{name}: unit {other:?}")),
            }
        }
    }
    assert!(checked >= 50, "only {checked} time fields were found");
    assert!(
        offenders.is_empty(),
        "{} time field(s) state no unit:\n  {}",
        offenders.len(),
        offenders.join("\n  ")
    );
    for (component, member, unit) in [
        ("KeyView", "created_at", "s"),
        ("KeyView", "expires_at", "s"),
        ("AuditEntry", "ts", "s"),
        ("AuditEntry", "at_ms", "ms"),
        ("UsageView", "as_of", "s"),
        ("UsageWindow", "start", "s"),
        ("ViewPage", "as_of", "ms"),
        ("AmendRateHistoryView", "amended_at", "ms"),
        ("AmendRateHistoryView", "effective_from", "ms"),
        ("InfoView", "started_at_ms", "ms"),
        ("UnitTiming", "total_us", "us"),
        ("WhoamiRate", "window_s", "s"),
        ("OperationView", "received_at", "s"),
    ] {
        assert_eq!(
            schema(&doc, component)["properties"][member]["x-busbar-unit"].as_str(),
            Some(unit),
            "{component}.{member}"
        );
    }
}

/// `/kinds` rows declare the plane members they serve, and describe's `runtime.plane` declares its
/// facts and serves nothing that is always empty.
#[test]
fn discovery_declares_the_plane_members_it_serves() {
    let doc = doc();
    let row = &schema(&doc, "KindsPage")["properties"]["items"]["items"]["properties"];
    for member in ["root_term", "grant_field"] {
        assert!(
            types_of(&row[member]).contains(&"string"),
            "KindsPage rows declare {member}"
        );
    }
    let plane = &schema(&doc, "Describe")["properties"]["runtime"]["properties"]["plane"];
    let facts = &plane["properties"]["facts"]["properties"];
    for member in ["plane", "config_section", "root_term", "scope_kinds"] {
        assert!(
            facts[member].is_object(),
            "runtime.plane.facts declares {member}: {plane}"
        );
    }
    // GENERIC-UNITS: the sums a plane declared and the one list of names it may be priced,
    // limited and budgeted by.
    for member in ["unit_sums", "units"] {
        assert!(
            types_of(&facts[member]).contains(&"array"),
            "runtime.plane.facts declares {member}: {plane}"
        );
    }
    for gone in ["collisions", "claims", "egress"] {
        assert!(
            plane["properties"][gone].is_null(),
            "runtime.plane serves no always-empty `{gone}`"
        );
    }
    assert!(types_of(&row["served"]).contains(&"boolean"));
    assert!(types_of(&plane["properties"]["routes"]).contains(&"array"));
    assert!(plane["properties"]["last_refresh"].is_object());
}

/// A key body carries the plane grants it is minted with, patched with and read back with,
/// `allowed_<term>`: `PATCH /keys/{id}` lifts them before its closed body is read, exactly as the mint
/// does, so a document without them on `UpdateKeyReq` refuses a PATCH the wire accepts.
#[test]
fn key_bodies_declare_their_plane_grants() {
    let doc = doc();
    for component in [
        "CreateKeyReq",
        "UpdateKeyReq",
        "KeyView",
        "CreatedKeyView",
        "RotatedKeyView",
    ] {
        let grants = &schema(&doc, component)["patternProperties"][PLANE_GRANT_PATTERN];
        assert_eq!(
            types_of(grants),
            ["array", "null"],
            "{component} declares {PLANE_GRANT_PATTERN}"
        );
        assert_eq!(
            grants["items"]["type"].as_str(),
            Some("string"),
            "{component}"
        );
    }
    assert_eq!(
        schema(&doc, "CreateKeyReq")["additionalProperties"].as_bool(),
        Some(false),
        "a mint still refuses any member it does not declare"
    );
    assert_eq!(
        schema(&doc, "UpdateKeyReq")["additionalProperties"].as_bool(),
        Some(false),
        "a PATCH still refuses any member it does not declare"
    );
}

/// The probes and the metrics surfaces the admin listener answers are operations of the
/// document, each with its served bodies.
#[test]
fn probes_and_metrics_are_declared_operations() {
    let doc = doc();
    for (path, statuses) in [
        ("/healthz", &["200", "503"][..]),
        ("/livez", &["200"][..]),
        ("/readyz", &["200", "503"][..]),
    ] {
        let op = &doc["paths"][path]["get"];
        assert!(op.is_object(), "GET {path} is an operation of the document");
        assert!(
            op["security"]
                .as_array()
                .is_some_and(|schemes| schemes.iter().next().is_none()),
            "GET {path} takes no credential"
        );
        for status in statuses {
            assert_eq!(
                op[OAS_OPERATION_STATUSES][*status]["content"]["text/plain"]["schema"]["type"]
                    .as_str(),
                Some("string"),
                "GET {path} {status} is text"
            );
        }
    }
    for path in ["/metrics", "/metrics/hooks"] {
        let op = &doc["paths"][path]["get"];
        assert!(op.is_object(), "GET {path} is an operation of the document");
        assert_eq!(
            op["x-busbar-required-scope"].as_str(),
            Some("read-only"),
            "GET {path}"
        );
        let content = &op[OAS_OPERATION_STATUSES]["200"]["content"];
        assert_eq!(
            content["application/json"]["schema"]["$ref"].as_str(),
            Some("#/components/schemas/MetricsDocument"),
            "GET {path} serves the JSON metrics document"
        );
        for text in ["text/plain", "application/openmetrics-text"] {
            assert_eq!(
                content[text]["schema"]["type"].as_str(),
                Some("string"),
                "GET {path} {text}"
            );
        }
        assert!(
            op[OAS_OPERATION_STATUSES]["503"].is_object(),
            "GET {path} 503"
        );
    }
    let family = schema(&doc, "MetricFamily");
    for member in ["name", "type", "labels", "help", "owner", "series"] {
        assert!(
            family["properties"][member].is_object(),
            "MetricFamily declares {member}"
        );
    }
}
