// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `openapi-diff`: each breaking change is found, each additive change passes, and the committed
//! admin document differs from itself by nothing.

use busbar_contract::json;

use crate::diff::breaking_changes;

fn doc(text: &str) -> json::Value {
    json::parse_str(text).expect("a fixture document")
}

fn changes(old: &str, new: &str) -> Vec<String> {
    breaking_changes(&doc(old), &doc(new))
}

const BASE: &str = r##"{"paths":{"/a":{"get":{"operationId":"GetA","x-busbar-required-scope":"read-only",
"parameters":[{"name":"limit","in":"query","required":false,"schema":{"type":"integer"}}],
"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}},
"401":{"description":"no"}}},
"post":{"operationId":"PostA","x-busbar-required-scope":"full",
"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/In"}}}},
"responses":{"200":{"description":"ok"}}}}},
"components":{"schemas":{
"A":{"type":"object","required":["id"],"properties":{"id":{"type":"string"},"kind":{"type":"string","enum":["x","y"]}}},
"In":{"type":"object","required":["name"],"properties":{"name":{"type":"string"},"note":{"type":"string"}}}}}}"##;

#[test]
fn a_document_differs_from_itself_by_nothing() {
    assert_eq!(changes(BASE, BASE), Vec::<String>::new());
}

#[test]
fn a_removed_operation_is_found() {
    let new = BASE.replace(
        r#""post":{"operationId":"PostA""#,
        r#""x-gone":{"operationId":"PostA""#,
    );
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("post /a") && c.contains("removed")),
        "{found:?}"
    );
}

#[test]
fn a_removed_path_is_found() {
    let new = BASE.replace(r#""/a":"#, r#""/b":"#);
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("/a") && c.contains("removed")),
        "{found:?}"
    );
}

#[test]
fn a_changed_operation_id_is_found() {
    let found = changes(BASE, &BASE.replace("GetA", "GetAgain"));
    assert!(found.iter().any(|c| c.contains("operationId")), "{found:?}");
}

#[test]
fn a_removed_response_status_is_found() {
    // BASE breaks its line before `"401"` (1316ef513a), so the removal names that line break too.
    let found = changes(
        BASE,
        &BASE.replace(",\n\"401\":{\"description\":\"no\"}", ""),
    );
    assert!(
        found
            .iter()
            .any(|c| c.contains("401") && c.contains("removed")),
        "{found:?}"
    );
}

#[test]
fn a_raised_required_scope_is_found() {
    let new = BASE.replacen(
        r#""x-busbar-required-scope":"read-only""#,
        r#""x-busbar-required-scope":"full""#,
        1,
    );
    let found = changes(BASE, &new);
    assert!(found.iter().any(|c| c.contains("scope")), "{found:?}");
}

#[test]
fn a_newly_required_request_property_is_found() {
    let new = BASE.replace(r#""required":["name"]"#, r#""required":["name","note"]"#);
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("note") && c.contains("required")),
        "{found:?}"
    );
}

#[test]
fn a_removed_response_property_is_found() {
    let new = BASE.replace(r#","kind":{"type":"string","enum":["x","y"]}"#, "");
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("kind") && c.contains("removed")),
        "{found:?}"
    );
}

#[test]
fn a_removed_enum_value_is_found() {
    let found = changes(BASE, &BASE.replace(r#"["x","y"]"#, r#"["x"]"#));
    assert!(
        found
            .iter()
            .any(|c| c.contains("enum") && c.contains("\"y\"")),
        "{found:?}"
    );
}

#[test]
fn a_narrowed_type_is_found() {
    let new = BASE.replace(
        r#""name":{"type":"string"}"#,
        r#""name":{"type":"integer"}"#,
    );
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("name") && c.contains("type")),
        "{found:?}"
    );
}

#[test]
fn a_new_required_parameter_is_found() {
    let new = BASE.replace(r#""required":false"#, r#""required":true"#);
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("limit") && c.contains("required")),
        "{found:?}"
    );
}

#[test]
fn a_removed_parameter_is_found() {
    let new = BASE.replace(r#""parameters":[{"name":"limit","in":"query","required":false,"schema":{"type":"integer"}}],"#, "");
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("limit") && c.contains("removed")),
        "{found:?}"
    );
}

#[test]
fn additive_changes_pass() {
    let new = BASE
        .replace(r#"["x","y"]"#, r#"["x","y","z"]"#)
        .replace(r#""note":{"type":"string"}"#, r#""note":{"type":"string"},"extra":{"type":"string"}"#)
        .replace(r#""id":{"type":"string"},"#, r#""id":{"type":"string"},"more":{"type":"string"},"#)
        .replace(r#""401":{"description":"no"}"#, r#""401":{"description":"no"},"429":{"description":"slow"}"#)
        .replace(r#""/a":"#, r#""/new":{"get":{"operationId":"GetNew","responses":{"200":{"description":"ok"}}}},"/a":"#);
    assert_eq!(changes(BASE, &new), Vec::<String>::new());
}

#[test]
fn a_recursive_schema_terminates() {
    let recursive = r##"{"paths":{"/t":{"get":{"operationId":"T","responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/N"}}}}}}}},
"components":{"schemas":{"N":{"type":"object","properties":{"next":{"$ref":"#/components/schemas/N"},"v":{"type":"string"}}}}}}"##;
    assert_eq!(changes(recursive, recursive), Vec::<String>::new());
    let narrowed = recursive.replace(r#""v":{"type":"string"}"#, r#""v":{"type":"integer"}"#);
    assert!(!changes(recursive, &narrowed).is_empty());
}

#[test]
fn the_committed_admin_document_differs_from_itself_by_nothing() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist/default/openapi.json");
    let text = std::fs::read(&path).expect("the committed document");
    let document = json::parse_value(&text).expect("it parses");
    assert_eq!(breaking_changes(&document, &document), Vec::<String>::new());
}

#[test]
fn removed_id_and_newly_required_body_are_reported() {
    let old = r#"{"paths":{"/x":{"post":{"operationId":"PostX"}}}}"#;
    let new = r#"{"paths":{"/x":{"post":{"requestBody":{"required":true}}}}}"#;
    assert_eq!(changes(old, new).len(), 2);
    let reverse = changes(new, old);
    assert!(
        reverse.iter().any(|c| c.contains("request body removed")),
        "{reverse:?}"
    );
}

#[test]
fn a_removed_request_body_is_found() {
    let new = BASE.replace(
        r##""requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/In"}}}},"##,
        "",
    );
    let found = changes(BASE, &new);
    assert!(
        found
            .iter()
            .any(|c| c.contains("post /a") && c.contains("request body removed")),
        "{found:?}"
    );
}

#[test]
fn request_combinator_suffixes_respect_direction() {
    for (kind, narrower) in [("anyOf", false), ("oneOf", false), ("allOf", true)] {
        let schema = |extra: &str| {
            BASE.replace(
                r#""note":{"type":"string"}"#,
                &format!(r#""note":{{"{kind}":[{{"type":"string"}}{extra}]}}"#),
            )
        };
        let one = schema("");
        let two = schema(r#",{"type":"integer"}"#);
        assert_eq!(changes(&one, &two).is_empty(), !narrower);
        assert_eq!(changes(&two, &one).is_empty(), narrower);
    }
}

/// BASE with the schema of one string property replaced: `id` is in the response only, `name` in
/// the request only.
fn fix1_with(field: &str, schema: &str) -> String {
    let from = format!(r#""{field}":{{"type":"string"}}"#);
    assert_eq!(BASE.matches(&from).count(), 1, "{from}");
    BASE.replace(&from, &format!(r#""{field}":{schema}"#))
}

/// (the property, its old schema, its new schema, whether the change breaks)
fn fix1_check(rows: &[(&str, &str, &str, bool)]) {
    for (field, old, new, breaks) in rows {
        let found = changes(&fix1_with(field, old), &fix1_with(field, new));
        assert_eq!(!found.is_empty(), *breaks, "{field} {old} {new}: {found:?}");
        assert!(found.iter().all(|c| c.contains(field)), "{found:?}");
    }
}

#[test]
fn fix1_a_whole_schema_removed_or_added_is_found() {
    let response = BASE.replace(r##"{"schema":{"$ref":"#/components/schemas/A"}}"##, "{}");
    let found = changes(BASE, &response);
    assert_eq!(found, ["get /a: response 200: schema removed"]);
    let request = BASE.replace(r##"{"schema":{"$ref":"#/components/schemas/In"}}"##, "{}");
    let found = changes(&request, BASE);
    assert_eq!(found, ["post /a: request body: schema added"]);
    assert_eq!(changes(BASE, &request), Vec::<String>::new());
    let parameter = BASE.replace(r#","schema":{"type":"integer"}"#, "");
    let found = changes(&parameter, BASE);
    assert_eq!(found, ["get /a: parameter limit: schema added"]);
}

#[test]
fn fix1_a_type_change_is_judged_by_direction() {
    let (string, integer) = (r#"{"type":"string"}"#, r#"{"type":"integer"}"#);
    let nullable = r#"{"type":["string","null"]}"#;
    fix1_check(&[
        ("id", string, nullable, true),
        ("id", string, "{}", true),
        ("id", nullable, string, false),
        ("id", "{}", string, false),
        ("id", string, integer, true),
        ("name", "{}", string, true),
        ("name", string, "{}", false),
        ("name", string, nullable, false),
        ("name", nullable, string, true),
        ("name", string, integer, true),
    ]);
}

#[test]
fn fix1_an_enum_added_to_a_request_is_found() {
    let (free, closed) = (r#"{"type":"string"}"#, r#"{"type":"string","enum":["a"]}"#);
    fix1_check(&[
        ("note", free, closed, true),
        ("note", closed, free, false),
        ("id", free, closed, false),
    ]);
    let limit = BASE.replace(r#"{"type":"integer"}"#, r#"{"type":"integer","enum":[1]}"#);
    let found = changes(BASE, &limit);
    assert_eq!(found, ["get /a: parameter limit: enum restriction added"]);
}

#[test]
fn fix1_additional_properties_are_compared() {
    let map = r#"{"additionalProperties":{"properties":{"v":{"type":"string"}}}}"#;
    let retyped = r#"{"additionalProperties":{"properties":{"v":{"type":"integer"}}}}"#;
    let emptied = r#"{"additionalProperties":{"properties":{}}}"#;
    let shut = r#"{"additionalProperties":false}"#;
    let any = r#"{"additionalProperties":true}"#;
    fix1_check(&[
        ("id", map, emptied, true),
        ("id", map, retyped, true),
        ("id", map, "{}", true),
        ("id", map, any, true),
        ("id", map, map, false),
        ("id", any, map, false),
        ("name", "{}", shut, true),
        ("name", map, shut, true),
        ("name", any, map, true),
        ("name", map, retyped, true),
        ("name", shut, shut, false),
        ("name", shut, map, false),
        ("name", map, any, false),
    ]);
}

#[test]
fn fix1_referenced_bodies_and_responses_are_compared() {
    let document = |body: &str, response: &str, shared: &str| {
        r##"{"paths":{"/r":{"post":{"requestBody":BODY,"responses":{"200":ANSWER}}}},
"components":{"requestBodies":{"B":SHARED},"responses":{"R":SHARED}}}"##
            .replace("BODY", body)
            .replace("ANSWER", response)
            .replace("SHARED", shared)
    };
    let (body, response) = (
        r##"{"$ref":"#/components/requestBodies/B"}"##,
        r##"{"$ref":"#/components/responses/R"}"##,
    );
    let full =
        r#"{"content":{"application/json":{"schema":{"properties":{"p":{"type":"string"}}}}}}"#;
    let less = full.replace(r#""p":{"type":"string"}"#, "");
    let referenced = document(body, response, full);
    assert_eq!(
        changes(&referenced, &document(body, response, &less)),
        [
            "post /r: request body: property p removed",
            "post /r: response 200: property p removed"
        ]
    );
    let inline = document(full, full, full);
    assert_eq!(changes(&inline, &referenced), Vec::<String>::new());
}

#[test]
fn fix1_a_chained_schema_reference_is_followed_to_its_end() {
    let chain = r##"{"paths":{"/t":{"get":{"responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}}}}}},
"components":{"schemas":{"A":{"$ref":"#/components/schemas/B"},"B":{"properties":{"v":{"type":"string"}}}}}}"##;
    let found = changes(chain, &chain.replace(r#""string""#, r#""integer""#));
    assert_eq!(
        found,
        ["get /t: response 200.v: type changed from string to integer"]
    );
    let cycle = chain.replace(
        r#""B":{"properties":{"v":{"type":"string"}}}"#,
        r##""B":{"$ref":"#/components/schemas/A"}"##,
    );
    assert_ne!(cycle, chain);
    assert_eq!(changes(&cycle, &cycle), Vec::<String>::new());
}

#[test]
fn fix1_a_base_without_paths_is_a_finding() {
    for base in ["{}", r#"{"paths":{}}"#] {
        assert!(!changes(base, BASE).is_empty(), "{base}");
    }
}

#[test]
fn fix1_path_item_parameters_are_compared() {
    let one = r#"{"name":"q","in":"query"}"#;
    let must = r#"{"name":"q","in":"query","required":true}"#;
    let shared = |list: &str| {
        format!(r#"{{"paths":{{"/p":{{"parameters":[{list}],"get":{{"responses":{{}}}}}}}}}}"#)
    };
    let own = |list: &str| {
        format!(r#"{{"paths":{{"/p":{{"get":{{"parameters":[{list}],"responses":{{}}}}}}}}}}"#)
    };
    assert_eq!(
        changes(&shared(one), &shared("")),
        ["get /p: parameter q (query) removed"]
    );
    assert_eq!(
        changes(&shared(one), &shared(must)),
        ["get /p: parameter q became required"]
    );
    assert_eq!(
        changes(&shared(""), &shared(must)),
        ["get /p: new parameter q is required"]
    );
    assert_eq!(changes(&shared(one), &own(one)), Vec::<String>::new());
    assert_eq!(changes(&own(one), &shared(one)), Vec::<String>::new());
    let components = format!(r#"{{"components":{{"parameters":{{"Q":{one}}}}},"paths""#);
    let referenced =
        own(r##"{"$ref":"#/components/parameters/Q"}"##).replacen(r#"{"paths""#, &components, 1);
    assert_eq!(changes(&own(one), &referenced), Vec::<String>::new());
}
