// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin OpenAPI gate: the generic leg's diff decisions (an addition passes, a removal or a
//! narrowing is red), the Busbar leg's invariants, the baseline tag (the highest final tag of the
//! major at or after its floor; rc, dev and leading-zero tags never count), and the run around them
//! (a shallow clone, a failed tag fetch and a baseline tag without the document are refused; no
//! baseline yet passes), the run over real scratch git repositories (an `origin`, its tags, a
//! clone).

use std::path::{Path, PathBuf};
use std::process::Command;

use super::*;

// ---- fixtures -----------------------------------------------------------------------------------

/// A small document for the generic leg: one path, a GET with a query parameter and a response
/// object, a POST with a request body.
const SMALL: &str = r#"{"openapi":"3.1.0","paths":{"/api/v1/x":{
"get":{"operationId":"GetX","parameters":[{"in":"query","name":"q","schema":{"type":"string"}}],
"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","required":["id"],
"properties":{"id":{"type":"string"},"kind":{"type":"string","enum":["a","b"]}}}}}}}},
"post":{"operationId":"PostX","requestBody":{"content":{"application/json":{"schema":{"type":"object",
"properties":{"name":{"type":"string"}}}}}},"responses":{"201":{"description":"made"}}}}}}"#;

/// A document for the Busbar leg: two credentialed operations, one probe, shared problem responses
/// and headers by `$ref`, an extensible and a closed response enum, a recipe-bound member, a pinned
/// rate-limit header and a strict request schema.
const BASE: &str = r##"{"openapi":"3.1.0","paths":{
"/api/v1/admin/things":{
"get":{"operationId":"GetThings","x-busbar-verb":"get_things","x-busbar-required-scope":"read-only","security":[{"bearer":[]}],
"responses":{"200":{"description":"ok","headers":{"X-Request-Id":{"$ref":"#/components/headers/RequestId"},
"RateLimit":{"description":"Remaining quota and reset (draft-ietf-httpapi-ratelimit-headers-11).","schema":{"type":"string"}}},
"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Thing"},"example":{"id":"t1","state":"open"}}}},
"403":{"$ref":"#/components/responses/Problem"},"500":{"$ref":"#/components/responses/Problem"}}},
"post":{"operationId":"PostThings","x-busbar-verb":"post_things","x-busbar-required-scope":"full","security":[{"bearer":[]}],
"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/In"}}}},
"responses":{"201":{"description":"made","headers":{"X-Request-Id":{"$ref":"#/components/headers/RequestId"}},
"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Thing"},"example":{"id":"t2"}}}},
"403":{"$ref":"#/components/responses/Problem"},"500":{"$ref":"#/components/responses/Problem"}}}},
"/livez":{"get":{"operationId":"GetLivez","security":[],
"responses":{"200":{"description":"live","headers":{"X-Request-Id":{"$ref":"#/components/headers/RequestId"}},
"content":{"text/plain":{"schema":{"type":"string"},"example":"ok"}}},"500":{"$ref":"#/components/responses/Problem"}}}}},
"components":{
"headers":{"RequestId":{"description":"The engine-minted request id.","schema":{"type":"string"}}},
"responses":{"Problem":{"description":"A problem document.","headers":{"X-Request-Id":{"$ref":"#/components/headers/RequestId"}},
"content":{"application/problem+json":{"schema":{"$ref":"#/components/schemas/Problem"}}}}},
"schemas":{
"Thing":{"type":"object","required":["id"],"properties":{"id":{"type":"string"},
"state":{"type":"string","enum":["open","shut"],"x-busbar-extensible-enum":true},
"ts":{"type":"integer","x-busbar-recipe-bound":"busbar.audit.v4"}}},
"Problem":{"type":"object","properties":{"code":{"type":"string","enum":["forbidden","internal"],"x-busbar-extensible-enum":true},
"order":{"type":"string","enum":["asc","desc"],"x-busbar-closed-enum":"a sort direction has two values"}}},
"In":{"type":"object","additionalProperties":false,"properties":{"name":{"type":"string","enum":["a","b"]}}}},
"x-busbar-reasons":{
"forbidden":{"code":"forbidden","status":403,"retryable":false,"details_schema":{"type":"object"}},
"internal":{"code":"internal","status":500,"retryable":false,"details_schema":{"type":"object"}}}}}"##;

fn doc(text: &str) -> json::Value {
    json::parse_str(text).expect("a fixture document")
}

/// `text` with `from` (present exactly once) replaced by `to`.
fn plant_in(text: &str, from: &str, to: &str) -> String {
    assert_eq!(
        text.matches(from).count(),
        1,
        "the plant site `{from}` is unique"
    );
    text.replacen(from, to, 1)
}

fn plant(from: &str, to: &str) -> String {
    plant_in(BASE, from, to)
}

fn against_base(candidate: &str) -> Vec<String> {
    additive_findings(&doc(BASE), &doc(candidate))
}

fn has(found: &[String], needle: &str) -> bool {
    found.iter().any(|finding| finding.contains(needle))
}

// ---- the generic leg: openapi-diff's decisions ---------------------------------------------------

#[test]
fn generic_diff_decisions_table() {
    // (case, plant site, planted text, the finding expected; None: the change is additive)
    let rows: [(&str, &str, &str, Option<&str>); 15] = [
        (
            "an added path",
            r#""paths":{"#,
            r#""paths":{"/api/v1/y":{"get":{"responses":{"200":{"description":"ok"}}}},"#,
            None,
        ),
        (
            "an added response property",
            r#""id":{"type":"string"},"#,
            r#""id":{"type":"string"},"label":{"type":"string"},"#,
            None,
        ),
        (
            "an added enum value",
            r#"["a","b"]"#,
            r#"["a","b","c"]"#,
            None,
        ),
        (
            "an added response status",
            r#""201":{"description":"made"}"#,
            r#""201":{"description":"made"},"409":{"description":"conflict"}"#,
            None,
        ),
        (
            "an added optional parameter",
            r#""parameters":["#,
            r#""parameters":[{"in":"query","name":"limit","schema":{"type":"integer"}},"#,
            None,
        ),
        (
            "a removed path",
            r#""/api/v1/x":"#,
            r#""/api/v1/z":"#,
            Some("/api/v1/x: path removed"),
        ),
        (
            "a removed operation",
            r#""post":{"operationId":"PostX""#,
            r#""put":{"operationId":"PostX""#,
            Some("post /api/v1/x: operation removed"),
        ),
        (
            "a changed type",
            r#""id":{"type":"string"}"#,
            r#""id":{"type":"integer"}"#,
            Some("get /api/v1/x: response 200.id: type changed from string to integer"),
        ),
        (
            "a removed enum value",
            r#"["a","b"]"#,
            r#"["a"]"#,
            Some(r#"enum value "b" removed"#),
        ),
        (
            "a removed response status",
            r#""201":{"description":"made"}"#,
            r#""200":{"description":"made"}"#,
            Some("post /api/v1/x: response 201 removed"),
        ),
        (
            "a removed parameter",
            r#""name":"q""#,
            r#""name":"r""#,
            Some("get /api/v1/x: parameter q (query) removed"),
        ),
        (
            "a new required parameter",
            r#""parameters":["#,
            r#""parameters":[{"in":"query","name":"must","required":true,"schema":{"type":"string"}},"#,
            Some("get /api/v1/x: new parameter must is required"),
        ),
        (
            "a request property made required",
            r#""properties":{"name":{"type":"string"}}"#,
            r#""required":["name"],"properties":{"name":{"type":"string"}}"#,
            Some("post /api/v1/x: request body: property name became required"),
        ),
        (
            "a response property no longer guaranteed",
            r#""required":["id"],"#,
            "",
            Some("get /api/v1/x: response 200: property id is no longer required"),
        ),
        (
            "a renamed operationId",
            r#""operationId":"GetX""#,
            r#""operationId":"ListX""#,
            Some("get /api/v1/x: operationId changed from GetX to ListX"),
        ),
    ];
    assert_eq!(
        diff::breaking_changes(&doc(SMALL), &doc(SMALL)),
        Vec::<String>::new()
    );
    for (case, from, to, expected) in rows {
        let found = diff::breaking_changes(&doc(SMALL), &doc(&plant_in(SMALL, from, to)));
        match expected {
            None => assert_eq!(found, Vec::<String>::new(), "{case} is additive"),
            Some(finding) => assert!(has(&found, finding), "{case}: `{finding}` in {found:?}"),
        }
    }
}

// ---- the Busbar leg --------------------------------------------------------------------------------

#[test]
fn busbar_leg_finds_nothing_against_itself() {
    assert_eq!(against_base(BASE), Vec::<String>::new());
}

#[test]
fn busbar_leg_refuses_removed_operation() {
    let found = against_base(&plant(
        r#""post":{"operationId":"PostThings""#,
        r#""x-retired":{"operationId":"PostThings""#,
    ));
    assert!(
        has(&found, "POST /api/v1/admin/things: operation removed"),
        "{found:?}"
    );
}

#[test]
fn busbar_leg_refuses_renamed_operation_id_and_verb() {
    let found = against_base(&plant(
        r#""operationId":"GetThings""#,
        r#""operationId":"ListThings""#,
    ));
    assert!(
        has(&found, "`operationId` renamed from GetThings to ListThings"),
        "{found:?}"
    );
    let found = against_base(&plant(
        r#""x-busbar-verb":"get_things""#,
        r#""x-busbar-verb":"list_things""#,
    ));
    assert!(
        has(
            &found,
            "`x-busbar-verb` renamed from get_things to list_things"
        ),
        "{found:?}"
    );
    let found = against_base(&plant(r#""x-busbar-verb":"post_things","#, ""));
    assert!(
        has(&found, "`x-busbar-verb` post_things removed"),
        "{found:?}"
    );
}

#[test]
fn busbar_leg_refuses_removed_enum_value() {
    let found = against_base(&plant(r#"["open","shut"]"#, r#"["open"]"#));
    assert!(
        has(
            &found,
            "/components/schemas/Thing/properties/state: response enum value \"shut\" removed"
        ),
        "{found:?}"
    );
}

#[test]
fn busbar_leg_refuses_closing_an_extensible_enum() {
    let found = against_base(&plant(
        r#""enum":["open","shut"],"x-busbar-extensible-enum":true"#,
        r#""enum":["open","shut"],"x-busbar-closed-enum":"now closed""#,
    ));
    assert!(
        has(
            &found,
            "/components/schemas/Thing/properties/state: an extensible enum was closed"
        ),
        "{found:?}"
    );
}

#[test]
fn busbar_leg_refuses_closed_response() {
    let found = against_base(&plant(
        r#""Thing":{"type":"object","#,
        r#""Thing":{"type":"object","additionalProperties":false,"#,
    ));
    assert!(
        has(
            &found,
            "/components/schemas/Thing: a response object gained `additionalProperties: false`"
        ),
        "{found:?}"
    );
}

#[test]
fn busbar_leg_refuses_reason_changes() {
    let found = against_base(&plant(
        r#""forbidden":{"code":"forbidden","status":403"#,
        r#""forbidden":{"code":"forbidden","status":401"#,
    ));
    assert!(
        has(
            &found,
            "reason `forbidden`: `status` changed from 403 to 401"
        ),
        "{found:?}"
    );
    let found = against_base(&plant(
        r#""internal":{"code":"internal","status":500,"retryable":false"#,
        r#""internal":{"code":"internal","status":500,"retryable":true"#,
    ));
    assert!(
        has(
            &found,
            "reason `internal`: `retryable` changed from false to true"
        ),
        "{found:?}"
    );
    let found = against_base(&plant(
        r#""internal":{"code":"internal","#,
        r#""internal_error":{"code":"internal","#,
    ));
    assert!(
        has(&found, "reason `internal` removed from `x-busbar-reasons`"),
        "{found:?}"
    );
}

#[test]
fn busbar_leg_refuses_stricter_scope() {
    let found = against_base(&plant(
        r#""x-busbar-required-scope":"read-only""#,
        r#""x-busbar-required-scope":"full""#,
    ));
    assert!(
        has(
            &found,
            "GET /api/v1/admin/things: `x-busbar-required-scope` made stricter, from read-only to full"
        ),
        "{found:?}"
    );
}

#[test]
fn fix1_busbar_leg_refuses_a_scope_on_an_unscoped_operation() {
    let found = against_base(&plant(
        r#""operationId":"GetLivez","#,
        r#""operationId":"GetLivez","x-busbar-required-scope":"full","#,
    ));
    assert_eq!(
        found,
        ["GET /livez: `x-busbar-required-scope` made stricter, from none to full"]
    );
}

#[test]
fn fix1_busbar_leg_compares_a_renamed_or_retargeted_component() {
    let thing = r#""Thing":{"type":"object","required":["id"],"properties":{"id":{"type":"string"},
"state":{"type":"string","enum":["open","shut"],"x-busbar-extensible-enum":true},"#;
    let closed = thing.replacen(
        r#""Thing":{"#,
        r#""Thing2":{"additionalProperties":false,"#,
        1,
    );
    let unextensible = thing.replacen(r#""Thing":"#, r#""Thing2":"#, 1).replacen(
        r#","x-busbar-extensible-enum":true"#,
        "",
        1,
    );
    let retargeted = |from: &str, to: &str| {
        plant(from, to).replace(
            r##""#/components/schemas/Thing""##,
            r##""#/components/schemas/Thing2""##,
        )
    };
    let gained = "a response object gained `additionalProperties: false`";
    // Renamed, then renamed with the old component left in place unused.
    let renamed = against_base(&retargeted(thing, &closed));
    assert!(has(&renamed, gained), "{renamed:?}");
    let kept = format!(r#"{closed}"ts":{{"type":"integer"}}}}}},{thing}"#);
    let retained = against_base(&retargeted(thing, &kept));
    assert!(has(&retained, gained), "{retained:?}");
    let shut = against_base(&retargeted(thing, &unextensible));
    assert!(has(&shut, "an extensible enum was closed"), "{shut:?}");
}

#[test]
fn fix1_a_plain_rename_and_a_recursive_component_are_no_finding() {
    let recursive = |name: &str| {
        doc(&format!(
            r##"{{"paths":{{"/api/v1/t":{{"get":{{"responses":{{"200":{{"content":{{"application/json":
{{"schema":{{"$ref":"#/components/schemas/{name}"}}}}}}}}}}}}}}}},"components":{{"schemas":{{"{name}":
{{"type":"object","properties":{{"next":{{"$ref":"#/components/schemas/{name}"}}}}}}}}}}}}"##
        ))
    };
    let (node, tree) = (recursive("Node"), recursive("Tree"));
    assert_eq!(additive_findings(&node, &node), Vec::<String>::new());
    assert_eq!(additive_findings(&node, &tree), Vec::<String>::new());
}

#[test]
fn busbar_leg_allows_a_looser_scope() {
    let found = against_base(&plant(
        r#""x-busbar-required-scope":"full""#,
        r#""x-busbar-required-scope":"read-only""#,
    ));
    assert_eq!(found, Vec::<String>::new());
    assert!(scope_loosened("things:write", "things:read"));
    assert!(!scope_loosened("things:read", "things:write"));
    assert!(!scope_loosened("things:write", "other:read"));
}

#[test]
fn busbar_leg_allows_additive_member_reason_and_operation() {
    let candidate = plant(
        r#""id":{"type":"string"},"#,
        r#""id":{"type":"string"},"label":{"type":"string"},"#,
    )
    .replacen(r#"["open","shut"]"#, r#"["open","shut","ajar"]"#, 1)
    .replacen(
        r#""internal":{"code":"internal","#,
        r#""stream_limit":{"code":"rate_limited","status":429,"retryable":true,"details_schema":{"type":"object"}},"internal":{"code":"internal","#,
        1,
    )
    .replacen(
        r#""/livez":"#,
        r##""/api/v1/admin/others":{"get":{"operationId":"GetOthers","x-busbar-verb":"get_others","x-busbar-required-scope":"read-only","security":[{"bearer":[]}],
"responses":{"200":{"description":"ok","headers":{"X-Request-Id":{"$ref":"#/components/headers/RequestId"}},
"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Thing"},"example":{"id":"o1"}}}},
"403":{"$ref":"#/components/responses/Problem"},"500":{"$ref":"#/components/responses/Problem"}}}},
"/livez":"##,
        1,
    );
    assert_ne!(candidate, BASE);
    assert_eq!(against_base(&candidate), Vec::<String>::new());
}

#[test]
fn busbar_leg_refuses_removed_recipe_mark() {
    let found = against_base(&plant(r#","x-busbar-recipe-bound":"busbar.audit.v4""#, ""));
    assert!(
        has(
            &found,
            "/components/schemas/Thing/properties/ts: `x-busbar-recipe-bound` \"busbar.audit.v4\" removed"
        ),
        "{found:?}"
    );
}

#[test]
fn busbar_leg_freezes_the_pinned_ratelimit_headers() {
    let found = against_base(&plant(
        r#"(draft-ietf-httpapi-ratelimit-headers-11).","schema":{"type":"string"}"#,
        r#"(draft-ietf-httpapi-ratelimit-headers-11).","schema":{"type":"integer"}"#,
    ));
    assert!(
        has(
            &found,
            "GET /api/v1/admin/things: response 200 header RateLimit changed"
        ),
        "{found:?}"
    );
}

// ---- the baseline tag ---------------------------------------------------------------------------

#[test]
fn final_tag_grammar_table() {
    type Row = (&'static str, Option<(u64, u64, u64)>);
    let rows: [Row; 16] = [
        ("v1.6.0", Some((1, 6, 0))),
        ("v0.1.0", Some((0, 1, 0))),
        ("v1.10.0", Some((1, 10, 0))),
        ("v1.6.0-rc.1", None),
        ("v1.6.0-dev.5", None),
        ("v1.6.0+build.7", None),
        ("v1.06.0", None),
        ("v01.6.0", None),
        ("v1.6.00", None),
        ("v1.6", None),
        ("v1.6.0.1", None),
        ("1.6.0", None),
        ("v1.6.0 ", None),
        ("v1..0", None),
        ("v+1.6.0", None),
        ("v18446744073709551616.0.0", None),
    ];
    for (tag, expected) in rows {
        assert_eq!(final_tag_version(tag), expected, "{tag}");
    }
}

#[test]
fn last_final_tag_selection_table() {
    // (tags reachable, the document's major, the baseline)
    let rows: [(&[&str], u64, Option<&str>); 11] = [
        (&[], 1, None),
        (&["v1.5.5", "v1.5.4"], 1, None),
        (&["v1.5.5", "v1.6.0-rc.1", "v1.6.0-rc.2"], 1, None),
        (&["v1.5.5", "v1.6.0"], 1, Some("v1.6.0")),
        (&["v1.6.0", "v1.6.1-rc.1"], 1, Some("v1.6.0")),
        (&["v1.6.0", "v1.06.1", "v01.7.0"], 1, Some("v1.6.0")),
        (
            &["v1.6.0", "v1.9.3", "v1.10.0", "v1.11.0-rc.1", "nightly"],
            1,
            Some("v1.10.0"),
        ),
        (&["v1.6.0", "v2.0.0"], 1, Some("v1.6.0")),
        (&["v1.6.0", "v2.0.0", "v2.1.0"], 2, Some("v2.1.0")),
        (&["v1.9.0", "v2.0.0-rc.1"], 2, None),
        (
            &["v1.6.0", "v1.7.0+build", "v1.7.0-dev.1"],
            1,
            Some("v1.6.0"),
        ),
    ];
    for (tags, major, expected) in rows {
        assert_eq!(
            select_baseline(tags, major).as_deref(),
            expected,
            "{tags:?} for v{major}"
        );
    }
}

#[test]
fn document_major_is_the_one_api_major_served() {
    assert_eq!(document_major(&doc(BASE)), Ok(1));
    assert_eq!(document_major(&doc(SMALL)), Ok(1));
    assert!(document_major(&doc(r#"{"paths":{"/livez":{}}}"#)).is_err());
    assert!(document_major(&doc(r#"{"paths":{"/api/v1/a":{},"/api/v2/a":{}}}"#)).is_err());
}

// ---- the command lines ---------------------------------------------------------------------------

#[test]
fn command_line_table() {
    let rows: [(Leg, &[&str], bool); 7] = [
        (Leg::Additive, &[], true),
        (Leg::Additive, &["--since-tag"], false),
        (Leg::Additive, &["x"], false),
        (Leg::Breaking, &["--since-tag"], true),
        (Leg::Breaking, &[], false),
        (Leg::Breaking, &["--since"], false),
        (Leg::Breaking, &["--since-tag", "v1.6.0"], false),
    ];
    for (leg, words, ok) in rows {
        let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
        assert_eq!(arguments(leg, &words).is_ok(), ok, "{leg:?} {words:?}");
    }
}

// ---- the run, over real git repositories -------------------------------------------------------

/// A fresh scratch directory under the system temp directory, removed first if a run left it.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-openapi-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// `git -C <at> <args>` with a fixed author and no signing; git refusing is a broken fixture.
fn git(at: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(at)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ])
        .args(args)
        .status()
        .expect("git runs")
        .success();
    assert!(ok, "git {args:?} in {}", at.display());
}

/// A scratch `<root>/origin` repository with one commit per `(tag, document)` in order, each
/// tagged and holding [`DOCUMENT`] when a document is given (none otherwise), then an untagged
/// head commit; and `<root>/clone`, a full clone of it. Returns `<root>`.
fn released(name: &str, tags: &[(&str, Option<&str>)]) -> PathBuf {
    let root = scratch(name);
    let origin = root.join("origin");
    std::fs::create_dir_all(origin.join("dist/default")).expect("origin tree");
    git(&origin, &["init", "-q"]);
    git(&origin, &["commit", "-q", "--allow-empty", "-m", "start"]);
    let document = origin.join(DOCUMENT);
    for (tag, text) in tags {
        match text {
            Some(text) => std::fs::write(&document, text).expect("the document"),
            None => {
                let _ = std::fs::remove_file(&document);
            }
        }
        git(&origin, &["add", "-A"]);
        git(&origin, &["commit", "-q", "--allow-empty", "-m", *tag]);
        git(&origin, &["tag", *tag]);
    }
    git(&origin, &["commit", "-q", "--allow-empty", "-m", "head"]);
    let origin = origin.to_str().expect("a UTF-8 scratch path");
    git(&root, &["clone", "-q", origin, "clone"]);
    root
}

#[test]
fn no_final_tag_at_or_after_the_floor_passes_both_legs() {
    let head = doc(&plant_in(SMALL, r#""/api/v1/x":"#, r#""/api/v1/z":"#));
    let sets: [&[(&str, Option<&str>)]; 2] = [
        &[],
        &[
            ("v1.5.5", Some(SMALL)),
            ("v1.6.0-rc.1", None),
            ("v1.6.0-dev.5", None),
        ],
    ];
    for (n, tags) in sets.into_iter().enumerate() {
        let root = released(&format!("absent-{n}"), tags);
        let clone = root.join("clone");
        let repo = Git { root: &clone };
        assert!(matches!(baseline(&repo, &head), Ok(Baseline::Absent(_))));
        assert_eq!(run(Leg::Breaking, &repo, &head), Ok(Vec::new()));
        assert_eq!(run(Leg::Additive, &repo, &head), Ok(Vec::new()));
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn breaking_leg_refuses_a_break_since_the_last_final_tag() {
    let root = released(
        "breaking",
        &[
            ("v1.5.5", None),
            ("v1.6.0", None),
            ("v1.6.1", Some(SMALL)),
            ("v1.7.0-rc.1", None),
        ],
    );
    let clone = root.join("clone");
    let repo = Git { root: &clone };
    let head = doc(&plant_in(SMALL, r#""/api/v1/x":"#, r#""/api/v1/z":"#));
    let found = run(Leg::Breaking, &repo, &head).expect("the leg runs");
    assert_eq!(
        found,
        vec!["/api/v1/x: path removed (against v1.6.1:dist/default/openapi.json)".to_owned()]
    );
    assert_eq!(run(Leg::Breaking, &repo, &doc(SMALL)), Ok(Vec::new()));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn additive_leg_refuses_a_busbar_break_since_the_last_final_tag() {
    let root = released("additive", &[("v1.6.0", Some(BASE))]);
    let clone = root.join("clone");
    let repo = Git { root: &clone };
    let head = doc(&plant(
        r#""operationId":"GetThings""#,
        r#""operationId":"ListThings""#,
    ));
    let found = run(Leg::Additive, &repo, &head).expect("the leg runs");
    assert!(
        has(
            &found,
            "`operationId` renamed from GetThings to ListThings (against v1.6.0:dist/default/openapi.json)"
        ),
        "{found:?}"
    );
    assert_eq!(run(Leg::Additive, &repo, &doc(BASE)), Ok(Vec::new()));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn baseline_is_the_highest_final_tag() {
    let root = released(
        "highest",
        &[
            ("v1.6.0", None),
            ("v1.7.0", Some(SMALL)),
            ("v1.10.0-rc.1", None),
            ("v1.07.1", None),
        ],
    );
    let clone = root.join("clone");
    match baseline(&Git { root: &clone }, &doc(SMALL)) {
        Ok(Baseline::Tag { name, .. }) => assert_eq!(name, "v1.7.0:dist/default/openapi.json"),
        other => panic!("expected the v1.7.0 baseline, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_tag_at_head_is_no_baseline() {
    // HEAD itself tagged v1.7.0: the baseline is the release before it.
    let root = released("at-head", &[("v1.6.0", Some(SMALL))]);
    let clone = root.join("clone");
    git(&clone, &["tag", "v1.7.0"]);
    match baseline(&Git { root: &clone }, &doc(SMALL)) {
        Ok(Baseline::Tag { name, .. }) => assert_eq!(name, "v1.6.0:dist/default/openapi.json"),
        other => panic!("expected the v1.6.0 baseline, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_shallow_clone_is_refused() {
    let root = released("shallow", &[("v1.6.0", Some(SMALL))]);
    let origin = format!("file://{}", root.join("origin").display());
    git(
        &root,
        &["clone", "-q", "--depth", "1", origin.as_str(), "shallow"],
    );
    let shallow = root.join("shallow");
    let refused = run(Leg::Breaking, &Git { root: &shallow }, &doc(SMALL));
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("shallow")),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_failed_tag_fetch_is_refused() {
    let root = released("fetch", &[("v1.6.0", Some(SMALL))]);
    let clone = root.join("clone");
    let gone = root.join("no-such-origin");
    let gone = gone.to_str().expect("a UTF-8 scratch path");
    git(&clone, &["remote", "set-url", "origin", gone]);
    let refused = run(Leg::Breaking, &Git { root: &clone }, &doc(SMALL));
    assert!(
        refused.as_ref().is_err_and(
            |e| e.starts_with("git fetch --quiet --force --tags origin: ")
                && e.contains("no-such-origin")
        ),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_baseline_tag_without_the_document_is_refused() {
    let root = released("no-document", &[("v1.6.0", None)]);
    let clone = root.join("clone");
    let refused = run(Leg::Additive, &Git { root: &clone }, &doc(SMALL));
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("the baseline v1.6.0 has no dist/default/openapi.json")),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_head_without_an_api_major_is_refused() {
    let root = released("no-major", &[("v1.6.0", Some(SMALL))]);
    let clone = root.join("clone");
    assert!(run(
        Leg::Breaking,
        &Git { root: &clone },
        &doc(r#"{"paths":{}}"#)
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&root);
}
