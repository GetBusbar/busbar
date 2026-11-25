// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `verbs.rs`. Lifted out of the implementation file so its line count

use super::*;
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

/// The root's view of a row and this module's own view of it are the same row. If they ever
#[test]
fn the_public_table_is_the_same_table_the_lookup_runs_against() {
    let public = table();
    assert_eq!(public.len(), admin_rows().count());
    for (row, entry) in public.iter().zip(admin_rows()) {
        let read_only = entry.scope == VerbScope::ReadOnly;
        assert_eq!(row.verb, entry.name);
        assert_eq!(row.method, entry.method);
        assert_eq!(row.template, entry.path);
        assert_eq!(row.read_only, read_only);
        assert_eq!(row.op_class(), if read_only { OP_READ } else { OP_WRITE });
    }
}

/// A query string names arguments to an operation, not a different operation. The row a caller
#[test]
fn resolve_reads_through_a_query_string_to_the_same_row() {
    let bare = resolve("GET", "/api/v1/admin/audit").expect("audit is in the table");
    let with_query =
        resolve("GET", "/api/v1/admin/audit?limit=4").expect("a query names arguments");
    assert_eq!(bare, with_query);
    assert_eq!(bare.verb, "get_audit");
    assert!(bare.read_only);
}

/// A pair the table does not declare has no answer. The point of a closed table is that its
#[test]
fn resolve_refuses_a_pair_the_table_does_not_declare() {
    assert!(resolve("GET", "/api/v1/admin/not-a-verb").is_none());
    assert!(resolve("TRACE", "/api/v1/admin/audit").is_none());
    // NO-STORE-BACKUP-RESTORE: the engine has no store-restore verb; the path answers the
    // unmounted 404 like any undeclared pair.
    assert!(resolve("POST", "/api/v1/admin/store-restore").is_none());
    assert!(crate::verb::TABLE
        .iter()
        .all(|row| row.name != "store_restore"));
    // A-33c (owner-locked row: adjust verbs removed from 1.6.0): no adjust verb, so POST /adjust
    // answers the unmounted 404 like any undeclared pair.
    assert!(resolve("POST", "/api/v1/admin/adjust").is_none());
    assert!(crate::verb::TABLE.iter().all(|row| row.name != "adjust"));
}

#[test]
fn metrics_names_resolve_only_for_admin_authorization() {
    use busbar_contract::authz::Scope;
    use std::collections::BTreeSet;

    let executable: BTreeSet<_> = admin_rows().map(|row| row.name).collect();
    let grantable: BTreeSet<_> = crate::verb::TABLE
        .iter()
        .filter(|row| named_rung(row.name).is_some())
        .map(|row| row.name)
        .collect();
    assert_eq!(
        grantable,
        crate::verb::admin_grant_rows()
            .map(|row| row.name)
            .collect::<BTreeSet<_>>(),
        "the authorization projection is the grant resolver's exact vocabulary"
    );
    assert!(executable.is_subset(&grantable));
    assert_eq!(
        grantable
            .difference(&executable)
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["get_metrics", "get_metrics_hooks"]),
        "authorization adds exactly the two administrative Named surfaces"
    );
    for (path, name) in [
        ("/metrics", "get_metrics"),
        ("/metrics/hooks", "get_metrics_hooks"),
    ] {
        assert_eq!(named_rung(name), Some(Scope::ReadOnly));
        assert_eq!(name_at("GET", path), Some(name));
        assert_eq!(name_at("GET", &format!("{path}?format=json")), Some(name));
        assert_eq!(name_at("POST", path), None);
        assert_eq!(
            name_at("HEAD", path),
            None,
            "named HEAD authority is unchanged"
        );
        assert_eq!(name_at("GET", &format!("{path}/")), None);
        assert_eq!(name_at("GET", &format!("{path}/other")), None);
        assert!(
            resolve("GET", path).is_none(),
            "the handler is outside codec execution"
        );
        assert!(table().iter().all(|row| row.verb != name));
    }
    for row in crate::verb::TABLE.iter().filter(|row| {
        row.class == crate::verb::Class::Named
            && !matches!(
                row.verb,
                crate::verb::KernelVerb::GetMetrics | crate::verb::KernelVerb::GetMetricsHooks
            )
    }) {
        assert_eq!(
            named_rung(row.name),
            None,
            "{} must remain ungrantable",
            row.name
        );
        assert_eq!(name_at(row.method, row.path), None);
    }
}

#[test]
fn matches_a_templated_path_and_captures_the_param() {
    let params = match_path("/api/v1/admin/keys/{id}", "/api/v1/admin/keys/abc123").unwrap();
    assert_eq!(params, vec![("id", "abc123")]);
}

#[test]
fn rejects_a_wrong_segment_count() {
    assert!(match_path("/api/v1/admin/keys/{id}", "/api/v1/admin/keys").is_none());
}

/// An empty segment is a segment. A trailing slash, a doubled slash and a bare `{id}` position
#[test]
fn an_empty_segment_never_normalises_onto_a_row() {
    assert!(resolve("DELETE", "/api/v1/admin/keys/abc/").is_none());
    assert!(resolve("DELETE", "/api/v1/admin/keys/").is_none());
    assert!(resolve("DELETE", "/api/v1//admin/keys/abc").is_none());
    assert!(resolve("GET", "/api/v1/admin/audit/").is_none());

    assert!(resolve("DELETE", "/api/v1/admin/keys/abc").is_some());
    assert!(resolve("GET", "/api/v1/admin/audit").is_some());
    assert!(resolve("GET", "/api/v1/admin/audit?limit=4").is_some());
}

#[test]
fn find_verb_resolves_a_concrete_request() {
    let (entry, params) = find_verb("GET", "/api/v1/admin/keys/xyz").expect("matches");
    assert_eq!(entry.name, "get_keys_id");
    assert_eq!(params, vec![("id", "xyz")]);
}

/// The pinned fixture, parsed once per test that reads it.
fn fixture() -> busbar_contract::json::Value {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testing/shadow-oracle/fixtures/openapi-1.5.5.json"
    ));
    busbar_contract::json::parse_value(text.as_bytes()).expect("fixture is valid JSON")
}

/// Mechanically converts a `PascalCase` `operationId` (`GetKeysIdUsage`) to this crate's own
fn snake_case(operation_id: &str) -> String {
    let mut out = String::new();
    for (i, c) in operation_id.chars().enumerate() {
        if c.is_uppercase() {
            if i != 0 {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The 1.5.5 per-kind roots 1.6.0 removes (ADMIN-API-1.6 §0.2, CON-6).
const REMOVED_IN_1_6: [&str; 5] = [
    "/api/v1/admin/models",
    "/api/v1/admin/providers",
    "/api/v1/admin/pools",
    "/api/v1/admin/export",
    "/api/v1/admin/identity-providers",
];

/// Single 1.5.5 operations 1.6.0 deletes outright (not per-kind roots): POST /signing-key/rotate
/// (ADMIN-API-1.6-ONE-MODEL §2 row 68; deleted by 46a8c81e66, #306), which reported the key id and
/// changed nothing.
const REMOVED_ROUTES_IN_1_6: [(&str, &str); 1] = [("POST", "/api/v1/admin/signing-key/rotate")];

/// The table test required by the crate's design brief: for every one of the 66 operations the
#[test]
fn every_1_5_5_fixture_operation_resolves_to_the_right_verb_and_scope() {
    let doc = fixture();
    let paths = doc["paths"].as_object().expect("paths is an object");

    let mut checked = 0usize;
    let mut read_only_rows = 0usize;
    for (path, methods) in paths {
        let methods = methods.as_object().expect("path item is an object");
        for (method, op) in methods {
            let method = method.to_uppercase();
            let operation_id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path} has no operationId"));
            let expected_verb = snake_case(operation_id);
            let expected_read_only = match op["x-busbar-required-scope"].as_str() {
                Some("read-only") => true,
                Some("full") => false,
                other => {
                    panic!("{method} {path} declares no scope this table knows: {other:?}")
                }
            };
            read_only_rows += usize::from(expected_read_only);

            // ADMIN-API-1.6 §0.2 (CON-6): the 1.5.5 per-kind operations are removed in 1.6.0 in favour
            // of `/kinds`; each must resolve to NO row, so it answers the unmounted 404.
            if REMOVED_IN_1_6.iter().any(|root| {
                path.strip_prefix(root)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            }) || REMOVED_ROUTES_IN_1_6
                .iter()
                .any(|(m, p)| method == *m && path == *p)
            {
                assert!(
                    find_verb(&method, path).is_none(),
                    "{method} {path} is removed in 1.6.0 and must resolve to no table row"
                );
                checked += 1;
                continue;
            }
            let (entry, _) = find_verb(&method, path).unwrap_or_else(|| {
                panic!("no table row matches fixture operation {method} {path}")
            });
            assert_eq!(
                entry.name, expected_verb,
                "{method} {path}: table verb does not match the fixture's operationId"
            );
            assert_eq!(
                entry.scope == VerbScope::ReadOnly,
                expected_read_only,
                "{method} {path}: table scope does not match the fixture's pinned x-busbar-required-scope"
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 66,
        "the pinned fixture must declare exactly 66 operations"
    );
    assert_eq!(
        read_only_rows, 34,
        "the pinned tag's own column splits the 66 as 34 read-only / 32 full"
    );
}

/// ITEM 149 — THE GATE AND THE VERB TABLE AGREE ON EVERY ADMIN ROUTE.
#[test]
fn the_live_gate_and_the_verb_table_agree_on_every_admin_route() {
    let mut checked = 0usize;
    let mut disagreements = Vec::new();
    for entry in admin_rows() {
        let method = axum::http::Method::from_bytes(entry.method.as_bytes()).expect("a method");
        let gate = crate::v1::contract::required_scope(&method, entry.path);
        let gate_read_only = gate == crate::v1::contract::Scope::ReadOnly;
        let table_read_only = entry.scope == VerbScope::ReadOnly;
        let unit_read_only = crate::verbs::required_scope(entry.verb) == VerbScope::ReadOnly;
        if gate_read_only != table_read_only || gate_read_only != unit_read_only {
            disagreements.push(format!(
                "{} {}: gate read_only={gate_read_only}, table read_only={table_read_only}, verbs unit read_only={unit_read_only}",
                entry.method, entry.path
            ));
        }
        checked += 1;
    }
    assert_eq!(
        checked,
        admin_rows().count(),
        "every declared admin route is checked"
    );
    assert!(
        disagreements.is_empty(),
        "the live admin gate and the verb table disagree:\n{}",
        disagreements.join("\n")
    );

    assert_eq!(
        resolve("GET", "/api/v1/admin/verify").map(|r| r.verb),
        Some("verify")
    );
    assert!(resolve("POST", "/api/v1/admin/verify").is_none());
}
