// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::verb::{VerbRow, VerbScope, LEGACY_VERBS};
use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use std::collections::BTreeSet;

const FIXTURE: &str = include_str!("../../../../testing/shadow-oracle/fixtures/openapi-1.5.5.json");

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FixtureOp {
    method: String,
    path: String,
    scope: String,
}

fn fixture_ops() -> Vec<FixtureOp> {
    let doc = json::parse_value(FIXTURE.as_bytes()).expect("fixture is valid JSON");
    let paths = doc["paths"]
        .as_object()
        .expect("fixture has a paths object");
    let mut ops = Vec::new();
    for (path, methods) in paths {
        let methods = methods.as_object().expect("each path is a method map");
        for (method, op) in methods {
            let m = method.to_uppercase();
            if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&m.as_str()) {
                continue;
            }
            let scope = op["x-busbar-required-scope"]
                .as_str()
                .unwrap_or_else(|| {
                    panic!(
                        "the fixture operation {m} {path} carries no `x-busbar-required-scope`; \
                         the scope is read from the artifact, never inferred"
                    )
                })
                .to_string();
            ops.push(FixtureOp {
                method: m,
                path: path.to_string(),
                scope,
            });
        }
    }
    ops
}

/// The 1.5.5 per-kind roots 1.6.0 removes in favour of `/kinds` (ADMIN-API-1.6 §0.2, CON-6).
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

fn removed_in_1_6(op: &FixtureOp) -> bool {
    if REMOVED_ROUTES_IN_1_6
        .iter()
        .any(|(method, path)| op.method == *method && op.path == *path)
    {
        return true;
    }
    REMOVED_IN_1_6.iter().any(|root| {
        op.path
            .strip_prefix(root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn table_ops() -> Vec<FixtureOp> {
    LEGACY_VERBS
        .iter()
        .map(|r: &VerbRow| FixtureOp {
            method: r.method.to_string(),
            path: r.path.to_string(),
            scope: r.scope.as_str().to_string(),
        })
        .collect()
}

#[test]
fn every_fixture_operation_declares_a_scope_the_table_can_express() {
    let ops = fixture_ops();
    assert_eq!(ops.len(), 66, "the loop has to have something to check");
    for op in &ops {
        assert!(
            op.scope == "read-only" || op.scope == "full",
            "{} {} declares an unknown scope `{}`",
            op.method,
            op.path,
            op.scope
        );
    }

    assert!(ops.iter().any(|o| o.scope == "read-only"));
    assert!(ops.iter().any(|o| o.scope == "full"));
}

#[test]
fn fixture_has_49_paths_and_66_operations() {
    let doc = json::parse_value(FIXTURE.as_bytes()).unwrap();
    let paths = doc["paths"].as_object().unwrap();
    assert_eq!(paths.len(), 49, "the architecture document pins 49 paths");
    assert_eq!(
        fixture_ops().len(),
        66,
        "the architecture document pins 66 operations"
    );
}

#[test]
fn every_fixture_operation_is_in_the_table_with_the_same_scope() {
    let fixture: BTreeSet<_> = fixture_ops().into_iter().collect();
    let table: BTreeSet<_> = table_ops().into_iter().collect();

    // Every 1.5.5 operation is in the table with its scope, except the per-kind operations 1.6.0
    // removes and the single routes it deletes (REMOVED_ROUTES_IN_1_6), which are all absent.
    let missing: Vec<_> = fixture.difference(&table).collect();
    let unexpected: Vec<_> = missing.iter().filter(|op| !removed_in_1_6(op)).collect();
    assert!(
        unexpected.is_empty(),
        "openapi-1.5.5.json names an operation the table is missing (or whose scope the table \
         gets wrong): {unexpected:?}"
    );
    let removed: Vec<_> = fixture.iter().filter(|op| removed_in_1_6(op)).collect();
    assert_eq!(
        removed.len(),
        15,
        "the fourteen per-kind operations and POST /signing-key/rotate: {removed:?}"
    );
    assert_eq!(
        missing.len(),
        removed.len(),
        "every removed per-kind operation is absent from the table"
    );
    let extra: Vec<_> = table.difference(&fixture).collect();
    assert!(
        extra.is_empty(),
        "the table names an operation (or a scope) not in openapi-1.5.5.json: {extra:?}"
    );
}

#[test]
fn table_derived_read_only_post_paths_match_the_fixture_column() {
    let table_read_only_posts: BTreeSet<&str> = LEGACY_VERBS
        .iter()
        .filter(|r| r.method == "POST" && r.scope == VerbScope::ReadOnly)
        .map(|r| r.path)
        .collect();

    let fixture_read_only_posts: BTreeSet<String> = fixture_ops()
        .into_iter()
        .filter(|op| op.method == "POST" && op.scope == "read-only")
        .map(|op| op.path)
        .collect();
    let fixture_read_only_posts: BTreeSet<&str> =
        fixture_read_only_posts.iter().map(String::as_str).collect();

    assert_eq!(
        table_read_only_posts, fixture_read_only_posts,
        "the table's read-only POST paths, derived from LEGACY_VERBS, must be exactly the \
         fixture's dry-run carve-out"
    );
    assert_eq!(
        table_read_only_posts.len(),
        2,
        "1.5.5 names exactly two stateless dry-run POSTs"
    );
}

#[test]
fn scope_split_is_34_read_only_32_full() {
    let read_only = LEGACY_VERBS
        .iter()
        .filter(|r| r.scope == VerbScope::ReadOnly)
        .count();
    let full = LEGACY_VERBS
        .iter()
        .filter(|r| r.scope == VerbScope::Full)
        .count();
    // The architecture document's 34 read-only / 32 full, less the per-kind operations removed in
    // 1.6.0 (ADMIN-API-1.6 §0.2): eight reads and six writes; plus the deleted POST /signing-key/rotate
    // (ADMIN-API-1.6-ONE-MODEL §2 row 68, a write).
    let removed = fixture_ops()
        .into_iter()
        .filter(removed_in_1_6)
        .collect::<Vec<_>>();
    let removed_read_only = removed.iter().filter(|op| op.scope == "read-only").count();
    assert_eq!(
        (removed_read_only, removed.len() - removed_read_only),
        (8, 7)
    );
    assert_eq!(
        read_only + removed_read_only,
        34,
        "34 read-only operations, per the architecture document"
    );
    assert_eq!(
        full + removed.len() - removed_read_only,
        32,
        "32 full operations, per the architecture document"
    );
}

/// The administrative document this build serves (`GET /api/v1/admin/openapi.json`).
const SERVED: &str = include_str!("../../../../dist/default/openapi.json");

/// A-32 money risk 3 (receipt-absent re-post). Before the money switch an operator could resolve
/// a retained ledger operation `NotLanded` because its receipt was absent and so post its charge
/// again (`POST /ledger/recovery/resolve`, beside `/ledger/recovery/list`). Both verbs went with
/// the recovery path (SWITCH D1; DEL6R D4 4636698e9d): 1.6.0 writes money as one batch per node
/// per flush interval, so no ledger operation is ever left "landed or not" (docs/admin-api.md
/// "Ledger views"). PIN: no verb of the table and no operation of the served document is a ledger
/// recovery list, a resolve or a landed verdict, so no route can re-post a charge on an absent
/// receipt.
#[test]
fn no_verb_or_served_operation_resolves_a_ledger_operation_as_not_landed() {
    const BANNED: [&str; 3] = ["recovery", "resolve", "landed"];
    let banned = |text: &str| {
        let text = text.to_ascii_lowercase();
        BANNED.iter().find(|word| text.contains(**word)).copied()
    };
    for row in crate::verb::TABLE {
        for text in [row.path, row.name] {
            assert_eq!(
                banned(text),
                None,
                "the verb {} {} ({}) names a ledger recovery or resolve route",
                row.method,
                row.path,
                row.name
            );
        }
    }
    let doc = json::parse_value(SERVED.as_bytes()).expect("the served document parses");
    let paths = doc["paths"]
        .as_object()
        .expect("the served document has paths");
    assert!(
        !paths.is_empty(),
        "the served document names its operations"
    );
    for (path, methods) in paths {
        assert_eq!(
            banned(path),
            None,
            "the served document names a ledger recovery or resolve path: {path}"
        );
        for (method, op) in methods.as_object().expect("each path is a method map") {
            let id = op["operationId"].as_str().unwrap_or_default();
            assert_eq!(
                banned(id),
                None,
                "the served operation {method} {path} is a recovery or resolve verb: {id}"
            );
        }
    }
}

/// Owner model (MAIN ruling, PROM-18c3143b3e2caa70): planes write usage to the one ledger and core bills the
/// rate card x the ledger on every read, so nothing is sealed. The node answers `GET /ledger/checkpoints` with
/// `{"checkpoints":[]}`, `GET /ledger/migration` with `{"migrated":false,"marker":null}` and
/// `GET /ledger/reconciliation` with `discrepancies: []` and `holds` false exactly when `refused` is not empty
/// (busbar root/units_admin/mod.rs render_ledger_view, render_reconciliation). MAIN ruling B (batch 3): every
/// plugin ledger count is posted, priced or not; a thing no entry prices reads at nothing and never refuses, and
/// `GET /usage` files its row under the subject `<kind>/<instance>`. PIN: the served schema text, the changelog
/// and the 1.6 migration guide say exactly that, and none promises a sealed checkpoint, a migration marker or a
/// reconciliation against the previous release's rows.
#[test]
fn the_ledger_view_schemas_and_release_notes_say_what_the_node_serves() {
    const CHANGELOG: &str = include_str!("../../../../CHANGELOG.md");
    const MIGRATION: &str = include_str!("../../../../docs/migration-1.6.md");
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let doc = json::parse_value(SERVED.as_bytes()).expect("the served document parses");
    let schemas = &doc["components"]["schemas"];
    let said = |schema: &str| flat(schemas[schema]["description"].as_str().unwrap_or_default());
    let member = |schema: &str, field: &str| {
        flat(
            schemas[schema]["properties"][field]["description"]
                .as_str()
                .unwrap_or_default(),
        )
    };

    let checkpoints = said("LedgerCheckpoints");
    assert!(
        checkpoints.contains("always an empty list")
            && checkpoints.contains("no balance checkpoint is sealed"),
        "LedgerCheckpoints: {checkpoints}"
    );
    for schema in [
        "LedgerCheckpoint",
        "LedgerChainHead",
        "LedgerMigrationMarker",
        "LedgerDiscrepancy",
    ] {
        let text = said(schema);
        assert!(
            text.contains("This node never serves one"),
            "{schema} says the node never serves one: {text}"
        );
    }
    let migration = said("LedgerMigration");
    assert!(
        migration.contains("always `migrated: false` and `marker: null`"),
        "LedgerMigration: {migration}"
    );
    let reconciliation = said("LedgerReconciliation");
    assert!(
        reconciliation.contains("`discrepancies` is always empty")
            && !reconciliation.contains("previous release's rows"),
        "LedgerReconciliation: {reconciliation}"
    );
    let holds = member("LedgerReconciliation", "holds");
    assert!(
        holds.contains("exactly when `refused` is empty"),
        "LedgerReconciliation.holds: {holds}"
    );
    let refused = said("LedgerRefusedBalance");
    assert!(
        refused.contains("A plugin's ledger thing no entry prices is never a refusal"),
        "LedgerRefusedBalance: {refused}"
    );
    let by_member = member("MemberUsageView", "member");
    assert!(
        by_member.contains("`<kind>/<instance>`"),
        "MemberUsageView.member names the plugin subject spelling: {by_member}"
    );

    let changelog = flat(CHANGELOG);
    assert!(
        !changelog.contains("The admin ledger exposes totals, checkpoints, reconciliation, migration and rate history. A full"),
        "the changelog's ledger line still lists checkpoints with no qualifier"
    );
    for claim in [
        "`GET /ledger/checkpoints` always answers an empty list",
        "`GET /ledger/migration` always answers `migrated: false` with a null `marker`",
        "`GET /ledger/reconciliation` always answers an empty `discrepancies`",
        "**Every plugin ledger count is posted, priced or not.**",
        "whose `member` is the subject `<kind>/<instance>`",
    ] {
        assert!(changelog.contains(claim), "the changelog says: {claim}");
    }
    let migration_guide = flat(MIGRATION);
    assert!(
        !migration_guide
            .contains("The ledger exposes totals, checkpoints, reconciliation and migration reads"),
        "the migration guide still lists checkpoints with no qualifier"
    );
    for claim in [
        "`checkpoints` is always empty, `migration` always answers `migrated: false`",
        "A plugin's ledger thing no `pricing` entry prices is posted and recorded, and bills nothing",
    ] {
        assert!(migration_guide.contains(claim), "the migration guide says: {claim}");
    }
}
