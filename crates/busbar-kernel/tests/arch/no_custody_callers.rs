// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UNWIRE GATE (MONEY-COLD-PATH-DELETION section 1, M10 UNW): no production path reaches unit
//! custody, recovery heads or flights.
//!
//! The deletion manifest found twenty call-site rows that still reach the old per-request custody
//! pipeline after the switch as first described. Each row below names the items of one row; a
//! production (non-test) file that names one of them, outside the custody modules themselves
//! ([`OWNERS`], which D1-D5 delete whole or cut to their non-custody remains), is a reach. A name
//! counts as a path segment (a call, a type, a pattern, a `use`), a method call, or an identifier
//! in a macro body; test targets and test-only regions (`cfg(test)`, the `test-support` feature)
//! are skipped, as in every other architecture check. The check parses sources; it never builds.
//!
//! Two gates, both red until their steps land:
//! - [`UNWIRE`]: seventeen rows the switch and UNWIRE remove (SW-A..E, the flip, UNW-01..18, and
//!   UNW-21: the shared-cell budget flush, its flush mask and the shared-row hydrate, FX-B8).
//! - [`DELETION`]: four rows only a deletion step removes (D1 routes, D2 gate arms, D4/D5 types).
//!
//! A row is never relaxed here: it goes green by its callers going, and the row stays as the
//! guard that they do not come back.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};

use super::scan::{self, Parsed};

/// One call-site row of the deletion manifest.
struct Row {
    id: &'static str,
    what: &'static str,
    /// The step that removes the row's last production caller.
    removed_by: &'static str,
    /// Identifiers, or `a::b` for a two-segment path suffix.
    names: &'static [&'static str],
}

/// Rows whose last production caller goes at the switch or UNWIRE.
const UNWIRE: [Row; 17] = [
    Row {
        id: "UNW-01",
        what: "unit checkpoint seam (port ends, running checkpoints, host measurement)",
        removed_by: "SW flip + SW-B1/B3/B4, UNW-01",
        names: &[
            "stage_unit_checkpoint",
            "finish_unit_checkpoint",
            "finish_unit_checkpoint_then",
            "unit_checkpoints_enabled",
            "unit_checkpoint_pending",
        ],
    },
    Row {
        id: "UNW-02",
        what: "audit-line hint for checkpoint removal",
        removed_by: "SW flip, UNW-02",
        names: &["note_unit_audit", "note_on_checkpoint"],
    },
    Row {
        id: "UNW-03",
        what: "notary cut floor over custody",
        removed_by: "SW-D1, UNW-03",
        names: &["oldest_unit_audit_seq"],
    },
    Row {
        id: "UNW-04",
        what: "unit custody drive (tick, drain, shutdown fallback, upgrade candidate)",
        removed_by: "SW-D1/D2/D3, UNW-04",
        names: &["flush_unit_checkpoints", "flush_unit_checkpoints_until"],
    },
    Row {
        id: "UNW-05",
        what: "selected book API on the native paths",
        removed_by: "ruling (a): DEL-SELECTED-SESSION step 2",
        names: &[
            "activate_selected_checkpoint",
            "commit_selected_checkpoint",
            "stage_selected_checkpoint",
            "stage_selected_checkpoint_with",
            "finish_selected_checkpoint",
            "finish_selected_checkpoint_held",
            "take_selected_terminal_snapshot",
            "selected_terminal_completion",
            "give_back_entry_hold",
            "SelectedTransfer",
            "SelectedActivationError",
            "SelectedCommitError",
            "SelectedTerminalCompletion",
        ],
    },
    Row {
        id: "UNW-06",
        what: "native ordinary terminal through unit custody",
        removed_by: "SW-A1 (SWA), UNW-06 residue",
        names: &[
            "OrdinaryTerminalReservation",
            "OrdinaryTerminalCompletion",
            "finish_ordinary_checkpoint",
        ],
    },
    Row {
        id: "UNW-07",
        what: "custody reads on the admission hot path",
        removed_by: "SW-E2, UNW-07",
        names: &["unresolved_unit_target"],
    },
    Row {
        id: "UNW-08",
        what: "exit classification over the unit book",
        removed_by: "SW-E4, UNW-08",
        names: &[
            "has_unsettled_unit_checkpoints",
            "unit_checkpoint_states",
            "unit_checkpoint_count",
            "unit_checkpoints_flushing",
        ],
    },
    Row {
        id: "UNW-09",
        what: "admission gate backlog fed from the unit book",
        removed_by: "SW-E1, UNW-09",
        names: &["terminal_counter"],
    },
    Row {
        id: "UNW-11",
        what: "fee debt observer and its associations",
        removed_by: "SW-C2 (SWF), UNW-11 residue",
        names: &[
            "fee_debt",
            "FeeDebtObserver",
            "ObservedAdmission",
            "FeeDebtAssociate",
            "FeeDebtProducer",
            "FeeDebtStatus",
            "FeeDebtRefusal",
            "FeeCapture",
            "FeeCursor",
            "FeeAssociation",
            "ASSOCIATION_CANDIDATES",
            "try_admit_observed",
            "try_admit_observed_as",
            "release_request_observed",
            "fee_debt_owner",
            "fee_observer",
            "offer_fee_capture",
        ],
    },
    Row {
        id: "UNW-12",
        what: "key delete over budget flights",
        removed_by: "SW-D5 (SWF), SW-C3",
        names: &[
            "hold_budget_flush_deletion",
            "budget_fee_obligated",
            "settle_budget_flights_for_delete_async",
            "settle_budget_flush_for_delete_async",
            "budget_bucket_deleting",
        ],
    },
    Row {
        id: "UNW-13",
        what: "metering flight",
        removed_by: "SW-C3/D1/D2/D3, UNW-13",
        names: &["flush_metering", "flush_metering_final"],
    },
    Row {
        id: "UNW-14",
        what: "custody sinks attached at boot",
        removed_by: "SW flip, UNW-14",
        names: &[
            "attach_recovery_sink",
            "usage_recovery_sink",
            "StoreRecovery",
            "attach_unit_checkpoint_sink",
            "unit_checkpoint_sink",
        ],
    },
    Row {
        id: "UNW-15",
        what: "correction custody (resume, retry, key delete, adjust)",
        removed_by: "SW-D1/D2/D4/D5 (SWF), UNW-15",
        names: &[
            "resume_correction_verdicts",
            "retry_usage_corrections",
            "settle_correction_for_delete_async",
            "resume_usage_correction",
            "correct_usage",
        ],
    },
    Row {
        id: "UNW-17",
        what: "fee transfers resolved against recovery owners",
        removed_by: "SW-C2/A3 (SWF/SWA), UNW-17 residue",
        names: &[
            "resolve_fee_transfers",
            "recovery_event",
            "recovery_children_settled",
            "fee_release",
        ],
    },
    Row {
        id: "UNW-18",
        what: "exit classification over recovery heads",
        removed_by: "SW-E4, UNW-18",
        names: &["recovery_custody_counts", "has_unsettled_recovery"],
    },
    Row {
        id: "UNW-21",
        what: "shared-cell budget flush, its owner lock and shard flush mask, the shared-row hydrate, \
               the correction branch",
        removed_by: "FX-B8 (switch full read BLOCKER 8 and BLOCKER 1)",
        names: &[
            "flush_budgets",
            "flush_budgets_final",
            "hydrate_budgets_async",
            "BudgetFlushRunner",
            "budget_flush_runner",
            "take_flags",
            "write_masked",
            "reflag",
            "backstop_due",
            "maybe_dirty",
            "sharded_take_flags",
            "BUDGET_FLUSH_BACKSTOP",
            "DEFAULT_BUDGET_FLUSH_BACKSTOP_SECS",
            "CorrectionBranch",
            "ALL_SHARDS",
        ],
    },
];

/// Rows whose last production caller only a deletion step removes.
const DELETION: [Row; 4] = [
    Row {
        id: "UNW-10",
        what: "CustodyFull gate arms, cap and label",
        removed_by: "SW-E1 (UNW-10) makes it unreachable; D2 deletes the variant and its arms",
        names: &[
            "CustodyFull",
            "MAX_PENDING_CHECKPOINTS",
            "CUSTODY_FULL_GATE",
        ],
    },
    Row {
        id: "UNW-16",
        what: "ledger recovery operator routes",
        removed_by: "D1 (designer ruling: remove, admin revision 24)",
        names: &[
            "RecoveryAdmin",
            "RecoveryItem",
            "RecoveryKind",
            "RecoveryState",
            "RecoveryVerdict",
            "RecoveryResolution",
            "RecoveryError",
            "NOT_LANDED_LEDGER_REFUSAL",
            "recovery::list",
            "recovery::resolve",
        ],
    },
    Row {
        id: "UNW-19",
        what: "correction recovery handoff",
        removed_by: "D4 (with ledger_correction.rs)",
        names: &["RecoveryChild"],
    },
    Row {
        id: "UNW-20",
        what: "RecoveryEvent as a type",
        removed_by: "D5 (type change, with D4)",
        names: &["RecoveryEvent"],
    },
];

/// The custody modules: what D1-D5 delete whole, or cut to remains that name no custody. Their
/// internal calls die with them, so a reach is only a name used OUTSIDE them.
const OWNERS: [&str; 23] = [
    "crates/busbar-kernel/src/governance/unit_checkpoint.rs",
    "crates/busbar-kernel/src/governance/unit_checkpoint/book.rs",
    "crates/busbar-kernel/src/governance/unit_checkpoint/ordinary_completion.rs",
    "crates/busbar-kernel/src/governance/unit_checkpoint/terminal_completion.rs",
    "crates/busbar-kernel/src/governance/unit_checkpoint_counts.rs",
    "crates/busbar-kernel/src/off_path/governance/unit_checkpoint.rs",
    "crates/busbar-kernel/src/off_path/governance/unit_checkpoint_store.rs",
    "crates/busbar-kernel/src/off_path/governance/runtime.rs",
    "crates/busbar-kernel/src/governance/fee_debt.rs",
    "crates/busbar-kernel/src/governance/metering_flush.rs",
    "crates/busbar-kernel/src/governance/exact_debt.rs",
    "crates/busbar-kernel/src/governance/recovery.rs",
    "crates/busbar-kernel/src/governance/raw_recovery.rs",
    "crates/busbar-kernel/src/off_path/governance/raw_recovery.rs",
    "crates/busbar-kernel/src/off_path/governance/recovery.rs",
    "crates/busbar-kernel/src/off_path/governance/persistence/recovery.rs",
    "crates/busbar-kernel/src/off_path/governance/persistence/recovery_import.rs",
    "crates/busbar-kernel/src/off_path/governance/ledger_correction.rs",
    "crates/busbar-kernel/src/off_path/governance/ledger_correction_recovery.rs",
    "crates/busbar/src/root/durability/unit_checkpoint.rs",
    "crates/busbar/src/root/durability/unit_checkpoint_audit.rs",
    "crates/busbar/src/root/durability/usage_recovery.rs",
    "crates/busbar-core-admin/src/recovery.rs",
];

/// Every name a source names outside its test-only regions, with its line.
struct Finder<'a> {
    single: &'a BTreeSet<&'static str>,
    pairs: &'a [(&'static str, &'static str)],
    hits: Vec<(String, usize)>,
}

impl Finder<'_> {
    fn ident(&mut self, ident: &proc_macro2::Ident) {
        let name = ident.to_string();
        if self.single.contains(name.as_str()) {
            self.hits.push((name, ident.span().start().line));
        }
    }

    fn tokens(&mut self, stream: TokenStream) {
        for tree in stream {
            match tree {
                TokenTree::Ident(ident) => self.ident(&ident),
                TokenTree::Group(group) => self.tokens(group.stream()),
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Finder<'_> {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<&proc_macro2::Ident> = path.segments.iter().map(|s| &s.ident).collect();
        for ident in &segments {
            self.ident(ident);
        }
        for pair in segments.windows(2) {
            let (a, b) = (pair[0].to_string(), pair[1].to_string());
            if self.pairs.iter().any(|(x, y)| *x == a && *y == b) {
                self.hits
                    .push((format!("{a}::{b}"), pair[1].span().start().line));
            }
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.ident(&call.method);
        visit::visit_expr_method_call(self, call);
    }

    fn visit_use_path(&mut self, used: &'ast syn::UsePath) {
        self.ident(&used.ident);
        visit::visit_use_path(self, used);
    }

    fn visit_use_name(&mut self, used: &'ast syn::UseName) {
        self.ident(&used.ident);
    }

    fn visit_use_rename(&mut self, used: &'ast syn::UseRename) {
        self.ident(&used.ident);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

/// `(row id, name, line)` for every reach in `source`, outside its test-only and doc ranges.
fn reaches(source: &str, rows: &[Row]) -> Result<Vec<(&'static str, String, usize)>, String> {
    let syntax = syn::parse_file(source).map_err(|error| error.to_string())?;
    let parsed = Parsed::new(source);
    let mut owner: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut single = BTreeSet::new();
    let mut pairs = Vec::new();
    for row in rows {
        for &name in row.names {
            owner.insert(name.to_string(), row.id);
            match name.split_once("::") {
                Some(pair) => pairs.push(pair),
                None => {
                    single.insert(name);
                }
            }
        }
    }
    let mut finder = Finder {
        single: &single,
        pairs: &pairs,
        hits: Vec::new(),
    };
    finder.visit_file(&syntax);
    let mut out: Vec<_> = finder
        .hits
        .into_iter()
        .filter(|(_, line)| !parsed.excluded(*line))
        .filter_map(|(name, line)| owner.get(&name).map(|id| (*id, name, line)))
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// Every production file outside [`OWNERS`] that names a row's item, grouped by row.
fn check(gate: &str, rows: &[Row]) {
    let mut workspace = scan::load();
    workspace.walk(&BTreeSet::new());
    let owners: BTreeSet<&str> = OWNERS.into_iter().collect();
    let mut by_row: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut unreadable = Vec::new();
    for (path, _) in workspace
        .files
        .iter()
        .filter(|(_, reached)| reached.production)
    {
        let relative = workspace.relative(path);
        if owners.contains(relative.as_str()) {
            continue;
        }
        let source = std::fs::read_to_string(path).expect("read reached file");
        match reaches(&source, rows) {
            Ok(found) => {
                for (id, name, line) in found {
                    by_row
                        .entry(id)
                        .or_default()
                        .push(format!("{name} at {relative}:{line}"));
                }
            }
            Err(error) => unreadable.push(format!("{relative}: {error}")),
        }
    }
    assert!(
        unreadable.is_empty(),
        "{gate}: production files the check cannot parse: {unreadable:#?}"
    );
    let mut failures = Vec::new();
    for row in rows {
        if let Some(sites) = by_row.get(row.id) {
            failures.push(format!(
                "{} {} (removed by {}): {} production site(s):\n    {}",
                row.id,
                row.what,
                row.removed_by,
                sites.len(),
                sites.join("\n    ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{gate}: production code still reaches the old custody pipeline \
         (MONEY-COLD-PATH-DELETION section 1; each row names the step that removes it):\n{}",
        failures.join("\n")
    );
}

#[test]
fn no_production_path_reaches_unit_custody_recovery_heads_or_flights() {
    check("UNWIRE", &UNWIRE);
}

#[test]
fn no_production_path_names_the_custody_gate_routes_or_types_the_deletion_removes() {
    check("DELETION", &DELETION);
}

#[test]
fn the_manifest_rows_are_each_named_once_and_no_name_is_in_two_rows() {
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for row in UNWIRE.iter().chain(DELETION.iter()) {
        assert!(ids.insert(row.id), "{} is listed twice", row.id);
        assert!(!row.names.is_empty(), "{} names nothing", row.id);
        for name in row.names {
            assert!(names.insert(*name), "{name} is in two rows");
        }
    }
    let expected: BTreeSet<String> = (1..=21).map(|n| format!("UNW-{n:02}")).collect();
    let listed: BTreeSet<String> = ids.into_iter().map(str::to_string).collect();
    assert_eq!(
        listed, expected,
        "the manifest has twenty call-site rows and FX-B8's UNW-21"
    );
}

#[test]
fn the_finder_sees_calls_paths_uses_and_macro_bodies_and_skips_test_regions() {
    let source = r#"
use crate::governance::fee_debt::{FeeCapture, Other};
fn reach(g: &Gov) {
    g.flush_metering();
    let routes = Router::new().route("/x", post(crate::recovery::list));
    tracing::warn!(gate = CUSTODY_FULL_GATE, "custody");
    match blocked { LimitBlocked::CustodyFull { .. } => {} }
    let _named_only_in_text = "flush_unit_checkpoints";
}
#[cfg(test)]
mod tests {
    fn quiet(g: &Gov) {
        g.flush_unit_checkpoints();
    }
}
"#;
    let rows: Vec<Row> = UNWIRE.into_iter().chain(DELETION).collect();
    let found = reaches(source, &rows).expect("parse");
    let got: BTreeSet<(&str, String, usize)> = found.into_iter().collect();
    let want: BTreeSet<(&str, String, usize)> = [
        ("UNW-11", "fee_debt", 2),
        ("UNW-11", "FeeCapture", 2),
        ("UNW-13", "flush_metering", 4),
        ("UNW-16", "recovery::list", 5),
        ("UNW-10", "CUSTODY_FULL_GATE", 6),
        ("UNW-10", "CustodyFull", 7),
    ]
    .into_iter()
    .map(|(id, name, line)| (id, name.to_string(), line))
    .collect();
    assert_eq!(got, want);
}
