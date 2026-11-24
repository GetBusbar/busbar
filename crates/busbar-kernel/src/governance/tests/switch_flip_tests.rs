// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH, red first (MONEY-COLD-PATH-SWITCH "seven ways the flip loses or doubles money" and
//! the doctor's RT F3). Each test turns the cold path on for its own thread (`seam::capture`, the
//! kernel test's stand-in for the node's installed tail sink) and asserts what the flip must hold.
//! Red on dev: the old flushes still write the shared cells, a dirty cell alone fails every
//! graceful stop, and nothing releases a cell once its tail committed.

use std::collections::BTreeMap;

use busbar_kernel_ledger::cost::RawRateEra;

use crate::governance::batch::seam;
use crate::governance::{BudgetCell, Count, GovState};

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

/// One widget counted on lane "m" of `id`'s all-time cell, marked changed now.
fn accrue(gov: &GovState, id: &str) {
    let mut cells = gov.budget.write(id);
    let cell = cells
        .entry(id.into())
        .or_insert_with(|| BudgetCell::fresh(0));
    cell.accrue_raw(
        "m",
        RawRateEra::legacy(0),
        &BTreeMap::from([("widgets".into(), Count::ONE)]),
    )
    .unwrap();
    cell.mark_dirty();
}

fn flushed_widgets(gov: &GovState, id: &str) -> Option<Count> {
    gov.budget
        .read(id)
        .get(id)
        .and_then(|cell| cell.lanes.first())
        .and_then(|lane| lane.flushed.get("widgets").copied())
}

/// WAYS 5 AND 6 (boot_app.rs:794-796 `let _ = flush_budgets/flush_metering`, and any old flush left
/// callable): after the switch the shared cells are never written. A write would sit beside the
/// node rows every reader sums: every count twice.
#[tokio::test]
async fn after_the_switch_the_old_budget_flush_writes_no_shared_cell() {
    let gov = gov().await;
    let _cold = seam::capture();
    accrue(&gov, "vk_widgets");
    assert_eq!(
        gov.flush_budgets().await,
        0,
        "nothing is flushed to the shared cell"
    );
    assert_eq!(gov.flush_budgets_final().await, 0);
    assert_eq!(gov.flush_metering().await, 0);
    assert_eq!(gov.flush_metering_final().await, 0);
    assert_eq!(
        flushed_widgets(&gov, "vk_widgets"),
        None,
        "no flight acknowledged the count: it was never sent to the shared cell"
    );
    let (plain, _dated) = gov
        .core_store()
        .expect("store")
        .ledger()
        .get_usage_pair("vk_widgets", "vk_widgets", 0)
        .await
        .expect("read");
    assert!(
        plain.is_zero(),
        "the frozen shared cell holds nothing written after the switch"
    );
}

/// WAY 7 (dirty-cell gates): a dirty cell alone is not unsettled persistence after the switch,
/// or every graceful stop would exit 70: nothing writes the shared cells any more, so the flag
/// would never clear. The node's final batch answers for the money (root `shutdown::incomplete`).
#[tokio::test]
async fn after_the_switch_a_dirty_cell_alone_is_not_unsaved_spend() {
    let gov = gov().await;
    let _cold = seam::capture();
    accrue(&gov, "vk_widgets");
    assert!(!gov.has_unsettled_persistence());
    let custody = gov.spend_custody();
    assert!(!custody.spend_unsaved(), "{custody:?}");
}

/// RT F3: a cell whose change came after the money commit's watermark keeps its place through a
/// group delete and the release pass; once a commit after the change is marked, it is clean and
/// a group delete may let it go. Never dropped while its charge may still be in flight.
#[tokio::test]
async fn a_cell_changed_after_the_committed_watermark_survives_a_group_delete_until_its_tail_commits(
) {
    let gov = gov().await;
    let _cold = seam::capture();
    let id = "group:widgets@total";
    accrue(&gov, id);
    gov.budget
        .write(id)
        .get_mut(id)
        .expect("cell")
        .group_owners
        .insert("widgets".into());
    // No commit after the change yet: the release pass keeps it dirty, a group delete keeps it.
    gov.release_tailed_budgets();
    let kept = crate::off_path::governance::state::state_reclaim_group_cells(
        gov.budget.sweep_each(),
        "widgets",
    );
    assert_eq!(
        kept, 0,
        "a cell whose tail may be in flight is never reclaimed"
    );
    assert!(gov.budget.read(id).get(id).is_some_and(|cell| cell.dirty));
    // A commit that took every tail handed after the change.
    seam::mark_committed(crate::store::now_ms().saturating_add(1));
    assert_eq!(gov.release_tailed_budgets(), 1);
    assert!(gov.budget.read(id).get(id).is_some_and(|cell| !cell.dirty));
    assert_eq!(
        flushed_widgets(&gov, id),
        Some(Count::ONE),
        "the committed count is acknowledged, nothing written"
    );
    let dropped = crate::off_path::governance::state::state_reclaim_group_cells(
        gov.budget.sweep_each(),
        "widgets",
    );
    assert_eq!(dropped, 1);
}
