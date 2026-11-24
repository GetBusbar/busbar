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

/// DESIGNER SWA CONDITION 1: the usage-unread mark (ruling c: fee + zero, MARKED) rides the money
/// tail, is not money (a mark alone is still a tail; the cells are unchanged), survives the
/// encoding and is the first reason given.
#[test]
fn the_usage_unread_mark_rides_the_tail_and_survives_its_encoding() {
    use crate::governance::batch::{CellKey, Segment, TAIL_VERSION, TAIL_VERSION_UNREAD};
    let mut tail = crate::governance::batch::MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: "vk_widgets".into(),
            window: 0,
            segment: Segment::Requests,
        },
        1,
    )
    .unwrap();
    let mut plain = Vec::new();
    tail.encode_into(&mut plain).unwrap();
    assert_eq!(
        plain[0], TAIL_VERSION,
        "an unmarked tail is byte-identical to before"
    );
    tail.mark_unread("unpriced").unwrap();
    tail.mark_unread("later").unwrap();
    assert_eq!(tail.unread(), Some("unpriced"), "the first mark wins");
    let mut marked = Vec::new();
    tail.encode_into(&mut marked).unwrap();
    assert_eq!(marked[0], TAIL_VERSION_UNREAD);
    let back = crate::governance::batch::MoneyTail::decode(&marked).unwrap();
    assert_eq!(back, tail);
    assert_eq!(back.unread(), Some("unpriced"));
    let mut alone = crate::governance::batch::MoneyTail::new();
    alone.mark_unread("unpriced").unwrap();
    assert!(
        !alone.is_empty(),
        "a mark is never dropped as an empty tail"
    );
}

/// DESIGNER 1 RULING F2: a request in flight when its key is deleted ends refused; its fee
/// refund and its request release apply EXACTLY ONCE against the key's cell, which the delete
/// kept (the cell retires by the entry rule, never by the delete).
#[tokio::test]
async fn a_request_in_flight_at_key_delete_that_ends_refused_gets_its_fee_refund_and_request_release_exactly_once(
) {
    use crate::governance::batch::Segment;
    let gov = std::sync::Arc::new(gov().await);
    let cold = seam::capture();
    gov.set_signing_key(Some(
        crate::governance::signing::TokenSigner::from_secret_bytes(
            &[3u8; 32],
            crate::governance::signing::DEFAULT_KID,
        ),
    ));
    let (key, _token) = gov
        .mint_signed_async(
            crate::governance::NewKeySpec {
                name: "in-flight".into(),
                ..Default::default()
            },
            4_000_000_000,
            1_700_000_000,
        )
        .await
        .unwrap();
    let cost = crate::cost::CostBasis::resolve_parts(None, 1, &BTreeMap::new());
    let grant = gov
        .try_admit(&cost, &key, "", 1_700_000_000)
        .expect("admitted");
    let admitted = cold.take();
    gov.delete_key_outcome_async(&key.id).await.unwrap();
    assert!(
        gov.budget.read(&key.id).get(key.id.as_str()).is_some(),
        "the delete kept the cell a request in flight still owns"
    );
    let _ = cold.take();
    gov.refund_charge(grant.charge());
    gov.release_request(grant.charge());
    drop(grant);
    let ended = cold.take();
    let sum = |built: &[seam::Built], fee: bool| -> i128 {
        built
            .iter()
            .filter_map(|built| built.tail.as_ref().ok())
            .flat_map(|tail| tail.cells())
            .filter(|(cell, _)| cell.bucket == key.id)
            .filter(|(cell, _)| match &cell.segment {
                Segment::Requests => !fee,
                Segment::Fee { .. } => fee,
                Segment::Unit { .. } => false,
            })
            .map(|(_, delta)| *delta)
            .sum()
    };
    assert_eq!(
        sum(&ended, false),
        -1,
        "the request is released once: {ended:?}"
    );
    assert_eq!(sum(&ended, true), -1, "the fee is refunded once: {ended:?}");
    // Net over the unit's life: nothing charged, nothing left over (B2E net-at-end may fold the
    // admission into the end; the sum is the same either way).
    assert_eq!(sum(&admitted, false) + sum(&ended, false), 0);
    assert_eq!(sum(&admitted, true) + sum(&ended, true), 0);
}

/// UNW RULING (a), PORT of `host_measurement_bounded_revisions_are_atomic_and_cancellation_
/// retains_counts`: on the cold path a host measurement needs no custody; revisions stay atomic
/// and bounded; a cancelled (non-terminal) release carries nothing; the terminal carries the
/// counts in ONE tail (the request unit's) and a second terminal release carries nothing more.
#[tokio::test]
async fn ported_a_cold_host_measurement_keeps_revisions_atomic_and_its_terminal_carries_the_counts_in_one_tail(
) {
    use crate::host_measurement::{
        MeasurementBinding, MeasurementContext, MeasurementRuntime, Refusal,
    };
    let seal = crate::seal::acquire();
    let gov = std::sync::Arc::new(gov().await);
    let cold = seam::capture();
    let runtime = MeasurementRuntime::new(&seal, gov.clone(), 1).unwrap();
    let binding = || MeasurementBinding {
        caller: busbar_contract::services::Caller::issue(
            &seal,
            "stand-in".into(),
            busbar_contract::kinds::codes::KindCode::Hook,
        ),
        statement_digest: [3; 32],
        classes: vec!["work".into(), "items".into()],
    };
    let context = MeasurementContext::request(
        &seal,
        5,
        "vk_widgets".into(),
        String::new(),
        vec![crate::governance::unit_checkpoint::UnitTarget {
            bucket: "vk_widgets".into(),
            window: 0,
            group: None,
        }],
        99,
        RawRateEra::default(),
    )
    .unwrap();
    let op = runtime
        .reserve(&seal, binding(), &context, 7)
        .expect("no custody needed");
    assert!(matches!(
        runtime.reserve(&seal, binding(), &context, 7),
        Err(Refusal::Unavailable)
    ));
    op.capture(1, [(0, Count::ONE)]).unwrap();
    op.capture(1, [(0, Count::ONE)]).unwrap();
    assert_eq!(op.capture(1, [(0, Count::ZERO)]), Err(Refusal::Conflict));
    assert_eq!(
        op.capture(2, [(0, Count::from_micros(2_000_000)), (2, Count::ONE)]),
        Err(Refusal::Malformed)
    );
    assert_eq!(op.revision(), 1);
    op.released(false);
    assert!(
        cold.take().is_empty(),
        "a cancelled report carries nothing yet"
    );
    op.capture(2, [(0, Count::from_micros(2_000_000))]).unwrap();
    op.released(true);
    op.released(true);
    let built = cold.take();
    assert_eq!(built.len(), 1, "one tail for the terminal: {built:?}");
    let tail = built[0].tail.as_ref().expect("built");
    assert!(
        tail.cells()
            .any(|(cell, delta)| cell.bucket == "vk_widgets" && *delta == 2_000_000),
        "the terminal's counts ride the tail: {tail:?}"
    );
    assert_eq!(op.capture(3, [(0, Count::ONE)]), Err(Refusal::Conflict));
    assert_eq!(
        runtime.pending(),
        0,
        "carried by the tail, capacity is free"
    );
}

/// UNW RULING (a), PORT of `host_measurement_empty_terminal_frees_capacity_and_undeclared_
/// origin_is_refused`: an empty terminal frees capacity at once and a new invocation reserves
/// again; an undeclared origin is still refused at construction.
#[tokio::test]
async fn ported_a_cold_host_measurement_empty_terminal_frees_capacity_and_an_undeclared_origin_is_refused(
) {
    use crate::host_measurement::{
        MeasurementBinding, MeasurementContext, MeasurementRuntime, Refusal,
    };
    let seal = crate::seal::acquire();
    let gov = std::sync::Arc::new(gov().await);
    let cold = seam::capture();
    let runtime = MeasurementRuntime::new(&seal, gov.clone(), 1).unwrap();
    let binding = || MeasurementBinding {
        caller: busbar_contract::services::Caller::issue(
            &seal,
            "stand-in".into(),
            busbar_contract::kinds::codes::KindCode::Hook,
        ),
        statement_digest: [3; 32],
        classes: vec!["work".into(), "items".into()],
    };
    let context = MeasurementContext::system(&seal, 99, RawRateEra::default());
    let op = runtime.reserve(&seal, binding(), &context, 7).unwrap();
    op.released(true);
    assert_eq!(runtime.pending(), 0);
    assert!(cold.take().is_empty(), "an empty terminal carries nothing");
    let _next = runtime.reserve(&seal, binding(), &context, 7).unwrap();
    assert!(matches!(
        MeasurementContext::request(
            &seal,
            5,
            String::new(),
            String::new(),
            Vec::new(),
            99,
            RawRateEra::default(),
        ),
        Err(Refusal::Malformed)
    ));
}
