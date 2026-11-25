// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from root durability/unit_checkpoint_tests.rs, the host-measurement cases (deleted at
//! D1; designer CHANGE 14:25 group B4). Nothing in batch/ tested host measurement.
//!
//! - :1553: a cancelled measurement bills its LAST accepted snapshot to its original user, once,
//!   and once across a restart (a fresh node commits nothing again);
//! - :1671: a system measurement never lands on a user's budget;
//! - :1759: a lost reply bills once.
//!
//! On the switch (SW-B3, MONEY-COLD-PATH-SWITCH section 3) `MeasurementRuntime::reserve` is gated on
//! governance being present, and a terminal release accrues in memory and tails
//! (`GovState::accrue_measured_terminal`). These tests run the real measurement runtime with the
//! seam's capture on and no custody attached (the cold path).
//!
//! PATH NOTE for D5: `UnitTarget` moves from governance::unit_checkpoint to governance::selected.

use std::collections::{BTreeMap, BTreeSet};

use super::ported_support::*;
use crate::governance::batch::seam::{self, Built};
use crate::governance::batch::{unit_counts, MeterDelta, MoneyTail};
use crate::governance::unit_checkpoint::UnitTarget;
use crate::governance::{metering_bucket, MeterIdentity};
use crate::host_measurement::{MeasurementBinding, MeasurementContext, MeasurementRuntime};
use crate::off_path::governance::persistence::node_cells::{Counter, MeterCell};
use busbar_contract::count::Count;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::Caller;
use busbar_kernel_ledger::cost::{measurement_lane, EntryId, RawRateEra};

fn binding(seal: &busbar_contract::caps::KernelSeal) -> MeasurementBinding {
    MeasurementBinding {
        caller: Caller::issue(seal, "widget-meter".into(), KindCode::Hook),
        statement_digest: [3; 32],
        classes: vec!["widgets".into(), "gadgets".into()],
    }
}

/// Every tail the seam built, merged: the measurement's money, whatever event it rode.
fn merged(built: Vec<Built>) -> MoneyTail {
    let mut money = MoneyTail::new();
    for Built { tail, .. } in built {
        let tail = tail.expect("the tail was built");
        for (key, delta) in tail.cells() {
            money.add_cell(key.clone(), *delta).expect("sums");
        }
        for (identity, delta) in tail.meters() {
            money
                .add_meter(identity.clone(), delta.clone())
                .expect("sums");
        }
    }
    money
}

/// Unit `unit` admitted on the rig, and its chain as measurement targets.
fn user_targets(r: &Rig, unit: u64) -> Vec<UnitTarget> {
    let charge = admit(r, unit, LANE);
    buckets_of(&charge)
        .into_iter()
        .map(|(bucket, window)| UnitTarget {
            bucket,
            window,
            group: None,
        })
        .collect()
}

fn whole(n: u64) -> i128 {
    Count::from(n).micros()
}

/// One cancelled measurement of the rig's key: snapshots 5 widgets, then 8 widgets and 1 gadget.
async fn cancelled_measurement(r: &Rig) -> (MoneyTail, Vec<UnitTarget>) {
    let seal = crate::seal::acquire();
    let capture = seam::capture();
    let targets = user_targets(r, 7);
    let _ = capture.take();
    let runtime = MeasurementRuntime::new(&seal, r.g.clone(), 4).expect("a runtime");
    let context = MeasurementContext::request(
        &seal,
        7,
        KEY.into(),
        GROUP.into(),
        targets.clone(),
        NOW,
        RawRateEra::default(),
    )
    .expect("a request origin");
    let op = runtime
        .reserve(&seal, binding(&seal), &context, 1)
        .expect("the cold path meters without unit custody (SW-B3)");
    op.capture(1, [(0, Count::from(5u64))]).expect("revision 1");
    op.capture(2, [(0, Count::from(8u64)), (1, Count::ONE)])
        .expect("revision 2");
    // The cancel: the invocation is released as terminal.
    op.released(true);
    let money = merged(capture.take());
    op.released(true);
    assert!(
        capture.take().is_empty(),
        "a second release bills nothing more"
    );
    (money, targets)
}

#[tokio::test]
async fn a_cancelled_measurement_bills_its_last_snapshot_to_its_user_once_across_a_restart() {
    let r = rig().await;
    let (money, targets) = cancelled_measurement(&r).await;
    let counts = unit_counts(&money);
    for target in &targets {
        assert_eq!(
            counts.get(&(target.bucket.clone(), target.window)),
            Some(&BTreeMap::from([
                ("widgets".to_string(), whole(8)),
                ("gadgets".to_string(), whole(1)),
            ])),
            "bucket {}: the last accepted snapshot, once",
            target.bucket
        );
    }
    // THE REAL WRITER commits it; a real restart (a new Store over the same backend, a fresh
    // node) commits nothing again.
    let (store, faults) = fault_store().await;
    let mut first = Node::fresh(&store, 51).await;
    assert_eq!(
        first.flush(std::slice::from_ref(&money)).await.unwrap(),
        Flushed::Applied
    );
    drop(first);
    drop(store);
    let store = restart(&faults).await;
    let mut restarted = Node::fresh(&store, 52).await;
    let from = faults.sends().len();
    assert_eq!(restarted.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(faults.sends().len(), from, "the restart resends nothing");
    for target in &targets {
        let held = stored_at(&store, &target.bucket, target.window).await;
        let widgets: i128 = held
            .iter()
            .filter(|(cell, _)| cell.counter == Counter::Unit("widgets".into()))
            .map(|(_, n)| *n)
            .sum();
        assert_eq!(widgets, whole(8), "bucket {}: once", target.bucket);
    }
}

/// RED ON money/SWITCH-2 (marker kept, FINDING SW2I-1 for designer 1A): on the cold path a host
/// measurement's terminal release accrues BUDGET cells only (`accrue_measured_terminal` ->
/// `build::accrued`, cells on its targets; a measurement snapshot is never `metered`), so no
/// metering row is built and the 0.125 widgets the source (unit_checkpoint_tests:1671) metered are
/// never metered. The test is NOT weakened: it goes green when the cold path meters a host
/// measurement. It must not reach dev red (ci/known-failures.txt only shrinks).
#[tokio::test]
async fn a_system_measurement_never_lands_on_a_user_budget() {
    let r = rig().await;
    let seal = crate::seal::acquire();
    let capture = seam::capture();
    let users: BTreeSet<String> = user_targets(&r, 8)
        .into_iter()
        .map(|target| target.bucket)
        .collect();
    let _ = capture.take();
    let runtime = MeasurementRuntime::new(&seal, r.g.clone(), 4).expect("a runtime");
    let context = MeasurementContext::system(&seal, NOW, RawRateEra::default());
    let op = runtime
        .reserve(&seal, binding(&seal), &context, 1)
        .expect("the cold path meters without unit custody (SW-B3)");
    op.capture(1, [(0, Count::parse("0.125").expect("exact"))])
        .expect("revision 1");
    op.released(true);
    let money = merged(capture.take());
    assert_eq!(
        money.cells().count(),
        0,
        "a system measurement has no budget target: no cell at all ({:?})",
        money.cells().collect::<Vec<_>>()
    );
    let system = |identity: &crate::governance::MeterIdentity| {
        identity.common.0 != KEY && !users.contains(&identity.common.0)
    };
    assert!(
        money.meters().all(|(identity, _)| system(identity)),
        "a system measurement is never metered to a user's key"
    );
    let metered: i128 = money
        .meters()
        .filter_map(|(_, delta)| delta.usage_units.get("widgets").map(|n| n.micros()))
        .sum();
    assert_eq!(metered, 125_000, "0.125 widgets metered, once");

    // Committed by THE REAL WRITER; metered 0.125 before and after a restart, no user row.
    let read = |rows: BTreeMap<MeterCell, i128>| -> i128 {
        rows.iter()
            .filter(|(cell, _)| cell.key_id != KEY)
            .filter(|(cell, _)| cell.counter == Counter::Unit("widgets".into()))
            .map(|(_, n)| *n)
            .sum()
    };
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 54).await;
    assert_eq!(
        node.flush(std::slice::from_ref(&money)).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(
        read(stored_meters(&store).await),
        125_000,
        "before the restart"
    );
    drop(node);
    drop(store);
    let store = restart(&faults).await;
    let mut restarted = Node::fresh(&store, 55).await;
    assert_eq!(restarted.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(
        read(stored_meters(&store).await),
        125_000,
        "after the restart"
    );
    for bucket in &users {
        assert_eq!(
            stored(&store, bucket).await,
            BTreeMap::new(),
            "system work has no user budget row: {bucket}"
        );
    }
}

/// SW-HOST (SW2I-1, the user side): a user measurement's terminal tail carries its METERING delta
/// as an ordinary unit's tail does, in the SAME one tail as its budget cells. The row is the old
/// path's (`unit_terminal_events`): the user's key, the arrival's metering day, the dedicated
/// measurement lane with no provider, the admission's group, the era's start and its pricing
/// version kept, no request count, every non-zero class of the last accepted snapshot. Committed
/// by THE REAL WRITER once, and once across a restart.
#[tokio::test]
async fn a_user_measurement_meters_its_last_snapshot_to_its_user_once() {
    let r = rig().await;
    let seal = crate::seal::acquire();
    let capture = seam::capture();
    let targets = user_targets(&r, 9);
    let _ = capture.take();
    let era = RawRateEra {
        effective_from: 1_699_000_000_000,
        entry_id: Some(EntryId([1; 12])),
    };
    let runtime = MeasurementRuntime::new(&seal, r.g.clone(), 4).expect("a runtime");
    let context = MeasurementContext::request(
        &seal,
        9,
        KEY.into(),
        GROUP.into(),
        targets.clone(),
        NOW,
        era,
    )
    .expect("a request origin");
    let op = runtime
        .reserve(&seal, binding(&seal), &context, 1)
        .expect("the cold path meters without unit custody (SW-B3)");
    op.capture(1, [(0, Count::from(5u64))]).expect("revision 1");
    op.capture(2, [(0, Count::from(8u64)), (1, Count::ONE)])
        .expect("revision 2");
    op.released(true);
    let built = capture.take();
    assert_eq!(built.len(), 1, "one tail for the terminal: {built:?}");
    let money = merged(built);
    op.released(true);
    assert!(
        capture.take().is_empty(),
        "a second release bills nothing more"
    );
    assert!(
        money.cells().next().is_some(),
        "the budget cells ride the same tail"
    );

    let caller = binding(&seal).caller;
    let lane = measurement_lane(caller.kind().word(), caller.namespace());
    let version = EntryId([1; 12]).metering_version();
    let identity = MeterIdentity {
        common: (
            KEY.into(),
            metering_bucket(NOW),
            lane.clone(),
            String::new(),
            era.effective_from,
            GROUP.into(),
            version.clone(),
        ),
        role: None,
    };
    let meters: Vec<_> = money.meters().collect();
    assert_eq!(
        meters,
        vec![(
            &identity,
            &MeterDelta {
                pricing: None,
                requests: 0,
                usage_units: BTreeMap::from([
                    ("gadgets".to_string(), Count::ONE),
                    ("widgets".to_string(), Count::from(8u64)),
                ]),
            }
        )],
        "the user's one metering row: the last accepted snapshot, once"
    );

    let read = |rows: BTreeMap<MeterCell, i128>| -> BTreeMap<Counter, i128> {
        let mut held = BTreeMap::new();
        for (cell, n) in rows {
            assert_eq!(
                (
                    cell.key_id.as_str(),
                    cell.lane.as_str(),
                    cell.provider.as_str(),
                    cell.priced_from_ms,
                    cell.key_group_at_use.as_str(),
                    cell.pricing_version.as_str(),
                ),
                (
                    KEY,
                    lane.as_str(),
                    "",
                    era.effective_from,
                    GROUP,
                    version.as_str()
                ),
                "the measurement's own row"
            );
            *held.entry(cell.counter).or_default() += n;
        }
        held
    };
    let want = BTreeMap::from([
        (Counter::Unit("widgets".into()), whole(8)),
        (Counter::Unit("gadgets".into()), whole(1)),
    ]);
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 56).await;
    assert_eq!(
        node.flush(std::slice::from_ref(&money)).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(
        read(stored_meters(&store).await),
        want,
        "before the restart"
    );
    drop(node);
    drop(store);
    let store = restart(&faults).await;
    let mut restarted = Node::fresh(&store, 57).await;
    assert_eq!(restarted.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(read(stored_meters(&store).await), want, "after the restart");
}

#[tokio::test]
async fn a_measurement_whose_commit_reply_is_lost_bills_once() {
    let r = rig().await;
    let (money, targets) = cancelled_measurement(&r).await;
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 53).await;
    faults.script([Reply::Lost]);
    assert_eq!(
        node.flush(std::slice::from_ref(&money)).await.unwrap(),
        Flushed::Uncertain
    );
    // THE REAL WRITER re-drives the identical retained attempt; the store's answer adds nothing.
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    let sends = faults.sends();
    assert_eq!(sends.len(), 2, "{sends:?}");
    assert_eq!(sends[0], sends[1], "the identical attempt");
    for target in &targets {
        let held = stored_at(&store, &target.bucket, target.window).await;
        let mut units: BTreeMap<Counter, i128> = BTreeMap::new();
        for (cell, n) in &held {
            if matches!(cell.counter, Counter::Unit(_)) {
                *units.entry(cell.counter.clone()).or_default() += *n;
            }
        }
        assert_eq!(
            units,
            BTreeMap::from([
                (Counter::Unit("widgets".into()), whole(8)),
                (Counter::Unit("gadgets".into()), whole(1)),
            ]),
            "bucket {}: the last snapshot (8 widgets, 1 gadget) billed once",
            target.bucket
        );
    }
}
