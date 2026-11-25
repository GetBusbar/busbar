// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from root durability/unit_checkpoint_tests.rs, the host-measurement cases (deleted at
//! D1; designer CHANGE 14:25 group B4). Nothing in batch/ tested host measurement.
//!
//! - :1553: a measurement's bounded revisions (a second reserve past capacity refused, a replayed
//!   revision accepted, a changed or lower or malformed one refused), a non-terminal release that
//!   bills nothing, and a cancel that bills its LAST accepted snapshot to its original user
//!   ("original-user"), once: capture after the cancel refused, nothing pending, the user's
//!   stored budget row and metering row, and once across a restart (a fresh node commits
//!   nothing again);
//! - :1671: system measurements of all seven plugin kinds: seven reports, seven distinct system
//!   identities, never a user's budget, before and after a restart; a forged system report with a
//!   user target is refused;
//! - :1759: a SYSTEM measurement whose commit reply is lost is metered once across a restart
//!   (and once when the same process re-drives the identical attempt);
//! - a user measurement whose commit reply is lost bills once.
//!
//! On the switch (SW-B3, MONEY-COLD-PATH-SWITCH section 3) `MeasurementRuntime::reserve` is gated on
//! governance being present, and a terminal release accrues in memory and tails
//! (`GovState::accrue_measured_terminal`). These tests run the real measurement runtime with the
//! seam's capture on and no custody attached (the cold path).
//!
//! CHANGED MECHANISM (no running custody on the cold path, host_measurement.rs `released`): a
//! non-terminal release hands nothing off (the terminal accrual carries the last snapshot), so the
//! source's running-report reads (`audit`, "unreported classes are not invented zeros" on the
//! running report) have no object; the runtime's custody ends at the terminal release (the writer
//! holds the money from there), so `pending()` is 0 at once where the source waited for the
//! settlement flush, and the source's operator resolution of LandedUnknown raw identities is the
//! writer's own: an uncertain batch is retained and re-driven identical, and a restart resends
//! nothing.
//!
//! PATH NOTE for D5: `UnitTarget` and `UnitCheckpoint` move from governance::unit_checkpoint to
//! governance::selected.

use std::collections::{BTreeMap, BTreeSet};

use super::ported_support::*;
use crate::governance::batch::seam::{self, Built};
use crate::governance::batch::{unit_counts, MeterDelta, MoneyTail};
use crate::governance::unit_checkpoint::{UnitCheckpoint, UnitTarget};
use crate::governance::{metering_bucket, MeterCounts, MeterIdentity};
use crate::host_measurement::{
    MeasurementBinding, MeasurementContext, MeasurementEvidence, MeasurementRuntime, Refusal,
};
use crate::off_path::governance::persistence::node_cells::{Counter, MeterCell, UsageCell};
use busbar_contract::caps::KernelSeal;
use busbar_contract::count::Count;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::Caller;
use busbar_kernel_ledger::cost::{measurement_lane, EntryId, RawRateEra};

fn binding(seal: &KernelSeal) -> MeasurementBinding {
    MeasurementBinding {
        caller: Caller::issue(seal, "widget-meter".into(), KindCode::Hook),
        statement_digest: [3; 32],
        classes: vec!["widgets".into(), "gadgets".into()],
    }
}

/// The source's binding (uct:1540): a neutral measurement plugin of `kind`, classes work and
/// input.
fn measurement_binding(seal: &KernelSeal, kind: KindCode) -> MeasurementBinding {
    MeasurementBinding {
        caller: Caller::issue(seal, "neutral-measurement".into(), kind),
        statement_digest: [0x71; 32],
        classes: vec!["work".into(), "input".into()],
    }
}

/// The seven plugin kinds, in the source's order (uct:1693).
const KINDS: [KindCode; 7] = [
    KindCode::Auth,
    KindCode::Store,
    KindCode::Secret,
    KindCode::Export,
    KindCode::Hook,
    KindCode::Transport,
    KindCode::Plane,
];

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

/// Unit `unit` admitted on the rig, and its chain as measurement targets: the key's own bucket,
/// its group's day bucket and the pool's day bucket.
fn user_targets(r: &Rig, unit: u64) -> Vec<UnitTarget> {
    let charge = admit(r, unit, LANE);
    let targets: Vec<UnitTarget> = buckets_of(&charge)
        .into_iter()
        .map(|(bucket, window)| UnitTarget {
            bucket,
            window,
            group: None,
        })
        .collect();
    assert_eq!(
        targets.len(),
        3,
        "the key's bucket, its group's and the pool's: {targets:?}"
    );
    targets
}

fn whole(n: u64) -> i128 {
    Count::from(n).micros()
}

/// The unit counters of stored budget cells, summed across nodes and eras.
fn units_of(held: &BTreeMap<UsageCell, i128>) -> BTreeMap<Counter, i128> {
    let mut units = BTreeMap::new();
    for (cell, n) in held {
        if matches!(cell.counter, Counter::Unit(_)) {
            *units.entry(cell.counter.clone()).or_default() += *n;
        }
    }
    units
}

/// The unit counters of `key_id`'s stored metering rows, summed across nodes.
fn metered_units(rows: &BTreeMap<MeterCell, i128>, key_id: &str) -> BTreeMap<Counter, i128> {
    let mut units = BTreeMap::new();
    for (cell, n) in rows {
        if cell.key_id == key_id && matches!(cell.counter, Counter::Unit(_)) {
            *units.entry(cell.counter.clone()).or_default() += *n;
        }
    }
    units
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
    // The cancel's tail carries the user's metering row (designer 1A-switch SW-HOST CHANGE 2):
    // the last snapshot, once, in the user's group, no request.
    let meters: Vec<_> = money
        .meters()
        .map(|(identity, delta)| {
            (
                identity.common.0.clone(),
                identity.common.5.clone(),
                delta.requests,
                delta.usage_units.clone(),
            )
        })
        .collect();
    assert_eq!(
        meters,
        vec![(
            KEY.to_string(),
            GROUP.to_string(),
            0,
            BTreeMap::from([
                ("gadgets".to_string(), Count::ONE),
                ("widgets".to_string(), Count::from(8u64)),
            ]),
        )],
        "the cancelled measurement's one metering row"
    );
    (money, targets)
}

/// uct:1553 with the source's literals: capacity 1, unit 73, "original-user" in
/// "original-group", one target ("original-user", window 0), slot 11; work 1, then work 2 and
/// input 0.25, then the cancel.
#[tokio::test]
async fn a_cancelled_measurement_bills_its_last_snapshot_to_its_user_once_across_a_restart() {
    let r = rig().await;
    let seal = crate::seal::acquire();
    let capture = seam::capture();
    let runtime = MeasurementRuntime::new(&seal, r.g.clone(), 1).expect("a runtime");
    let target = UnitTarget {
        bucket: "original-user".into(),
        window: 0,
        group: Some("original-group".into()),
    };
    let context = MeasurementContext::request(
        &seal,
        73,
        "original-user".into(),
        "original-group".into(),
        vec![target],
        NOW,
        RawRateEra::default(),
    )
    .expect("a request origin");
    let op = runtime
        .reserve(
            &seal,
            measurement_binding(&seal, KindCode::Hook),
            &context,
            11,
        )
        .expect("the cold path meters without unit custody (SW-B3)");
    assert_eq!(op.revision(), 1);
    assert!(
        matches!(
            runtime.reserve(
                &seal,
                measurement_binding(&seal, KindCode::Hook),
                &context,
                11
            ),
            Err(Refusal::Unavailable)
        ),
        "a second reserve past the runtime's capacity is refused"
    );
    op.capture(1, [(0, Count::ONE)]).expect("revision 1");
    op.capture(1, [(0, Count::ONE)])
        .expect("the same revision replayed is accepted");
    assert_eq!(
        op.capture(1, [(0, Count::from_micros(2_000_000))]),
        Err(Refusal::Conflict),
        "a changed replay of revision 1"
    );
    assert_eq!(
        op.capture(2, [(0, Count::ZERO)]),
        Err(Refusal::Conflict),
        "a cumulative count never goes down"
    );
    assert_eq!(
        op.capture(2, [(0, Count::ONE), (0, Count::ONE)]),
        Err(Refusal::Malformed),
        "a class named twice"
    );
    op.released(false);
    assert!(
        capture.take().is_empty(),
        "a non-terminal release bills nothing: the terminal carries the last snapshot"
    );
    op.capture(
        2,
        [
            (1, Count::parse("0.25").expect("exact")),
            (0, Count::from_micros(2_000_000)),
        ],
    )
    .expect("revision 2");
    // Cancellation preserves the last accepted cumulative snapshot.
    op.released(true);
    let money = merged(capture.take());
    op.released(true);
    assert!(
        capture.take().is_empty(),
        "a second release bills nothing more"
    );
    assert_eq!(op.revision(), 0);
    assert_eq!(
        op.capture(3, [(0, Count::from_micros(3_000_000))]),
        Err(Refusal::Conflict),
        "a capture after the cancel is refused"
    );
    assert_eq!(
        runtime.pending(),
        0,
        "the cancelled operation holds nothing"
    );

    let want = BTreeMap::from([
        (Counter::Unit("work".into()), 2_000_000),
        (Counter::Unit("input".into()), 250_000),
    ]);
    assert_eq!(
        unit_counts(&money),
        BTreeMap::from([(
            ("original-user".to_string(), 0),
            BTreeMap::from([
                ("input".to_string(), 250_000),
                ("work".to_string(), 2_000_000),
            ]),
        )]),
        "the last accepted snapshot, once, on the original user's target only"
    );
    let meters: Vec<_> = money
        .meters()
        .map(|(identity, delta)| {
            (
                identity.common.0.clone(),
                identity.common.5.clone(),
                delta.requests,
                delta.usage_units.clone(),
            )
        })
        .collect();
    assert_eq!(
        meters,
        vec![(
            "original-user".to_string(),
            "original-group".to_string(),
            0,
            BTreeMap::from([
                ("input".to_string(), Count::parse("0.25").expect("exact")),
                ("work".to_string(), Count::from_micros(2_000_000)),
            ]),
        )],
        "metered to the original principal, in its group, once"
    );

    // THE REAL WRITER commits it; a real restart (a new Store over the same backend, a fresh
    // node) commits nothing again. Both the user's budget row and its metering row, every class.
    let (store, faults) = fault_store().await;
    let mut first = Node::fresh(&store, 51).await;
    assert_eq!(
        first.flush(std::slice::from_ref(&money)).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(
        units_of(&stored_at(&store, "original-user", 0).await),
        want,
        "the user's stored budget row"
    );
    assert_eq!(
        metered_units(&stored_meters(&store).await, "original-user"),
        want,
        "the user's stored metering row"
    );
    drop(first);
    drop(store);
    let store = restart(&faults).await;
    let mut restarted = Node::fresh(&store, 52).await;
    let from = faults.sends().len();
    assert_eq!(restarted.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(faults.sends().len(), from, "the restart resends nothing");
    assert_eq!(
        units_of(&stored_at(&store, "original-user", 0).await),
        want,
        "after the restart: work and input, once"
    );
    assert_eq!(
        metered_units(&stored_meters(&store).await, "original-user"),
        want,
        "after the restart: metered once"
    );
}

/// The signed evidence of a system measurement of `kind` by the neutral measurement plugin, as
/// the runtime writes it (read through the store's own JSON reader: its fields are private).
fn system_evidence(kind: KindCode) -> MeasurementEvidence {
    let digest = vec!["113"; 32].join(",");
    let text = format!(
        concat!(
            r#"{{"version":1,"plugin_kind":"{kind}","namespace":"neutral-measurement","#,
            r#""statement_digest":[{digest}],"classes":["work","input"],"#,
            r#""origin":{{"kind":"System"}},"slot":5,"reported_revision":1}}"#
        ),
        kind = kind.word(),
        digest = digest
    );
    busbar_contract::json::parse(text.as_bytes()).expect("system evidence decodes")
}

/// SW2I-1 (fixed by SW-HOST) with the source's (uct:1671) seven kinds: each system
/// measurement's terminal tail carries its metering row under its own system identity
/// (`accrue_measured_terminal` -> `measured_meter`), and no budget cell; a report forged to
/// carry a user target is refused.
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
    let runtime = MeasurementRuntime::new(&seal, r.g.clone(), 7).expect("a runtime");
    let context = MeasurementContext::system(&seal, NOW, RawRateEra::default());
    for kind in KINDS {
        let op = runtime
            .reserve(&seal, measurement_binding(&seal, kind), &context, 5)
            .expect("the cold path meters without unit custody (SW-B3)");
        op.capture(1, [(0, Count::parse("0.125").expect("exact"))])
            .expect("revision 1");
        op.released(false);
        op.released(true);
    }
    let money = merged(capture.take());
    assert_eq!(
        money.cells().count(),
        0,
        "a system measurement has no budget target: no cell at all ({:?})",
        money.cells().collect::<Vec<_>>()
    );
    let lanes: BTreeMap<String, KindCode> = KINDS
        .into_iter()
        .map(|kind| (measurement_lane(kind.word(), "neutral-measurement"), kind))
        .collect();
    let reports: Vec<_> = money.meters().collect();
    assert_eq!(reports.len(), 7, "one metering row per kind: {reports:?}");
    let principals: BTreeSet<&str> = reports
        .iter()
        .map(|(identity, _)| identity.common.0.as_str())
        .collect();
    assert_eq!(principals.len(), 7, "seven distinct system identities");
    for (identity, delta) in &reports {
        let principal = identity.common.0.as_str();
        assert!(
            principal.starts_with("system-measurement:"),
            "a system identity: {principal}"
        );
        assert!(
            principal != KEY && !users.contains(principal),
            "a system measurement is never metered to a user's key"
        );
        assert!(
            lanes.contains_key(&identity.common.2),
            "each kind's own measurement lane: {}",
            identity.common.2
        );
        assert_eq!(identity.common.5, "", "a system measurement has no group");
        assert_eq!(
            delta.usage_units,
            BTreeMap::from([("work".to_string(), Count::parse("0.125").expect("exact"))]),
            "{principal}: 0.125 work, once; no invented input"
        );
    }

    // Committed by THE REAL WRITER; metered 0.125 per identity before and after a restart, no
    // user row.
    let read = |rows: BTreeMap<MeterCell, i128>| -> BTreeMap<String, i128> {
        let mut by = BTreeMap::new();
        for (cell, n) in rows {
            if cell.key_id.starts_with("system-measurement:")
                && cell.counter == Counter::Unit("work".into())
            {
                *by.entry(cell.key_id).or_default() += n;
            }
        }
        by
    };
    let want: BTreeMap<String, i128> = principals
        .iter()
        .map(|principal| (principal.to_string(), 125_000))
        .collect();
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 54).await;
    assert_eq!(
        node.flush(std::slice::from_ref(&money)).await.unwrap(),
        Flushed::Applied
    );
    let before = stored_meters(&store).await;
    assert_eq!(read(before.clone()), want, "before the restart");
    drop(node);
    drop(store);
    let store = restart(&faults).await;
    let mut restarted = Node::fresh(&store, 55).await;
    assert_eq!(restarted.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(read(stored_meters(&store).await), want, "after the restart");
    for bucket in users.iter().map(String::as_str).chain(["arbitrary-user"]) {
        for window in [WINDOW, 0] {
            assert_eq!(
                stored_at(&store, bucket, window).await,
                BTreeMap::new(),
                "system work has no user budget row: {bucket} {window}"
            );
        }
    }
    assert!(
        stored_meters(&store)
            .await
            .keys()
            .all(|cell| cell.key_id != "arbitrary-user"),
        "nothing metered to a user"
    );

    // uct:1716: a system report forged to carry a user target is refused. The honest report of
    // each kind (its identity as metered) validates; the same report with a user target does not.
    for (lane, kind) in &lanes {
        let principal = before
            .keys()
            .find(|cell| &cell.lane == lane)
            .map(|cell| cell.key_id.clone())
            .expect("each kind metered on its own lane");
        let honest = UnitCheckpoint {
            id: [7; 16],
            revision: 1,
            unit: 0,
            principal,
            group: String::new(),
            arrived: NOW,
            budget_by_arrival_day: true,
            lane: lane.clone(),
            provider: None,
            era_at: 0,
            era_entry: None,
            units: BTreeMap::from([("work".to_string(), Count::parse("0.125").expect("exact"))]),
            targets: Vec::new(),
            metered: false,
            ended: false,
            terminal: None,
            audit: None,
            measurement: Some(system_evidence(*kind)),
            unread: None,
            partitions: None,
        };
        assert!(
            honest.validate().is_ok(),
            "{kind:?}: the honest system report validates"
        );
        let mut forged = honest.clone();
        forged.targets.push(UnitTarget {
            bucket: "arbitrary-user".into(),
            window: 0,
            group: None,
        });
        assert!(
            forged.validate().is_err(),
            "{kind:?}: a system report with a user target is refused"
        );
    }
}

/// uct:1759 (`actual_store_measurement_lost_applied_ack_replays_exact_raw_identity_once`): a
/// SYSTEM measurement of the Secret kind (capacity 1, slot 2, work 1) whose commit applies and
/// whose reply is lost. The writer keeps the batch (it does not know); then either the process
/// dies with it (`redrive` false: a restart over the same Store resends nothing) or the same
/// process re-drives the IDENTICAL attempt (`redrive` true) and then restarts. Either way the
/// system identity is metered work 1 exactly once, and no user row exists.
#[tokio::test]
async fn a_system_measurement_whose_commit_reply_is_lost_is_metered_once_across_a_restart() {
    for redrive in [false, true] {
        let r = rig().await;
        let seal = crate::seal::acquire();
        let capture = seam::capture();
        let runtime = MeasurementRuntime::new(&seal, r.g.clone(), 1).expect("a runtime");
        let context = MeasurementContext::system(&seal, NOW, RawRateEra::default());
        let op = runtime
            .reserve(
                &seal,
                measurement_binding(&seal, KindCode::Secret),
                &context,
                2,
            )
            .expect("the cold path meters without unit custody (SW-B3)");
        op.capture(1, [(0, Count::ONE)]).expect("revision 1");
        op.released(true);
        let money = merged(capture.take());
        assert_eq!(money.cells().count(), 0, "no budget cell");
        let principals: BTreeSet<String> = money
            .meters()
            .map(|(identity, _)| identity.common.0.clone())
            .collect();
        assert_eq!(principals.len(), 1, "one system identity: {principals:?}");
        let principal = principals.into_iter().next().expect("one");
        assert!(principal.starts_with("system-measurement:"), "{principal}");
        assert_eq!(
            runtime.pending(),
            0,
            "the runtime's custody ends at the terminal release: the writer holds the money"
        );
        let once = BTreeMap::from([(Counter::Unit("work".into()), whole(1))]);

        let (store, faults) = fault_store().await;
        let mut node = Node::fresh(&store, 58).await;
        faults.script([Reply::Lost]);
        assert_eq!(
            node.flush(std::slice::from_ref(&money)).await.unwrap(),
            Flushed::Uncertain,
            "redrive {redrive}"
        );
        assert_eq!(node.carried(), 1, "the writer does not know: it holds it");
        assert_eq!(
            metered_units(&stored_meters(&store).await, &principal),
            once,
            "redrive {redrive}: the batch landed"
        );
        if redrive {
            assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
            assert_eq!(node.carried(), 0);
            let sends = faults.sends();
            assert_eq!(sends.len(), 2, "{sends:?}");
            assert_eq!(sends[0], sends[1], "the identical attempt");
            assert_eq!(
                metered_units(&stored_meters(&store).await, &principal),
                once,
                "the re-drive adds nothing"
            );
        }
        drop(node);
        drop(store);
        let store = restart(&faults).await;
        let mut restarted = Node::fresh(&store, 59).await;
        let from = faults.sends().len();
        assert_eq!(restarted.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(faults.sends().len(), from, "the restart resends nothing");
        let rows = stored_meters(&store).await;
        assert_eq!(
            metered_units(&rows, &principal),
            once,
            "redrive {redrive}: work 1, exactly once across the restart"
        );
        assert!(
            rows.keys().all(|cell| cell.key_id == principal),
            "only the system identity is metered: nothing to a user"
        );
        assert_eq!(
            stored_at(&store, "arbitrary-user", 0).await,
            BTreeMap::new(),
            "no user budget row"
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

    // THE ADMIN READER (designer 1A-switch SW-HOST CHANGE 2): what /admin/usage reads after the
    // restart is the measurement's one row, once: its identity and the last snapshot.
    let rows = crate::governance::batch::metering_totals(&store, metering_bucket(NOW))
        .await
        .expect("the admin metering reader reads");
    let mine: Vec<_> = rows.iter().filter(|row| row.key_id == KEY).collect();
    assert_eq!(mine.len(), 1, "one metering row for the key: {rows:?}");
    let row = mine[0];
    assert_eq!(
        (
            row.lane.as_str(),
            row.provider.as_str(),
            row.requests,
            row.key_group_at_use.as_str(),
            row.pricing_version.as_str(),
            row.priced_from_ms,
        ),
        (
            lane.as_str(),
            "",
            0,
            GROUP,
            version.as_str(),
            era.effective_from
        ),
        "the measurement's own row, as the admin reader reads it"
    );
    let units: BTreeMap<String, Count> = row
        .usage_units
        .iter()
        .map(|(class, n)| {
            (
                class.clone(),
                Count::from_stored(*n, row.scale).expect("a stored count"),
            )
        })
        .collect();
    assert_eq!(
        units,
        BTreeMap::from([
            ("gadgets".to_string(), Count::ONE),
            ("widgets".to_string(), Count::from(8u64)),
        ]),
        "after the restart the admin reader reads the last snapshot once"
    );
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
    // Its metering row too (designer 1A-switch SW-HOST CHANGE 2): the re-drive meters nothing
    // more.
    assert_eq!(
        metered_units(&stored_meters(&store).await, KEY),
        BTreeMap::from([
            (Counter::Unit("widgets".into()), whole(8)),
            (Counter::Unit("gadgets".into()), whole(1)),
        ]),
        "the user's metering row: the last snapshot, once across the lost reply"
    );
}

/// SW-HOST NOTE (designer 1A-switch 19:03): a REFUSED terminal accrual is never only a log line.
/// Here the user's metering row is already at the top of the Count range, so the measurement's
/// meter overflows and the accrual is refused whole (no cell posted, no meter, no tail). The
/// refusal is CODED once (BUSBAR-8034, site `host_measurement_terminal`, with what a correction
/// needs) and COUNTED (`busbar_money_results_refused_total{site=host_measurement_terminal}` 1); the
/// measurement is released and a second release adds nothing.
#[tokio::test]
async fn a_refused_measurement_accrual_is_coded_and_counted_once() {
    let r = rig().await;
    let seal = crate::seal::acquire();
    let capture = seam::capture();
    let targets = user_targets(&r, 10);
    let era = RawRateEra {
        effective_from: 1_699_000_000_000,
        entry_id: Some(EntryId([1; 12])),
    };
    let caller = binding(&seal).caller;
    let lane = measurement_lane(caller.kind().word(), caller.namespace());
    // The measurement's own metering identity (as `a_user_measurement_meters_its_last_snapshot_to_
    // its_user_once` pins it), already holding the largest count of its class.
    r.g.pending_metering.accrue(
        (
            KEY.into(),
            metering_bucket(NOW),
            lane,
            String::new(),
            era.effective_from,
            GROUP.into(),
            EntryId([1; 12]).metering_version(),
        ),
        MeterCounts {
            usage_units: BTreeMap::from([("widgets".to_string(), Count::MAX)]),
            ..MeterCounts::default()
        },
    );
    let _ = capture.take();
    let runtime = MeasurementRuntime::new(&seal, r.g.clone(), 4).expect("a runtime");
    let context =
        MeasurementContext::request(&seal, 10, KEY.into(), GROUP.into(), targets, NOW, era)
            .expect("a request origin");
    let op = runtime
        .reserve(&seal, binding(&seal), &context, 1)
        .expect("the cold path meters without unit custody (SW-B3)");
    op.capture(1, [(0, Count::from(8u64))]).expect("revision 1");
    let counters = Counters::default();
    let ((), logged) = diagnostics_of(|| {
        metrics::with_local_recorder(&counters, || {
            op.released(true);
            op.released(true);
        })
    });
    assert!(
        capture.take().is_empty(),
        "refused whole: no cell and no meter ride a tail"
    );
    assert_eq!(
        counters.get("busbar_money_results_refused_total{site=host_measurement_terminal}"),
        1,
        "the refusal is counted once"
    );
    let banner = crate::diagnostics::MONEY_RESULT_REFUSED
        .banner()
        .to_string();
    assert_eq!(logged.matches(banner.as_str()).count(), 1, "{logged}");
    assert!(logged.contains("host_measurement_terminal"), "{logged}");
    assert_eq!(op.revision(), 0, "the measurement is released");
    assert_eq!(runtime.pending(), 0, "it holds nothing");
}

/// Counters recorded on this thread, by `name{label=value,..}` (the money_tests recorder).
#[derive(Default)]
struct Counters(std::sync::Mutex<BTreeMap<String, std::sync::Arc<std::sync::atomic::AtomicU64>>>);
impl Counters {
    fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(std::sync::atomic::Ordering::Relaxed))
    }
}
impl metrics::Recorder for Counters {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = std::sync::Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// The diagnostics emitted on this thread while `run` runs, as the fmt layer prints them.
fn diagnostics_of<T>(run: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let out = run();
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}
