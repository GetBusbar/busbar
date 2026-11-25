// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B2: THE TAIL IS THE PUBLISHED CELL DELTA. Scripted units are driven through today's entry
//! points (admission, the plane driver's checkpoints and ends, a session, a direct accrual in
//! another dated era, a refund and a release that clamp) with the dark seam's capture on; the
//! cells and the pending metering rows are read before and after, and the fold of the tails the
//! seam built must equal exactly what today's appliers applied. Ruling 5: each unit end's tail
//! states exactly the counts its line states.

use super::build::{era_tag, SessionCursor};
use super::seam::{self, Built, TailEvent};
use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::{FeeCharge, GovState, MeterIdentity, VirtualKey};
use crate::plane_driver::{
    CancelBill, EndPost, FeeRefund, MoneySeam, PlaneMoney, UnitEnd, UnitMoney,
};
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};
use busbar_contract::caps::OriginKind;
use busbar_contract::count::Count;
use busbar_contract::measurement::UnitCount;
use busbar_contract::measurement::{UNITS_REPORTED, UNITS_REPORTED_MICROS};
use busbar_contract::UnitKey;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra, PLANE_LANE_SEP};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const NOW: u64 = 1_700_000_000;
const LANE: &str = "widget-lane";
const GROUP: &str = "widgets";
const POOL: &str = "widget-pool";
const KEY: &str = "vk_widgets";
const FEE_CLASS: u32 = 2;

fn plane_set() -> String {
    format!("widgetplane{PLANE_LANE_SEP}gadgets")
}

fn per_day(amount: u64) -> Vec<LimitCfg> {
    vec![LimitCfg {
        of: None,
        metric: LimitMetric::Requests,
        amount,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }]
}

/// A key in a group pooled under a parent group: three buckets on the chain (the key's, the
/// group's, the pool's), each with a daily window.
fn cost() -> Arc<CostBasis> {
    let groups = BTreeMap::from([
        (
            POOL.to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
        (
            GROUP.to_string(),
            GroupCfg {
                parent: Some(POOL.into()),
                enabled: true,
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
    ]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

fn key() -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    })
}

struct Quiet;
impl EndPost for Quiet {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

struct Rig {
    g: Arc<GovState>,
    money: PlaneMoney,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
}

async fn rig() -> Rig {
    let g = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("native Store constructs"),
    );
    let money = PlaneMoney::new(g.clone(), Arc::new(Quiet));
    Rig {
        g,
        money,
        cost: cost(),
        key: key(),
    }
}

fn ctx(unit: u64) -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(unit),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

/// Admit unit `unit` through today's admission and open it on the plane driver.
fn admit(r: &Rig, unit: u64, member_set: &str, lane: &str, fee: FeeRefund) -> FeeCharge {
    let grant =
        r.g.try_admit(&r.cost, &r.key, member_set, NOW)
            .expect("admitted");
    let charge = grant.charge().clone();
    r.money.open_admitted(
        UnitKey::new(unit),
        UnitMoney {
            key: r.key.clone(),
            cost: r.cost.clone(),
            member_set: member_set.into(),
            lane: lane.into(),
            classes: Arc::from(vec![
                "widgets".to_string(),
                "gadgets".to_string(),
                busbar_contract::plane::PER_REQUEST.to_string(),
            ]),
            arrived: NOW,
            fee,
            charge: Default::default(),
        },
        Arc::new(grant),
    );
    charge
}

fn micros(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED_MICROS,
        amount,
    }
}

fn whole(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED,
        amount,
    }
}

fn end(caller_status: u32, refused_unspent: bool) -> UnitEnd {
    UnitEnd {
        caller_status,
        cut: false,
        refused_unspent,
    }
}

fn counts(pairs: &[(&str, &str)]) -> BTreeMap<String, Count> {
    pairs
        .iter()
        .map(|(unit, n)| (unit.to_string(), Count::parse(n).expect("an exact count")))
        .collect()
}

/// Every segment a bucket's cell holds now (its current counts, flushed or not), under its
/// window: today's `SegmentedUsage` view of the cell's totals.
fn held(g: &GovState, buckets: &BTreeSet<String>) -> BTreeMap<CellKey, i128> {
    let mut out: BTreeMap<CellKey, i128> = BTreeMap::new();
    for bucket in buckets {
        let cells = g.budget.read(bucket.as_str());
        let Some(cell) = cells.get(bucket.as_str()) else {
            continue;
        };
        let window = cell.window_start;
        let mut add = |segment: Segment, n: i128| {
            if n != 0 {
                *out.entry(CellKey {
                    bucket: bucket.clone(),
                    window,
                    segment,
                })
                .or_default() += n;
            }
        };
        add(Segment::Requests, i128::from(cell.requests));
        let mut dated = 0i128;
        for (era, n) in cell.fee_eras.dated() {
            add(Segment::Fee { era: era_tag(*era) }, i128::from(*n));
            dated += i128::from(*n);
        }
        add(
            Segment::Fee { era: None },
            i128::from(cell.billable_requests) - dated,
        );
        for row in &cell.lanes {
            for (unit, n) in &row.cur {
                add(
                    Segment::Unit {
                        lane: String::from(&*row.lane),
                        unit: unit.clone(),
                        era: era_tag(row.cohort()),
                    },
                    n.micros(),
                );
            }
        }
    }
    out
}

fn moved(
    before: &BTreeMap<CellKey, i128>,
    after: &BTreeMap<CellKey, i128>,
) -> BTreeMap<CellKey, i128> {
    let mut delta = after.clone();
    for (key, n) in before {
        *delta.entry(key.clone()).or_default() -= *n;
    }
    delta.retain(|_, n| *n != 0);
    delta
}

fn pending(g: &GovState) -> BTreeMap<MeterIdentity, MeterDelta> {
    let mut rows = BTreeMap::new();
    for (identity, counts) in g.pending_metering.drain() {
        if !counts.is_zero() {
            rows.insert(identity, MeterDelta::from(&counts));
        }
    }
    rows
}

fn buckets_of(charge: &FeeCharge) -> BTreeSet<String> {
    charge
        .cells
        .iter()
        .map(|(bucket, _)| String::from(bucket.as_str()))
        .collect()
}

/// The one tail of `built`, of event `event`.
fn only(built: Vec<Built>, event: TailEvent) -> MoneyTail {
    assert_eq!(built.len(), 1, "one tail: {built:?}");
    let Built { event: seen, tail } = built.into_iter().next().expect("one tail");
    assert_eq!(seen, event);
    tail.expect("the tail was built")
}

#[tokio::test]
async fn the_fold_of_the_tails_the_seam_built_equals_the_cells_and_meters_today_s_seam_applied() {
    let r = rig().await;
    let capture = seam::capture();
    let flat = FeeRefund::CallerStatus;
    let plane = || FeeRefund::PlaneFeeUnits(Arc::from(vec![FEE_CLASS]));
    let mut tails: Vec<MoneyTail> = Vec::new();
    let mut ends: Vec<(u64, MoneyTail, BTreeMap<String, Count>)> = Vec::new();
    let before_meters = pending(&r.g);
    assert!(before_meters.is_empty(), "a fresh accumulator");

    // Unit 1: ordinary, answered 2xx, fractional usage (#81) on the pooled chain.
    let one = admit(&r, 1, "", LANE, flat.clone());
    let buckets = buckets_of(&one);
    assert_eq!(
        buckets.len(),
        3,
        "the key's, the group's and the pool's buckets"
    );
    let before = BTreeMap::new();
    // Designer ruling (M10-RT-FINDINGS B): the admission's charge is in memory only; it rides
    // the unit's ONE end tail, netted with every refund and release of the unit.
    assert!(
        capture.take().is_empty(),
        "an admission builds no tail before its unit ends"
    );
    let _ = r
        .money
        .checkpoint(&ctx(1), &[micros(0, 1_500_000), micros(1, 1)]);
    assert!(
        capture.take().is_empty(),
        "a running report publishes nothing"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 1 });
    assert_eq!(
        build::fee_count(&tail, one.cells[0].0.as_str(), one.cells[0].1),
        1,
        "the admission's fee, carried by its end"
    );
    ends.push((
        1,
        tail.clone(),
        counts(&[("widgets", "1.5"), ("gadgets", "0.000001")]),
    ));
    tails.push(tail);

    // Unit 2: admitted, its far end dialled, answered 502: the fee is refunded, the request kept.
    admit(&r, 2, "", LANE, flat.clone());
    assert!(capture.take().is_empty(), "in memory only");
    r.money.settle_end_as(UnitKey::new(2), end(502, false));
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 2 });
    for (bucket, window) in &one.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            0,
            "charged and refunded in ONE tail: net zero"
        );
        let requests = CellKey {
            bucket: String::from(bucket.as_str()),
            window: *window,
            segment: Segment::Requests,
        };
        assert!(
            tail.cells().any(|(key, n)| *key == requests && *n == 1),
            "the request is kept"
        );
    }
    ends.push((2, tail.clone(), BTreeMap::new()));
    tails.push(tail);

    // Unit 3: refused after admission with nothing spent: its request released, its fee refunded.
    // Net at its end: the request and the fee it was charged come back in the same step, so the
    // unit moves nothing and builds no tail at all (a crash at any point bills nothing).
    admit(&r, 3, "", LANE, flat.clone());
    assert!(capture.take().is_empty(), "in memory only");
    r.money.settle_end_as(UnitKey::new(3), end(403, true));
    assert!(
        capture.take().is_empty(),
        "released and refunded at its end: net nothing, no tail"
    );

    // Unit 4: a plane-fee unit: its fee is a `per_request` unit on the plane's fee lane; the plane
    // reported the fee unit, so it is kept, and usage.
    let set = plane_set();
    let four = admit(&r, 4, &set, &set, plane());
    assert!(four.fee_lane().is_some(), "the plane's fee lane");
    assert!(capture.take().is_empty(), "in memory only");
    let _ = r
        .money
        .checkpoint(&ctx(4), &[whole(0, 2), whole(FEE_CLASS, 1)]);
    r.money.settle_end(UnitKey::new(4), 200);
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 4 });
    assert_eq!(
        build::fee_count(&tail, four.cells[0].0.as_str(), four.cells[0].1),
        1,
        "the plane fee unit, carried by its end"
    );
    ends.push((4, tail.clone(), counts(&[("widgets", "2")])));
    tails.push(tail);

    // Unit 5: a plane-fee unit that reported no fee unit: its plane fee unit is given back.
    admit(&r, 5, &set, &set, plane());
    assert!(capture.take().is_empty(), "in memory only");
    r.money.settle_end(UnitKey::new(5), 200);
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 5 });
    for (bucket, window) in &four.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            0,
            "charged and given back in ONE tail"
        );
    }
    ends.push((5, tail.clone(), BTreeMap::new()));
    tails.push(tail);

    // Unit 6: a held session with three cumulative reports; the end bills the last, once.
    admit(&r, 6, "", LANE, flat.clone());
    assert!(capture.take().is_empty(), "in memory only");
    r.money.session_opened(&ctx(6)).expect("a session");
    let quiet = held(&r.g, &buckets);
    let reports = [1_000_000u64, 2_500_000, 4_000_000];
    let mut cursor = SessionCursor::new();
    let mut deltas = Vec::new();
    for amount in reports {
        let _ = r.money.checkpoint(&ctx(6), &[micros(0, amount)]);
        assert!(
            capture.take().is_empty(),
            "a running report publishes nothing"
        );
        let cumulative = BTreeMap::from([(
            "widgets".to_string(),
            Count::from_stored(i128::from(amount), 6).expect("exact"),
        )]);
        deltas.push(cursor.advance(&cumulative).expect("cumulative"));
    }
    assert_eq!(held(&r.g, &buckets), quiet, "running reports moved no cell");
    assert_eq!(
        deltas,
        vec![
            counts(&[("widgets", "1")]),
            counts(&[("widgets", "1.5")]),
            counts(&[("widgets", "1.5")]),
        ],
        "each report tails only its delta"
    );
    r.money.session_ended(&ctx(6));
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 6 });
    for (_, units) in build::unit_counts(&tail) {
        let units: BTreeMap<String, Count> = units
            .into_iter()
            .map(|(unit, n)| (unit, Count::from_micros(n)))
            .collect();
        assert_eq!(
            &units,
            cursor.tailed(),
            "the deltas sum to the billed session"
        );
    }
    ends.push((6, tail.clone(), counts(&[("widgets", "4")])));
    tails.push(tail);
    // The unit finishes at its settlement: the admission's net charge rides that tail.
    r.money.settle_end(UnitKey::new(6), 200);
    let settled = only(capture.take(), TailEvent::UnitEnd { unit: 6 });
    assert_eq!(
        build::fee_count(&settled, one.cells[0].0.as_str(), one.cells[0].1),
        1,
        "the session's fee, carried when its unit finishes"
    );
    assert!(
        build::unit_counts(&settled).is_empty(),
        "no usage: the session end billed it"
    );
    tails.push(settled);

    // Unit 7: counts served in another dated rate era, outside any unit end: a tail of its own.
    let other = RawRateEra::entry(7, EntryId([3; 12]));
    r.g.record_counts_served_in_era(
        &r.cost,
        &r.key,
        "",
        LANE,
        Some("widget-works"),
        &counts(&[("widgets", "0.25")]),
        NOW,
        other,
    )
    .expect("accrued");
    tails.push(only(capture.take(), TailEvent::Alone));

    let mut buckets = buckets;
    buckets.extend(buckets_of(&four));
    let applied = moved(&before, &held(&r.g, &buckets));
    let batch = fold(tails.iter()).expect("the tails fold");
    let folded: BTreeMap<CellKey, i128> = batch.cells().map(|(k, n)| (k.clone(), n)).collect();
    assert_eq!(
        folded, applied,
        "the tails are exactly the published cell deltas"
    );
    let eras: BTreeSet<Option<String>> = folded
        .keys()
        .filter_map(|key| match &key.segment {
            Segment::Unit { era, .. } => Some(era.clone()),
            _ => None,
        })
        .collect();
    assert!(eras.len() >= 2, "dated eras kept apart: {eras:?}");

    let meters: BTreeMap<MeterIdentity, MeterDelta> = batch
        .meters()
        .map(|(identity, delta)| (identity.clone(), delta.clone()))
        .collect();
    assert_eq!(
        meters,
        pending(&r.g),
        "the tails are exactly today's metering accrual"
    );
    assert!(!meters.is_empty());

    // Ruling 5: every unit end's tail states, on every bucket it names, exactly its line's usage.
    for (unit, tail, line) in &ends {
        for (cell, units) in build::unit_counts(tail) {
            let units: BTreeMap<String, Count> = units
                .into_iter()
                .map(|(unit, n)| (unit, Count::from_micros(n)))
                .collect();
            assert_eq!(&units, line, "unit {unit} on {cell:?}");
        }
        if !line.is_empty() {
            assert_eq!(
                build::unit_counts(tail).len(),
                3,
                "unit {unit}: every chain bucket"
            );
        }
    }
}

#[tokio::test]
async fn a_clamped_refund_or_release_emits_what_was_applied_nothing() {
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 1, "", LANE, FeeRefund::CallerStatus);
    let buckets = buckets_of(&charge);
    let _ = capture.take();
    // Charged in memory: one fee on every cell the charge reached.
    let charged = held(&r.g, &buckets);
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&tails_of(&r.g, &buckets), bucket.as_str(), *window),
            1,
            "the admission charged the fee on {bucket:?}"
        );
    }
    r.money.settle_end_as(UnitKey::new(1), end(503, false));
    let refunded = only(capture.take(), TailEvent::UnitEnd { unit: 1 });
    let after = held(&r.g, &buckets);
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&refunded, bucket.as_str(), *window),
            0,
            "charged and refunded in its ONE end tail"
        );
        // The refund was APPLIED on this cell: its fee went from 1 to 0 in memory.
        assert_eq!(
            build::fee_count(&tails_of(&r.g, &buckets), bucket.as_str(), *window),
            0,
            "the refund took the fee back on {bucket:?}"
        );
    }
    // Per cell, the refund moved exactly the fee the admission charged there (-1 each).
    let given_back = moved(&charged, &after);
    let mut expected = BTreeMap::new();
    for (bucket, window) in &charge.cells {
        let fee: BTreeMap<CellKey, i128> = charged
            .iter()
            .filter(|(key, _)| {
                key.bucket == bucket.as_str()
                    && key.window == *window
                    && matches!(key.segment, Segment::Fee { .. })
            })
            .map(|(key, n)| (key.clone(), -*n))
            .collect();
        assert!(!fee.is_empty(), "a fee charged on {bucket:?}");
        expected.extend(fee);
    }
    assert_eq!(
        given_back, expected,
        "the refund gave back, cell by cell, exactly the fee charged"
    );
    let folded: BTreeMap<CellKey, i128> = fold(std::iter::once(&refunded))
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    assert_eq!(
        folded,
        moved(&BTreeMap::new(), &after),
        "the end tail is the unit's net effect on every cell"
    );

    // The fee is already back: a second refund changes no cell, and its tail is nothing.
    let before = held(&r.g, &buckets);
    r.g.refund_charge(&charge);
    assert_eq!(held(&r.g, &buckets), before, "the refund clamped");
    assert!(capture.take().is_empty(), "a clamped refund emits nothing");

    // A release applies once; the second finds no request to give back.
    r.g.release_request(&charge);
    let released = only(capture.take(), TailEvent::Alone);
    let applied = moved(&before, &held(&r.g, &buckets));
    let folded: BTreeMap<CellKey, i128> = fold(std::iter::once(&released))
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    assert_eq!(folded, applied);
    let before = held(&r.g, &buckets);
    r.g.release_request(&charge);
    assert_eq!(held(&r.g, &buckets), before, "the release clamped");
    assert!(capture.take().is_empty(), "a clamped release emits nothing");
}

/// DESIGNER RULING (M10-RT-FINDINGS point B): a unit's tail is appended when it FINISHES and
/// carries its NET result; the admission-time fee is in memory only. A request admitted with a fee
/// that ends refused (502: fee refunded, request kept) builds exactly ONE tail, at its end, whose
/// fee nets to zero: no positive fee tail ever reaches the outbox. Nothing at all is built between
/// its admission and its end, so a crash there loses the fee accrual (memory only) and never bills
/// it. A request refused unspent (403: request released and fee refunded) nets to nothing and
/// builds no tail.
#[tokio::test]
async fn a_request_admitted_with_a_fee_that_ends_refused_emits_one_net_tail_and_nothing_before() {
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 1, "", LANE, FeeRefund::CallerStatus);
    let buckets = buckets_of(&charge);
    let before = BTreeMap::new();
    assert!(
        capture.take().is_empty(),
        "admitted, not ended: nothing to seal, so a crash here bills no fee"
    );
    assert!(
        build::fee_count(
            &tails_of(&r.g, &buckets),
            charge.cells[0].0.as_str(),
            charge.cells[0].1
        ) > 0,
        "the fee is charged in memory (admission limits see it)"
    );
    r.money.settle_end_as(UnitKey::new(1), end(502, false));
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail for the whole unit: {built:?}");
    let tail = only(built, TailEvent::UnitEnd { unit: 1 });
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            0,
            "the fee nets to zero in that one tail"
        );
        let requests = CellKey {
            bucket: String::from(bucket.as_str()),
            window: *window,
            segment: Segment::Requests,
        };
        assert!(
            tail.cells().any(|(key, n)| *key == requests && *n == 1),
            "the request is kept"
        );
    }
    let folded: BTreeMap<CellKey, i128> = fold(std::iter::once(&tail))
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    assert_eq!(
        folded,
        moved(&before, &held(&r.g, &buckets)),
        "the one tail is the unit's net effect on the cells"
    );

    admit(&r, 2, "", LANE, FeeRefund::CallerStatus);
    assert!(capture.take().is_empty(), "in memory only");
    r.money.settle_end_as(UnitKey::new(2), end(403, true));
    assert!(
        capture.take().is_empty(),
        "refused unspent: released and refunded at its end, net nothing, no tail"
    );
}

/// A RESERVED ADMISSION DROPPED UNADOPTED (finding 2 of the net-at-end check): a reservation holds
/// the admission's grant and a fee participation; once its parent ended it is the admission's last
/// holder. Dropped outside any unit end (expired, returned), its participation's refund and the
/// admission's charge are released together: ONE tail-only item, netted (the fee is refunded, the
/// request kept), never a positive charge tail and a separate refund tail.
#[tokio::test]
async fn a_reservation_dropped_after_its_parent_ended_nets_the_admission_into_one_tail() {
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 1, "", LANE, FeeRefund::CallerStatus);
    let reservation = r
        .money
        .reserve_admission(UnitKey::new(1), &r.key)
        .expect("a live parent reserves its admission");
    r.money.settle_end_as(UnitKey::new(1), end(503, false));
    assert!(
        capture.take().is_empty(),
        "the admission lives on in its reservation: nothing before it ends"
    );
    drop(reservation);
    let built = capture.take();
    assert_eq!(
        built.len(),
        1,
        "ONE tail for the admission's end: {built:?}"
    );
    let tail = only(built, TailEvent::Alone);
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            0,
            "charged and refunded in that one tail"
        );
        let requests = CellKey {
            bucket: String::from(bucket.as_str()),
            window: *window,
            segment: Segment::Requests,
        };
        assert!(
            tail.cells().any(|(key, n)| *key == requests && *n == 1),
            "the request is kept"
        );
    }
}

/// A GRANT WITH A HOLDER THAT OUTLIVES ITS UNIT'S END (the native slot's admitted request, a
/// node entry, a listener's pending admission): the admission's charge is reported by the end of
/// its LAST unit, inside that unit's end, ONCE (`AdmitGrant::end_charge_in_tail`); the holder's
/// later drop reports nothing more. ONE UnitEnd tail carries the fee; no Alone tail follows.
#[tokio::test]
async fn a_grant_held_past_its_unit_s_end_reports_its_charge_once_inside_that_end() {
    let r = rig().await;
    let capture = seam::capture();
    let grant = Arc::new(r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted"));
    let charge = grant.charge().clone();
    let outliving = Arc::clone(&grant);
    r.money.open_admitted(
        UnitKey::new(1),
        UnitMoney {
            key: r.key.clone(),
            cost: r.cost.clone(),
            member_set: String::new(),
            lane: LANE.into(),
            classes: Arc::from(vec!["widgets".to_string(), "gadgets".to_string()]),
            arrived: NOW,
            fee: FeeRefund::CallerStatus,
            charge: Default::default(),
        },
        grant,
    );
    assert!(capture.take().is_empty(), "in memory only");
    r.money.settle_end(UnitKey::new(1), 200);
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail at the unit's end: {built:?}");
    let tail = only(built, TailEvent::UnitEnd { unit: 1 });
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            1,
            "the fee rides the unit's end tail"
        );
    }
    drop(outliving);
    assert!(
        capture.take().is_empty(),
        "the outliving holder's drop reports nothing more"
    );
}

/// A grant whose end never reports it (a rollback, an abandoned admission) reports its charge at
/// its drop, once; a second `end_charge_in_tail` reports nothing.
#[tokio::test]
async fn a_grant_reports_its_charge_once_at_its_end_or_else_at_its_drop() {
    let r = rig().await;
    let capture = seam::capture();
    let grant = r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let charge = grant.charge().clone();
    drop(grant);
    let tail = only(capture.take(), TailEvent::Alone);
    assert_eq!(
        build::fee_count(&tail, charge.cells[0].0.as_str(), charge.cells[0].1),
        1,
        "no end reported it: the drop does, once"
    );

    let grant = r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let end = seam::unit_end(5);
    grant.end_charge_in_tail();
    grant.end_charge_in_tail();
    drop(end);
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 5 });
    assert_eq!(
        build::fee_count(&tail, charge.cells[0].0.as_str(), charge.cells[0].1),
        1,
        "reported once by its end"
    );
    drop(grant);
    assert!(
        capture.take().is_empty(),
        "the drop skips a reported charge"
    );
}

/// DESIGNER RULING on finding (1): an ORDINARY unit (not a held session) cancelled after usage
/// bills its cancel in memory as today, but its tail waits for the unit's settlement: exactly ONE
/// tail, at the settle, carrying the usage and the netted fee; nothing at the cancel (a crash in
/// between loses that accrual, which the contract allows). The cells are today's.
#[tokio::test]
async fn an_ordinary_unit_cancelled_after_usage_emits_one_tail_at_its_settle_and_nothing_at_cancel()
{
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 1, "", LANE, FeeRefund::CallerStatus);
    let buckets = buckets_of(&charge);
    let before = BTreeMap::new();
    let _ = r
        .money
        .checkpoint(&ctx(1), &[micros(0, 1_500_000), micros(1, 1)]);
    let bill = CancelBill {
        cause: busbar_contract::caps::ReasonCode::ClientGone,
        disposition: busbar_contract::plane::codes::CANCEL_OK_PARTIAL,
        far_end_answered: true,
        streamed: true,
        billed: vec![
            (0, Count::from_micros(2_000_000)),
            (1, Count::from_micros(1)),
        ],
        unread: None,
    };
    r.money.cancelled(&ctx(1), &bill);
    assert!(
        capture.take().is_empty(),
        "an ordinary unit's cancel builds no tail: it waits for the settle"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail for the unit: {built:?}");
    let tail = only(built, TailEvent::UnitEnd { unit: 1 });
    for (cell, units) in build::unit_counts(&tail) {
        let units: BTreeMap<String, Count> = units
            .into_iter()
            .map(|(unit, n)| (unit, Count::from_micros(n)))
            .collect();
        assert_eq!(
            units,
            counts(&[("widgets", "2"), ("gadgets", "0.000001")]),
            "the cancel's usage on {cell:?}"
        );
    }
    assert_eq!(build::unit_counts(&tail).len(), 3, "every chain bucket");
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            1,
            "the fee, netted, in the same tail"
        );
    }
    let folded: BTreeMap<CellKey, i128> = fold(std::iter::once(&tail))
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    assert_eq!(
        folded,
        moved(&before, &held(&r.g, &buckets)),
        "the one tail is the unit's effect on the cells"
    );
}

/// The cells `buckets` hold now, as one tail (for reading the in-memory fee with `fee_count`).
fn tails_of(g: &GovState, buckets: &BTreeSet<String>) -> MoneyTail {
    let mut tail = MoneyTail::new();
    for (key, n) in held(g, buckets) {
        tail.add_cell(key, n).expect("a cell");
    }
    tail
}

#[tokio::test]
async fn a_request_admitted_with_a_fee_that_ends_refused_emits_one_net_tail_and_nothing_before() {
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 1, "", LANE, FeeRefund::CallerStatus);
    let buckets = buckets_of(&charge);
    let before = BTreeMap::new();
    assert!(
        capture.take().is_empty(),
        "admitted, not ended: nothing to seal, so a crash here bills no fee"
    );
    assert!(
        build::fee_count(
            &tails_of(&r.g, &buckets),
            charge.cells[0].0.as_str(),
            charge.cells[0].1
        ) > 0,
        "the fee is charged in memory (admission limits see it)"
    );
    r.money.settle_end_as(UnitKey::new(1), end(502, false));
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail for the whole unit: {built:?}");
    let tail = only(built, TailEvent::UnitEnd { unit: 1 });
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            0,
            "the fee nets to zero in that one tail"
        );
        let requests = CellKey {
            bucket: String::from(bucket.as_str()),
            window: *window,
            segment: Segment::Requests,
        };
        assert!(
            tail.cells().any(|(key, n)| *key == requests && *n == 1),
            "the request is kept"
        );
    }
    let folded: BTreeMap<CellKey, i128> = fold(std::iter::once(&tail))
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    assert_eq!(
        folded,
        moved(&before, &held(&r.g, &buckets)),
        "the one tail is the unit's net effect on the cells"
    );

    admit(&r, 2, "", LANE, FeeRefund::CallerStatus);
    assert!(capture.take().is_empty(), "in memory only");
    r.money.settle_end_as(UnitKey::new(2), end(403, true));
    assert!(
        capture.take().is_empty(),
        "refused unspent: released and refunded at its end, net nothing, no tail"
    );
}

/// A GRANT WITH A HOLDER THAT OUTLIVES ITS UNIT'S END (the native slot's admitted request, a
/// node entry, a listener's pending admission): the admission's charge is reported by the end of
/// its LAST unit, inside that unit's end, ONCE (`AdmitGrant::end_charge_in_tail`); the holder's
/// later drop reports nothing more. ONE UnitEnd tail carries the fee; no Alone tail follows.
#[tokio::test]
async fn a_grant_held_past_its_unit_s_end_reports_its_charge_once_inside_that_end() {
    let r = rig().await;
    let capture = seam::capture();
    let grant = Arc::new(r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted"));
    let charge = grant.charge().clone();
    let outliving = Arc::clone(&grant);
    r.money.open_admitted(
        UnitKey::new(1),
        UnitMoney {
            key: r.key.clone(),
            cost: r.cost.clone(),
            member_set: String::new(),
            lane: LANE.into(),
            classes: Arc::from(vec!["widgets".to_string(), "gadgets".to_string()]),
            arrived: NOW,
            fee: FeeRefund::CallerStatus,
            charge: Default::default(),
        },
        grant,
    );
    assert!(capture.take().is_empty(), "in memory only");
    r.money.settle_end(UnitKey::new(1), 200);
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail at the unit's end: {built:?}");
    let tail = only(built, TailEvent::UnitEnd { unit: 1 });
    for (bucket, window) in &charge.cells {
        assert_eq!(
            build::fee_count(&tail, bucket.as_str(), *window),
            1,
            "the fee rides the unit's end tail"
        );
    }
    drop(outliving);
    assert!(
        capture.take().is_empty(),
        "the outliving holder's drop reports nothing more"
    );
}

/// A grant whose end never reports it (a rollback, an abandoned admission) reports its charge at
/// its drop, once; a second `end_charge_in_tail` reports nothing.
#[tokio::test]
async fn a_grant_reports_its_charge_once_at_its_end_or_else_at_its_drop() {
    let r = rig().await;
    let capture = seam::capture();
    let grant = r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let charge = grant.charge().clone();
    drop(grant);
    let tail = only(capture.take(), TailEvent::Alone);
    assert_eq!(
        build::fee_count(&tail, charge.cells[0].0.as_str(), charge.cells[0].1),
        1,
        "no end reported it: the drop does, once"
    );

    let grant = r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let end = seam::unit_end(5);
    grant.end_charge_in_tail();
    grant.end_charge_in_tail();
    drop(end);
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 5 });
    assert_eq!(
        build::fee_count(&tail, charge.cells[0].0.as_str(), charge.cells[0].1),
        1,
        "reported once by its end"
    );
    drop(grant);
    assert!(
        capture.take().is_empty(),
        "the drop skips a reported charge"
    );
}

/// The cells `buckets` hold now, as one tail (for reading the in-memory fee with `fee_count`).
fn tails_of(g: &GovState, buckets: &BTreeSet<String>) -> MoneyTail {
    let mut tail = MoneyTail::new();
    for (key, n) in held(g, buckets) {
        tail.add_cell(key, n).expect("a cell");
    }
    tail
}

#[test]
fn a_session_cursor_tails_deltas_and_refuses_a_lowered_class() {
    let mut cursor = SessionCursor::new();
    assert_eq!(
        cursor.advance(&counts(&[("widgets", "2"), ("gadgets", "0.5")])),
        Ok(counts(&[("widgets", "2"), ("gadgets", "0.5")]))
    );
    assert_eq!(
        cursor.advance(&counts(&[("widgets", "2"), ("gadgets", "0.75")])),
        Ok(counts(&[("gadgets", "0.25")]))
    );
    let held = cursor.clone();
    assert!(cursor.advance(&counts(&[("widgets", "1")])).is_err());
    assert_eq!(cursor, held, "a refused report leaves the cursor as it was");
    assert_eq!(
        cursor.advance(&counts(&[("widgets", "3"), ("gadgets", "0.75")])),
        Ok(counts(&[("widgets", "1")]))
    );
}
