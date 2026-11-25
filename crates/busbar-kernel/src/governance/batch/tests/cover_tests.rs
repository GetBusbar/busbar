// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B2c: EVERY MONEY EVENT BUILDS ITS TAIL THROUGH THE SAME SEAM, not only the port's
//! buffered terminal (B2), ported onto the switch's cold path (designer 1A-switch RULING
//! 20:29/20:50: port, not retire). One test per event kind: a host measurement's terminal
//! hand-off, every refund shape (in place in the admission's dated cohort, the plane fee unit,
//! into a rolled window, the dated fee-unit refund, and each clamp), and the observed fee of a
//! native admission (fee debt). The selected-session money path is deleted
//! (DEL-SELECTED-SESSION), so no selected unit builds a tail here.
//!
//! With the capture on, each event builds EXACTLY ONE tail and the test spells its cells
//! (bucket, window, segment, exact count) out by hand; a clamp builds none. Uncaptured (the
//! switch has no dark mode: the seam always reports, and with no capture and no sink nobody
//! keeps a tail) the same script leaves exactly the cells the captured run left, and the old
//! path's totals, stated as literal numbers per bucket: the capture changes nothing it observes.
//! The cost basis names no rate card, so every unit here is unpriced: its count still rides the
//! tail (cost nothing, still limited).
//!
//! Declared from the batch tests module (`tests/mod.rs`), so every path is spelled from the crate
//! root.

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::build::era_tag;
use crate::governance::batch::seam::{self, Built, TailEvent};
use crate::governance::batch::{CellKey, MeterDelta, MoneyTail, Segment, TailError};
use crate::governance::fee_debt::{FeeDebtObserver, FeeDebtStatus};
use crate::governance::unit_checkpoint::UnitTarget;
use crate::governance::{
    metering_bucket, BudgetEra, FeeCharge, GovState, MeterIdentity, VirtualKey,
};
use crate::host_measurement::{
    MeasurementBinding, MeasurementContext, MeasurementRuntime, Refusal,
};
use busbar_contract::caps::KernelSeal;
use busbar_contract::count::Count;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::Caller;
use busbar_kernel_ledger::cost::{measurement_lane, RawRateEra, PER_REQUEST, PLANE_LANE_SEP};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const NOW: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const GROUP: &str = "widgets";
const POOL: &str = "widget-pool";
const KEY: &str = "vk_widgets";
const MEASURED_UNIT: u64 = 9;
const REFUSED_UNIT: u64 = 17;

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

/// A key in a group pooled under a parent group: three buckets (the key's, whose window never
/// rolls, and the group's and the pool's, which roll daily). No rate card: nothing is priced.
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

fn plane_set() -> String {
    format!("widgetplane{PLANE_LANE_SEP}gadgets")
}

async fn gov() -> Arc<GovState> {
    Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("native Store constructs"),
    )
}

fn counts(pairs: &[(&str, &str)]) -> BTreeMap<String, Count> {
    pairs
        .iter()
        .map(|(unit, n)| (unit.to_string(), Count::parse(n).expect("an exact count")))
        .collect()
}

/// Every segment the buckets' cells hold now, under each cell's window (as B2's seam tests read
/// them).
fn held<'a>(g: &GovState, buckets: impl IntoIterator<Item = &'a str>) -> BTreeMap<CellKey, i128> {
    let mut out: BTreeMap<CellKey, i128> = BTreeMap::new();
    for bucket in buckets {
        let cells = g.budget.read(bucket);
        let Some(cell) = cells.get(bucket) else {
            continue;
        };
        let window = cell.window_start;
        let mut add = |segment: Segment, n: i128| {
            if n != 0 {
                *out.entry(CellKey {
                    bucket: bucket.to_string(),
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

/// The pending metering rows, drained.
fn pending(g: &GovState) -> BTreeMap<MeterIdentity, MeterDelta> {
    let mut rows = BTreeMap::new();
    for (identity, counts) in g.pending_metering.drain() {
        if !counts.is_zero() {
            rows.insert(identity, MeterDelta::from(&counts));
        }
    }
    rows
}

/// The one tail of `built`, of event `event`.
fn only(built: Vec<Built>, event: TailEvent) -> MoneyTail {
    assert_eq!(built.len(), 1, "exactly one tail: {built:?}");
    let Built { event: seen, tail } = built.into_iter().next().expect("one tail");
    assert_eq!(seen, event);
    tail.expect("the tail was built")
}

fn cells_of(tail: &MoneyTail) -> BTreeMap<CellKey, i128> {
    tail.cells().map(|(key, n)| (key.clone(), *n)).collect()
}

fn meters_of(tail: &MoneyTail) -> BTreeMap<MeterIdentity, MeterDelta> {
    tail.meters()
        .map(|(identity, delta)| (identity.clone(), delta.clone()))
        .collect()
}

fn buckets_of(charge: &FeeCharge) -> BTreeSet<String> {
    charge
        .cells
        .iter()
        .map(|(bucket, _)| String::from(bucket.as_str()))
        .collect()
}

/// The fee segment a charge moves, and one fee in its counting (a whole request, or one plane
/// fee unit in micro-units).
fn fee_of(charge: &FeeCharge) -> (Segment, i128) {
    let era = era_tag(charge.era);
    match charge.fee_lane() {
        None => (Segment::Fee { era }, 1),
        Some(lane) => (
            Segment::Unit {
                lane: lane.to_string(),
                unit: PER_REQUEST.to_string(),
                era,
            },
            Count::ONE.micros(),
        ),
    }
}

/// `requests` requests and `fees` fees on every cell the charge reached, at the window it
/// landed on.
fn on_charged(charge: &FeeCharge, requests: i128, fees: i128) -> BTreeMap<CellKey, i128> {
    let (fee, one) = fee_of(charge);
    let mut cells = BTreeMap::new();
    for (bucket, window) in &charge.cells {
        let at = |segment: Segment| CellKey {
            bucket: String::from(bucket.as_str()),
            window: *window,
            segment,
        };
        if requests != 0 {
            cells.insert(at(Segment::Requests), requests);
        }
        if fees != 0 {
            cells.insert(at(fee.clone()), fees * one);
        }
    }
    cells
}

/// A lit run's check: the step built exactly one tail-only item of exactly `expected`, or
/// nothing when nothing is expected (a clamp).
fn alone(capture: &seam::Capture, at: &str, expected: BTreeMap<CellKey, i128>) {
    let built = capture.take();
    if expected.is_empty() {
        assert!(
            built.is_empty(),
            "{at}: nothing applied, nothing built: {built:?}"
        );
    } else {
        assert_eq!(cells_of(&only(built, TailEvent::Alone)), expected, "{at}");
    }
}

// ---- a host measurement ----------------------------------------------------------------------
//
// The switch measures with no unit custody (UNWIRE, SW-B3/SW-HOST): the terminal hand-off accrues
// its counts and its metering row in memory inside its unit's end
// (`GovState::accrue_measured_terminal`), so a bare governor measures.

fn meter_caller(seal: &KernelSeal) -> Caller {
    Caller::issue(seal, "widget-meter".into(), KindCode::Hook)
}

fn meter_binding(seal: &KernelSeal) -> MeasurementBinding {
    MeasurementBinding {
        caller: meter_caller(seal),
        statement_digest: [3; 32],
        classes: vec!["widgets".into(), "gadgets".into()],
    }
}

fn meter_context(seal: &KernelSeal) -> MeasurementContext {
    MeasurementContext::request(
        seal,
        MEASURED_UNIT,
        KEY.into(),
        GROUP.into(),
        vec![
            UnitTarget {
                bucket: KEY.into(),
                window: 0,
                group: None,
            },
            UnitTarget {
                bucket: POOL.into(),
                window: 0,
                group: Some(GROUP.into()),
            },
        ],
        NOW,
        RawRateEra::default(),
    )
    .expect("a request origin")
}

/// One request's measurement: a running report handed off, then the terminal.
fn measure(seal: &KernelSeal, g: &Arc<GovState>, quiet: impl Fn(&str)) {
    let runtime = MeasurementRuntime::new(seal, g.clone(), 1).expect("a runtime");
    let op = runtime
        .reserve(seal, meter_binding(seal), &meter_context(seal), 3)
        .expect("reserved under custody");
    op.capture(
        1,
        [
            (0, Count::parse("1.5").expect("exact")),
            (1, Count::from_micros(1)),
        ],
    )
    .expect("a report");
    op.released(false);
    quiet("a running hand-off moves no money");
    op.capture(
        2,
        [
            (0, Count::parse("2.5").expect("exact")),
            (1, Count::from_micros(1)),
        ],
    )
    .expect("a report");
    op.released(true);
}

#[tokio::test]
async fn a_host_measurement_emits_one_tail_beside_its_custody_hand_off_and_keeps_its_refusal() {
    let seal = crate::seal::acquire();
    let capture = seam::capture();
    // A refused measurement moves nothing: a runtime at its capacity refuses before any plugin
    // work (the old path's custody refusal is gone with custody; this is the refusal that stays).
    let bare = gov().await;
    let runtime = MeasurementRuntime::new(&seal, bare.clone(), 1).expect("a runtime");
    let place = runtime
        .reserve(&seal, meter_binding(&seal), &meter_context(&seal), 3)
        .expect("the one place");
    assert!(matches!(
        runtime.reserve(&seal, meter_binding(&seal), &meter_context(&seal), 4),
        Err(Refusal::Unavailable)
    ));
    drop(place);
    assert!(capture.take().is_empty(), "a refusal builds nothing");

    let lit = gov().await;
    measure(&seal, &lit, |at| {
        assert!(capture.take().is_empty(), "{at}");
    });
    let tail = only(
        capture.take(),
        TailEvent::UnitEnd {
            unit: MEASURED_UNIT,
        },
    );
    let caller = meter_caller(&seal);
    let lane = measurement_lane(caller.kind().word(), caller.namespace());
    let era = era_tag(BudgetEra::at(RawRateEra::default(), NOW));
    let mut expected = BTreeMap::new();
    for bucket in [KEY, POOL] {
        for (unit, n) in [("widgets", 2_500_000i128), ("gadgets", 1)] {
            expected.insert(
                CellKey {
                    bucket: bucket.into(),
                    window: 0,
                    segment: Segment::Unit {
                        lane: lane.clone(),
                        unit: unit.into(),
                        era: era.clone(),
                    },
                },
                n,
            );
        }
    }
    assert_eq!(
        cells_of(&tail),
        expected,
        "the last report's exact counts on every target"
    );
    assert_eq!(
        cells_of(&tail),
        held(&lit, [KEY, POOL]),
        "what the hand-off published"
    );
    let identity = MeterIdentity::from((
        KEY.to_string(),
        metering_bucket(NOW),
        lane.clone(),
        String::new(),
        0,
        GROUP.to_string(),
        String::new(),
    ));
    assert_eq!(
        meters_of(&tail),
        BTreeMap::from([(
            identity,
            MeterDelta {
                pricing: None,
                requests: 0,
                usage_units: counts(&[("widgets", "2.5"), ("gadgets", "0.000001")]),
            },
        )]),
        "the metering row the terminal's custody files: the lane as its member, no provider"
    );
    assert_eq!(
        pending(&lit),
        meters_of(&tail),
        "the switch accrues that row in memory beside the cells (no custody files it), and the \
         tail carries exactly it"
    );
    drop(capture);

    let dark = gov().await;
    measure(&seal, &dark, |_| {});
    assert_eq!(
        pending(&dark),
        meters_of(&tail),
        "uncaptured, the same metering row"
    );
    let capture = seam::capture();
    assert!(capture.take().is_empty(), "nothing is kept uncaptured");
    drop(capture);
    assert_eq!(
        held(&dark, [KEY, POOL]),
        expected,
        "the old path's hand-off, literal: 2.5 widgets and one micro-gadget on both targets"
    );
    assert_eq!(
        held(&dark, [KEY, POOL]),
        held(&lit, [KEY, POOL]),
        "the capture changes nothing it observes"
    );
}

// ---- refunds ---------------------------------------------------------------------------------

/// Every refund shape `GovState::refund_charge` applies, with its clamps; `seen` is told each
/// step's expected tail. Answers every bucket touched.
fn refunds(
    g: &GovState,
    cost: &CostBasis,
    key: &VirtualKey,
    mut seen: impl FnMut(&str, BTreeMap<CellKey, i128>),
) -> (BTreeSet<String>, FeeCharge) {
    let mut buckets = BTreeSet::new();
    // In place, in the admission's dated cohort; the second refund finds nothing to take back.
    let admitted = g.try_admit(cost, key, "", NOW).expect("admitted");
    let a = admitted.charge().clone();
    seen("an admission: in memory only", BTreeMap::new());
    g.refund_charge(&a);
    seen("a refund in place", on_charged(&a, 0, -1));
    g.refund_charge(&a);
    seen("a clamped refund", BTreeMap::new());
    drop(admitted);
    seen("the admission ends: its charge", on_charged(&a, 1, 1));
    buckets.extend(buckets_of(&a));

    // The plane fee: one `per_request` unit on the plane's fee lane; then clamped.
    let set = plane_set();
    let admitted = g.try_admit(cost, key, &set, NOW).expect("admitted");
    let b = admitted.charge().clone();
    assert!(b.fee_lane().is_some(), "the plane's fee lane");
    seen("a plane admission: in memory only", BTreeMap::new());
    g.refund_charge(&b);
    seen("a plane fee refund", on_charged(&b, 0, -1));
    g.refund_charge(&b);
    seen("a clamped plane fee refund", BTreeMap::new());
    drop(admitted);
    seen("the plane admission ends: its charge", on_charged(&b, 1, 1));
    buckets.extend(buckets_of(&b));

    // Into rolled windows: admitted today, the daily windows roll tomorrow, then refunded.
    let today = g.try_admit(cost, key, "", NOW).expect("admitted");
    let c = today.charge().clone();
    seen("an admission: in memory only", BTreeMap::new());
    let tomorrow = g.try_admit(cost, key, "", NOW + DAY).expect("admitted");
    let next = tomorrow.charge().clone();
    seen("tomorrow's admission: in memory only", BTreeMap::new());
    g.refund_charge(&c);
    seen(
        "a refund into rolled windows, at the charged windows",
        on_charged(&c, 0, -1),
    );
    drop(today);
    seen(
        "the admission ends: its charge, at its own windows",
        on_charged(&c, 1, 1),
    );
    drop(tomorrow);
    seen("tomorrow's admission ends", on_charged(&next, 1, 1));
    buckets.extend(buckets_of(&c));
    buckets.extend(buckets_of(&next));
    (buckets, c)
}

#[tokio::test]
async fn every_refund_emits_one_tail_of_the_effect_applied_and_a_clamp_emits_none() {
    let (cost, key) = (cost(), key());
    let lit = gov().await;
    let capture = seam::capture();
    let (buckets, parked) = refunds(&lit, &cost, &key, |at, expected| {
        alone(&capture, at, expected)
    });
    let rolled = parked
        .cells
        .iter()
        .filter(|(bucket, window)| {
            lit.budget
                .read(bucket.as_str())
                .get(bucket.as_str())
                .is_some_and(|cell| cell.window_start > *window)
        })
        .count();
    assert!(rolled >= 1, "the daily windows rolled past the charged one");
    drop(capture);

    let dark = gov().await;
    let (_, parked) = refunds(&dark, &cost, &key, |_, _| {});
    let capture = seam::capture();
    assert!(capture.take().is_empty(), "nothing is kept uncaptured");
    drop(capture);
    // THE OLD PATH'S REFUNDS, LITERAL, per bucket (requests, flat fees, plane fee units): four
    // requests stand where no window rolled, with only tomorrow's flat fee (the two flat fees and
    // the plane fee unit were refunded); a rolled bucket's current window holds tomorrow's request
    // and fee alone.
    assert_eq!(
        by_bucket(&held(&dark, buckets.iter().map(String::as_str))),
        literal(&buckets, &rolled_past(&dark, &parked), (4, 1, 0), (1, 1, 0)),
        "the old path's refunds"
    );
    assert_eq!(
        held(&dark, buckets.iter().map(String::as_str)),
        held(&lit, buckets.iter().map(String::as_str)),
        "the capture changes nothing it observes"
    );
}

/// What each bucket's current window holds, comparable to literal totals: (requests, flat fees,
/// plane fee units in micro-units).
fn by_bucket(cells: &BTreeMap<CellKey, i128>) -> BTreeMap<String, (i128, i128, i128)> {
    let mut out: BTreeMap<String, (i128, i128, i128)> = BTreeMap::new();
    for (key, n) in cells {
        let at = out.entry(key.bucket.clone()).or_default();
        match &key.segment {
            Segment::Requests => at.0 += *n,
            Segment::Fee { .. } => at.1 += *n,
            Segment::Unit { unit, .. } if unit.as_str() == PER_REQUEST => at.2 += *n,
            Segment::Unit { .. } => {}
        }
    }
    out
}

/// The buckets whose window rolled past the one `charge` landed on.
fn rolled_past(g: &GovState, charge: &FeeCharge) -> BTreeSet<String> {
    charge
        .cells
        .iter()
        .filter(|(bucket, window)| {
            g.budget
                .read(bucket.as_str())
                .get(bucket.as_str())
                .is_some_and(|cell| cell.window_start > *window)
        })
        .map(|(bucket, _)| String::from(bucket.as_str()))
        .collect()
}

/// Literal totals per bucket: each of `rolled` holds `on_rolled`, every other bucket `kept`.
fn literal(
    buckets: &BTreeSet<String>,
    rolled: &BTreeSet<String>,
    kept: (i128, i128, i128),
    on_rolled: (i128, i128, i128),
) -> BTreeMap<String, (i128, i128, i128)> {
    buckets
        .iter()
        .map(|bucket| {
            let totals = if rolled.contains(bucket) {
                on_rolled
            } else {
                kept
            };
            (bucket.clone(), totals)
        })
        .collect()
}

/// The dated fee-unit refund (`refund_fee_unit_in_era`): in place in the named rate era's
/// cohort, clamped once nothing is left there, and into rolled windows. Answers every bucket
/// touched and the charge refunded into rolled windows.
fn fee_unit_refunds(
    g: &GovState,
    cost: &CostBasis,
    key: &VirtualKey,
    mut seen: impl FnMut(&str, BTreeMap<CellKey, i128>),
) -> (BTreeSet<String>, FeeCharge) {
    let set = plane_set();
    let mut buckets = BTreeSet::new();
    let admitted = g.try_admit(cost, key, &set, NOW).expect("admitted");
    let p = admitted.charge().clone();
    seen("a plane admission: in memory only", BTreeMap::new());
    g.refund_fee_unit_in_era(cost, key, &set, NOW, PER_REQUEST, Some(p.era.raw));
    seen("a dated fee unit refunded in place", on_charged(&p, 0, -1));
    g.refund_fee_unit_in_era(cost, key, &set, NOW, PER_REQUEST, Some(p.era.raw));
    seen("nothing left in that cohort: clamped", BTreeMap::new());
    drop(admitted);
    seen("the plane admission ends: its charge", on_charged(&p, 1, 1));
    buckets.extend(buckets_of(&p));

    let today = g.try_admit(cost, key, &set, NOW).expect("admitted");
    let q = today.charge().clone();
    seen("a plane admission: in memory only", BTreeMap::new());
    let tomorrow = g.try_admit(cost, key, &set, NOW + DAY).expect("admitted");
    let next = tomorrow.charge().clone();
    seen(
        "tomorrow's plane admission: in memory only",
        BTreeMap::new(),
    );
    g.refund_fee_unit_in_era(cost, key, &set, NOW, PER_REQUEST, Some(q.era.raw));
    seen(
        "parked under the rolled windows, in place on the key's",
        on_charged(&q, 0, -1),
    );
    drop(today);
    seen("the plane admission ends: its charge", on_charged(&q, 1, 1));
    drop(tomorrow);
    seen("tomorrow's plane admission ends", on_charged(&next, 1, 1));
    buckets.extend(buckets_of(&q));
    buckets.extend(buckets_of(&next));
    (buckets, q)
}

#[tokio::test]
async fn a_dated_fee_unit_refund_emits_the_cohort_it_took_back_and_a_clamp_emits_none() {
    let (cost, key) = (cost(), key());
    let lit = gov().await;
    let capture = seam::capture();
    let (buckets, _) = fee_unit_refunds(&lit, &cost, &key, |at, expected| {
        alone(&capture, at, expected)
    });
    drop(capture);

    let dark = gov().await;
    let (_, parked) = fee_unit_refunds(&dark, &cost, &key, |_, _| {});
    let capture = seam::capture();
    assert!(capture.take().is_empty(), "nothing is kept uncaptured");
    drop(capture);
    // THE OLD PATH'S FEE-UNIT REFUNDS, LITERAL, per bucket (requests, flat fees, plane fee units):
    // three requests and tomorrow's one plane fee unit where no window rolled (the two dated fee
    // units were taken back in place); a rolled bucket's current window holds tomorrow's request
    // and fee unit alone.
    assert_eq!(
        by_bucket(&held(&dark, buckets.iter().map(String::as_str))),
        literal(
            &buckets,
            &rolled_past(&dark, &parked),
            (3, 0, Count::ONE.micros()),
            (1, 0, Count::ONE.micros()),
        ),
        "the old path's fee-unit refunds"
    );
    assert_eq!(
        held(&dark, buckets.iter().map(String::as_str)),
        held(&lit, buckets.iter().map(String::as_str)),
        "the capture changes nothing it observes"
    );
}

// ---- fee debt (a native admission's observed fee) --------------------------------------------

fn source() -> busbar_contract::storage::StorageSource {
    crate::limits::process_admission::ProcessAdmission::new(0)
        .try_enter(crate::limits::process_admission::AdmissionClass::Data)
        .expect("a lease")
        .storage()
}

fn observed(
    g: &Arc<GovState>,
    cost: &CostBasis,
    key: &VirtualKey,
) -> (Arc<FeeDebtObserver>, FeeCharge) {
    let plan = cost.plan_chain(key).expect("a chain");
    let observer = FeeDebtObserver::reserve(g, &source()).expect("funded");
    let grant = match g.try_admit_observed(cost, key, "", NOW, Some(&plan), &observer) {
        Ok(grant) => grant,
        Err(_) => panic!("an observed admission"),
    };
    let charge = grant.charge().clone();
    (observer, charge)
}

/// The observed charge, its observed refund and release, and a refund that finds a foreign
/// incarnation on its first leg (that leg keeps its count). Answers every bucket touched and that
/// first leg's bucket.
fn fee_debt(
    g: &Arc<GovState>,
    cost: &CostBasis,
    key: &VirtualKey,
    mut seen: impl FnMut(&str, BTreeMap<CellKey, i128>),
) -> (BTreeSet<String>, String) {
    let (observer, a) = observed(g, cost, key);
    seen("an observed admission", on_charged(&a, 1, 1));
    g.refund_charge_observed(&a, Some(&observer));
    seen("an observed refund", on_charged(&a, 0, -1));
    g.release_request_observed(&a, Some(&observer));
    seen("an observed release", on_charged(&a, -1, 0));
    assert_ne!(observer.status(), FeeDebtStatus::Unresolved);

    let (observer, b) = observed(g, cost, key);
    seen("an observed admission", on_charged(&b, 1, 1));
    let (first, _) = &b.cells[0];
    g.budget
        .write(first.as_str())
        .get_mut(first.as_str())
        .expect("the charged cell")
        .fee_incarnation = 0;
    g.refund_charge_observed(&b, Some(&observer));
    let mut rest = on_charged(&b, 0, -1);
    rest.retain(|cell, _| cell.bucket != first.as_str());
    seen("a foreign incarnation keeps its count", rest);
    assert_eq!(observer.status(), FeeDebtStatus::Unresolved);
    let mut buckets = buckets_of(&a);
    buckets.extend(buckets_of(&b));
    (buckets, String::from(first.as_str()))
}

#[tokio::test]
async fn an_observed_fee_emits_one_tail_per_applied_mutation_and_none_for_a_foreign_cell() {
    let (cost, key) = (cost(), key());
    let lit = gov().await;
    let capture = seam::capture();
    let (buckets, _) = fee_debt(&lit, &cost, &key, |at, expected| {
        alone(&capture, at, expected)
    });
    drop(capture);

    let dark = gov().await;
    let (_, foreign) = fee_debt(&dark, &cost, &key, |_, _| {});
    let capture = seam::capture();
    assert!(capture.take().is_empty(), "nothing is kept uncaptured");
    drop(capture);
    // THE OLD PATH'S OBSERVED FEE, LITERAL, per bucket (requests, flat fees, plane fee units): the
    // first admission was refunded and released (nothing stands); the second's request stands on
    // every bucket and its fee only on the foreign-incarnation leg the refund could not take.
    assert_eq!(
        by_bucket(&held(&dark, buckets.iter().map(String::as_str))),
        literal(&buckets, &BTreeSet::from([foreign]), (1, 0, 0), (1, 1, 0)),
        "the old path's observed fee"
    );
    assert_eq!(
        held(&dark, buckets.iter().map(String::as_str)),
        held(&lit, buckets.iter().map(String::as_str)),
        "the capture changes nothing it observes"
    );
}

// ---- a refused tail --------------------------------------------------------------------------

#[test]
fn a_refused_add_is_handed_on_refused_and_counted_never_dropped() {
    let capture = seam::capture();
    // Inside a unit end: the refusal marks that unit's tail; a later report cannot clear it.
    let end = seam::unit_end(REFUSED_UNIT);
    seam::add(|_| Err(TailError::TooLarge));
    seam::add(|tail| {
        tail.add_cell(
            CellKey {
                bucket: KEY.into(),
                window: 0,
                segment: Segment::Requests,
            },
            1,
        )
    });
    drop(end);
    // With no unit end open: the refused report is a refused tail of its own.
    seam::add(|_| Err(TailError::Overflow));
    let built = capture.take();
    assert_eq!(
        built,
        vec![
            Built {
                event: TailEvent::UnitEnd { unit: REFUSED_UNIT },
                tail: Err(TailError::TooLarge),
            },
            Built {
                event: TailEvent::Alone,
                tail: Err(TailError::Overflow),
            },
        ],
        "each refused tail is handed on as refused, with its first refusal"
    );
    // The switch counts a refused tail where it is handed (the node's tail book,
    // root `durability::money_tails::TailBook::hand`, one per `Err`): both reach it refused.
    assert_eq!(
        built.iter().filter(|one| one.tail.is_err()).count(),
        2,
        "the switch's sink counts both"
    );
}
