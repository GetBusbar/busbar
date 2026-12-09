// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B2c: EVERY MONEY EVENT BUILDS ITS TAIL THROUGH THE SAME SEAM, not only the port's
//! buffered terminal (B2), ported onto the switch's cold path (designer 1A-switch RULING
//! 20:29/20:50: port, not retire). One test per event kind: every refund shape (in place in the
//! admission's dated cohort, the plane fee unit, into a rolled window, the dated fee-unit refund,
//! and each clamp), and the observed fee of a native admission (fee debt). The selected-session
//! money path is deleted (DEL-SELECTED-SESSION), so no selected unit builds a tail here; the host
//! measurement runtime was never wired into production and is deleted, so neither does it.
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
use crate::governance::batch::{CellKey, MoneyTail, Segment, TailError};
use crate::governance::{FeeCharge, GovState, VirtualKey};
use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::{FeeUnits, PER_REQUEST, PER_SESSION, PLANE_LANE_SEP};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const NOW: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const GROUP: &str = "widgets";
const POOL: &str = "widget-pool";
const KEY: &str = "vk_widgets";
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

fn buckets_of(charge: &FeeCharge) -> BTreeSet<String> {
    charge
        .cells
        .iter()
        .map(|(bucket, _)| String::from(bucket.as_str()))
        .collect()
}

/// The fee segments a charge moves, each with one fee in its counting (a whole request, or one
/// plane fee unit in micro-units). Every admission here states no charges, so it charges EVERY fee
/// unit (reviewer 1 05:34 (1): `try_admit` and its kin charge every fee unit; no route is mounted,
/// so nothing narrows it, 75b52e72ec): the flat base's one fee, or, on a plane's fee lane, one
/// `per_request` AND one `per_session` (designer 1A 04:59 / 05:19 a1: admission counts one of
/// each charged unit).
fn fees_of(charge: &FeeCharge) -> Vec<(Segment, i128)> {
    assert_eq!(
        charge.fee_units(),
        FeeUnits::EVERY,
        "an admission stating no charges charges every fee unit"
    );
    let era = era_tag(charge.era);
    match charge.fee_lane() {
        None => vec![(Segment::Fee { era }, 1)],
        Some(lane) => [PER_REQUEST, PER_SESSION]
            .into_iter()
            .map(|unit| {
                (
                    Segment::Unit {
                        lane: lane.to_string(),
                        unit: unit.to_string(),
                        era: era.clone(),
                    },
                    Count::ONE.micros(),
                )
            })
            .collect(),
    }
}

/// `requests` requests and `fees` of each fee the charge took on every cell it reached, at the
/// window it landed on.
fn on_charged(charge: &FeeCharge, requests: i128, fees: i128) -> BTreeMap<CellKey, i128> {
    on_legs(charge, requests, fees, fees_of(charge))
}

/// `fees` of the charge's one plane fee unit `unit` alone (a dated fee-unit refund names one
/// unit) on every cell it reached, at the window it landed on.
fn on_unit(charge: &FeeCharge, unit: &str, fees: i128) -> BTreeMap<CellKey, i128> {
    let legs = fees_of(charge)
        .into_iter()
        .filter(|(segment, _)| matches!(segment, Segment::Unit { unit: u, .. } if u == unit))
        .collect::<Vec<_>>();
    assert_eq!(legs.len(), 1, "the charge took one {unit}");
    on_legs(charge, 0, fees, legs)
}

fn on_legs(
    charge: &FeeCharge,
    requests: i128,
    fees: i128,
    legs: Vec<(Segment, i128)>,
) -> BTreeMap<CellKey, i128> {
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
            for (fee, one) in &legs {
                cells.insert(at(fee.clone()), fees * one);
            }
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

    // The plane fee: one `per_request` and one `per_session` unit on the plane's fee lane (every
    // fee unit, reviewer 1 05:34 (1)); the refund gives back each leg (r1); then clamped.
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
    // THE OLD PATH'S REFUNDS, LITERAL, per bucket (requests, flat fees, plane `per_request` and
    // `per_session` units): four requests stand where no window rolled, with only tomorrow's flat
    // fee (the two flat fees and both plane fee units were refunded); a rolled bucket's current
    // window holds tomorrow's request and fee alone.
    assert_eq!(
        by_bucket(&held(&dark, buckets.iter().map(String::as_str))),
        literal(
            &buckets,
            &rolled_past(&dark, &parked),
            (4, 1, 0, 0),
            (1, 1, 0, 0),
        ),
        "the old path's refunds"
    );
    assert_eq!(
        held(&dark, buckets.iter().map(String::as_str)),
        held(&lit, buckets.iter().map(String::as_str)),
        "the capture changes nothing it observes"
    );
}

/// A bucket's literal totals: (requests, flat fees, plane `per_request` units and plane
/// `per_session` units, each in micro-units).
type Totals = (i128, i128, i128, i128);

/// What each bucket's current window holds, comparable to literal totals ([`Totals`]).
fn by_bucket(cells: &BTreeMap<CellKey, i128>) -> BTreeMap<String, Totals> {
    let mut out: BTreeMap<String, Totals> = BTreeMap::new();
    for (key, n) in cells {
        let at = out.entry(key.bucket.clone()).or_default();
        match &key.segment {
            Segment::Requests => at.0 += *n,
            Segment::Fee { .. } => at.1 += *n,
            Segment::Unit { unit, .. } if unit.as_str() == PER_REQUEST => at.2 += *n,
            Segment::Unit { unit, .. } if unit.as_str() == PER_SESSION => at.3 += *n,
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
    kept: Totals,
    on_rolled: Totals,
) -> BTreeMap<String, Totals> {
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
    seen(
        "a dated fee unit refunded in place",
        on_unit(&p, PER_REQUEST, -1),
    );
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
        on_unit(&q, PER_REQUEST, -1),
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
    // THE OLD PATH'S FEE-UNIT REFUNDS, LITERAL, per bucket (requests, flat fees, plane `per_request`
    // and `per_session` units): three requests, tomorrow's one `per_request` and all three
    // `per_session` units where no window rolled (the two dated `per_request` units were taken back
    // in place; a dated refund names one unit, so no `per_session` came back); a rolled bucket's
    // current window holds tomorrow's request and its two fee units alone.
    assert_eq!(
        by_bucket(&held(&dark, buckets.iter().map(String::as_str))),
        literal(
            &buckets,
            &rolled_past(&dark, &parked),
            (3, 0, Count::ONE.micros(), 3 * Count::ONE.micros()),
            (1, 0, Count::ONE.micros(), Count::ONE.micros()),
        ),
        "the old path's fee-unit refunds"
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
