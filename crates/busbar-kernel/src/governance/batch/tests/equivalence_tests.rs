// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B1 equivalence: for a scripted run of units driven through today's entry points (admit,
//! settle, settle in another dated era, meter the request, refund the fee, release the request),
//! the fold of the units' tails moves exactly the cells today's in-memory budget cells hold and the
//! metering rows today's pending accumulator holds. The tails are built here by hand from each
//! unit's own facts, as the seam (B2) will build them.

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::exact_debt::{ExactUsageDelta, SegmentedUsage};
use crate::governance::{
    cohort_tag, metering_bucket, BudgetEra, FeeCharge, GovState, MeterIdentity, VirtualKey,
};
use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};
use std::collections::BTreeMap;

const NOW: u64 = 1_700_000_000;
const LANE: &str = "widget-lane";
const PROVIDER: &str = "widget-works";
const GROUP: &str = "widgets";
const KEY: &str = "vk_widgets";

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

fn cost() -> CostBasis {
    let limits = vec![LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Requests,
        amount: 1_000_000,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }];
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits,
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(None, 0, &groups)
}

fn key() -> VirtualKey {
    VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    }
}

/// The stored era of a cohort: its tag, or `None` for the undated legacy-zero cohort.
fn era_of(era: BudgetEra) -> Option<String> {
    (era != BudgetEra::from(0)).then(|| cohort_tag(era))
}

fn at(bucket: &str, window: u64, segment: Segment) -> CellKey {
    CellKey {
        bucket: bucket.into(),
        window,
        segment,
    }
}

/// Admission: one request and one flat fee on every cell the charge reached.
fn admitted(tail: &mut MoneyTail, charge: &FeeCharge) {
    assert!(charge.fee_lane().is_none(), "the flat fee base");
    for (bucket, window) in &charge.cells {
        tail.add_cell(at(bucket.as_str(), *window, Segment::Requests), 1)
            .unwrap();
        let fee = Segment::Fee {
            era: era_of(charge.era),
        };
        tail.add_cell(at(bucket.as_str(), *window, fee), 1).unwrap();
    }
}

/// A non-2xx refund: the fee given back on every cell the charge reached.
fn refunded(tail: &mut MoneyTail, charge: &FeeCharge) {
    for (bucket, window) in &charge.cells {
        let fee = Segment::Fee {
            era: era_of(charge.era),
        };
        tail.add_cell(at(bucket.as_str(), *window, fee), -1)
            .unwrap();
    }
}

/// A released request: the admission count given back on every cell the charge reached.
fn released(tail: &mut MoneyTail, charge: &FeeCharge) {
    for (bucket, window) in &charge.cells {
        tail.add_cell(at(bucket.as_str(), *window, Segment::Requests), -1)
            .unwrap();
    }
}

/// Settlement: each unit's exact count on the lane, in the unit's cohort, on every chain target.
fn settled(
    tail: &mut MoneyTail,
    targets: &FeeCharge,
    era: RawRateEra,
    units: &BTreeMap<String, Count>,
) {
    for (bucket, window) in &targets.cells {
        for (unit, n) in units {
            let segment = Segment::Unit {
                lane: LANE.into(),
                unit: unit.clone(),
                era: era_of(BudgetEra::at(era, NOW)),
            };
            tail.add_cell(at(bucket.as_str(), *window, segment), n.micros())
                .unwrap();
        }
    }
}

/// The metering row today's accrual files the key's counts under, on this lane and provider.
fn meter_row(era: RawRateEra) -> MeterIdentity {
    MeterIdentity {
        common: (
            KEY.into(),
            metering_bucket(NOW),
            LANE.into(),
            PROVIDER.into(),
            era.effective_from,
            GROUP.into(),
            era.entry_id
                .map(|id| id.metering_version())
                .unwrap_or_default(),
        ),
        role: None,
    }
}

fn metered(tail: &mut MoneyTail, era: RawRateEra, requests: u64, units: &BTreeMap<String, Count>) {
    tail.add_meter(
        meter_row(era),
        MeterDelta {
            pricing: None,
            requests,
            usage_units: units.clone(),
        },
    )
    .unwrap();
}

fn counts(pairs: &[(&str, &str)]) -> BTreeMap<String, Count> {
    pairs
        .iter()
        .map(|(unit, n)| (unit.to_string(), Count::parse(n).expect("an exact count")))
        .collect()
}

#[tokio::test]
async fn the_fold_of_scripted_units_equals_today_s_cells_and_meters() {
    let g = gov().await;
    let cost = cost();
    let key = key();
    let mut tails = Vec::new();

    // Unit 1: admitted, settled with fractional counts (#81), its request metered.
    let one = g.try_admit(&cost, &key, "", NOW).expect("admits");
    let first = one.charge().clone();
    let units = counts(&[("widgets", "1.5"), ("gadgets", "0.000001")]);
    g.record_counts_settled(&cost, &key, &one, "", LANE, Some(PROVIDER), &units, NOW)
        .unwrap();
    g.record_lane_counts_in_era(&key, LANE, Some(PROVIDER), &units, NOW, first.raw_era())
        .unwrap();
    let mut tail = MoneyTail::new();
    admitted(&mut tail, &first);
    settled(&mut tail, &first, first.raw_era(), &units);
    metered(&mut tail, first.raw_era(), 0, &units);
    metered(&mut tail, first.raw_era(), 1, &BTreeMap::new());
    tails.push(tail);

    // Unit 2: admitted, settled, then refunded (a non-2xx answer): its fee nets away.
    let two = g.try_admit(&cost, &key, "", NOW).expect("admits");
    let charge = two.charge().clone();
    let units = counts(&[("widgets", "2.25")]);
    g.record_counts_settled(&cost, &key, &two, "", LANE, Some(PROVIDER), &units, NOW)
        .unwrap();
    g.refund_charge(&charge);
    let mut tail = MoneyTail::new();
    admitted(&mut tail, &charge);
    settled(&mut tail, &charge, charge.raw_era(), &units);
    refunded(&mut tail, &charge);
    metered(&mut tail, charge.raw_era(), 0, &units);
    tails.push(tail);

    // Unit 3: counts served in another dated rate era: kept apart from the first era.
    let other = RawRateEra::entry(7, EntryId([3; 12]));
    let units = counts(&[("widgets", "0.25"), ("gadgets", "3")]);
    g.record_counts_served_in_era(&cost, &key, "", LANE, Some(PROVIDER), &units, NOW, other)
        .unwrap();
    let mut tail = MoneyTail::new();
    settled(&mut tail, &first, other, &units);
    metered(&mut tail, other, 0, &units);
    tails.push(tail);

    // Unit 4: admitted, then its request released: the admission count nets away.
    let four = g.try_admit(&cost, &key, "", NOW).expect("admits");
    let charge = four.charge().clone();
    g.release_request(&charge);
    let mut tail = MoneyTail::new();
    admitted(&mut tail, &charge);
    released(&mut tail, &charge);
    tails.push(tail);

    let batch = fold(tails.iter()).expect("the units fold");

    // Today's cells: each chain bucket's plain and dated rows, as the flusher would send them,
    // segmented as `SegmentedUsage` segments them.
    let mut today: BTreeMap<CellKey, i128> = BTreeMap::new();
    for (bucket, _) in &first.cells {
        let cells = g.budget.read(bucket.as_str());
        let cell = &cells[bucket.as_str()];
        let plain = ExactUsageDelta::of(cell, false);
        let dated = ExactUsageDelta::of(cell, true);
        let segments = SegmentedUsage::of(&plain, &dated).expect("today's rows segment");
        for (segment, count) in &segments.0 {
            if *count != 0 {
                today.insert(
                    at(bucket.as_str(), cell.window_start, Segment::from(segment)),
                    *count,
                );
            }
        }
    }
    let ours: BTreeMap<CellKey, i128> = batch.cells().map(|(k, n)| (k.clone(), n)).collect();
    assert_eq!(ours, today, "the fold moves exactly today's cells");

    // The script reached every kind of cell.
    let group_cell = first
        .cells
        .iter()
        .find(|(bucket, _)| bucket.as_str().starts_with("group:"))
        .expect("the group's bucket was charged");
    let (bucket, window) = (group_cell.0.as_str(), group_cell.1);
    // Three admissions, one released; three fees, one refunded.
    assert_eq!(batch.cell(&at(bucket, window, Segment::Requests)), 2);
    assert_eq!(
        batch.cell(&at(
            bucket,
            window,
            Segment::Fee {
                era: era_of(first.era)
            }
        )),
        2
    );
    let widgets = |raw| Segment::Unit {
        lane: LANE.into(),
        unit: "widgets".into(),
        era: era_of(BudgetEra::at(raw, NOW)),
    };
    assert_eq!(
        batch.cell(&at(bucket, window, widgets(first.raw_era()))),
        Count::parse("3.75").unwrap().micros()
    );
    assert_eq!(
        batch.cell(&at(bucket, window, widgets(other))),
        Count::parse("0.25").unwrap().micros()
    );

    // Today's metering rows.
    let mut pending: BTreeMap<MeterIdentity, MeterDelta> = BTreeMap::new();
    for (identity, counts) in g.pending_metering.drain() {
        if !counts.is_zero() {
            pending.insert(identity, MeterDelta::from(&counts));
        }
    }
    let ours: BTreeMap<MeterIdentity, MeterDelta> = batch
        .meters()
        .map(|(identity, delta)| (identity.clone(), delta.clone()))
        .collect();
    assert_eq!(
        ours, pending,
        "the fold moves exactly today's metering rows"
    );
    assert_eq!(ours.len(), 2, "one row per dated era");

    // The tails survive their encoding: the fold of the decoded tails is the same batch.
    let decoded: Vec<MoneyTail> = tails
        .iter()
        .map(|tail| {
            let mut bytes = Vec::new();
            tail.encode_into(&mut bytes).unwrap();
            MoneyTail::decode(&bytes).unwrap()
        })
        .collect();
    assert_eq!(fold(decoded.iter()).unwrap(), batch);
}
