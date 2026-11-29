// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B1: the money fold is pure, exact, era-preserving and order-independent.

use super::*;
use crate::governance::batch::tail::Segment;
use crate::governance::{cohort_tag, metering_bucket, BudgetEra};
use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

const NOW: u64 = 1_700_000_000;

fn era_a() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(RawRateEra::legacy(5), NOW)))
}

fn era_b() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(
        RawRateEra::entry(7, EntryId([3; 12])),
        NOW,
    )))
}

fn key(bucket: &str, segment: Segment) -> CellKey {
    CellKey {
        bucket: bucket.into(),
        window: 86_400 * 19_675,
        segment,
    }
}

fn widgets(era: Option<String>) -> Segment {
    Segment::Unit {
        lane: "widget-lane".into(),
        unit: "widgets".into(),
        era,
    }
}

fn micros(text: &str) -> i128 {
    Count::parse(text).expect("an exact count").micros()
}

fn identity(key_id: &str) -> MeterIdentity {
    MeterIdentity {
        common: (
            key_id.into(),
            metering_bucket(NOW),
            "widget-lane".into(),
            "widget-works".into(),
            5,
            "widget-group".into(),
            String::new(),
        ),
        role: None,
    }
}

fn tail(cells: &[(CellKey, i128)], meters: &[(&str, u64, &str)]) -> MoneyTail {
    let mut tail = MoneyTail::new();
    for (key, delta) in cells {
        tail.add_cell(key.clone(), *delta).unwrap();
    }
    for (key_id, requests, widgets) in meters {
        let mut usage_units = BTreeMap::new();
        if !widgets.is_empty() {
            usage_units.insert("widgets".into(), Count::parse(widgets).unwrap());
        }
        tail.add_meter(
            identity(key_id),
            MeterDelta {
                pricing: None,
                requests: *requests,
                usage_units,
            },
        )
        .unwrap();
    }
    tail
}

/// A small table of unit tails: admissions, fractional settlements in two eras, a refund, a
/// release, two buckets, two keys' metering rows.
fn table() -> Vec<MoneyTail> {
    let group = "group:widgets@day";
    let own = "vk_widgets";
    vec![
        tail(
            &[
                (key(group, Segment::Requests), 1),
                (key(group, Segment::Fee { era: era_a() }), 1),
                (key(own, Segment::Requests), 1),
            ],
            &[("vk_widgets", 1, "")],
        ),
        tail(
            &[
                (key(group, widgets(era_a())), micros("1.000001")),
                (key(own, widgets(era_a())), micros("1.000001")),
            ],
            &[("vk_widgets", 0, "1.000001")],
        ),
        tail(
            &[(key(group, widgets(era_b())), micros("0.333333"))],
            &[("vk_gadgets", 0, "0.333333")],
        ),
        tail(&[(key(group, Segment::Fee { era: era_a() }), -1)], &[]),
        tail(
            &[
                (key(group, Segment::Requests), 1),
                (key(group, Segment::Fee { era: era_a() }), 1),
            ],
            &[("vk_widgets", 1, "0.000001")],
        ),
        tail(&[(key(group, Segment::Requests), -1)], &[]),
        tail(&[(key(own, widgets(None)), micros("2.5"))], &[]),
    ]
}

fn folded(tails: &[MoneyTail]) -> MoneyBatch {
    fold(tails.iter()).expect("the table folds")
}

#[test]
fn the_fold_of_nothing_is_empty() {
    let batch = folded(&[]);
    assert!(batch.is_empty());
    assert_eq!(batch, MoneyBatch::default());
}

#[test]
fn the_fold_is_order_independent() {
    let tails = table();
    let forward = folded(&tails);
    let mut reversed = tails.clone();
    reversed.reverse();
    assert_eq!(folded(&reversed), forward);
    // Every rotation, and every swap of two neighbours.
    for turn in 1..tails.len() {
        let mut rotated = tails.clone();
        rotated.rotate_left(turn);
        assert_eq!(folded(&rotated), forward, "rotation {turn}");
    }
    for at in 0..tails.len() - 1 {
        let mut swapped = tails.clone();
        swapped.swap(at, at + 1);
        assert_eq!(folded(&swapped), forward, "swap at {at}");
    }
}

#[test]
fn the_fold_of_a_split_range_is_the_merge_of_its_parts() {
    let tails = table();
    let whole = folded(&tails);
    for cut in 0..=tails.len() {
        let mut head = folded(&tails[..cut]);
        head.merge(&folded(&tails[cut..])).unwrap();
        assert_eq!(head, whole, "split at {cut}");
        // Merging is commutative too.
        let mut tail_first = folded(&tails[cut..]);
        tail_first.merge(&folded(&tails[..cut])).unwrap();
        assert_eq!(tail_first, whole, "split at {cut}, tail first");
    }
    // Associative: three parts, either grouping.
    let (a, b, c) = (
        folded(&tails[..2]),
        folded(&tails[2..5]),
        folded(&tails[5..]),
    );
    let mut left = a.clone();
    left.merge(&b).unwrap();
    left.merge(&c).unwrap();
    let mut right = b.clone();
    right.merge(&c).unwrap();
    let mut grouped = a;
    grouped.merge(&right).unwrap();
    assert_eq!(left, whole);
    assert_eq!(grouped, whole);
}

#[test]
fn fractional_counts_stay_exact() {
    let group = "group:widgets@day";
    let tails: Vec<MoneyTail> = (0..1_000)
        .map(|_| tail(&[(key(group, widgets(era_a())), micros("0.000001"))], &[]))
        .collect();
    let batch = folded(&tails);
    assert_eq!(batch.cell(&key(group, widgets(era_a()))), micros("0.001"));
    let thirds = folded(&[
        tail(&[(key(group, widgets(era_a())), micros("0.333333"))], &[]),
        tail(&[(key(group, widgets(era_a())), micros("0.333333"))], &[]),
        tail(&[(key(group, widgets(era_a())), micros("0.333334"))], &[]),
    ]);
    assert_eq!(thirds.cell(&key(group, widgets(era_a()))), micros("1"));
}

#[test]
fn dated_eras_are_kept_apart() {
    let batch = folded(&table());
    let group = "group:widgets@day";
    assert_eq!(
        batch.cell(&key(group, widgets(era_a()))),
        micros("1.000001")
    );
    assert_eq!(
        batch.cell(&key(group, widgets(era_b()))),
        micros("0.333333")
    );
    assert_eq!(batch.cell(&key(group, widgets(None))), 0);
    assert_eq!(batch.cell(&key("vk_widgets", widgets(None))), micros("2.5"));
    assert_eq!(
        batch.cell(&key("vk_widgets", widgets(era_a()))),
        micros("1.000001")
    );
    let units = batch
        .cells()
        .filter(|(key, _)| key.bucket == group && matches!(key.segment, Segment::Unit { .. }))
        .count();
    assert_eq!(units, 2, "one cell per era");
}

#[test]
fn refunds_net_and_a_netted_cell_is_not_written() {
    let batch = folded(&table());
    let group = "group:widgets@day";
    // Two admissions, one released: one request. Two fees, one refunded: one fee.
    assert_eq!(batch.cell(&key(group, Segment::Requests)), 1);
    assert_eq!(batch.cell(&key(group, Segment::Fee { era: era_a() })), 1);
    let sum = batch.cell_sum(&key(group, Segment::Requests));
    assert_eq!((sum.credit(), sum.debit(), sum.net()), (2, -1, 1));

    let netted = folded(&[
        tail(&[(key(group, Segment::Requests), 1)], &[]),
        tail(&[(key(group, Segment::Requests), -1)], &[]),
    ]);
    assert_eq!(netted.cells().count(), 0, "a netted cell is not written");
    assert!(netted.is_empty());
}

#[test]
fn metering_rows_sum_per_identity() {
    let batch = folded(&table());
    let rows: Vec<_> = batch.meters().collect();
    assert_eq!(rows.len(), 2);
    let (_, gadgets) = rows
        .iter()
        .find(|(id, _)| id.common.0 == "vk_gadgets")
        .unwrap();
    assert_eq!(gadgets.requests, 0);
    assert_eq!(
        gadgets.usage_units["widgets"],
        Count::parse("0.333333").unwrap()
    );
    let (_, widgets) = rows
        .iter()
        .find(|(id, _)| id.common.0 == "vk_widgets")
        .unwrap();
    assert_eq!(widgets.requests, 2);
    assert_eq!(
        widgets.usage_units["widgets"],
        Count::parse("1.000002").unwrap()
    );
}

#[test]
fn an_overflow_is_refused_in_every_order_and_changes_nothing() {
    let group = "group:widgets@day";
    let cell = key(group, Segment::Requests);
    let max = tail(&[(cell.clone(), i128::MAX)], &[]);
    let one = tail(&[(cell.clone(), 1)], &[]);
    let back = tail(&[(cell.clone(), -1)], &[]);
    // Credits past the range overflow whatever debits sit between them.
    for order in [
        vec![&max, &one, &back],
        vec![&max, &back, &one],
        vec![&back, &max, &one],
        vec![&one, &back, &max],
    ] {
        assert_eq!(
            fold(order.into_iter()),
            Err(FoldError::CellOverflow(cell.clone()))
        );
    }
    let min = tail(&[(cell.clone(), i128::MIN)], &[]);
    assert_eq!(
        fold([&min, &back].into_iter()),
        Err(FoldError::CellOverflow(cell.clone()))
    );
    // The largest credit and the largest debit net exactly.
    let batch = fold([&max, &min].into_iter()).unwrap();
    assert_eq!(batch.cell(&cell), -1);

    // A refused tail changes nothing, its other cells included.
    let mut batch = fold([&max].into_iter()).unwrap();
    let before = batch.clone();
    let both = tail(
        &[(key("vk_widgets", Segment::Requests), 1), (cell.clone(), 1)],
        &[],
    );
    assert_eq!(
        batch.add_tail(&both),
        Err(FoldError::CellOverflow(cell.clone()))
    );
    assert_eq!(batch, before);
    let mut merged = before.clone();
    assert_eq!(
        merged.merge(&fold([&one].into_iter()).unwrap()),
        Err(FoldError::CellOverflow(cell))
    );
    assert_eq!(merged, before);
}

#[test]
fn a_metering_overflow_is_refused_and_changes_nothing() {
    let id = identity("vk_widgets");
    let big = |requests| {
        let mut tail = MoneyTail::new();
        tail.add_meter(
            id.clone(),
            MeterDelta {
                pricing: None,
                requests,
                usage_units: BTreeMap::new(),
            },
        )
        .unwrap();
        tail
    };
    let (max, one) = (big(u64::MAX), big(1));
    let mut batch = fold([&max].into_iter()).unwrap();
    let before = batch.clone();
    assert_eq!(
        batch.add_tail(&one),
        Err(FoldError::Meter(Box::new(id.clone()), CountError::Overflow))
    );
    assert_eq!(batch, before);
    assert_eq!(
        fold([&one, &max].into_iter()),
        Err(FoldError::Meter(Box::new(id), CountError::Overflow))
    );
}

/// B2E (a held session's SIGNED remainder, money/B2-dev): a metering class may be negative and may
/// net to zero across a range. The fold keeps a negative class as it is, drops a class that nets
/// to zero, and drops a row that then counts nothing.
#[test]
fn a_session_remainder_of_minus_three_widgets_folds_to_a_minus_three_row_and_a_netted_class_leaves()
{
    let row = |micros: i128, requests: u64| MeterDelta {
        pricing: None,
        requests,
        usage_units: BTreeMap::from([("widgets".to_owned(), Count::from_micros(micros))]),
    };
    let id = identity("vk-session");
    let batch = |delta: MeterDelta| MoneyBatch {
        cells: BTreeMap::new(),
        meters: BTreeMap::from([(id.clone(), delta)]),
    };

    // The remainder alone: a -3 widgets row.
    let remainder = batch(row(-3_000_000, 0));
    assert_eq!(
        remainder.meters[&id].usage_units["widgets"],
        Count::from_micros(-3_000_000)
    );
    // Running 5 widgets (1 request) and the remainder: 2 widgets, exact.
    let mut both = batch(row(5_000_000, 1));
    both.merge(&remainder).unwrap();
    assert_eq!(both.meters[&id].requests, 1);
    assert_eq!(
        both.meters[&id].usage_units["widgets"],
        Count::from_micros(2_000_000)
    );
    // A remainder returning every published widget: the class leaves, the request stays.
    let mut returned = batch(row(5_000_000, 1));
    returned.merge(&batch(row(-5_000_000, 0))).unwrap();
    assert_eq!(returned.meters[&id].requests, 1);
    assert!(
        returned.meters[&id].usage_units.is_empty(),
        "a class that nets to zero leaves the row"
    );
    // A row that then counts nothing leaves the batch.
    let mut nothing = batch(row(5_000_000, 0));
    nothing.merge(&batch(row(-5_000_000, 0))).unwrap();
    assert!(
        nothing.meters.is_empty(),
        "a row that nets to nothing leaves"
    );
    assert!(nothing.is_empty());
}
