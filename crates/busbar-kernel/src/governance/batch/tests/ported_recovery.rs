// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from the recovery suites deleted at D3/D4: governance/tests/recovery_tests.rs,
//! exact_debt_recovery_math_tests.rs, raw_recovery_tests.rs, ordinary_flush_unknown_cases.rs
//! (MONEY-COLD-PATH-DELETION section 4, rows 1-4, 9, 10, 13, 21).
//!
//! Kept money assertions, against the fold, the tail and the node's own rows in a real Store:
//! - math:23 and recovery:526: a negative era is never hidden by a positive aggregate;
//! - recovery:678: positives of one cell never release another cell's negatives;
//! - math:43: known days and the undated remainder stay disjoint (and sum to the plain view);
//! - math:100, :131, :142: counts beyond i64 stay exact, full-range eras stay paired;
//! - math:154: signed counts survive the stored encoding byte for byte;
//! - raw_recovery:7: the money's bytes are fixed by what it moves, never by submission order;
//! - ordinary_flush_unknown:60, :65 and recovery:514: an unknown outcome (a lost acknowledgement)
//!   re-drives the same rows and never duplicates the committed effect;
//! - ordinary_flush_unknown:73: a day-old carried batch resends and applies once;
//! - recovery:1480 and :1701 (a refund released only once, against what was charged): on the
//!   cold path a negative delta may land on a node whose own rows hold less than it (another
//!   node's, or a previous incarnation's, charge); the fleet total nets it once. RED on dev:
//!   per-node rows refuse a negative own total; green once node rows are SIGNED (binding rule;
//!   money/join3's node_cells).
//!
//! Dropped with their feature (no port): custody chains, first-sent time, receipt-age authority,
//! adoption and foreign reaffirmation, quiescence attestations, selected partitions (ruling (a)),
//! dated-refund capacity between days (corrections: C2X's `correction_candidate`).

use std::collections::BTreeMap;

use super::ported_support::*;
use crate::governance::batch::{fold, MoneyTail, OutboxItem, Segment};
use crate::off_path::governance::persistence::node_cells::{usage_ledger, Counter, UsageCell};

fn widgets(era: Option<String>) -> Segment {
    unit(LANE, "widgets", era)
}

#[test]
fn a_negative_era_is_never_hidden_by_a_positive_total() {
    let charged = tail_of(&[(cell(BUCKET, widgets(era_a())), micros("5"))]);
    let refunded = tail_of(&[(cell(BUCKET, widgets(era_b())), -micros("2"))]);
    for order in [
        vec![charged.clone(), refunded.clone()],
        vec![refunded.clone(), charged.clone()],
    ] {
        let batch = fold(order.iter()).expect("folds");
        assert_eq!(batch.cell(&cell(BUCKET, widgets(era_a()))), micros("5"));
        assert_eq!(
            batch.cell(&cell(BUCKET, widgets(era_b()))),
            -micros("2"),
            "the dependent negative era is its own cell, never netted into the positive total"
        );
        assert_eq!(batch.cells().count(), 2);
    }
}

#[test]
fn positives_of_one_cell_never_release_another_cell_s_negatives() {
    let a = cell(BUCKET, widgets(era_a()));
    let b = cell(BUCKET, widgets(era_b()));
    let tails = [
        tail_of(&[(a.clone(), micros("3"))]),
        tail_of(&[(b.clone(), -micros("2"))]),
        tail_of(&[(a.clone(), micros("4"))]),
    ];
    let batch = fold(tails.iter()).expect("folds");
    let held = batch.cell_sum(&b);
    assert_eq!(
        (held.credit(), held.debit()),
        (0, -micros("2")),
        "era b's negative stands alone"
    );
    assert_eq!(batch.cell(&a), micros("7"), "era a's positives are its own");
    let reversed: Vec<MoneyTail> = tails.iter().rev().cloned().collect();
    assert_eq!(
        fold(reversed.iter()).expect("folds"),
        batch,
        "order-independent"
    );
}

#[tokio::test]
async fn known_days_and_the_undated_remainder_stay_disjoint_in_the_stored_rows() {
    let store = crate::real_store::core().await;
    let tails = [
        tail_of(&[(cell(BUCKET, Segment::Fee { era: era_a() }), 2)]),
        tail_of(&[(cell(BUCKET, Segment::Fee { era: None }), 3)]),
        tail_of(&[(cell(BUCKET, Segment::Fee { era: era_b() }), 1)]),
    ];
    let mut node = Node::fresh(&store, 11);
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    let held = stored(&store, BUCKET).await;
    let day_a = era_a().unwrap();
    let day_b = era_b().unwrap();
    let billable = |era: Option<&str>| usage_ledger(&held, era).unwrap().billable_requests;
    assert_eq!(billable(Some(day_a.as_str())), 2, "era a's own day");
    assert_eq!(billable(Some(day_b.as_str())), 1, "era b's own day");
    assert_eq!(billable(Some("")), 3, "the undated remainder");
    assert_eq!(billable(None), 6, "the plain view is their sum");
}

#[tokio::test]
async fn counts_beyond_i64_stay_exact_and_full_range_eras_stay_paired() {
    let big = i128::from(i64::MAX) * 4 + 3;
    let charged = tail_of(&[
        (cell(BUCKET, widgets(era_a())), big),
        (cell(BUCKET, widgets(era_b())), big),
    ]);
    let cancelled = tail_of(&[(cell(BUCKET, widgets(era_a())), -(big - 1))]);
    let batch = fold([charged.clone(), cancelled].iter()).expect("folds");
    assert_eq!(
        batch.cell(&cell(BUCKET, widgets(era_a()))),
        1,
        "exact above i64"
    );
    assert_eq!(batch.cell(&cell(BUCKET, widgets(era_b()))), big);

    // The full-range total is written and read back exactly, both eras in one candidate.
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 12);
    assert_eq!(node.flush(&[charged]).await.unwrap(), Flushed::Applied);
    let held = stored(&store, BUCKET).await;
    let totals: Vec<i128> = held.values().copied().collect();
    assert_eq!(totals, vec![big, big], "both eras, exact: {held:?}");
}

#[test]
fn signed_counts_survive_the_stored_encoding_byte_for_byte() {
    let money = tail_of(&[
        (cell(BUCKET, Segment::Requests), -1),
        (cell(BUCKET, Segment::Fee { era: era_a() }), -1),
        (cell(BUCKET, widgets(era_b())), i128::MIN + 1),
        (cell(BUCKET, widgets(None)), i128::MAX),
    ]);
    let mut bytes = Vec::new();
    money.encode_into(&mut bytes).expect("encodes");
    assert_eq!(MoneyTail::decode(&bytes).expect("decodes"), money);
    let item = OutboxItem::line_with(Vec::<u8>::new(), &money).expect("carried");
    assert_eq!(item.tail().unwrap().as_bytes(), &bytes[..]);
    assert_eq!(item.tail().unwrap().decode().unwrap(), money);
}

#[test]
fn the_money_s_bytes_never_depend_on_the_order_it_was_submitted_in() {
    let facts = [
        (cell(KEY, Segment::Requests), 1),
        (cell(BUCKET, widgets(era_a())), micros("0.333333")),
        (cell(BUCKET, Segment::Fee { era: era_b() }), 1),
        (cell(POOL, widgets(None)), micros("2.5")),
    ];
    let forward = tail_of(&facts);
    let mut backward = facts.to_vec();
    backward.reverse();
    let backward = tail_of(&backward);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    forward.encode_into(&mut a).unwrap();
    backward.encode_into(&mut b).unwrap();
    assert_eq!(a, b, "one canonical encoding");
}

fn units(n: usize) -> Vec<MoneyTail> {
    (0..n)
        .map(|_| {
            tail_of(&[
                (cell(BUCKET, Segment::Requests), 1),
                (cell(BUCKET, widgets(era_a())), micros("1.000001")),
            ])
        })
        .collect()
}

#[tokio::test]
async fn an_unknown_outcome_re_drives_the_same_rows_and_never_duplicates_the_committed_effect() {
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 13);
    let first = units(3);
    node.lose_next_ack = true;
    assert_eq!(node.flush(&first).await.unwrap(), Flushed::AckLost);
    assert_eq!(stored(&store, BUCKET).await, expected(&first), "committed");
    assert_eq!(node.carried(), 3, "the writer does not know: it carries");

    // The re-drive conflicts on the head; the head read equals its target: applied, once.
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::AppliedByHeadRead);
    assert_eq!(node.carried(), 0);
    assert_eq!(
        stored(&store, BUCKET).await,
        expected(&first),
        "the unknown outcome added nothing"
    );

    // Fresh arrivals after it land once, on top.
    let fresh = units(2);
    assert_eq!(node.flush(&fresh).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, expected(&units(5)));
}

#[tokio::test]
async fn a_day_old_carried_batch_resends_and_applies_once() {
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 14);
    let yesterday = units(2);
    node.down = true;
    assert_eq!(node.flush(&yesterday).await.unwrap(), Flushed::Down);
    assert_eq!(
        stored(&store, BUCKET).await,
        BTreeMap::new(),
        "nothing sent"
    );

    // A day later the store is back: the carried batch goes first, with the day's new units.
    node.down = false;
    let today: Vec<MoneyTail> = (0..2)
        .map(|_| {
            let mut tail = MoneyTail::new();
            tail.add_cell(
                crate::governance::batch::CellKey {
                    bucket: BUCKET.into(),
                    window: WINDOW + 86_400,
                    segment: Segment::Requests,
                },
                1,
            )
            .unwrap();
            tail
        })
        .collect();
    assert_eq!(node.flush(&today).await.unwrap(), Flushed::Applied);
    assert_eq!(
        stored(&store, BUCKET).await,
        expected(&yesterday),
        "the day-old units, once"
    );
    let next_day = stored_at(&store, BUCKET, WINDOW + 86_400).await;
    let requests: i128 = next_day
        .iter()
        .filter(|(cell, _)| cell.counter == Counter::Requests)
        .map(|(_, n)| *n)
        .sum();
    assert_eq!(requests, 2, "today's units, once");
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, expected(&yesterday));
}

/// RED until node rows are SIGNED.
#[tokio::test]
async fn a_negative_delta_on_a_node_that_holds_less_nets_the_fleet_total_once() {
    let store = crate::real_store::core().await;
    let charged = tail_of(&[
        (cell(BUCKET, Segment::Requests), 1),
        (cell(BUCKET, widgets(era_a())), micros("100")),
    ]);
    let mut first = Node::fresh(&store, 15);
    assert_eq!(first.flush(&[charged]).await.unwrap(), Flushed::Applied);
    drop(first);

    // A fresh node (the restart, or another node) takes back 40 of the 100 widgets it never
    // charged itself: its own row goes below zero, the fleet total does not.
    let taken_back = tail_of(&[(cell(BUCKET, widgets(era_a())), -micros("40"))]);
    let mut second = Node::fresh(&store, 16);
    assert_eq!(
        second
            .flush(&[taken_back])
            .await
            .expect("a node's own row is signed: only the fleet total may not be negative"),
        Flushed::Applied
    );
    let held = stored(&store, BUCKET).await;
    let widgets_held: BTreeMap<UsageCell, i128> = held
        .into_iter()
        .filter(|(cell, _)| matches!(cell.counter, Counter::Unit(_)))
        .collect();
    assert_eq!(
        widgets_held.values().copied().collect::<Vec<_>>(),
        vec![micros("60")],
        "charged once, taken back once"
    );
}
