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
use crate::governance::batch::{decode_range, fold, CellKey, MoneyTail, OutboxItem, Segment};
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

/// Yesterday's money: `n` units on the window before [`WINDOW`].
fn yesterday(n: usize) -> Vec<MoneyTail> {
    (0..n)
        .map(|_| {
            let at = |segment| CellKey {
                bucket: BUCKET.into(),
                window: WINDOW - 86_400,
                segment,
            };
            tail_of(&[
                (at(Segment::Requests), 1),
                (at(widgets(era_a())), micros("1.000001")),
            ])
        })
        .collect()
}

/// ordinary_flush_unknown:73 and metering_flush_custody:443/:472 (eight unknown outcomes, a
/// day-old body): a batch carrying yesterday's money whose first send applied with its answer
/// lost, then seven sends answered unknown, is resent as the IDENTICAL attempt each time and
/// applies once; the units that arrived meanwhile follow, once. The store's clock is the wall
/// clock here, so the attempt's own age is not backdated: what is a day old is the money (its
/// window); the age of the retained attempt is re-pointed at the switch (the real money commit).
#[tokio::test]
async fn a_day_old_batch_after_eight_unknown_outcomes_resends_the_identical_attempt_and_applies_once(
) {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 14);
    faults.script([Reply::Lost]);
    faults.script(std::iter::repeat(Reply::Unknown).take(7));
    assert_eq!(node.flush(&yesterday(2)).await.unwrap(), Flushed::Unknown);
    for _ in 0..7 {
        assert_eq!(
            node.flush(&units(1)).await.unwrap(),
            Flushed::Unknown,
            "an unknown outcome is resent, never replanned"
        );
    }
    let decided = node.flush(&[]).await.unwrap();
    assert!(
        matches!(decided, Flushed::Applied | Flushed::AppliedByHeadRead),
        "the ninth send replays the applied attempt: {decided:?}"
    );
    let sends = faults.sends.lock().unwrap().clone();
    assert_eq!(sends.len(), 9, "the first send and eight resends");
    assert!(
        sends.iter().all(|send| *send == sends[0]),
        "every resend is the identical attempt: {sends:?}"
    );
    assert_eq!(
        stored_at(&store, BUCKET, WINDOW - 86_400).await,
        expected(&yesterday(2)),
        "yesterday's units, once"
    );
    assert_eq!(node.carried(), 7, "today's arrivals waited");
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, expected(&units(7)));
    assert_eq!(
        stored_at(&store, BUCKET, WINDOW - 86_400).await,
        expected(&yesterday(2)),
        "nothing more on yesterday"
    );
}

fn requests(cells: &BTreeMap<UsageCell, i128>) -> i128 {
    cells
        .iter()
        .filter(|(cell, _)| cell.counter == Counter::Requests)
        .map(|(_, n)| *n)
        .sum()
}

fn requests_tail(n: i128) -> MoneyTail {
    tail_of(&[(cell(BUCKET, Segment::Requests), n)])
}

/// recovery_tests:526: a refund arriving while its charge's outcome is unknown nets once,
/// whether the charge had landed (answer lost) or not (nothing applied).
#[tokio::test]
async fn a_refund_arriving_while_its_charge_is_unknown_nets_once_whether_the_charge_landed_or_not()
{
    for first in [Reply::Lost, Reply::Unknown] {
        let (store, faults) = fault_store().await;
        let mut node = Node::fresh(&store, 31);
        faults.script([first]);
        assert_eq!(
            node.flush(&[requests_tail(7)]).await.unwrap(),
            Flushed::Unknown
        );
        let resent = node.flush(&[requests_tail(-3)]).await.unwrap();
        assert!(
            matches!(resent, Flushed::Applied | Flushed::AppliedByHeadRead),
            "{first:?}: the identical charge decides first: {resent:?}"
        );
        assert_eq!(
            requests(&stored(&store, BUCKET).await),
            7,
            "{first:?}: the charge, once; the refund waited behind it"
        );
        assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(
            requests(&stored(&store, BUCKET).await),
            4,
            "{first:?}: charged once, refunded once"
        );
    }
}

/// recovery_tests:678: two charges of unknown outcome and one refund of both end at zero, and no
/// read ever sees the bucket below zero.
#[tokio::test]
async fn two_unknown_charges_then_one_refund_end_at_zero() {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 32);
    faults.script([Reply::Lost, Reply::Unknown]);
    assert_eq!(
        node.flush(&[requests_tail(7)]).await.unwrap(),
        Flushed::Unknown
    );
    assert_eq!(
        node.flush(&[requests_tail(11)]).await.unwrap(),
        Flushed::Unknown
    );
    let resent = node.flush(&[requests_tail(-18)]).await.unwrap();
    assert!(matches!(
        resent,
        Flushed::Applied | Flushed::AppliedByHeadRead
    ));
    assert_eq!(requests(&stored(&store, BUCKET).await), 7);
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(
        requests(&stored(&store, BUCKET).await),
        0,
        "7 + 11 - 18, each once"
    );
    assert_eq!(node.carried(), 0);
}

/// root unit_checkpoint_tests:1322, restated under AUDIT-FINAL (CORRECT-NOW-MONEY 4.1-4.2): with
/// audit off a unit's money rides alone (a tail-only item; there is no line) and is charged once.
#[tokio::test]
async fn with_audit_off_each_unit_s_money_rides_alone_and_is_charged_once() {
    let money = units(3);
    let items: Vec<OutboxItem<Vec<u8>>> = money
        .iter()
        .enumerate()
        .map(|(mono, tail)| {
            OutboxItem::tail_only(mono as u64, tail)
                .expect("carried")
                .expect("it moves money")
        })
        .collect();
    let pulled = decode_range(&items, 0..0).expect("no line: the range covers every item");
    assert_eq!(pulled, money, "every unit, once, in order");
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 33);
    assert_eq!(node.flush(&pulled).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, expected(&money));
}

/// root unit_checkpoint_tests:1322: an unsigned (or refused) audit line changes nothing in the
/// bill: the money is the tail, never the line.
#[test]
fn an_unsigned_line_carries_its_unit_s_money_exactly_as_a_signed_one() {
    let money = units(3);
    let range = |line: &dyn Fn(usize) -> Vec<u8>| -> Vec<MoneyTail> {
        let items: Vec<OutboxItem<Vec<u8>>> = money
            .iter()
            .enumerate()
            .map(|(n, tail)| OutboxItem::line_with(line(n), tail).expect("carried"))
            .collect();
        decode_range(&items, 0..3).expect("decodes")
    };
    let signed = range(&|n| format!("signed line {n}").into_bytes());
    let unsigned = range(&|n| {
        if n == 1 {
            b"unsigned".to_vec()
        } else {
            format!("signed line {n}").into_bytes()
        }
    });
    assert_eq!(signed, money);
    assert_eq!(unsigned, signed, "the line's signature never moves money");
}

/// root unit_checkpoint_tests:1391: units piled up before a restart are charged once after it:
/// what was committed (including a batch whose answer was lost) exactly once, what never left
/// the process not at all (the published contract), and no later process adds anything.
#[tokio::test]
async fn units_piled_up_before_a_restart_are_charged_once_after_it() {
    let store = crate::real_store::core().await;
    let pile = units(300);
    let mut first = Node::fresh(&store, 34);
    assert_eq!(first.flush(&pile[..100]).await.unwrap(), Flushed::Applied);
    first.lose_next_ack = true;
    assert_eq!(
        first.flush(&pile[100..200]).await.unwrap(),
        Flushed::AckLost
    );
    drop(first); // dies before the re-drive; pile[200..] never left the process
    let committed = expected(&pile[..200]);
    for node in [35, 36] {
        let mut restarted = Node::fresh(&store, node);
        for _ in 0..3 {
            assert_eq!(restarted.flush(&[]).await.unwrap(), Flushed::Applied);
            assert_eq!(
                stored(&store, BUCKET).await,
                committed,
                "node {node}: the committed pile, once"
            );
        }
    }
}

/// Red on dev (unsigned node rows); green on money/join3 (signed node rows) and after.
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
