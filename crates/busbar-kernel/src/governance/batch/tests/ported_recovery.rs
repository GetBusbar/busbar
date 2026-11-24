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
use crate::governance::batch::final_flush::commit::MoneyCommitError;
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
    let mut node = Node::fresh(&store, 11).await;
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
    let mut node = Node::fresh(&store, 12).await;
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

/// LITERAL: what `n` of [`units`] (or of [`yesterday`] in `window`) leave in the Store: `n` requests
/// and `n` x 1.000001 era-a widgets. Written out, never computed by the fold.
fn rows_of_units(window: u64, n: i128) -> BTreeMap<UsageCell, i128> {
    BTreeMap::from([
        (usage_at(BUCKET, window, "", Counter::Requests, None), n),
        (
            usage_at(
                BUCKET,
                window,
                LANE,
                Counter::Unit("widgets".into()),
                era_a(),
            ),
            n * 1_000_001,
        ),
    ])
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

/// THE REAL WRITER (MW): the batch applies and its reply is lost; the writer adopts nothing and
/// keeps the tails; the next tick re-drives the IDENTICAL retained attempt (same id, same bytes)
/// and the Store's answer to it adds nothing.
#[tokio::test]
async fn an_unknown_outcome_re_drives_the_same_rows_and_never_duplicates_the_committed_effect() {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 13).await;
    let taken = node.stored_head().await.expect("the take");
    let first = units(3);
    faults.script([Reply::Lost]);
    assert_eq!(node.flush(&first).await.unwrap(), Flushed::Uncertain);
    assert_eq!(
        stored(&store, BUCKET).await,
        rows_of_units(WINDOW, 3),
        "committed"
    );
    assert_eq!(node.carried(), 3, "the writer does not know: it holds them");
    assert_eq!(node.chunks(), 0, "nothing adopted in doubt");

    // The re-drive is the retained attempt; its answer applies nothing more.
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 1);
    assert_eq!(node.carried(), 0);
    let sends = faults.sends();
    assert_eq!(sends.len(), 2, "the first send and its re-drive");
    assert_eq!(sends[0], sends[1], "the identical attempt");
    assert_eq!(
        stored(&store, BUCKET).await,
        rows_of_units(WINDOW, 3),
        "the unknown outcome added nothing"
    );
    assert_eq!(node.stored_head().await.map(|w| w.seq), Some(taken.seq + 1));

    // Fresh arrivals after it land once, on top.
    let fresh = units(2);
    assert_eq!(node.flush(&fresh).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, rows_of_units(WINDOW, 5));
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
/// day-old body), against THE REAL WRITER: a batch carrying yesterday's money whose first send
/// applied with its answer lost, then seven sends answered unknown (nothing applied), is resent
/// by the writer as the IDENTICAL attempt each tick and applies once; the units that arrived
/// meanwhile wait behind it and follow in the same tick it decides, once. BOTH are a day old:
/// the money (yesterday's window) and the ATTEMPT (the runtime clock is paused and moved
/// 24 h + 1 s after the first send, as the source backdates its first send).
#[tokio::test(start_paused = true)]
async fn a_day_old_batch_after_eight_unknown_outcomes_resends_the_identical_attempt_and_applies_once(
) {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 14).await;
    faults.script([Reply::Lost]);
    faults.script(std::iter::repeat(Reply::Unknown).take(7));
    assert_eq!(node.flush(&yesterday(2)).await.unwrap(), Flushed::Uncertain);
    // The ATTEMPT is a day and a second old before it is resent (metering_flush_custody:489).
    tokio::time::advance(std::time::Duration::from_secs(24 * 60 * 60 + 1)).await;
    for _ in 0..7 {
        assert_eq!(
            node.flush(&units(1)).await.unwrap(),
            Flushed::Uncertain,
            "an unknown outcome is resent, never replanned"
        );
        assert_eq!(node.chunks(), 0, "nothing adopted in doubt");
    }
    assert_eq!(
        node.carried(),
        9,
        "yesterday's two and today's seven are held"
    );
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(
        node.chunks(),
        2,
        "the replayed attempt, then the batch of what waited"
    );
    let sends = faults.sends();
    assert_eq!(
        sends.len(),
        10,
        "the first send, eight resends, the next batch"
    );
    assert!(
        sends[..9].iter().all(|send| *send == sends[0]),
        "every resend is the identical attempt: {sends:?}"
    );
    assert_ne!(sends[9], sends[0], "what waited rides a new attempt");
    assert_eq!(
        stored_at(&store, BUCKET, WINDOW - 86_400).await,
        rows_of_units(WINDOW - 86_400, 2),
        "yesterday's units, once"
    );
    assert_eq!(node.carried(), 0);
    assert_eq!(stored(&store, BUCKET).await, rows_of_units(WINDOW, 7));
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(
        stored_at(&store, BUCKET, WINDOW - 86_400).await,
        rows_of_units(WINDOW - 86_400, 2),
        "nothing more on yesterday"
    );
    assert_eq!(stored(&store, BUCKET).await, rows_of_units(WINDOW, 7));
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
        let mut node = Node::fresh(&store, 31).await;
        faults.script([first]);
        assert_eq!(
            node.flush(&[requests_tail(7)]).await.unwrap(),
            Flushed::Uncertain
        );
        let landed = if first == Reply::Lost { 7 } else { 0 };
        assert_eq!(requests(&stored(&store, BUCKET).await), landed);
        // The refund arrives while the charge is in doubt: it waits behind the charge's
        // identical re-drive, which decides first; then the refund commits in its own batch.
        let decided = node.flush(&[requests_tail(-3)]).await.unwrap();
        assert_eq!(decided, Flushed::Applied, "{first:?}");
        assert_eq!(
            node.chunks(),
            2,
            "{first:?}: the charge's re-drive, then the refund"
        );
        let sends = faults.sends();
        assert_eq!(sends.len(), 3, "{first:?}: {sends:?}");
        assert_eq!(
            sends[0], sends[1],
            "{first:?}: the charge is re-driven identical"
        );
        let committed = &node.last.as_ref().unwrap().committed;
        assert_eq!(committed.len(), 2, "{first:?}: both tails committed");
        assert!(
            committed[0] < committed[1],
            "{first:?}: the charge commits before the refund"
        );
        assert_eq!(
            requests(&stored(&store, BUCKET).await),
            4,
            "{first:?}: charged once, refunded once"
        );
        assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(requests(&stored(&store, BUCKET).await), 4, "{first:?}");
    }
}

/// recovery_tests:678: two charges, each sent in its own batch and each answered with its reply
/// lost, and one refund of both, end at zero, each once; no read ever sees the bucket below zero.
/// THE REAL WRITER: the first charge's re-drive decides, the second charge goes out alone and is
/// lost too, the refund arrives while it is in doubt and waits behind its re-drive.
#[tokio::test]
async fn two_unknown_charges_then_one_refund_end_at_zero() {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 32).await;
    faults.script([Reply::Lost, Reply::Pass, Reply::Lost]);
    assert_eq!(
        node.flush(&[requests_tail(7)]).await.unwrap(),
        Flushed::Uncertain,
        "the first charge: applied, reply lost"
    );
    assert_eq!(requests(&stored(&store, BUCKET).await), 7);
    assert_eq!(
        node.flush(&[requests_tail(11)]).await.unwrap(),
        Flushed::Uncertain,
        "the first charge's re-drive decides; the second charge goes alone, reply lost"
    );
    assert_eq!(node.chunks(), 1);
    assert_eq!(
        requests(&stored(&store, BUCKET).await),
        18,
        "each charge once"
    );
    assert_eq!(
        node.flush(&[requests_tail(-18)]).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(
        node.chunks(),
        2,
        "the second charge's re-drive, then the refund"
    );
    let sends = faults.sends();
    assert_eq!(sends.len(), 5, "{sends:?}");
    assert_eq!(sends[0], sends[1], "the first charge re-driven identical");
    assert_eq!(sends[2], sends[3], "the second charge re-driven identical");
    assert_ne!(sends[0], sends[2]);
    assert_eq!(
        requests(&stored(&store, BUCKET).await),
        0,
        "7 + 11 - 18, each once"
    );
    assert_eq!(node.carried(), 0);
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(requests(&stored(&store, BUCKET).await), 0);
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
    let mut node = Node::fresh(&store, 33).await;
    assert_eq!(node.flush(&pulled).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, rows_of_units(WINDOW, 3));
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
/// THE REAL WRITER across a real restart (a new `CoreStore` over the same backend, a fresh node
/// id): the dead node's id can never be reopened, and no later process resends anything.
#[tokio::test]
async fn units_piled_up_before_a_restart_are_charged_once_after_it() {
    let (store, faults) = fault_store().await;
    let pile = units(300);
    {
        let mut first = Node::fresh(&store, 34).await;
        assert_eq!(first.flush(&pile[..100]).await.unwrap(), Flushed::Applied);
        faults.script([Reply::Lost]);
        assert_eq!(
            first.flush(&pile[100..200]).await.unwrap(),
            Flushed::Uncertain
        );
        // Killed before the re-drive: the writer and its retained attempt die with the process;
        // pile[200..] never left the process.
    }
    drop(store);
    let committed = rows_of_units(WINDOW, 200);
    for node in [35, 36] {
        let restarted = restart(&faults).await;
        assert!(
            matches!(
                Node::open(&restarted, 34).await,
                Err(MoneyCommitError::NotFresh)
            ),
            "a restart never reuses the dead node's id"
        );
        let mut fresh = Node::fresh(&restarted, node).await;
        let from = faults.sends().len();
        for _ in 0..3 {
            assert_eq!(fresh.flush(&[]).await.unwrap(), Flushed::Applied);
            assert_eq!(fresh.chunks(), 0);
            assert_eq!(
                stored(&restarted, BUCKET).await,
                committed,
                "node {node}: the committed pile, once"
            );
        }
        assert_eq!(faults.sends().len(), from, "node {node} resends nothing");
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
    let mut first = Node::fresh(&store, 15).await;
    assert_eq!(first.flush(&[charged]).await.unwrap(), Flushed::Applied);
    drop(first);

    // A fresh node (the restart, or another node) takes back 40 of the 100 widgets it never
    // charged itself: its own row goes below zero, the fleet total does not.
    let taken_back = tail_of(&[(cell(BUCKET, widgets(era_a())), -micros("40"))]);
    let mut second = Node::fresh(&store, 16).await;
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
