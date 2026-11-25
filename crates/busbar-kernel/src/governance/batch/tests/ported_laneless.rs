// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from governance/tests/unit_checkpoint_laneless.rs (deleted at D2; manifest rows 15, 16).
//!
//! Kept money assertions, each against the cold path (today's appliers with the seam's capture,
//! the fold, the node's own rows in a real Store):
//! - laneless.rs:117 (UPG-H2): a unit that ends before any member binds its lane leaves
//!   NO unnamed-lane row in any bucket of its chain; its request stays counted; it prices at zero
//!   and the group keeps admitting.
//! - laneless.rs:290 (UPG-H9): a trip, an in-cooldown refusal, then a served unit: three requests
//!   counted, only the served unit's units billed, no unnamed-lane row: in the batch, in memory
//!   (every chain bucket prices at the served unit's spend) and in the Store.
//! - laneless.rs:585 (PROOF-106, LEDGER F-6) and :1115 (R0 test 3): a restart charges the
//!   committed prefix exactly once (a restart is a FRESH node; a third process adds nothing), and
//!   two passes over the same pulled range bill once; and the restarted process RELOADS those
//!   committed cells into memory through the boot hydrate (`GovState::hydrate_node_budgets`), once.
//! - laneless.rs:247: a Store whose frozen shared row holds a count-free unnamed-lane row loads,
//!   leaves no unnamed-lane row in memory, and the group still admits.
//!
//! laneless.rs:191 (a correction cut leaves no unnamed-lane row) is a correction: ported in
//! ported_corrections.rs.
//!
//! Dropped with their feature (no port, MONEY-COLD-PATH-DELETION section 4): the custody restore
//! of :191, :365 and :439 (recovery phases and journal-lane holds), :695-:952 (`sent_here`),
//! and the R0/R0b batch-restore and round-trip tests :1013-:1651.
//!
//! RULED CHANGE in the :585 port (MONEY-COLD-PATH-BUILD section 1, designer-approved): a unit that
//! was still OPEN when its process died is not charged after the restart (holds die with the
//! process; a crash loses at most what was not in a committed batch); what the port keeps is the
//! source's "charged exactly once" of everything committed, across every later restart.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::ported_support::*;
use crate::governance::batch::final_flush::commit::MoneyCommitError;
use crate::governance::batch::seam;
use crate::governance::batch::{metering_totals, MoneyTail, Segment, TailEvent};
use crate::governance::{budget_window, metering_bucket, GovState};
use crate::off_path::governance::persistence::node_cells::{usage_ledger, Counter, UsageCell};
use crate::persistence::facade::CoreStore;
use crate::plane_driver::{EndPost, MoneySeam, PlaneMoney};
use crate::teller::{Ended, UnitCtx};
use busbar_contract::count::Count;
use busbar_contract::records::{LaneTokens, UsageLedger};
use busbar_contract::UnitKey;

/// The fold of `tails` per usage cell (what the batch writes).
fn folded(tails: &[MoneyTail]) -> BTreeMap<UsageCell, i128> {
    expected(tails)
}

fn requests_of(cells: &BTreeMap<UsageCell, i128>, (bucket, window): &(String, u64)) -> i128 {
    cells
        .iter()
        .filter(|(cell, _)| &cell.bucket == bucket && cell.window == *window)
        .filter(|(cell, _)| cell.counter == Counter::Requests)
        .map(|(_, n)| *n)
        .sum()
}

#[tokio::test]
async fn a_laneless_failed_unit_writes_no_unnamed_lane_row_and_the_group_keeps_serving() {
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 0x42, "");
    let buckets = buckets_of(&charge);
    assert_eq!(buckets.len(), 3, "the key's, the group's and the pool's");
    // Net at end (M10-RT-FINDINGS B): the admission is in memory only; its end tail carries it.
    assert!(capture.take().is_empty(), "an admission builds no tail");
    let mut tails = Vec::new();

    // The pool refuses before any member binds a lane: a laneless end with no counts.
    r.money.settle_end_as(UnitKey::new(0x42), end(503, false));
    for built in capture.take() {
        tails.push(built.tail.expect("the end's tail was built"));
    }
    let cells = folded(&tails);
    assert_eq!(
        laneless(&cells),
        Vec::<UsageCell>::new(),
        "a count-free unit hands no unnamed-lane row to the batch"
    );
    for bucket in &buckets {
        assert_eq!(
            requests_of(&cells, bucket),
            1,
            "bucket {bucket:?}: the failed request is still counted"
        );
    }
    assert!(
        cells
            .keys()
            .all(|cell| !matches!(cell.counter, Counter::Unit(_))),
        "nothing is billed: {cells:?}"
    );

    // Written as this node's own rows, read back from the Store.
    let mut node = Node::fresh(&r.store, 1).await;
    assert_eq!(node.flush(&tails).await.expect("rows"), Flushed::Applied);
    for (bucket, window) in &buckets {
        let held = stored_at(&r.store, bucket, *window).await;
        assert_eq!(
            laneless(&held),
            Vec::<UsageCell>::new(),
            "bucket `{bucket}`"
        );
        let ledger = usage_ledger(&held, None).expect("one bucket-window");
        assert_eq!(ledger.requests, 1, "bucket `{bucket}`: counted once");
        assert!(
            ledger.lanes.iter().all(|lane| !lane.lane.is_empty()),
            "bucket `{bucket}` holds an unnamed-lane row: {ledger:?}"
        );
        assert!(ledger.lanes.is_empty(), "priced at zero: {ledger:?}");
    }

    drop(capture);
    r.g.try_admit(&r.cost, &r.other_key("vk_widgets_second"), "", NOW)
        .expect("another key in the group is not refused as exhausted");
    r.g.try_admit(&r.cost, &r.key, "", NOW)
        .expect("the same key is not refused as exhausted");
}

#[tokio::test]
async fn a_laneless_trip_then_refusal_then_serve_counts_three_and_bills_the_served_unit_only() {
    // Priced (laneless.rs:290 priced the chain): the served unit's spend is checked in memory.
    let r = priced_rig().await;
    let capture = seam::capture();
    let mut tails = Vec::new();
    let mut buckets = BTreeSet::new();

    // (a) the trip and (b) the in-cooldown refusal: two laneless units.
    for unit in [0x51u64, 0x52] {
        let charge = admit(&r, unit, "");
        buckets.extend(buckets_of(&charge));
        assert!(capture.take().is_empty(), "an admission builds no tail");
        r.money.settle_end_as(UnitKey::new(unit), end(503, false));
        for built in capture.take() {
            tails.push(built.tail.expect("built"));
        }
    }

    // (c) past the cooldown: served on the named lane, 100 widgets and 50 gadgets.
    admit(&r, 0x53, LANE);
    assert!(capture.take().is_empty(), "an admission builds no tail");
    let _ = r
        .money
        .checkpoint(&ctx(0x53), &[reported(0, 100), reported(1, 50)]);
    r.money.settle_end(UnitKey::new(0x53), 200);
    tails.push(only(capture.take(), TailEvent::UnitEnd { unit: 0x53 }));

    let cells = folded(&tails);
    assert_eq!(laneless(&cells), Vec::<UsageCell>::new());
    for bucket in &buckets {
        assert_eq!(
            requests_of(&cells, bucket),
            3,
            "bucket {bucket:?}: both refusals and the served request are counted"
        );
        let units: BTreeMap<(String, Counter), i128> = cells
            .iter()
            .filter(|(cell, _)| cell.bucket == bucket.0 && cell.window == bucket.1)
            .filter(|(cell, _)| matches!(cell.counter, Counter::Unit(_)))
            .map(|(cell, n)| ((cell.lane.clone(), cell.counter.clone()), *n))
            .collect();
        assert_eq!(
            units,
            BTreeMap::from([
                (
                    (LANE.to_string(), Counter::Unit("widgets".into())),
                    micros("100")
                ),
                (
                    (LANE.to_string(), Counter::Unit("gadgets".into())),
                    micros("50")
                ),
            ]),
            "bucket {bucket:?} bills the served unit's units only"
        );
    }
    drop(capture);

    // MEMORY (laneless.rs:290): every bucket's cell counts the three requests, holds no
    // unnamed-lane row, and every bucket of the chain prices (no LaneUnpriced) at the served
    // unit's spend only: 100 widgets and 50 gadgets.
    for (bucket, window) in &buckets {
        assert_eq!(
            requests_in_memory(&r.g, bucket, *window),
            Some(3),
            "bucket `{bucket}`: both refusals and the served request are counted in memory"
        );
        let cells = r.g.budget.read(bucket.as_str());
        if let Some(cell) = cells.get(bucket.as_str()) {
            assert!(
                cell.lanes.iter().all(|row| !row.lane.is_empty()),
                "bucket `{bucket}` holds an unnamed-lane row in memory"
            );
        }
    }
    assert_eq!(
        spend_by_bucket(&r.g, &r),
        chain_at(150 * MICROS_PER_UNIT),
        "every bucket of the chain spends the served unit's units only"
    );

    // THE STORE: the batch commits through the real writer; each bucket holds the three requests,
    // the served unit's units on its named lane, and no unnamed-lane row.
    let mut node = Node::fresh(&r.store, 5).await;
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    for (bucket, window) in &buckets {
        let held = stored_at(&r.store, bucket, *window).await;
        assert_eq!(
            laneless(&held),
            Vec::<UsageCell>::new(),
            "bucket `{bucket}`"
        );
        assert_eq!(
            held,
            of_bucket(&cells, bucket)
                .into_iter()
                .filter(|(cell, _)| cell.window == *window)
                .collect::<BTreeMap<_, _>>(),
            "bucket `{bucket}`: the Store holds exactly the batch, once"
        );
        assert_eq!(
            requests_of(&held, &(bucket.clone(), *window)),
            3,
            "bucket `{bucket}`: three requests stored"
        );
    }

    r.g.try_admit(&r.cost, &r.key, "", NOW)
        .expect("the bucket stays admissible");
}

/// LITERAL: what `n` ended units leave in the Store: `n` requests, `n` x 100 widgets.
fn ended_rows(n: i128) -> BTreeMap<UsageCell, i128> {
    BTreeMap::from([
        (usage_at(BUCKET, WINDOW, "", Counter::Requests, None), n),
        (
            usage_at(BUCKET, WINDOW, LANE, Counter::Unit("widgets".into()), None),
            n * 100_000_000,
        ),
    ])
}

/// One ended unit's tail: one request, 100 widgets.
fn ended_unit() -> MoneyTail {
    tail_of(&[
        (cell(BUCKET, Segment::Requests), 1),
        (cell(BUCKET, unit(LANE, "widgets", None)), micros("100")),
    ])
}

struct Silent;
impl EndPost for Silent {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

/// [`rig`]'s appliers over `store` (the process's own Store, not a fresh one).
async fn rig_on(store: &Arc<CoreStore>) -> Rig {
    let g = Arc::new(
        GovState::new_with_core(Arc::clone(store), None, None)
            .await
            .expect("native Store constructs"),
    );
    let money = PlaneMoney::new(g.clone(), Arc::new(Silent));
    Rig {
        g,
        money,
        store: Arc::clone(store),
        ..rig().await
    }
}

/// THE REAL WRITER across real restarts (a new `CoreStore` over the same backend each time, a
/// fresh node id): the committed prefix is charged once; a dead node's id is never reopened.
#[tokio::test]
async fn a_restart_charges_the_committed_prefix_exactly_once_as_a_fresh_node() {
    let (store, faults) = fault_store().await;
    let once = ended_rows(1);

    // The first process: one unit ended and committed; a second unit's money is still in memory
    // (its tail never reached a committed batch) when the process dies.
    let mut first = Node::fresh(&store, 1).await;
    assert_eq!(
        first.flush(&[ended_unit()]).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(stored(&store, BUCKET).await, once, "charged once");
    // The second unit, BUILT on the FIRST process's own Store: admitted and served 100 widgets,
    // still open when the process dies.
    // An open unit builds no tail, so nothing of it can reach a committed batch (the ruled
    // change above: holds die with the process).
    let open = rig_on(&store).await;
    assert!(
        Arc::ptr_eq(&open.store, &store),
        "the open unit is the first node's"
    );
    let capture = seam::capture();
    admit(&open, 0x61, LANE);
    let _ = open.money.checkpoint(&ctx(0x61), &[reported(0, 100)]);
    let handed = capture.take();
    assert!(
        handed.is_empty(),
        "an open unit hands nothing to the writer: {} tails",
        handed.len()
    );
    drop(capture);
    assert_eq!(first.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(first.chunks(), 0, "the open unit sends nothing");
    assert_eq!(
        stored(&store, BUCKET).await,
        once,
        "the open unit is not charged"
    );
    drop(open);
    drop(first);
    drop(store);

    // The restart is a FRESH node: it never resends the first process's batch, and its own rows
    // never overwrite the first process's rows.
    let store = restart(&faults).await;
    assert!(
        matches!(Node::open(&store, 1).await, Err(MoneyCommitError::NotFresh)),
        "a restart never reopens the dead node's id"
    );
    let mut second = Node::fresh(&store, 2).await;
    for pass in 0..3 {
        assert_eq!(second.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(
            stored(&store, BUCKET).await,
            once,
            "the committed unit is charged exactly once (pass {pass})"
        );
    }
    assert_eq!(
        second.flush(&[ended_unit()]).await.unwrap(),
        Flushed::Applied
    );
    let twice = ended_rows(2);
    assert_eq!(
        stored(&store, BUCKET).await,
        twice,
        "the second process's own unit adds to, never replaces, the first's"
    );
    drop(second);

    // A third process over the same Store finds the same charges and adds nothing.
    drop(store);
    let store = restart(&faults).await;
    let mut third = Node::fresh(&store, 3).await;
    let from = faults.sends().len();
    assert_eq!(third.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(
        faults.sends().len(),
        from,
        "the third process resends nothing"
    );
    assert_eq!(stored(&store, BUCKET).await, twice);
}

/// R0 test 3 (a tick and a drain pass over one pulled range), against THE REAL WRITER: a node has
/// ONE money writer, so a second pass cannot open the node again (the fresh-node take refuses
/// it), and the batch the tick sent, handed to the Store again, moves nothing: each unit is
/// billed once.
#[tokio::test]
async fn two_passes_over_one_pulled_range_bill_it_once() {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 4).await;
    let range: Vec<MoneyTail> = (0..4).map(|_| ended_unit()).collect();
    assert!(
        matches!(Node::open(&store, 4).await, Err(MoneyCommitError::NotFresh)),
        "a second pass cannot open the node's writer twice"
    );
    assert_eq!(node.flush(&range).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 1, "one batch for the whole range");
    let head = node.stored_head().await;
    let sent = faults.sent();
    assert_eq!(sent.len(), 1);
    // The drain pass's copy of the same batch reaches the Store again.
    let _ = store.submit_traced(sent[0].clone()).await;
    assert_eq!(
        stored(&store, BUCKET).await,
        ended_rows(4),
        "each unit billed exactly once"
    );
    assert_eq!(node.stored_head().await, head, "the watermark did not move");
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 0, "nothing left to send");
    assert_eq!(stored(&store, BUCKET).await, ended_rows(4));
}

/// The admitted requests the in-memory cell of (bucket, window) holds, if it is loaded.
fn requests_in_memory(g: &GovState, bucket: &str, window: u64) -> Option<u64> {
    let cells = g.budget.read(bucket);
    cells
        .get(bucket)
        .filter(|cell| cell.window_start == window)
        .map(|cell| cell.requests)
}

/// Every chain bucket's spend, in micros at the card's current rate, by bucket (the source's
/// `spend`, laneless.rs:557). One state per bucket: a bucket named twice is not folded away.
fn spend_by_bucket(g: &GovState, r: &Rig) -> BTreeMap<String, i64> {
    let states = g.budget_state(&r.cost, &r.key, NOW);
    let by: BTreeMap<String, i64> = states
        .iter()
        .map(|state| (state.bucket_id.clone(), state.spend_micros_at_current_rate))
        .collect();
    assert_eq!(by.len(), states.len(), "one state per bucket: {states:?}");
    by
}

/// The rig's chain, each bucket at `spend`: the key's own bucket, its group's day bucket and the
/// pool's day bucket (the source's exact two-bucket map, laneless.rs:617, on the rig's chain,
/// which has a pool above the group).
fn chain_at(spend: i64) -> BTreeMap<String, i64> {
    BTreeMap::from([
        (KEY.to_string(), spend),
        (BUCKET.to_string(), spend),
        ("group:widget-pool@day".to_string(), spend),
    ])
}

/// laneless.rs:585 (the source restarts AND re-hydrates, then asserts spend, metering and tokens):
/// three units, each served 100 widgets on a priced lane, commit through THE REAL WRITER; each of
/// two restarted processes reloads the committed cells into memory through the boot hydrate,
/// exactly once: per bucket 3 requests and 300 widgets' spend at the current rate (literal), one
/// metering row of the key with 3 requests and 300 widgets, and the reloaded book admits.
#[tokio::test]
async fn a_restarted_process_reloads_the_committed_cells_into_memory_once() {
    const UNITS: u64 = 3;
    const WIDGETS: u64 = 100;
    let r = priced_rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let mut tails = Vec::new();
    let mut buckets = BTreeSet::new();
    for unit in 1..=UNITS {
        let charge = admit(&r, unit, LANE);
        buckets.extend(buckets_of(&charge));
        // Net at end (M10-RT-FINDINGS B; doctor RULING SW-NET): the admission builds no tail.
        assert!(capture.take().is_empty(), "an admission builds no tail");
        let _ = r.money.checkpoint(&ctx(unit), &[reported(0, WIDGETS)]);
        r.money.settle_end(UnitKey::new(unit), 200);
        for built in capture.take() {
            tails.push(built.tail.expect("built"));
        }
    }
    drop(capture);
    let mut node = Node::fresh(&r.store, 41).await;
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    drop(node);
    let spend = i64::try_from(UNITS * WIDGETS).expect("small") * MICROS_PER_UNIT;
    for incarnation in [42u64, 43] {
        let restarted = GovState::new_with_core(Arc::clone(&r.store), None, None)
            .await
            .expect("constructs");
        restarted
            .hydrate_node_budgets(&r.cost, incarnation, NOW)
            .await
            .expect("the boot hydrate loads the committed cells");
        for (bucket, window) in &buckets {
            assert_eq!(
                requests_in_memory(&restarted, bucket, *window),
                Some(UNITS),
                "incarnation {incarnation}: {bucket} reloaded, once"
            );
        }
        assert_eq!(
            spend_by_bucket(&restarted, &r),
            chain_at(spend),
            "incarnation {incarnation}: every bucket of the chain spends the 300 widgets once"
        );
        let billed: Vec<_> = metering_totals(&r.store, metering_bucket(NOW))
            .await
            .expect("the metering facade reads")
            .into_iter()
            .filter(|row| row.key_id == KEY)
            .collect();
        assert_eq!(billed.len(), 1, "one metering row: {billed:?}");
        assert_eq!(billed[0].requests, UNITS, "three requests billed");
        let widgets = billed[0].usage_units.get("widgets").map(|n| {
            Count::from_stored(*n, billed[0].scale)
                .expect("a count")
                .micros()
        });
        assert_eq!(
            widgets,
            Some(i128::from(UNITS * WIDGETS) * 1_000_000),
            "the widgets billed exactly once"
        );
        restarted
            .try_admit(&r.cost, &r.key, "", NOW)
            .expect("the reloaded book admits");
    }
}

/// laneless.rs:247: a Store whose frozen shared rows hold a count-free unnamed-lane row loads,
/// leaves no unnamed-lane row in memory, PRICES AT ZERO on a priced card (every bucket of the
/// chain has a spend state and spends 0: no LaneUnpriced), and the group still admits.
#[tokio::test]
async fn a_store_poisoned_by_an_unnamed_lane_row_loads_and_the_group_still_admits() {
    let r = priced_rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let chain: Vec<(String, u64)> = r
        .cost
        .chain_for(&r.key)
        .expect("the key's chain resolves")
        .iter()
        .map(|bucket| {
            (
                bucket.bucket_id.to_string(),
                budget_window(bucket.window, NOW),
            )
        })
        .collect();
    assert!(!chain.is_empty());
    for (bucket, window) in &chain {
        r.store
            .ledger()
            .put_usage(
                bucket,
                *window,
                &UsageLedger {
                    requests: 1,
                    billable_requests: 0,
                    lanes: vec![LaneTokens {
                        scale: 0,
                        lane: String::new(),
                        usage_units: BTreeMap::new(),
                    }],
                },
            )
            .await
            .expect("the poisoned shared row");
    }
    let g = GovState::new_with_core(Arc::clone(&r.store), None, None)
        .await
        .expect("constructs");
    g.hydrate_node_budgets(&r.cost, 44, NOW)
        .await
        .expect("a count-free unnamed-lane row owes nothing and loads");
    for (bucket, _) in &chain {
        let cells = g.budget.read(bucket.as_str());
        if let Some(cell) = cells.get(bucket.as_str()) {
            assert!(
                cell.lanes.iter().all(|row| !row.lane.is_empty()),
                "bucket `{bucket}` holds an unnamed-lane row after the load"
            );
        }
    }
    assert_eq!(
        spend_by_bucket(&g, &r),
        chain_at(0),
        "every bucket of the chain must price (no LaneUnpriced) at zero spend"
    );
    g.try_admit(&r.cost, &r.key, "", NOW)
        .expect("the healed group admits");
}
