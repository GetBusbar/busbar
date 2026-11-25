// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from governance/tests/unit_checkpoint_laneless.rs (deleted at D2; manifest rows 15, 16).
//!
//! Kept money assertions, each against the cold path (today's appliers with the seam's capture,
//! the fold, the node's own rows in a real Store):
//! - laneless.rs:117 and :191 (UPG-H2): a unit that ends before any member binds its lane leaves
//!   NO unnamed-lane row in any bucket of its chain; its request stays counted; it prices at zero
//!   and the group keeps admitting.
//! - laneless.rs:290 (UPG-H9): a trip, an in-cooldown refusal, then a served unit: three requests
//!   counted, only the served unit's units billed, no unnamed-lane row.
//! - laneless.rs:585 (PROOF-106, LEDGER F-6) and :1115 (R0 test 3): a restart charges the
//!   committed prefix exactly once (a restart is a FRESH node; a third process adds nothing), and
//!   two passes over the same pulled range bill once.
//!
//! Dropped with their feature (no port, MONEY-COLD-PATH-DELETION section 4): the custody restore
//! of :191 (b), :365 and :439 (recovery phases and journal-lane holds), :695-:952 (`sent_here`),
//! and the R0/R0b batch-restore and round-trip tests :1013-:1651. The poisoned-store heal of :247
//! reads the frozen shared base at hydrate: it is J3's `batch::hydrate` (not on dev), named in
//! ledger-M10-DEL.md.
//!
//! RULED CHANGE in the :585 port (MONEY-COLD-PATH-BUILD section 1, designer-approved): a unit that
//! was still OPEN when its process died is not charged after the restart (holds die with the
//! process; a crash loses at most what was not in a committed batch); what the port keeps is the
//! source's "charged exactly once" of everything committed, across every later restart.

use std::collections::{BTreeMap, BTreeSet};

use super::ported_support::*;
use crate::governance::batch::seam;
use crate::governance::batch::{MoneyTail, Segment, TailEvent};
use crate::off_path::governance::persistence::node_cells::{usage_ledger, Counter, UsageCell};
use crate::plane_driver::MoneySeam;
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
    let mut node = Node::fresh(&r.store, 1);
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
    let r = rig().await;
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
    r.g.try_admit(&r.cost, &r.key, "", NOW)
        .expect("the bucket stays admissible");
}

/// One ended unit's tail: one request, 100 widgets.
fn ended_unit() -> MoneyTail {
    tail_of(&[
        (cell(BUCKET, Segment::Requests), 1),
        (cell(BUCKET, unit(LANE, "widgets", None)), micros("100")),
    ])
}

#[tokio::test]
async fn a_restart_charges_the_committed_prefix_exactly_once_as_a_fresh_node() {
    let store = crate::real_store::core().await;
    let once = expected(&[ended_unit()]);

    // The first process: one unit ended and committed; a second unit's money is still in memory
    // (its tail never reached a committed batch) when the process dies.
    let mut first = Node::fresh(&store, 1);
    assert_eq!(
        first.flush(&[ended_unit()]).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(stored(&store, BUCKET).await, once, "charged once");
    drop(first);

    // The restart is a FRESH node: it never resends the first process's batch, and its own rows
    // never overwrite the first process's rows.
    let mut second = Node::fresh(&store, 2);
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
    let twice = expected(&[ended_unit(), ended_unit()]);
    assert_eq!(
        stored(&store, BUCKET).await,
        twice,
        "the second process's own unit adds to, never replaces, the first's"
    );
    drop(second);

    // A third process over the same Store finds the same charges and adds nothing.
    let mut third = Node::fresh(&store, 3);
    assert_eq!(third.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, twice);
}

#[tokio::test]
async fn two_passes_over_one_pulled_range_bill_it_once() {
    let store = crate::real_store::core().await;
    let node = Node::fresh(&store, 4);
    let range: Vec<MoneyTail> = (0..4).map(|_| ended_unit()).collect();

    // The tick and a drain pass built the same batch from the same committed head.
    let tick = node.prepare(&range).expect("rows");
    let drain = node.prepare(&range).expect("rows");
    let (a, b) = tokio::join!(node.submit(&tick), node.submit(&drain));
    let mut decided = [a, b];
    decided.sort();
    assert_eq!(
        decided,
        [Some(false), Some(true)],
        "exactly one pass applies; the other's head predicate fails"
    );
    assert_eq!(
        stored(&store, BUCKET).await,
        expected(&range),
        "each unit billed exactly once"
    );
}
