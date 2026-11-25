// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FX-B2, BLOCKER 2 of the 23:15 full read (PERMANENT OVER-BILL): a held session's running
//! report and its end remainder are separate tails, handed on whichever data worker served each.
//! The end's SIGNED remainder may be negative (the end bills less than its reports published), so
//! a remainder that reaches the store BEFORE the running report it offsets makes the stored total
//! read below zero; a cold read between then repairs that deficit with a permanent correction row
//! (`correction_rows::repair_below_zero`), and once the running report commits the store holds
//! more than the session's bill. The writer must therefore hold a unit's tails in hand order, so
//! every batch it commits (a front run of what it holds) carries a running report no later than
//! the remainder that offsets it.
//!
//! Red as the designer states it: two workers, the end remainder held before the running report,
//! a cold read between the two batches, and the final stored total asserted.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::persistence::Mutation;
use busbar_kernel::cost::CostBasis;
use busbar_kernel::governance::batch::final_flush::commit::{MoneyWriter, MONEY_WATERMARK};
use busbar_kernel::governance::batch::final_flush::FlushPass;
use busbar_kernel::governance::batch::seam::{Built, TailEvent};
use busbar_kernel::governance::batch::{
    bucket_totals, CellKey, ColdReadPolicy, MoneyTail, Segment,
};
use busbar_kernel::governance::{budget_window, GovState};
use busbar_kernel::persistence::facade::{CoreStore, Limits};

use super::TailBook;
use crate::root::store_double::NativeFaults;

const NOW: u64 = 1_700_000_000;
const BUCKET: &str = "widgets";
/// The held session.
const UNIT: u64 = 7;

/// `n` requests on the bucket's day window.
fn requests(window: u64, n: i128) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: BUCKET.into(),
            window,
            segment: Segment::Requests,
        },
        n,
    )
    .expect("a small tail");
    tail
}

/// One accepted running report of the session: the delta it published.
fn running(window: u64, n: i128) -> Built {
    Built {
        event: TailEvent::Running { unit: UNIT },
        tail: Ok(requests(window, n)),
    }
}

/// The session's end: its signed remainder over what its reports published.
fn end(window: u64, n: i128) -> Built {
    Built {
        event: TailEvent::UnitEnd { unit: UNIT },
        tail: Ok(requests(window, n)),
    }
}

/// The bucket-window's stored requests as every reader reads them (every node's rows and every
/// correction row; a total below zero reads as 0).
async fn stored(core: &Arc<CoreStore>, window: u64) -> u64 {
    bucket_totals(core, BUCKET, window)
        .await
        .expect("the bucket-window reads")
        .plain
        .requests
}

#[tokio::test]
async fn a_sessions_end_remainder_never_commits_before_its_running_report() {
    let window = budget_window("day", NOW);
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = super::new_latch();
    // ONE TAIL PER BATCH: the writer's batch bound fits one tail, so the tails it holds commit
    // one batch each, in the order it holds them.
    let writer = MoneyWriter::open(Arc::clone(&core), 9600, Arc::clone(&latch))
        .await
        .expect("a fresh money node")
        .with_commit_limits(Limits {
            pending_operations: 64,
            conflict_retries: 4,
            scan_items: 1,
            scan_bytes: 1,
        });
    let book = TailBook::default();
    book.bind(writer, latch).expect("bound once");
    // The node's cold read over the same store, tracking the bucket.
    let gov = GovState::new_with_core(Arc::clone(&core), None, None)
        .await
        .expect("governance opens over the store");
    let mut reads = gov
        .hydrate_node_budgets(
            &CostBasis::resolve_parts(None, 0, &BTreeMap::new()),
            9601,
            NOW,
        )
        .await
        .unwrap_or_else(|refused| panic!("the node boots on the store: {refused}"));
    reads.track(BUCKET, "day");

    // Worker B (this thread) hands the session's first running report, +10: committed.
    book.hand(running(window, 10));
    assert!(matches!(book.commit().await, FlushPass::Applied));
    assert_eq!(stored(&core, window).await, 10);

    // Worker A (a thread of its own) hands the next running report, +5. THEN worker B hands the
    // session's end: it bills 3 in all, so its signed remainder is 3 - 15 = -12.
    std::thread::scope(|scope| {
        let book = &book;
        scope
            .spawn(move || book.hand(running(window, 5)))
            .join()
            .expect("worker A");
    });
    book.hand(end(window, -12));

    // The tick commits one tail per batch; the store holds the tick's SECOND money batch while
    // the cold read runs between the two.
    let money_sends = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (sends, gate, resume) = (
        Arc::clone(&money_sends),
        Arc::clone(&entered),
        Arc::clone(&release),
    );
    *faults.on_commit.lock().unwrap() = Some(Arc::new(move |request| {
        let (sends, gate, resume) = (Arc::clone(&sends), Arc::clone(&gate), Arc::clone(&resume));
        Box::pin(async move {
            let money = request.candidate().mutations.iter().any(|mutation| {
                matches!(mutation, Mutation::Put { address, .. } if address.namespace == MONEY_WATERMARK.0)
            });
            if money && sends.fetch_add(1, Ordering::SeqCst) == 1 {
                gate.notify_one();
                resume.notified().await;
            }
            Ok(())
        })
    }));
    let (pass, (between, tick)) = tokio::join!(book.commit(), async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the tick's second money batch reached the store");
        let between = stored(&core, window).await;
        let tick = gov
            .cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| true, NOW)
            .await;
        release.notify_one();
        (between, tick)
    });
    *faults.on_commit.lock().unwrap() = None;
    assert!(
        matches!(pass, FlushPass::Applied),
        "the tick applied both batches"
    );
    assert!(!book.holds(), "every handed tail committed");
    assert_eq!(
        money_sends.load(Ordering::SeqCst),
        2,
        "two money batches, one tail each"
    );

    assert_eq!(
        stored(&core, window).await,
        3,
        "the stored total is the session's bill (10 + 5 - 12 = 3): a remainder committed before \
         the running report it offsets reads below zero between the batches, and the cold read's \
         repair credits that deficit for good"
    );
    assert!(
        tick.repaired.is_empty(),
        "nothing read below zero between the batches, so nothing was repaired: {:?}",
        tick.repaired
    );
    assert_eq!(
        between, 15,
        "between the batches the store holds the running reports (10 + 5), never the remainder \
         without the report it offsets"
    );
}
