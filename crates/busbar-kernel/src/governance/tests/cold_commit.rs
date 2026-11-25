// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD COMMIT OF A KERNEL TEST (FX-B8, switch full read BLOCKER 8). The shared-cell flushes
//! (`flush_budgets`, `flush_metering` and their final passes) were no-ops since THE SWITCH and are
//! deleted; a test that persisted spend through them now persists it as the node does: every
//! applier's tail is kept by the seam's capture (the kernel test's stand-in for the node's tail
//! sink, `seam::capture`) and THE REAL MONEY WRITER (`MoneyWriter::tick`) commits them as one
//! fresh journal node's own rows. Every read after it goes through the one reader
//! (`batch::bucket_totals`: frozen shared base + every node's rows + every correction row).
//!
//! The capture is per thread: only tails built on the test's own thread are kept, so a test whose
//! appliers run on spawned tasks hands their grants back to its own thread first.

use std::sync::Arc;
use std::time::Duration;

use busbar_contract::records::UsageLedger;

use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId, TickEnd};
use crate::governance::batch::{seam, MoneyTail};
use crate::persistence::facade::CoreStore;

/// One journal node's money writer over a store, and the tails this thread built since it opened.
pub(crate) struct ColdNode {
    writer: MoneyWriter,
    capture: seam::Capture,
    next: u64,
}

impl ColdNode {
    /// Start keeping this thread's tails, then open journal node `node`'s money writer (the
    /// fresh-node take of its watermark row). Open it BEFORE the appliers whose money it commits.
    pub(crate) async fn open(store: &Arc<CoreStore>, node: u64) -> Self {
        let capture = seam::capture();
        let writer = MoneyWriter::open(
            Arc::clone(store),
            node,
            MoneyLatch::new(
                Duration::from_millis(100),
                1 << 20,
                tokio::time::Instant::now(),
            ),
        )
        .await
        .expect("a fresh node opens its money writer");
        Self {
            writer,
            capture,
            next: 0,
        }
    }

    /// ONE MONEY TICK as the node's money flusher runs it: a new generation begins, every tail
    /// built on this thread since the last tick is committed as this node's rows (asserted
    /// applied, none refused), and every change stamped before the tick is marked committed.
    /// Answers how many tails it committed.
    pub(crate) async fn commit(&mut self) -> usize {
        let next = &mut self.next;
        let tails: Vec<(TailId, MoneyTail)> = self
            .capture
            .take()
            .into_iter()
            .map(|built| {
                let id = TailId(*next);
                *next += 1;
                (id, built.tail.expect("every tail builds"))
            })
            .collect();
        let committed = tails.len();
        let closed = seam::advance_generation();
        let outcome = self.writer.tick(tails).await;
        assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
        assert!(outcome.refused.is_empty(), "no tail refused: {outcome:?}");
        seam::mark_committed(closed.saturating_add(1));
        committed
    }
}

/// The one reader's aggregate row of a bucket-window (in the shape `Ledger::get_usage` returns),
/// with nothing read below zero.
pub(crate) async fn stored(store: &Arc<CoreStore>, bucket: &str, window: u64) -> UsageLedger {
    let totals = crate::governance::batch::bucket_totals(store, bucket, window)
        .await
        .expect("the one reader reads");
    assert!(
        totals.deficits.is_empty(),
        "nothing reads below zero: {:?}",
        totals.deficits
    );
    totals.plain
}
