// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD COMMIT OF A ROOT TEST THAT BOOTS NO NODE (FX-SWEEP, after FX-B8). The shared-cell
//! flushes (`flush_budgets`, `flush_metering` and their final passes) were no-ops since THE SWITCH
//! and FX-B8 deleted them; a test that drives `GovState` directly (no booted node, so no tail book
//! and no money flusher) persists its spend as the node does: every applier hands its tail to the
//! process's ONE sink (`seam::install_sink`, which boot installs for a booted node), and THE REAL
//! MONEY WRITER (`MoneyWriter::tick`) commits them as one journal node's own rows. Every read after
//! it goes through the one reader (`batch::bucket_totals`, `metering_totals`).
//!
//! The sink is the process's: a test that boots a node installs its own and must not use this (each
//! test runs in its own process under nextest).

use std::sync::{Arc, Mutex, PoisonError};

use busbar_kernel::governance::batch::final_flush::commit::{
    MoneyLatch, MoneyWriter, TailId, TickEnd,
};
use busbar_kernel::governance::batch::seam::{self, Built};
use busbar_kernel::persistence::facade::CoreStore;

/// Every tail handed in this process since the last take.
static TAILS: Mutex<Vec<Built>> = Mutex::new(Vec::new());

/// One journal node's money writer over a store.
pub(crate) struct ColdNode {
    writer: MoneyWriter,
    next: u64,
}

impl ColdNode {
    /// Install the process's tail sink (once) and drop what it held, then open journal node
    /// `node`'s money writer (the fresh-node take of its watermark row). Open it BEFORE the
    /// appliers whose money it commits.
    pub(crate) async fn open(store: &Arc<CoreStore>, node: u64) -> Self {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            seam::install_sink(Arc::new(|built: Built| {
                TAILS
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(built);
            }))
            .expect("this test process's one tail sink (no node is booted here)");
        });
        TAILS.lock().unwrap_or_else(PoisonError::into_inner).clear();
        let writer = MoneyWriter::open(
            Arc::clone(store),
            node,
            MoneyLatch::new(1 << 20, tokio::time::Instant::now()),
        )
        .await
        .expect("a fresh node opens its money writer");
        Self { writer, next: 0 }
    }

    /// ONE MONEY TICK as the node's money flusher runs it: a new generation begins, every tail
    /// handed since the last tick is committed as this node's rows (asserted applied, none
    /// refused), and every change stamped before the tick is marked committed. Answers how many
    /// tails it committed.
    pub(crate) async fn commit(&mut self) -> usize {
        let built = std::mem::take(&mut *TAILS.lock().unwrap_or_else(PoisonError::into_inner));
        let next = &mut self.next;
        let tails: Vec<(TailId, _)> = built
            .into_iter()
            .map(|one| {
                let id = TailId(*next);
                *next += 1;
                (id, one.tail.expect("every tail builds"))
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
