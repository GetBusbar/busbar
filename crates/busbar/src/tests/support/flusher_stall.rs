// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE 2 s STALL RULE ON VIRTUAL TIME (BUSBAR-2060, `docs/configuration.md`: "When the flusher
//! cannot commit ... for longer than 2 seconds, new billable requests are refused with the
//! "durability unavailable" refusal ... Service resumes by itself after the next good commit").
//!
//! No clock seam is needed: the core flusher (`Node::run_core_flusher`) waits on
//! `tokio::time::sleep` and judges its age on `tokio::time::Instant` (`CoreFlusher::started`,
//! `good` and `stalled` against `STALL_LIMIT`, `root/durability/core_audit.rs`), so a test on a
//! paused runtime (`#[tokio::test(start_paused = true)]`) drives the whole rule: every
//! `tokio::time::sleep` in the test advances virtual time tick by tick while the real flusher
//! runs its loop. [`stalling_node`] is the node to run it on: a journal over a store double whose
//! commits a test refuses (`NativeFaults::refusing`), bound to a fresh node, with one line staged
//! so every flush has something to commit. Billable admission is the node's own gate
//! (`Node::money_gate`, what every native billable open calls).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use busbar_kernel::persistence::journal::{BufferBudget, RuntimeJournal};
use busbar_kernel_wal::{Entry, RecordClass};

use crate::root::durability::core_audit::STALL_LIMIT;
use crate::root::plane_node::Node;
use crate::root::store_double::NativeFaults;

/// Room for more than the one staged line, so a full buffer is never why money is refused.
const BUDGET: BufferBudget = BufferBudget {
    records: 64,
    bytes: 1024 * 1024,
};

/// A node whose journal (`node_id`) commits through a store double, with one line staged: the
/// double, the journal and the node. Spawn `Arc::clone(&node).run_core_flusher()` on a paused
/// runtime and turn `faults.refusing` on and off.
pub(crate) async fn stalling_node(
    node_id: u64,
) -> (Arc<NativeFaults>, Arc<RuntimeJournal>, Arc<Node>) {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let journal = RuntimeJournal::open(core, node_id, BUDGET)
        .await
        .expect("open the node's journal");
    let book = crate::root::durability::node_book(journal.clone(), BUDGET)
        .await
        .expect("the node's book over its journal")
        .durability;
    let node = Arc::new(Node::new());
    node.bind_book(book);
    journal
        .stage_run(&[Entry::new(RecordClass::Load, b"widgets".to_vec())])
        .expect("stage one line");
    (faults, journal, node)
}

#[tokio::test(start_paused = true)]
async fn a_flusher_that_cannot_commit_for_two_seconds_refuses_billable_opens_until_a_commit() {
    let (faults, journal, node) = stalling_node(2060).await;
    faults.refusing.store(true, Ordering::SeqCst);
    let flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());

    // Under the limit: the flusher fails every tick, but billable opens are still admitted.
    tokio::time::sleep(STALL_LIMIT - Duration::from_millis(500)).await;
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "a flusher failing for less than {STALL_LIMIT:?} refuses nothing: {:?}",
        journal.refuses_money()
    );

    // Past the limit (virtual time): the next failed tick reports the stall.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let refusal = node.money_gate(tokio::time::Instant::now()).expect_err(
        "a flusher that cannot commit for longer than the limit refuses billable opens",
    );
    assert_eq!(refusal.status, 503, "durability unavailable: {refusal:?}");
    assert_eq!(
        journal.refuses_money().as_deref(),
        Some("audit records have not been committed within the stall limit"),
        "the refusal is the stall, not another cause"
    );

    // The store commits again: the next good flush re-admits by itself.
    faults.refusing.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "the next good commit resumes billable opens: {:?}",
        journal.refuses_money()
    );
    assert_eq!(journal.pending_records(), 0, "the staged line committed");
    flusher.abort();
}
