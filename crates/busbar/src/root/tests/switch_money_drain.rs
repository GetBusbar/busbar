// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FX-B5 (designer full read 23:00, BLOCKER 5 and CHANGE area 2), over the real money flusher
//! (`run_core_flusher` spawns it) and MW's real `MoneyWriter` on the store double, on a paused
//! clock:
//! - THE DRAIN: the worker stop fires at `shutdown.rs` before phases [1] requests, [S] settle, [3]
//!   and [4]; the money flusher keeps ticking until the [5] final pass takes over, so a tail handed
//!   during the drain is committed before [5], and a drain longer than the stall limit raises no
//!   BUSBAR-2060 on a healthy store.
//! - THE BOOT: the latch's last commit is stamped when it is made, long before the flusher starts
//!   on a slow boot; the flusher ticks first, so the first billable open is not judged against the
//!   boot's age.
//! - THE EPISODE: a refusal episode the money latch opened ends with one log line at the first
//!   admitted billable open.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_kernel::governance::batch::final_flush::commit::MoneyWriter;
use busbar_kernel::governance::batch::final_flush::FlushPass;
use busbar_kernel::governance::batch::seam::{Built, TailEvent};
use busbar_kernel::governance::batch::{CellKey, MoneyTail, Segment};
use tracing_subscriber::layer::SubscriberExt;

use crate::root::durability::core_audit::stall_limit;
use crate::root::plane_node::Node;
use crate::root::store_double::NativeFaults;

fn tail() -> Built {
    let mut tail = MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: "widgets".into(),
            window: 0,
            segment: Segment::Requests,
        },
        1,
    )
    .expect("a small tail");
    Built {
        event: TailEvent::Alone,
        tail: Ok(tail),
    }
}

/// A node whose TailBook is bound to MW's real writer over the store double, no journal.
async fn money_node(node_id: u64) -> (Arc<NativeFaults>, Arc<Node>) {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = crate::root::durability::money_tails::new_latch();
    let writer = MoneyWriter::open(core, node_id, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails.bind(writer, latch).expect("bound once");
    // The store's startup and the writer's take of its node row are the last store writes before
    // the case: `applied` counts the money flusher's commits only (as switch_money_idle/_hang do).
    faults.clear_observations();
    (faults, Arc::new(node))
}

/// Run `f` on a thread of its own whose worker-shutdown watch is `stopped` (the flusher reads its
/// thread's watch on its first poll), on a paused runtime; the watch dies with the thread.
fn on_own_thread<F, Fut>(f: F)
where
    F: FnOnce(tokio::sync::watch::Sender<bool>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::spawn(move || {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        busbar_kernel::detached::set_worker_shutdown(stopped);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("a paused runtime")
            .block_on(f(stop));
    })
    .join()
    .expect("the drain case");
}

#[test]
fn tails_handed_during_the_drain_are_committed_before_the_final_pass_with_no_2060() {
    on_own_thread(drain_keeps_committing);
}

async fn drain_keeps_committing(stop: tokio::sync::watch::Sender<bool>) {
    let (faults, node) = money_node(9310).await;
    let latch = Arc::clone(node.tails.latch().expect("bound"));
    let interval = crate::root::durability::money_tails::interval();
    let _flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());
    tokio::time::sleep(interval).await;

    // The drain's worker stop (`shutdown.rs`, before [1] requests and [S] settle).
    stop.send(true).expect("the flusher's watch is live");
    tokio::time::sleep(interval).await;
    assert!(
        node.final_flush.admits_flush(),
        "the final pass has not taken over: this is still [1]..[4]"
    );

    // [S]: a settle hands its tail. The money flusher commits it within a few intervals.
    node.tails.hand(tail());
    tokio::time::sleep(interval * 3).await;
    assert!(
        !node.tails.holds(),
        "a tail handed during [S] is committed before [5]"
    );
    assert_eq!(faults.applied(), 1, "applied once, by the money flusher");

    // A drain longer than the stall limit, with money handed in it: no BUSBAR-2060, no 503.
    node.tails.hand(tail());
    tokio::time::sleep(stall_limit() * 3).await;
    assert!(
        !latch.stalled(),
        "a drain longer than the stall limit does not stall the latch on a healthy store"
    );
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "an in-flight session's nested admission is not refused during the drain"
    );
    assert_eq!(node.money_refusals(), 0, "nothing refused");
    assert!(!node.tails.holds(), "the second tail committed too");
    assert_eq!(faults.applied(), 2, "each tail applied once");
}

/// THE BOOT FALSE TRIP: the latch is made (its last commit stamped) at the money writer's open; a
/// boot that takes longer than the stall limit before the flusher starts must not trip the latch
/// on the first billable open.
#[tokio::test(start_paused = true)]
async fn a_boot_longer_than_the_stall_limit_does_not_refuse_the_first_billable_open() {
    let (_faults, node) = money_node(9311).await;
    let latch = Arc::clone(node.tails.latch().expect("bound"));
    // The rest of the boot, after the latch was made: longer than the stall limit.
    tokio::time::sleep(stall_limit() + Duration::from_secs(1)).await;
    let _flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());
    // Listeners bind after Ready: the first billable open arrives just after the flusher started.
    tokio::time::sleep(Duration::from_millis(1)).await;
    node.tails.hand(tail());
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "the first billable open after a slow boot is admitted"
    );
    assert!(!latch.stalled(), "no BUSBAR-2060 at boot");
    assert_eq!(node.money_refusals(), 0, "nothing refused");
}

/// Every event's `message`.
#[derive(Clone, Default)]
struct Messages(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Messages {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0.lock().unwrap().push(message.0);
    }
}

/// `f`'s messages.
fn messages<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let seen = Messages::default();
    let subscriber = tracing_subscriber::registry().with(seen.clone());
    let out = tracing::subscriber::with_default(subscriber, f);
    let lines = seen.0.lock().unwrap().clone();
    (out, lines)
}

/// THE EPISODE END: the money latch opens a refusal episode (one warning); a committed batch clears
/// the latch; the first admitted billable open ends the episode with one line, once.
#[tokio::test(start_paused = true)]
async fn a_money_latch_refusal_episode_ends_with_one_line_at_the_first_admitted_open() {
    let (_faults, node) = money_node(9312).await;
    node.tails.hand(tail());
    let past = tokio::time::Instant::now() + stall_limit() + Duration::from_millis(100);
    let (refused, opened) = messages(|| node.money_gate(past));
    refused.expect_err("stalled: refused");
    assert_eq!(
        opened
            .iter()
            .filter(|line| line.contains("billable requests are refused"))
            .count(),
        1,
        "the episode opens with one warning: {opened:?}"
    );
    assert!(
        matches!(node.tails.commit().await, FlushPass::Applied),
        "the store commits"
    );
    let ((first, second), ended) = messages(|| {
        (
            node.money_gate(tokio::time::Instant::now()),
            node.money_gate(tokio::time::Instant::now()),
        )
    });
    assert!(first.is_ok() && second.is_ok(), "admitted again");
    assert_eq!(
        ended
            .iter()
            .filter(|line| line.contains("billable requests are admitted again"))
            .count(),
        1,
        "the episode's end is logged once: {ended:?}"
    );
}

/// THE HAND-OVER: the final batch seals, then its first pass joins the core flusher (which ends
/// only once the money flusher stopped at its first boundary after the seal) before it commits;
/// the final pass commits what the drain left, once, and no periodic flusher ticks after it.
#[test]
fn the_final_batch_takes_over_only_after_the_money_flusher_stopped() {
    on_own_thread(hand_over);
}

async fn hand_over(stop: tokio::sync::watch::Sender<bool>) {
    use busbar_kernel::governance::batch::final_flush::Ended;
    let (faults, node) = money_node(9313).await;
    let interval = crate::root::durability::money_tails::interval();
    let flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());
    tokio::time::sleep(interval).await;
    stop.send(true).expect("the flusher's watch is live");
    node.tails.hand(tail());
    let until = tokio::time::Instant::now() + stall_limit() * 10;
    let (ended, failed) = Arc::clone(&node)
        .final_batch(flusher, || async { Ok(()) }, until, interval)
        .await;
    assert_eq!(ended, Ended::Retired { passes: 1 }, "one applied pass");
    assert_eq!(failed, None, "the core flusher ended cleanly");
    assert!(!node.final_flush.admits_flush(), "sealed");
    assert!(!node.tails.holds(), "the drain's last tail is committed");
    assert_eq!(faults.applied(), 1, "applied once");
    // Nothing periodic commits after the final batch.
    node.tails.hand(tail());
    tokio::time::sleep(interval * 5).await;
    assert!(
        node.tails.holds(),
        "no money flusher ticks after the final batch took over"
    );
    assert_eq!(faults.applied(), 1, "nothing more applied");
}
