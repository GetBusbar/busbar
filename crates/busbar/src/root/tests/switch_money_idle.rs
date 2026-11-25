// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE IDLE NODE (pin, SW-IDLE over SW-STALL ee42ce4975): a handed tail is stamped with the money
//! latch's LAST COMMIT and reads no clock, so the latch would trip on the first tail of a node idle
//! for longer than the stall limit if nothing advanced that stamp. The live money flusher advances
//! it: `run_money_flusher` ticks every interval unconditionally, and `MoneyWriter::tick` with an
//! empty queue, no riders and not stuck calls `latch.committed(now)` without touching the store.
//! Over the real money flusher (`run_core_flusher` spawns it) and MW's real `MoneyWriter` on the
//! store double, on a paused clock: an idle node with a healthy store admits its next billable
//! opens after three stall limits, and the store saw no write while idle. Then the flusher stops
//! ticking and the latch still trips, one limit after its last tick, with nobody running.

use std::sync::Arc;
use std::time::Duration;

use busbar_kernel::governance::batch::final_flush::commit::MoneyWriter;
use busbar_kernel::governance::batch::seam::{Built, TailEvent};
use busbar_kernel::governance::batch::{CellKey, MoneyTail, Segment};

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

/// The node's money flusher reads its thread's worker-shutdown watch on its first poll
/// (`run_core_flusher`): the test runs on a thread of its own, so the watch set here dies with it
/// and never reaches another test.
#[test]
fn an_idle_node_with_a_healthy_store_admits_its_next_billable_request_after_three_stall_limits() {
    std::thread::spawn(|| {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        busbar_kernel::detached::set_worker_shutdown(stopped);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("a paused runtime")
            .block_on(idle_then_dead(stop));
    })
    .join()
    .expect("the idle-node pin");
}

async fn idle_then_dead(stop: tokio::sync::watch::Sender<bool>) {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = crate::root::durability::money_tails::new_latch();
    let writer = MoneyWriter::open(core, 9300, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails
        .bind(writer, Arc::clone(&latch))
        .expect("bound once");
    let node = Arc::new(node);
    assert!(node.lane.get().is_none(), "no journal: money stands alone");
    // The writer's take of its node row is the last store write before the idle period.
    faults.clear_observations();
    let interval = crate::root::durability::money_tails::interval();
    let limit = latch.limit();
    // The real money flusher (and its watch), exactly as the node runs it.
    let flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());

    // IDLE: nothing handed for three stall limits.
    tokio::time::sleep(stall_limit() * 3).await;
    assert!(
        faults.requests.lock().unwrap().is_empty(),
        "an idle money flusher writes nothing to the store"
    );
    assert_eq!(faults.applied(), 0, "nothing applied while idle");
    assert!(
        !latch.stalled(),
        "an idle node with a healthy store is not stalled"
    );
    assert!(!node.tails.holds(), "nothing unsaved");
    // The next billable open is admitted, hands its tail (stamped with the last commit, no clock),
    // and the open after it is admitted too: the idle ticks kept the last commit current.
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "the first billable open after three idle stall limits is admitted"
    );
    node.tails.hand(tail());
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "the tail handed after the idle period is not judged as three limits old"
    );
    assert_eq!(node.money_refusals(), 0, "nothing refused");
    // The live flusher commits it within a few intervals, once.
    tokio::time::sleep(interval * 3).await;
    assert!(!node.tails.holds(), "the tail committed");
    assert_eq!(faults.applied(), 1, "applied exactly once");

    // DEAD: the money flusher stops ticking (here through the final flush's seal, the one way
    // to end it in a test without its watch exiting the process with 70). Its last tick was at
    // most one interval before `dead_at`.
    stop.send(true).expect("the flusher's watch is live");
    // FX-B5: the worker stop no longer ends the money flusher; the final flush's seal does.
    let _ = node
        .final_flush
        .run(
            || (),
            || async { busbar_kernel::governance::batch::final_flush::FlushPass::Applied },
            || async { Ok(()) },
            tokio::time::Instant::now(),
            interval,
        )
        .await;
    flusher.await.expect("the flusher ended");
    let dead_at = tokio::time::Instant::now();
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "nothing unsaved: a dead flusher alone refuses nothing"
    );
    node.tails.hand(tail());
    // Under one limit from its last tick: admitted.
    tokio::time::sleep_until(dead_at + limit - interval * 2).await;
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "under one limit after the last tick nothing is refused"
    );
    // Past one limit from its last tick, nobody running: the gate's own check trips the latch.
    tokio::time::sleep_until(dead_at + limit + interval).await;
    let before = node.money_refusals();
    let refused = node
        .money_gate(tokio::time::Instant::now())
        .expect_err("a dead flusher trips the latch one limit after its last tick");
    assert_eq!(refused.status, 503, "{refused:?}");
    assert!(latch.stalled(), "the latch is stalled");
    assert_eq!(node.money_refusals() - before, 1, "the refusal is counted");
    assert!(node.tails.holds(), "the second tail is unsaved");
    assert_eq!(faults.applied(), 1, "a dead flusher commits nothing more");
}

/// A WRITER STUCK WITH UNSAVED TAILS STAYS STALLED (designer 1A, 15:56 review of SW-IDLE): the idle
/// refresh above must never reach a writer that still holds money. Over a store that refuses every
/// commit, the writer keeps its tail; each later tick takes an EMPTY outbox (nothing new handed),
/// and `MoneyWriter::tick` with a held queue (or a sticky stuck end, which it returns first) never
/// reaches the empty-queue `latch.committed(now)` (commit.rs ~880-895). So past the limit the
/// latch trips, and further empty takes leave it stalled; only an applied commit clears it.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_stalled_writer_with_unsaved_tails_is_not_cleared_by_an_empty_take() {
    use busbar_kernel::governance::batch::final_flush::FlushPass;
    use std::sync::atomic::Ordering;

    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = crate::root::durability::money_tails::new_latch();
    let writer = MoneyWriter::open(core, 9301, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails
        .bind(writer, Arc::clone(&latch))
        .expect("bound once");
    faults.clear_observations();
    faults.refusing.store(true, Ordering::SeqCst);
    let interval = crate::root::durability::money_tails::interval();
    let limit = latch.limit();

    // One billable unit's tail, taken by a tick the store refuses: the writer holds it unsaved.
    node.tails.hand(tail());
    assert!(
        !matches!(node.tails.commit().await, FlushPass::Applied),
        "the store refuses the commit"
    );
    assert!(node.tails.holds(), "the writer holds the tail unsaved");

    // Every later tick is an empty take; past the limit the latch trips regardless.
    let started = tokio::time::Instant::now();
    while tokio::time::Instant::now() < started + limit + interval * 2 {
        tokio::time::sleep(interval).await;
        assert!(
            !matches!(node.tails.commit().await, FlushPass::Applied),
            "an empty take over a held, refused tail is not applied"
        );
    }
    assert!(
        latch.stalled(),
        "past the limit the stuck writer stalls the latch"
    );
    node.money_gate(tokio::time::Instant::now())
        .expect_err("a stalled writer refuses billable work");

    // Many more empty takes and empty ticks: none refreshes the latch.
    for _ in 0..(3 * limit.as_millis() / interval.as_millis().max(1)) {
        tokio::time::sleep(interval).await;
        assert!(
            !matches!(node.tails.commit().await, FlushPass::Applied),
            "still not applied"
        );
        assert!(
            latch.stalled(),
            "an empty take never clears a stalled writer"
        );
        assert!(
            latch.observe(tokio::time::Instant::now()),
            "the gate's own check still answers stalled"
        );
        let refused = node
            .money_gate(tokio::time::Instant::now())
            .expect_err("still refused while the tail is unsaved");
        assert_eq!(refused.status, 503, "{refused:?}");
    }
    assert!(node.tails.holds(), "the tail is still unsaved");
    assert_eq!(faults.applied(), 0, "nothing applied while refused");

    // Only an applied commit of the held tail clears it.
    faults.refusing.store(false, Ordering::SeqCst);
    let mut applied = false;
    for _ in 0..3 {
        if matches!(node.tails.commit().await, FlushPass::Applied) {
            applied = true;
            break;
        }
        tokio::time::sleep(interval).await;
    }
    assert!(applied, "the store commits again");
    assert!(!node.tails.holds(), "the tail committed");
    assert_eq!(faults.applied(), 1, "applied exactly once");
    assert!(!latch.stalled(), "the applied commit cleared the latch");
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "admitted again"
    );
}

/// A RELOAD THAT SHRINKS THE INTERVAL MUST NOT REFUSE MONEY (designer 1A, 16:00 FREEZE ITEM): the
/// shorter limit applies from the next committed batch (FX-B2: the old, longer limit holds until
/// then, commit_latch_reload_tests.rs), and a money flusher still inside its old 30 s sleep would
/// make that commit up to 30 s late. The flusher wakes on the publish, ticks at once (the 2 s
/// limit is in force from that commit) and sleeps the new period. The interval is process-wide,
/// so the case runs in a process of its own (as the limits cases do).
#[test]
fn a_reload_to_a_shorter_interval_wakes_the_money_flusher_at_once() {
    const NAME: &str = "a_reload_to_a_shorter_interval_wakes_the_money_flusher_at_once";
    let case = format!(
        "{}::{NAME}",
        module_path!().split_once("::").map_or("", |(_, rest)| rest)
    );
    if std::env::var("BUSBAR_MONEY_RELOAD_CASE").ok().as_deref() != Some(NAME) {
        let output = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args(["--exact", &case, "--nocapture"])
            .env("BUSBAR_MONEY_RELOAD_CASE", NAME)
            .output()
            .expect("run this case in its own process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"),
            "the isolated process must actually run the exact case"
        );
        return;
    }
    let (stop, stopped) = tokio::sync::watch::channel(false);
    busbar_kernel::detached::set_worker_shutdown(stopped);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a paused runtime")
        .block_on(reload_shortens_the_sleep(stop));
}

async fn reload_shortens_the_sleep(stop: tokio::sync::watch::Sender<bool>) {
    use busbar_kernel::config::limits::{publish, LimitsResolved};
    let publish_ms = |ms: u64| {
        publish(&LimitsResolved {
            usage_flush_interval_ms: ms,
            ..LimitsResolved::default()
        });
    };
    publish_ms(30_000);
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = crate::root::durability::money_tails::new_latch();
    let writer = MoneyWriter::open(core, 9302, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails
        .bind(writer, Arc::clone(&latch))
        .expect("bound once");
    // The store's startup and the writer's take of its node row are the last store writes before
    // the case: `applied` counts the money flusher's commits only.
    faults.clear_observations();
    let node = Arc::new(node);
    let flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());

    // The flusher is inside its 30 s sleep. A tail is handed, still well inside the 90 s limit.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(latch.limit(), Duration::from_secs(90));
    assert!(node.money_gate(tokio::time::Instant::now()).is_ok());
    node.tails.hand(tail());

    // The reload: 100 ms (limit 2 s). The money unsaved under the 30 s interval keeps the 90 s
    // limit until the next committed batch (FX-B2, commit.rs MoneyLatch::limit_ms).
    publish_ms(100);
    assert_eq!(
        latch.limit(),
        Duration::from_secs(90),
        "the old, longer limit holds until the next committed batch"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        latch.limit(),
        Duration::from_secs(2),
        "the flusher woke on the publish and committed: the 2 s limit is in force from that commit"
    );
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "the flusher woke on the publish, committed and kept ticking at the new period"
    );
    assert!(!node.tails.holds(), "the tail committed");
    assert_eq!(faults.applied(), 1, "applied exactly once");
    assert_eq!(node.money_refusals(), 0, "nothing refused");

    stop.send(true).expect("the flusher's watch is live");
    // FX-B5: the worker stop no longer ends the money flusher; the final flush's seal does.
    let _ = node
        .final_flush
        .run(
            || (),
            || async { busbar_kernel::governance::batch::final_flush::FlushPass::Applied },
            || async { Ok(()) },
            tokio::time::Instant::now(),
            crate::root::durability::money_tails::interval(),
        )
        .await;
    flusher.await.expect("the flusher ended");
}
