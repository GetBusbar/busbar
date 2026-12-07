// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A billable unit does not open while the node's journal cannot record money, and opens again as
//! soon as it can.

use crate::root::durability::node_book;
use crate::root::plane_node::Node;
use crate::root::store_double::NativeFaults;
use busbar_kernel::persistence::journal::{BufferBudget, RuntimeJournal};
use busbar_kernel_wal::{Entry, RecordClass};
use std::sync::Arc;

const BUDGET: BufferBudget = BufferBudget {
    records: 3,
    bytes: 1024 * 1024,
};
const HISTORY: BufferBudget = BufferBudget {
    records: 64,
    bytes: 1024 * 1024,
};

async fn fixture(node_id: u64) -> (Arc<RuntimeJournal>, Arc<Node>) {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults).await;
    let journal = RuntimeJournal::open(core, node_id, BUDGET).await.unwrap();
    let book = node_book(journal.clone(), HISTORY)
        .await
        .unwrap()
        .durability;
    let node = Arc::new(Node::new());
    node.bind_book(book);
    (journal, node)
}

/// Fill the journal's custody buffer: it can record no more money until it drains.
fn fill(journal: &RuntimeJournal) {
    for index in 0..3 {
        journal
            .stage_run(&[Entry::new(RecordClass::Load, vec![index])])
            .unwrap();
    }
    assert!(journal.refuses_money().is_some());
}

#[tokio::test]
async fn unit_open_is_refused_while_the_journal_cannot_record_money() {
    let (journal, node) = fixture(881).await;
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "a healthy journal admits"
    );
    assert_eq!(node.money_refusals(), 0);

    fill(&journal);
    let why = journal.refuses_money().unwrap();
    let refusal = node
        .money_gate(tokio::time::Instant::now())
        .expect_err("a journal that cannot record money refuses the unit open");
    assert_eq!(refusal.status, 503);
    assert_eq!(
        refusal.code,
        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
        "durability_unavailable renders as the plane's unavailable failure"
    );
    assert_eq!(
        &*refusal.text,
        why.as_str(),
        "the old path's text: the journal's reason"
    );
    assert!(node.money_gate(tokio::time::Instant::now()).is_err());
    assert_eq!(node.money_refusals(), 2, "every refused open is counted");

    node.retry_held_journal().await.unwrap();
    assert!(journal.refuses_money().is_none());
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "the journal draining re-admits at once, before any tick"
    );
    node.close_money_episode(&journal);
    assert_eq!(node.money_refusals(), 2);
}

#[tokio::test]
async fn unit_open_is_refused_once_journal_staging_is_closed() {
    let (journal, node) = fixture(882).await;
    assert!(node.money_gate(tokio::time::Instant::now()).is_ok());
    journal.stop_staging().unwrap();
    assert_eq!(
        node.money_gate(tokio::time::Instant::now())
            .unwrap_err()
            .status,
        503
    );
}

#[test]
fn a_node_with_no_journal_bound_admits_as_the_old_path_did() {
    assert!(Node::new().money_gate(tokio::time::Instant::now()).is_ok());
}

// THE SWITCH, designer 1A point 2 (P-STALL): the money latch of the node's TailBook, driven
// THROUGH THIS GATE. The gate computes the latch itself from the latch's atomics (oldest unsaved
// tail, last committed batch), so it trips with no flusher, no tick and no timer running.

mod money_latch {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;

    use busbar_kernel::governance::batch::final_flush::commit::MoneyWriter;
    use busbar_kernel::governance::batch::final_flush::FlushPass;
    use busbar_kernel::governance::batch::seam::{Built, TailEvent};
    use busbar_kernel::governance::batch::{CellKey, MoneyTail, Segment};

    use crate::root::durability::core_audit::stall_limit;
    use crate::root::plane_node::Node;
    use crate::root::store_double::NativeFaults;

    fn widget_tail() -> Built {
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
        (faults, Arc::new(node))
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_money_flusher_trips_the_latch_at_the_gate_with_nobody_running() {
        let (_faults, node) = money_node(9301).await;
        assert!(
            node.money_gate(tokio::time::Instant::now()).is_ok(),
            "nothing unsaved: admitted"
        );
        node.tails.hand(widget_tail());
        // No flusher, no tick, no timer: only the clock moves.
        tokio::time::sleep(stall_limit() - Duration::from_millis(100)).await;
        assert!(
            node.money_gate(tokio::time::Instant::now()).is_ok(),
            "unsaved for less than the limit: admitted"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        let refused = node
            .money_gate(tokio::time::Instant::now())
            .expect_err("unsaved past the limit with no flusher running: refused at the gate");
        assert_eq!(refused.status, 503, "{refused:?}");
        assert_eq!(
            &*refused.text, "money has not been committed within the stall limit",
            "the money latch's own reason"
        );
        // A flusher that runs again commits the tail; the latch clears by itself.
        assert!(matches!(node.tails.commit().await, FlushPass::Applied));
        assert!(!node.tails.holds(), "the tail committed");
        assert!(
            node.money_gate(tokio::time::Instant::now()).is_ok(),
            "the applied batch clears the latch"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_stall_clock_runs_from_the_oldest_unsaved_tail_not_from_the_first_failed_tick() {
        let (faults, node) = money_node(9302).await;
        faults.refusing.store(true, Ordering::SeqCst);
        node.tails.hand(widget_tail());
        tokio::time::sleep(stall_limit() + Duration::from_millis(100)).await;
        // The first tick runs only now, and fails: it does not restart the clock.
        assert!(!matches!(node.tails.commit().await, FlushPass::Applied));
        let refused = node.money_gate(tokio::time::Instant::now()).expect_err(
            "no batch committed for longer than the limit while the tail was unsaved: refused",
        );
        assert_eq!(refused.status, 503, "{refused:?}");
        assert!(node.tails.holds(), "the tail is still unsaved");
    }

    // SW-CLOCK (designer 1A, MW REVIEW 15:07 change 3): the gate makes no clock read of its own.
    // It judges the latch at the request's ONE admitted reading, the instant it is handed.

    #[tokio::test(start_paused = true)]
    async fn the_gate_judges_the_latch_at_the_admitted_reading_not_at_a_reading_of_its_own() {
        let (_faults, node) = money_node(9304).await;
        node.tails.hand(widget_tail());
        let admitted = tokio::time::Instant::now();
        // The clock moves past the limit after the request's reading was taken: judged at that
        // reading, the tail has been unsaved for no time at all.
        tokio::time::sleep(stall_limit() + Duration::from_millis(100)).await;
        assert!(
            node.money_gate(admitted).is_ok(),
            "judged at the admitted reading, inside the limit: admitted"
        );
        assert!(
            !node.tails.latch().expect("bound").stalled(),
            "the gate's own judgement did not stall the latch"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_gate_refuses_at_an_admitted_reading_past_the_limit_whatever_the_clock_says() {
        let (_faults, node) = money_node(9305).await;
        node.tails.hand(widget_tail());
        // The clock has not moved; the request's reading is past the limit.
        let admitted = tokio::time::Instant::now() + stall_limit() + Duration::from_millis(100);
        let refused = node
            .money_gate(admitted)
            .expect_err("judged at a reading past the limit with the tail unsaved: refused");
        assert_eq!(refused.status, 503, "{refused:?}");
        assert_eq!(
            &*refused.text, "money has not been committed within the stall limit",
            "the money latch's own reason"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn every_refusal_of_a_stalled_money_latch_is_counted_by_the_latch_and_the_node() {
        let (_faults, node) = money_node(9303).await;
        let latch = Arc::clone(node.tails.latch().expect("bound"));
        node.tails.hand(widget_tail());
        tokio::time::sleep(stall_limit() + Duration::from_millis(100)).await;
        let (node_before, latch_before) = (node.money_refusals(), latch.refused());
        for _ in 0..3 {
            node.money_gate(tokio::time::Instant::now())
                .expect_err("stalled: billable work is refused");
        }
        assert_eq!(
            node.money_refusals() - node_before,
            3,
            "counted by the node"
        );
        assert_eq!(
            latch.refused() - latch_before,
            3,
            "the latch counts every refusal it causes, stalled as well as full"
        );
    }
}

/// MAIN-RUNTIME designer binding 1 (12:47): the node must not go on serving billable work with no
/// flusher. The core flusher panics (the control thread's task dies; tokio catches the panic per
/// task, so the thread itself lives on): billable opens are refused from that moment, well inside
/// the stall limit, and stay refused (no flusher is left to clear it).
#[tokio::test]
async fn a_core_flusher_that_panics_refuses_billable_opens_at_once() {
    let (journal, node) = fixture(882).await;
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "a healthy journal admits"
    );
    let flusher = tokio::spawn(Arc::clone(&node).watched(async {
        panic!("the core flusher panicked");
    }));
    assert!(flusher.await.expect_err("the flusher died").is_panic());
    assert!(
        journal.refuses_money().is_some(),
        "a dead flusher is the stall: the journal refuses money"
    );
    let refusal = node
        .money_gate(tokio::time::Instant::now())
        .expect_err("no billable unit opens with no flusher");
    assert_eq!(refusal.status, 503);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_err(),
        "and nothing lifts it"
    );
}

/// Binding 1, the other way a flusher ends early: its task is dropped (aborted, or never polled)
/// before its stop. The same refusal.
#[tokio::test]
async fn a_core_flusher_dropped_before_its_stop_refuses_billable_opens() {
    let (journal, node) = fixture(883).await;
    let flusher = tokio::spawn(Arc::clone(&node).watched(std::future::pending()));
    flusher.abort();
    assert!(flusher.await.expect_err("aborted").is_cancelled());
    assert!(journal.refuses_money().is_some());
    assert!(node.money_gate(tokio::time::Instant::now()).is_err());
}

/// Binding 1 refuses only a flusher that ended early: a flusher that returns from its stop (the
/// graceful drain) leaves the gate as the journal has it.
#[tokio::test]
async fn a_core_flusher_that_stops_leaves_billable_opens_admitted() {
    let (journal, node) = fixture(884).await;
    Arc::clone(&node).watched(async {}).await;
    assert!(journal.refuses_money().is_none());
    assert!(node.money_gate(tokio::time::Instant::now()).is_ok());
}

/// CHANGELOG 1.6.0 (a core audit flusher that ends unexpectedly): the moment the flusher panics,
/// a request that needs a record is answered 503 `durability_unavailable` (the plane's unavailable
/// failure), and `DURABILITY_STALLED` (BUSBAR-2060) is logged once, with its reason.
#[tokio::test]
async fn a_core_flusher_that_panics_is_logged_durability_stalled_and_refused_durability_unavailable(
) {
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (journal, node) = fixture(885).await;
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    // A current-thread test runtime polls the flusher task on this thread, so its watch's log
    // is captured.
    let flusher = tokio::spawn(Arc::clone(&node).watched(async {
        panic!("the core flusher panicked");
    }));
    assert!(flusher.await.expect_err("the flusher died").is_panic());
    let refusal = node
        .money_gate(tokio::time::Instant::now())
        .expect_err("no billable unit opens with no flusher");
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(journal.refuses_money().is_some());
    assert_eq!(refusal.status, 503, "{refusal:?}");
    assert_eq!(
        refusal.code,
        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
        "durability_unavailable renders as the plane's unavailable failure"
    );
    let banner = busbar_kernel::diagnostics::DURABILITY_STALLED
        .banner()
        .to_string();
    assert_eq!(
        text.matches(banner.as_str()).count(),
        1,
        "the flusher's early end is logged DURABILITY_STALLED once: {text}"
    );
    assert!(
        text.contains("the audit flusher ended before its stop"),
        "the log states why: {text}"
    );
}
