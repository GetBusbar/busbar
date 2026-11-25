// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY'S OWN LATCH (designer 1 point 2), over a FAILING WRITER: MW's real `MoneyWriter` over a
//! store double whose commits are refused (`NativeFaults::refusing`), no journal bound at all.
//! Past the one stall limit (max(2 s, 3 x interval)) billable work is refused, every refusal is
//! counted, the stall is coded ONCE; the next good commit clears it alone. The outbox bound
//! refuses (counted) on its own.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use busbar_kernel::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter};
use busbar_kernel::governance::batch::seam::{Built, TailEvent};
use busbar_kernel::governance::batch::{CellKey, MoneyTail, Segment};

use crate::root::durability::core_audit::stall_limit;

use crate::root::plane_node::Node;
use crate::root::store_double::NativeFaults;

fn tail(requests: i128) -> Built {
    let mut tail = MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: "widgets".into(),
            window: 0,
            segment: Segment::Requests,
        },
        requests,
    )
    .expect("a small tail");
    Built {
        event: TailEvent::Alone,
        tail: Ok(tail),
    }
}

/// The diagnostics this thread emits while `future` runs, as the fmt layer prints them.
async fn logged<T>(future: impl std::future::Future<Output = T>) -> (T, String) {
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
    let out = future.await;
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

#[tokio::test(start_paused = true)]
async fn a_failing_money_writer_past_the_stall_limit_refuses_billable_counted_coded_once_and_recovers_alone(
) {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = crate::root::durability::money_tails::new_latch();
    let writer = MoneyWriter::open(core, 9100, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails.bind(writer, latch).expect("bound once");
    let node = Arc::new(node);
    assert!(
        node.lane.get().is_none(),
        "no journal at all: money stands alone"
    );
    faults.refusing.store(true, Ordering::SeqCst);
    node.tails.hand(tail(1));
    let step = Duration::from_millis(250);
    let ((), text) = logged(async {
        // Failing, but under the limit: billable work is still admitted.
        let mut waited = Duration::ZERO;
        while waited + step < stall_limit() {
            let _ = node.tails.commit().await;
            tokio::time::sleep(step).await;
            waited += step;
        }
        assert!(
            node.money_gate(tokio::time::Instant::now()).is_ok(),
            "a money writer failing for less than the limit refuses nothing"
        );
        // Past the limit: the next failed tick latches.
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..3 {
            let _ = node.tails.commit().await;
        }
        let before = node.money_refusals();
        for _ in 0..3 {
            let refused = node
                .money_gate(tokio::time::Instant::now())
                .expect_err("past the stall limit billable work is refused");
            assert_eq!(refused.status, 503, "{refused:?}");
        }
        assert_eq!(
            node.money_refusals() - before,
            3,
            "every refusal is counted"
        );
        assert!(node.tails.holds(), "the tail is still unsaved");
        // The store commits again: the next applied tick clears the latch by itself.
        faults.refusing.store(false, Ordering::SeqCst);
        for _ in 0..3 {
            if matches!(
                node.tails.commit().await,
                busbar_kernel::governance::batch::final_flush::FlushPass::Applied
            ) {
                break;
            }
            tokio::time::sleep(step).await;
        }
        assert!(
            node.money_gate(tokio::time::Instant::now()).is_ok(),
            "recovered alone after the next good commit"
        );
        assert!(!node.tails.holds(), "the tail committed exactly once");
    })
    .await;
    let banner = busbar_kernel::diagnostics::DURABILITY_STALLED
        .banner()
        .to_string();
    assert_eq!(
        text.matches(banner.as_str()).count(),
        1,
        "the stall is coded once per episode: {text}"
    );
}

#[tokio::test]
async fn the_money_outbox_bound_refuses_billable_and_counts_each_refusal() {
    // MW's one latch with an outbox bound of 2. THE BOUND IS A FLAG THE FLUSHER SETS (designer 1A
    // point 7, MW REVIEW 15:07 change 4: per-core places summed only by the tick): a request
    // reserves no place and reads no shared count; the flusher counts the workers' outboxes and
    // the writer's held tails and sets the flag. Two tails held over a failing store reach it.
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = MoneyLatch::new(Duration::from_millis(100), 2, tokio::time::Instant::now());
    let writer = MoneyWriter::open(core, 9101, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails
        .bind(writer, Arc::clone(&latch))
        .expect("bound once");
    faults.refusing.store(true, Ordering::SeqCst);
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "nothing held"
    );
    node.tails.hand(tail(1));
    node.tails.hand(tail(1));
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "two handed but not yet counted by the flusher: no request is refused for a count it raced"
    );
    let _ = node.tails.commit().await;
    assert_eq!(
        latch.held(),
        2,
        "the flusher counted the writer's two held tails"
    );
    let before = node.money_refusals();
    for _ in 0..2 {
        node.money_gate(tokio::time::Instant::now())
            .expect_err("past the outbox bound billable work is refused");
    }
    assert_eq!(node.money_refusals() - before, 2, "each refusal is counted");
    assert_eq!(latch.refused(), 2, "and counted by the latch");
    // The store commits again: the applied tick returns the places and the flag clears.
    faults.refusing.store(false, Ordering::SeqCst);
    assert!(matches!(
        node.tails.commit().await,
        busbar_kernel::governance::batch::final_flush::FlushPass::Applied
    ));
    assert!(!node.tails.holds(), "both tails committed");
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "under the bound again: admitted"
    );
}
