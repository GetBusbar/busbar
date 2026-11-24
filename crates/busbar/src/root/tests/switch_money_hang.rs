// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WRITER THAT NEVER ANSWERS (designer 1 point 2, money doctor's last piece): MW's real
//! `MoneyWriter` over the store double with its commits PAUSED (`NativeFaults::pause`: a commit
//! that never resolves until released), no journal. A money commit hanging past the one stall
//! limit trips the money latch exactly as a refusal does (billable 503, counted, coded once)
//! WITHOUT the hung commit being cancelled; the graceful stop's final batch gives up at its
//! deadline and the exit is 70 (unsaved); on release the retained attempt goes on and the batch
//! applies exactly once.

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

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_money_commit_that_never_answers_trips_the_latch_exits_unsaved_at_the_deadline_and_applies_once_on_release(
) {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = crate::root::durability::money_tails::new_latch();
    let writer = MoneyWriter::open(core, 9200, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails.bind(writer, latch).expect("bound once");
    let node = Arc::new(node);
    faults.clear_observations();
    faults.pause(true);
    node.tails.hand(tail());

    let ((), text) = logged(async {
        // The graceful stop's final batch, as shutdown drives it: one pass = the money commit,
        // bounded by the drain's deadline (here: twice the stall limit). It is spawned, as the
        // drain spawns it, so the deadline DETACHES it and never cancels the hung commit.
        let deadline = stall_limit() * 2;
        let stopping = Arc::clone(&node);
        let final_batch = tokio::spawn(async move {
            let passes = Arc::clone(&stopping);
            stopping
                .final_flush
                .run(
                    || (),
                    move || {
                        let node = Arc::clone(&passes);
                        async move { node.final_pass().await }
                    },
                    || async { Ok(()) },
                    tokio::time::Instant::now() + deadline,
                    Duration::from_millis(100),
                )
                .await
        });
        // Under the limit the hung commit refuses nothing yet.
        tokio::time::sleep(stall_limit() - Duration::from_millis(200)).await;
        assert!(
            faults.waiting() >= 1,
            "the money commit is parked in the store"
        );
        assert!(
            node.money_gate(tokio::time::Instant::now()).is_ok(),
            "under the limit nothing is refused"
        );
        // Past the limit, while the commit still has not answered: refused, counted.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = node.money_refusals();
        for _ in 0..3 {
            let refused = node
                .money_gate(tokio::time::Instant::now())
                .expect_err("a money commit hanging past the limit refuses billable work");
            assert_eq!(refused.status, 503, "{refused:?}");
        }
        assert_eq!(
            node.money_refusals() - before,
            3,
            "every refusal is counted"
        );
        // The deadline passes with the batch undecided: the exit is unsaved (70).
        tokio::time::sleep(deadline).await;
        assert!(
            !final_batch.is_finished(),
            "the hung commit is not cancelled"
        );
        assert_eq!(
            node.final_flush.exit_code(),
            70,
            "undecided at the deadline: unsaved"
        );
        assert!(node.tails.holds(), "the money is unsaved");
        // Released: the retained attempt goes on and the batch applies exactly once.
        faults.pause(false);
        let ended = final_batch.await.expect("the final batch driver");
        assert!(ended.applied(), "{ended:?}");
        assert!(!node.tails.holds(), "the tail committed");
        assert_eq!(faults.applied(), 1, "applied exactly once");
        assert!(
            node.money_gate(tokio::time::Instant::now()).is_ok(),
            "the latch cleared with the applied commit"
        );
    })
    .await;
    let banner = busbar_kernel::diagnostics::DURABILITY_STALLED
        .banner()
        .to_string();
    assert_eq!(
        text.matches(banner.as_str()).count(),
        1,
        "the stall is coded once: {text}"
    );
}
