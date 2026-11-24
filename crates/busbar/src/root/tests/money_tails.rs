// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The node's tail book: a handed tail is held (unsaved) until a commit takes it; a refused tail is
//! counted and carries nothing; without a bound money commit nothing is attached.

use busbar_kernel::governance::batch::seam::{Built, TailEvent};
use busbar_kernel::governance::batch::{CellKey, MoneyTail, Segment};

use super::TailBook;

fn tail(bucket: &str, requests: i128) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: bucket.into(),
            window: 0,
            segment: Segment::Requests,
        },
        requests,
    )
    .expect("a small tail");
    tail
}

#[test]
fn a_handed_tail_is_unsaved_until_a_commit_takes_it() {
    let book = TailBook::default();
    assert!(!book.attached(), "no money commit is bound by default");
    assert!(!book.holds());
    book.hand(Built {
        event: TailEvent::Alone,
        tail: Ok(tail("widgets", 1)),
    });
    assert!(book.holds(), "a handed tail is money not yet committed");
}

#[test]
fn a_refused_tail_is_counted_and_carries_nothing() {
    let book = TailBook::default();
    book.hand(Built {
        event: TailEvent::Alone,
        tail: Err(busbar_kernel::governance::batch::TailError::TooLarge),
    });
    assert_eq!(book.refused(), 1);
    assert!(!book.holds());
}

#[test]
fn an_empty_tail_is_not_held() {
    let book = TailBook::default();
    book.hand(Built {
        event: TailEvent::UnitEnd { unit: 3 },
        tail: Ok(MoneyTail::new()),
    });
    assert!(!book.holds());
}

// THE SWITCH, designer 1A point 7 (P-STALL): one outbox per data worker, swapped out by the
// flusher. Concatenating the workers' outboxes loses the hand order across workers, so what the
// writer commits must not depend on it: the fold's order-free property, through the book.

fn next(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn pick(state: &mut u64, n: usize) -> usize {
    usize::try_from(next(state) % u64::try_from(n).expect("small")).expect("small")
}

fn alone(tail: &MoneyTail) -> Built {
    Built {
        event: TailEvent::Alone,
        tail: Ok(tail.clone()),
    }
}

/// A book bound to MW's real writer over a fresh memory store.
async fn bound_book(node_id: u64) -> TailBook {
    let backend = crate::root::real_store::native_backend().await;
    let core = crate::root::real_store::core_over(backend).await;
    let latch = super::new_latch();
    let writer = busbar_kernel::governance::batch::final_flush::commit::MoneyWriter::open(
        core,
        node_id,
        std::sync::Arc::clone(&latch),
    )
    .await
    .expect("a fresh money node");
    let book = TailBook::default();
    book.bind(writer, latch).expect("bound once");
    book
}

/// One tick that applies everything handed; the writer's own committed totals.
async fn committed(
    book: &TailBook,
) -> busbar_kernel::governance::batch::final_flush::commit::OwnTotals {
    assert!(matches!(
        book.commit().await,
        busbar_kernel::governance::batch::final_flush::Pass::Applied
    ));
    assert!(!book.holds(), "every handed tail committed");
    book.bound
        .get()
        .expect("bound")
        .writer
        .lock()
        .await
        .own()
        .clone()
}

#[tokio::test]
async fn what_the_writer_commits_does_not_depend_on_which_worker_held_a_tail_or_in_what_order() {
    const WORKERS: usize = 4;
    let buckets = ["widgets", "gadgets", "sprockets"];
    for seed in 1..=8_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let tails: Vec<MoneyTail> = (0..48)
            .map(|_| {
                let bucket = buckets[pick(&mut state, buckets.len())];
                let requests = i128::from(next(&mut state) % 5) + 1;
                tail(bucket, requests)
            })
            .collect();
        // One worker, in hand order.
        let one = bound_book(9400 + seed * 2).await;
        for tail in &tails {
            one.hand(alone(tail));
        }
        let expected = committed(&one).await;
        assert!(!expected.usage.is_empty(), "seed {seed}: money committed");
        // Several workers: each tail to a random worker, each worker's share in a random order,
        // the workers running at once.
        let many = bound_book(9401 + seed * 2).await;
        let mut shares: Vec<Vec<MoneyTail>> = vec![Vec::new(); WORKERS];
        for tail in &tails {
            shares[pick(&mut state, WORKERS)].push(tail.clone());
        }
        for share in &mut shares {
            for at in (1..share.len()).rev() {
                let other = pick(&mut state, at + 1);
                share.swap(at, other);
            }
        }
        std::thread::scope(|scope| {
            for share in &shares {
                let many = &many;
                scope.spawn(move || {
                    for tail in share {
                        many.hand(alone(tail));
                    }
                });
            }
        });
        assert_eq!(
            committed(&many).await,
            expected,
            "seed {seed}: the committed totals do not depend on the workers' order"
        );
    }
}
