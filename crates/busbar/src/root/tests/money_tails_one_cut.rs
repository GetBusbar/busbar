// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FX-B2, row c3 (designer 1A on money/SWITCH-3-FROZEN 3c3715583f): THE CUT IS ATOMIC.
//! `TailBook::take` locks every outbox BEFORE it empties any and releases them together, so a
//! tail handed after a tail the cut missed is missed too. The unit-order test
//! (`money_tails_unit_order.rs`) hands its tails before the tick, so a cut that only puts running
//! reports first passes it as well; it cannot tell an atomic cut from "running first" alone.
//!
//! This file runs the race itself, through the cut hook (`super::on_cut`, test only: called by
//! `take` between the cut's locks and each outbox's swap). Worker A's outbox is first in the
//! cut, worker B's second. When the cut reaches B, A's outbox has already been emptied: worker A
//! then hands the held session's next running report (+5) and, once that hand returned, worker B
//! hands the session's end (signed remainder -12). In an atomic cut both hands wait for the cut's
//! release, so both tails are in the NEXT cut (running report first). In a cut that locks and
//! swaps one outbox at a time, A's lock is free again: +5 lands in A behind the cut and -12 lands
//! in B ahead of its swap, so the remainder is cut WITHOUT the report it offsets (the stored
//! total of that batch reads below zero, the over-bill FX-B2 closes). Both tests below fail then.
//!
//! The hook gives the two hands `RACE_WAIT` to land inside the cut; an atomic cut always uses all
//! of it (the hands are blocked).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use busbar_kernel::governance::batch::final_flush::commit::{MoneyWriter, TailId};
use busbar_kernel::governance::batch::final_flush::FlushPass;
use busbar_kernel::governance::batch::seam::{Built, TailEvent};
use busbar_kernel::governance::batch::{bucket_totals, CellKey, MoneyTail, Segment};
use busbar_kernel::governance::budget_window;
use busbar_kernel::persistence::facade::CoreStore;

use super::{on_cut, TailBook};
use crate::root::store_double::NativeFaults;

const NOW: u64 = 1_700_000_000;
const BUCKET: &str = "widgets";
/// The held session the race is about.
const SESSION: u64 = 7;
/// Another unit, whose end gives worker B its outbox (second in the cut).
const OTHER: u64 = 9;
/// How long the hook lets the raced hands land inside the cut.
const RACE_WAIT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
enum Kind {
    Running,
    End,
}

/// One hand a worker makes (its kind, unit and requests delta), acked once `hand` returned.
type Order = (Kind, u64, i128, Sender<()>);

/// `n` requests on the bucket's day window, as the seam builds it.
fn built(window: u64, kind: Kind, unit: u64, n: i128) -> Built {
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
    let event = match kind {
        Kind::Running => TailEvent::Running { unit },
        Kind::End => TailEvent::UnitEnd { unit },
    };
    Built {
        event,
        tail: Ok(tail),
    }
}

/// A data worker: a thread of its own (so an outbox of its own) handing what it is ordered to.
struct Worker {
    orders: Sender<Order>,
    thread: JoinHandle<()>,
}

impl Worker {
    fn spawn(book: &Arc<TailBook>, window: u64) -> Self {
        let (orders, received) = mpsc::channel::<Order>();
        let book = Arc::clone(book);
        let thread = std::thread::spawn(move || {
            for (kind, unit, n, ack) in received {
                book.hand(built(window, kind, unit, n));
                let _ = ack.send(());
            }
        });
        Self { orders, thread }
    }

    fn end(self) {
        drop(self.orders);
        self.thread.join().expect("the worker ends");
    }
}

/// Hand on the worker behind `orders` and return once its `hand` returned.
fn hand_on(orders: &Sender<Order>, kind: Kind, unit: u64, n: i128) {
    let (ack, acked) = mpsc::channel();
    orders.send((kind, unit, n, ack)).expect("the worker is up");
    acked.recv().expect("the worker handed");
}

/// Worker A (first in the cut) holding the session's first running report (+10), and worker B
/// (second) holding another unit's end (+1).
fn workers(book: &Arc<TailBook>, window: u64) -> (Worker, Worker) {
    let a = Worker::spawn(book, window);
    hand_on(&a.orders, Kind::Running, SESSION, 10);
    let b = Worker::spawn(book, window);
    hand_on(&b.orders, Kind::End, OTHER, 1);
    assert_eq!(book.registered(), 2, "one outbox per worker, A then B");
    (a, b)
}

/// The race, armed on this thread's next cut (see the file's head).
struct Race {
    racer: Arc<Mutex<Option<JoinHandle<()>>>>,
    landed_in_cut: Arc<AtomicBool>,
}

fn arm(a: &Worker, b: &Worker) -> Race {
    let (a, b) = (a.orders.clone(), b.orders.clone());
    let racer = Arc::new(Mutex::new(None));
    let landed_in_cut = Arc::new(AtomicBool::new(false));
    let (slot, landed) = (Arc::clone(&racer), Arc::clone(&landed_in_cut));
    let mut fired = false;
    on_cut(Some(Box::new(move |at| {
        // Place 1 is worker B's outbox: worker A's (place 0) is already emptied by this cut.
        if at != 1 || fired {
            return;
        }
        fired = true;
        let (a, b) = (a.clone(), b.clone());
        let (done, finished) = mpsc::channel();
        *slot.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(std::thread::spawn(move || {
                hand_on(&a, Kind::Running, SESSION, 5);
                hand_on(&b, Kind::End, SESSION, -12);
                let _ = done.send(());
            }));
        landed.store(finished.recv_timeout(RACE_WAIT).is_ok(), Ordering::SeqCst);
    })));
    Race {
        racer,
        landed_in_cut,
    }
}

impl Race {
    /// After the cut returned: disarm, wait for both raced hands to land, and say whether they
    /// landed while the cut still held B unswapped.
    fn settle(self) -> bool {
        on_cut(None);
        let racer = self
            .racer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .expect("the cut reached worker B's outbox: the race ran");
        racer.join().expect("the racer ends");
        self.landed_in_cut.load(Ordering::SeqCst)
    }
}

/// Each taken tail's requests delta, in cut order.
fn deltas(cut: &[(TailId, MoneyTail)]) -> Vec<i128> {
    cut.iter()
        .map(|(_, tail)| tail.cells().map(|(_, delta)| *delta).sum())
        .collect()
}

/// The bucket-window's stored requests as every reader reads them (a total below zero reads 0).
async fn stored(core: &Arc<CoreStore>, window: u64) -> u64 {
    bucket_totals(core, BUCKET, window)
        .await
        .expect("the bucket-window reads")
        .plain
        .requests
}

#[test]
fn a_tail_handed_into_an_emptied_outbox_holds_back_every_later_tail_of_the_cut() {
    let window = budget_window("day", NOW);
    let book = Arc::new(TailBook::default());
    let (a, b) = workers(&book, window);

    let race = arm(&a, &b);
    let first = book.take();
    let landed_in_cut = race.settle();
    let second = book.take();
    let third = book.take();
    a.end();
    b.end();

    assert!(
        !landed_in_cut,
        "no hand lands while the cut holds its locks: worker A's outbox stays locked after its \
         swap until every outbox is swapped"
    );
    assert_eq!(
        deltas(&first),
        vec![10, 1],
        "the cut holds what was handed before it (A's +10, B's +1) and not the session's end: \
         -12 here, without the +5 handed before it, is a non-atomic cut"
    );
    assert_eq!(
        deltas(&second),
        vec![5, -12],
        "the raced tails are both in the next cut, the running report first"
    );
    assert!(third.is_empty(), "nothing is left after two cuts");
    let ids: BTreeSet<TailId> = first.iter().chain(&second).map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), 4, "each tail is in exactly one cut");
}

#[tokio::test]
async fn the_committed_bill_holds_each_raced_tail_once_and_never_the_end_before_its_report() {
    let window = budget_window("day", NOW);
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults).await;
    let latch = super::new_latch();
    let writer = MoneyWriter::open(Arc::clone(&core), 9600, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let book = Arc::new(TailBook::default());
    book.bind(writer, latch).expect("bound once");
    let (a, b) = workers(&book, window);

    let race = arm(&a, &b);
    let first = book.commit().await;
    let landed_in_cut = race.settle();
    let after_first = stored(&core, window).await;
    let second = book.commit().await;
    let after_second = stored(&core, window).await;
    a.end();
    b.end();

    assert!(
        matches!(first, FlushPass::Applied),
        "the first tick applied"
    );
    assert!(
        matches!(second, FlushPass::Applied),
        "the second tick applied"
    );
    assert!(
        !landed_in_cut,
        "no hand lands while the cut holds its locks"
    );
    assert_eq!(
        after_first, 11,
        "the first batch is A's +10 and B's +1; with the session's -12 cut ahead of its +5 the \
         store reads 10 + 1 - 12 below zero (0)"
    );
    assert_eq!(
        after_second, 4,
        "the committed bill is the sum of every tail once: 10 + 1 + 5 - 12"
    );
    assert!(!book.holds(), "every handed tail committed");
}
