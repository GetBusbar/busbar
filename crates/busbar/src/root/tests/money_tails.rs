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

// THE SWITCH, designer 1A point 7 and the 15:33 review (P-STALL): one outbox per data worker,
// swapped out by the flusher. Concatenating the workers' outboxes loses the hand order across
// workers, so what the writer commits must not depend on it: the fold's order-free property,
// through the book, over meters, two eras, corrections and a halved chunk.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::count::Count;
use busbar_kernel::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, OwnTotals};
use busbar_kernel::governance::batch::final_flush::FlushPass;
use busbar_kernel::governance::batch::MeterDelta;
use busbar_kernel::governance::MeterIdentity;

use crate::root::plane_node::Node;
use crate::root::store_double::NativeFaults;

const NOW: u64 = 1_700_000_000;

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

fn identity(key_id: &str) -> MeterIdentity {
    MeterIdentity {
        common: (
            key_id.into(),
            busbar_kernel::governance::metering_bucket(NOW),
            "widget-lane".into(),
            "widget-works".into(),
            5,
            "widget-group".into(),
            String::new(),
        ),
        role: None,
    }
}

/// One random finished unit: a request count (one in six a correction of -1), a widget count on
/// one of two windows and three eras (undated, legacy 5, legacy 7), and half the time a metering
/// row on one of two keys.
fn random_tail(state: &mut u64) -> MoneyTail {
    let bucket = ["widgets", "gadgets", "sprockets"][pick(state, 3)];
    let window = [86_400 * 19_675, 86_400 * 19_676][pick(state, 2)];
    let era = [None, Some("5".to_string()), Some("7".to_string())][pick(state, 3)].clone();
    let requests = if pick(state, 6) == 0 {
        -1
    } else {
        i128::from(next(state) % 5) + 1
    };
    let mut tail = MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: bucket.into(),
            window,
            segment: Segment::Requests,
        },
        requests,
    )
    .expect("a small tail");
    tail.add_cell(
        CellKey {
            bucket: bucket.into(),
            window,
            segment: Segment::Unit {
                lane: "widget-lane".into(),
                unit: "widgets".into(),
                era,
            },
        },
        i128::from(next(state) % 1_000) + 1,
    )
    .expect("a small tail");
    if pick(state, 2) == 0 {
        let mut usage_units = BTreeMap::new();
        usage_units.insert("widgets".to_string(), Count::parse("1.5").expect("exact"));
        tail.add_meter(
            identity(["key-a", "key-b"][pick(state, 2)]),
            MeterDelta {
                pricing: None,
                requests: 1,
                usage_units,
            },
        )
        .expect("a small metering row");
    }
    tail
}

/// A book bound to MW's real writer over the store double, with `latch`.
async fn book_over(node_id: u64, latch: Arc<MoneyLatch>) -> (Arc<NativeFaults>, TailBook) {
    let faults = NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let writer = MoneyWriter::open(core, node_id, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let book = TailBook::default();
    book.bind(writer, latch).expect("bound once");
    (faults, book)
}

async fn bound_book(node_id: u64) -> (Arc<NativeFaults>, TailBook) {
    book_over(node_id, super::new_latch()).await
}

/// Ticks until one applies everything handed, and asserts it took ONE tick: one batch is the claim
/// (a halved batch is still one tick's work). The writer's own committed totals.
async fn committed(book: &TailBook) -> OwnTotals {
    let mut ticks = 0;
    loop {
        ticks += 1;
        if matches!(book.commit().await, FlushPass::Applied) && !book.holds() {
            break;
        }
        assert!(ticks < 8, "no tick applied the handed tails");
    }
    assert_eq!(
        ticks, 1,
        "one batch: the first tick applies every handed tail"
    );
    book.bound
        .get()
        .expect("bound")
        .writer
        .lock()
        .await
        .writer
        .own()
        .clone()
}

#[tokio::test]
async fn what_the_writer_commits_does_not_depend_on_which_worker_held_a_tail_or_in_what_order() {
    const WORKERS: usize = 4;
    for seed in 1..=8_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let tails: Vec<MoneyTail> = (0..48).map(|_| random_tail(&mut state)).collect();
        // One worker, in hand order, one batch.
        let (_faults, one) = bound_book(9400 + seed * 2).await;
        for tail in &tails {
            one.hand(alone(tail));
        }
        let expected = committed(&one).await;
        assert!(!expected.usage.is_empty(), "seed {seed}: money committed");
        assert!(
            !expected.meters.is_empty(),
            "seed {seed}: metering committed"
        );
        // Several workers: each tail to a random worker, each worker's share in a random order,
        // the workers running at once; the store refuses the batch until it is HALVED.
        let (faults, many) = bound_book(9401 + seed * 2).await;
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
        faults.refusing.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            assert!(!matches!(many.commit().await, FlushPass::Applied));
        }
        faults.refusing.store(false, Ordering::SeqCst);
        assert_eq!(
            committed(&many).await,
            expected,
            "seed {seed}: the committed totals do not depend on the workers' order or the chunks"
        );
        let halvings = many
            .bound
            .get()
            .expect("bound")
            .writer
            .lock()
            .await
            .writer
            .stats()
            .halvings;
        assert!(
            halvings >= 1,
            "seed {seed}: the batch was committed in halved chunks"
        );
    }
}

// 15:33 CHANGE 5: an exited worker's outbox is retired once the flusher has emptied it, and its slot
// is reused (tail ids go on from where the retired outbox stopped).
#[tokio::test]
async fn an_exited_workers_outbox_is_retired_once_empty_and_its_slot_is_reused() {
    let (_faults, book) = bound_book(9510).await;
    std::thread::scope(|scope| {
        for _ in 0..3 {
            let book = &book;
            scope
                .spawn(move || book.hand(alone(&tail("widgets", 1))))
                .join()
                .expect("a worker");
        }
    });
    assert_eq!(
        book.registered(),
        3,
        "three workers registered an outbox each"
    );
    let _ = committed(&book).await;
    assert_eq!(
        book.registered(),
        0,
        "the exited workers' outboxes are retired once emptied"
    );
    assert_eq!(book.free_slots(), 3, "their slots are free for reuse");
    std::thread::scope(|scope| {
        let book = &book;
        scope
            .spawn(move || book.hand(alone(&tail("widgets", 1))))
            .join()
            .expect("a worker");
    });
    assert_eq!(book.free_slots(), 2, "a new worker reuses a slot");
    let own = committed(&book).await;
    assert_eq!(
        own.usage.values().sum::<i128>(),
        4,
        "every tail of every worker, live or exited, committed once"
    );
}

// 15:33 CHANGE 6, THE MEMORY BOUND: the outbox holds at most MAX_PENDING_TAILS plus what one
// interval admitted (the flag is the flusher's; with a hung tick, what is admitted until the stall
// limit trips).
#[tokio::test]
async fn the_outbox_holds_at_most_its_bound_plus_what_one_interval_admitted() {
    let latch = MoneyLatch::new(2, tokio::time::Instant::now());
    let (faults, book) = book_over(9520, Arc::clone(&latch)).await;
    faults.refusing.store(true, Ordering::SeqCst);
    let mut admitted = 0;
    for _ in 0..5 {
        assert!(
            latch.admit(),
            "within one interval the flusher has not counted yet"
        );
        book.hand(alone(&tail("widgets", 1)));
        admitted += 1;
    }
    let _ = book.commit().await;
    assert_eq!(
        latch.held(),
        admitted,
        "the flusher counted every held tail"
    );
    for _ in 0..3 {
        assert!(!latch.admit(), "past the flag nothing more is admitted");
    }
    let _ = book.commit().await;
    assert_eq!(
        latch.held(),
        admitted,
        "the bound plus one interval's admissions"
    );
    // The refusal at the bound: the count passed the bound (2), so the flag is set and admission
    // refuses; what got in beyond it is exactly what the one interval admitted before the count.
    assert!(latch.held() > 2, "the count passed the bound");
    assert!(!latch.admit(), "at the bound admission refuses");
    assert_eq!(latch.held(), admitted, "and nothing more was held");
}

/// The requests the writer has committed (its own totals, summed).
async fn requests_committed(book: &TailBook) -> i128 {
    book.bound
        .get()
        .expect("bound")
        .writer
        .lock()
        .await
        .writer
        .own()
        .usage
        .values()
        .sum()
}

// SWITCH-3 follow-up c6 (designer 1A re-freeze read): A HAND RACES THE TICK'S TAKE. Statements hand
// their tails from data workers (OS threads, each into its own outbox) while the flusher ticks: a
// hand lands before a take's cut, after it, or waits on its outbox's lock while the cut holds it.
// Whichever, every handed tail is billed exactly once: none lost to a swap, none taken twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hand_racing_the_ticks_take_is_billed_exactly_once() {
    const WORKERS: usize = 4;
    const TICKS: usize = 24;
    let (_faults, book) = bound_book(9535).await;
    let book = Arc::new(book);
    let stop = Arc::new(AtomicBool::new(false));
    // Each worker hands one-request tails until told to stop, and says how many it handed.
    let workers: Vec<std::thread::JoinHandle<i128>> = (0..WORKERS)
        .map(|_| {
            let book = Arc::clone(&book);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut handed = 0;
                while !stop.load(Ordering::Acquire) {
                    book.hand(alone(&tail("widgets", 1)));
                    handed += 1;
                    if handed % 16 == 0 {
                        std::thread::sleep(Duration::from_micros(50));
                    }
                }
                handed
            })
        })
        .collect();
    // The flusher ticks while every worker is still handing (none stops before `stop`); each tick
    // waits until a tail is held, so every take has hands to race.
    for _ in 0..TICKS {
        while !book.holds() {
            tokio::task::yield_now().await;
        }
        assert!(
            matches!(book.commit().await, FlushPass::Applied),
            "a tick racing the hands applies"
        );
    }
    let mid = requests_committed(&book).await;
    assert!(
        mid > 0,
        "ticks took tails while the workers were still handing"
    );
    stop.store(true, Ordering::Release);
    let handed: i128 = workers
        .into_iter()
        .map(|worker| worker.join().expect("a worker"))
        .sum();
    // Drain: ticks until everything handed is committed.
    let mut ticks = 0;
    loop {
        ticks += 1;
        if matches!(book.commit().await, FlushPass::Applied) && !book.holds() {
            break;
        }
        assert!(ticks < 64, "no tick drained the handed tails");
    }
    assert_eq!(
        requests_committed(&book).await,
        handed,
        "every tail handed while the ticks took is committed exactly once"
    );
    // A further tick takes nothing: no tail is held twice.
    assert!(matches!(book.commit().await, FlushPass::Applied));
    assert_eq!(
        requests_committed(&book).await,
        handed,
        "nothing is billed twice"
    );
}

// The doctor's 15:4x point (charter: one clock read per decision): a handed tail reads no clock.
// Its unsaved age runs from the LAST COMMITTED BATCH, so a dead flusher trips the latch one limit
// after the last commit, however late the tail came.
#[tokio::test(start_paused = true)]
async fn a_tail_handed_reads_no_clock_its_unsaved_age_runs_from_the_last_committed_batch() {
    let (_faults, book) = bound_book(9530).await;
    let latch = Arc::clone(book.latch().expect("bound"));
    assert!(
        matches!(book.commit().await, FlushPass::Applied),
        "a batch commits"
    );
    // No tick runs after it (a dead flusher); a tail comes just under one limit later.
    tokio::time::sleep(latch.limit() - Duration::from_millis(100)).await;
    book.hand(alone(&tail("widgets", 1)));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        latch.observe(tokio::time::Instant::now()),
        "no batch committed for longer than the limit while a tail is unsaved: stalled"
    );
}

// 15:33 CHANGE 7: the money flusher has its OWN watch, not the core flusher's select: a money
// flusher that dies (a panic) or returns outside shutdown is judged with no core flusher running.
/// A money flusher that panics.
async fn dies() {
    panic!("the money flusher dies");
}

async fn attached_node(node_id: u64) -> Arc<Node> {
    let latch = super::new_latch();
    let core = crate::root::real_store::core_over(NativeFaults::open().await).await;
    let writer = MoneyWriter::open(core, node_id, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    let node = Node::new();
    node.tails.bind(writer, latch).expect("bound once");
    Arc::new(node)
}

#[tokio::test]
async fn a_money_flusher_that_dies_outside_shutdown_is_judged_by_its_own_watch() {
    let node = attached_node(9540).await;
    for money in [tokio::spawn(dies()), tokio::spawn(async {})] {
        let dead = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&dead);
        Arc::clone(&node)
            .watch_money_flusher(money, None, move || seen.store(true, Ordering::SeqCst))
            .await;
        assert!(
            dead.load(Ordering::SeqCst),
            "a money flusher ending outside shutdown is dead (exit 70 in production)"
        );
    }
}

#[tokio::test]
async fn a_money_flusher_that_stops_at_shutdown_is_not_dead() {
    let node = attached_node(9541).await;
    let (_stop, stopping) = tokio::sync::watch::channel(true);
    let dead = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&dead);
    Arc::clone(&node)
        .watch_money_flusher(tokio::spawn(async {}), Some(stopping), move || {
            seen.store(true, Ordering::SeqCst);
        })
        .await;
    assert!(!dead.load(Ordering::SeqCst), "a stop is not a death");
}

// THE RUN-ONCE WIRING through TailBook::commit (designer 1A-switch 17:17 on SWITCH-2's wiring,
// CHANGE 2 + CHANGE 4): the run book's one store call (the binding read of a stated final) never
// holds the money tick, and a tick with no run makes no store call for the run book.
mod run_book_commit {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use busbar_contract::persistence::{Failure, Read};
    use busbar_kernel::governance::batch::final_flush::commit::MoneyWriter;
    use busbar_kernel::governance::batch::final_flush::FlushPass;
    use busbar_kernel::governance::batch::run_tail::RunTail;
    use busbar_kernel::governance::batch::run_tail::{
        binding_address, RunBinding, RunId, RunReading, RunUsage,
    };
    use busbar_kernel::governance::batch::seam::{Built, TailEvent};
    use busbar_kernel::governance::GovState;
    use busbar_kernel::host_work::{RecoveryBinding, Reference, WorkBounds, RUN_CLOSE_MARGIN_MS};
    use busbar_kernel::persistence::facade::CoreStore;
    use busbar_kernel::plane_driver::port_intents::DurableWork;
    use busbar_kernel::plane_driver::port_work::Binder;
    use busbar_kernel::plane_driver::port_work::{governed_binder, StoreWork};
    use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
    use busbar_plugin_sdk::records::{tag, Reply, Writer};

    use super::{tail, TailBook, NOW};
    use crate::root::store_double::NativeFaults;

    type ReadAnswer = Pin<Box<dyn Future<Output = Result<(), Failure>> + Send>>;

    /// A bound book over the store double, its core shared with the run work and the governance
    /// attached to it (one CoreStore: the writer, the work rows and the binding read).
    async fn run_book(node_id: u64) -> (Arc<NativeFaults>, Arc<CoreStore>, TailBook) {
        let faults = NativeFaults::open().await;
        let core = crate::root::real_store::core_over(faults.clone()).await;
        let latch = super::super::new_latch();
        let writer = MoneyWriter::open(Arc::clone(&core), node_id, Arc::clone(&latch))
            .await
            .expect("a fresh money node");
        let book = TailBook::default();
        book.bind(writer, latch).expect("bound once");
        (faults, core, book)
    }

    async fn attach(book: &TailBook, core: &Arc<CoreStore>) {
        let gov = GovState::new_with_core(Arc::clone(core), None, None)
            .await
            .expect("governance over the store");
        let work = Arc::new(StoreWork::new(
            Arc::clone(core),
            governed_binder(None, Default::default()),
            Arc::new(|| NOW * 1_000),
        ));
        book.publish_runs(work, Arc::new(gov));
    }

    fn hand_one(book: &TailBook) {
        book.hand(Built {
            event: TailEvent::Alone,
            tail: Ok(tail("widgets", 1)),
        });
    }

    #[tokio::test]
    async fn a_stated_final_whose_binding_read_hangs_never_holds_the_money_tick() {
        let (faults, core, book) = run_book(9_401).await;
        attach(&book, &core).await;
        let run = RunId::new("widget-plane", *b"run-of-widgets-1").expect("a run id");
        let target = binding_address(&run).expect("its binding address");
        *faults.on_read.lock().unwrap() = Some(Arc::new(move |read: Arc<Read>| -> ReadAnswer {
            if read.addresses.contains(&target) {
                Box::pin(std::future::pending())
            } else {
                Box::pin(async { Ok(()) })
            }
        }));
        {
            let mut ticker = book.bound.get().expect("bound").writer.lock().await;
            assert!(ticker.runs.state(
                RunUsage {
                    run,
                    evidence: [7; 32],
                    units: [(
                        "widgets".to_string(),
                        busbar_contract::count::Count::from_micros(1_000_000),
                    )]
                    .into_iter()
                    .collect(),
                },
                RunReading::default(),
            ));
        }
        hand_one(&book);
        let limit = book.latch().expect("bound").limit();
        let pass = tokio::time::timeout(limit, book.commit()).await;
        assert!(
            matches!(pass, Ok(FlushPass::Applied)),
            "a hung binding read must not hold the money tick past the stall limit ({limit:?})"
        );
        // FX-B2: the handed tail committed (nothing waits here, the writer holds nothing); the
        // final kept for the next tick is money the book still HOLDS (`holds`, designer full read
        // 23:15 area 1 CHANGE).
        assert_eq!(book.waiting(), 0, "the handed tail committed");
        assert_eq!(
            book.bound
                .get()
                .expect("bound")
                .writer
                .lock()
                .await
                .writer
                .pending(),
            0,
            "the handed tail committed"
        );
        assert!(
            book.holds(),
            "the final waiting for its binding is money not yet committed"
        );
        let ticker = book.bound.get().expect("bound").writer.lock().await;
        assert_eq!(
            ticker.runs.stated(),
            1,
            "the final whose binding read did not answer is kept for the next tick"
        );
    }

    /// FX-B2 (designer full read 23:15, area 1 CHANGE): a run final stated and waiting for its
    /// binding read is money no batch has committed, so the book HOLDS it: every exit reads
    /// `holds` (a stop with it waiting exits 70, never 0).
    #[tokio::test]
    async fn a_final_stated_and_waiting_for_its_binding_is_money_the_book_holds() {
        let (faults, core, book) = run_book(9_409).await;
        attach(&book, &core).await;
        let run = RunId::new("widget-plane", *b"run-of-widgets-9").expect("a run id");
        let target = binding_address(&run).expect("its binding address");
        *faults.on_read.lock().unwrap() = Some(Arc::new(move |read: Arc<Read>| -> ReadAnswer {
            if read.addresses.contains(&target) {
                Box::pin(std::future::pending())
            } else {
                Box::pin(async { Ok(()) })
            }
        }));
        {
            let mut ticker = book.bound.get().expect("bound").writer.lock().await;
            assert!(ticker.runs.state(
                RunUsage {
                    run,
                    evidence: [9; 32],
                    units: [(
                        "widgets".to_string(),
                        busbar_contract::count::Count::from_micros(1_000_000),
                    )]
                    .into_iter()
                    .collect(),
                },
                RunReading::default(),
            ));
        }
        let limit = book.latch().expect("bound").limit();
        let pass = tokio::time::timeout(limit, book.commit()).await;
        assert!(matches!(pass, Ok(FlushPass::Applied)));
        assert_eq!(
            book.bound
                .get()
                .expect("bound")
                .writer
                .lock()
                .await
                .runs
                .stated(),
            1,
            "the final waits for its binding"
        );
        assert!(
            book.holds(),
            "a final stated and waiting for its binding is money not yet committed"
        );
    }

    #[tokio::test]
    async fn a_tick_with_no_run_makes_no_store_call_for_the_run_book() {
        let reads = |faults: &Arc<NativeFaults>| {
            let count = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&count);
            *faults.on_read.lock().unwrap() = Some(Arc::new(move |_: Arc<Read>| -> ReadAnswer {
                counted.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }));
            count
        };
        let (bare_faults, _bare_core, bare) = run_book(9_402).await;
        let (run_faults, run_core, with_runs) = run_book(9_403).await;
        attach(&with_runs, &run_core).await;
        let bare_reads = reads(&bare_faults);
        let run_reads = reads(&run_faults);
        for book in [&bare, &with_runs] {
            hand_one(book);
            assert!(matches!(book.commit().await, FlushPass::Applied));
        }
        // The lane beside the writer is woken with nothing queued: give it its turn.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            run_reads.load(Ordering::SeqCst),
            bare_reads.load(Ordering::SeqCst),
            "an attached run book with no run reads nothing on the money tick or its lane"
        );
    }

    /// IX-J REVIEW 19:07 CHANGE 1 (designer 1A-switch): the run work a graceful stop's LAST money
    /// batch decided is done in the stop, not left to the lane's server (a spawned task the exit
    /// never waits for). A create's binding committed in the final pass: its work row is written
    /// (its waiting create answers, never a 503 with its binding committed and its fee billed) by
    /// one bounded step of every live lane after the final money pass. Red: the final pass returned
    /// with the lane's work still queued.
    #[tokio::test]
    async fn the_final_pass_does_the_run_work_its_last_batch_committed() {
        let faults = NativeFaults::open().await;
        let core = crate::root::real_store::core_over(faults.clone()).await;
        let latch = super::super::new_latch();
        let writer = MoneyWriter::open(Arc::clone(&core), 9_403, Arc::clone(&latch))
            .await
            .expect("a fresh money node");
        let node = crate::root::plane_node::Node::new();
        node.tails.bind(writer, latch).expect("bound once");
        attach(&node.tails, &core).await;
        let run = RunId::new("widget-plane", *b"run-of-widgets-3").expect("a run id");
        let binding =
            RunBinding::new(vec!["acme".to_string()], "widgets", "key-1").expect("a binding");
        {
            let mut ticker = node.tails.bound.get().expect("bound").writer.lock().await;
            assert!(ticker.runs.bind(run, binding), "the binding is held");
        }
        let pass = node.final_pass().await;
        assert!(matches!(pass, FlushPass::Applied), "{pass:?}");
        assert!(
            !node.tails.holds(),
            "the final pass committed everything held"
        );
        assert!(
            !node.tails.lanes_queued(),
            "the run work the final batch decided is done before the stop goes on"
        );
    }

    /// A plane caller of the instance `widgets`.
    fn widgets() -> Caller<'static> {
        Caller {
            plugin: "plane-widgets",
            kind: busbar_plugin_sdk::types::KindCode::Plane,
            name: "widgets",
            instance: 7,
            slot: 0,
            chain: 1,
            deadline: std::time::Instant::now() + Duration::from_secs(5),
            stack: CallStack::default(),
            out_of_process: false,
            mono_ns: 0,
            limits: InstanceLimits::default(),
        }
    }

    /// Alice's identity records (a verified subject).
    fn alice() -> Vec<u8> {
        let mut identity = Reply::new();
        identity
            .put_text(tag::ID_SUBJECT, "alice")
            .expect("a subject identity");
        identity.as_bytes().to_vec()
    }

    /// Every subject's recovery binding (standing granted).
    fn standing() -> Arc<Binder> {
        Arc::new(
            |subject: &str, _now_s: u64| -> Result<RecoveryBinding, &'static str> {
                Ok(RecoveryBinding {
                    principal: subject.to_owned(),
                    generation: "g1".into(),
                    created_at: 7,
                    expires_at: None,
                })
            },
        )
    }

    /// W1 (designer 1A-switch 19:40): a reload's draining generation leaves the money tick once
    /// nothing but its lane holds its StoreWork. A run its StoreWork's expiry scan found past its
    /// close time, and had not handed out yet, is closed INTO THE RUN BOOK before its lane goes:
    /// nothing scans that StoreWork again (its generation and recovery scan are gone). The run is
    /// one an earlier process bound (no binding in this book), so the book's own `expire_bound`
    /// cannot close it. Red: the leaving generation was dropped with the expiry it held, and no
    /// close of the run was ever written.
    #[tokio::test]
    async fn a_leaving_generations_expired_run_is_closed_before_its_lane_goes() {
        let (_faults, core, book) = run_book(9_404).await;
        let now = Arc::new(AtomicU64::new(1_000_000));
        let clock = Arc::clone(&now);
        let draining = Arc::new(StoreWork::new(
            Arc::clone(&core),
            standing(),
            Arc::new(move || clock.load(Ordering::SeqCst)),
        ));
        draining.set_recovery_ready(true);
        let caller = widgets();
        let opening = draining
            .open_run(&caller, &alice(), "/runs/1", 60)
            .expect("a run opens");
        // An earlier process committed its binding and wrote its work row.
        let flush = draining.flush_runs(&|_: &str, _: &Reference| true).await;
        assert_eq!(flush.written, 1, "the run's work row is written");
        opening
            .committed(std::time::Instant::now() + Duration::from_secs(5))
            .await
            .expect("the run is recorded");
        let gov = Arc::new(
            GovState::new_with_core(Arc::clone(&core), None, None)
                .await
                .expect("governance over the store"),
        );
        book.publish_runs(Arc::clone(&draining), Arc::clone(&gov));
        // Past its close time the draining generation's recovery scan finds it: never polled,
        // held for the next money tick's close.
        now.store(1_000_000 + 60_000 + RUN_CLOSE_MARGIN_MS, Ordering::SeqCst);
        assert!(
            draining
                .recoverable(&caller)
                .await
                .expect("the scan reads")
                .is_empty(),
            "a run past its close time is never polled"
        );
        // A reload publishes another generation; the draining one's generation and seats go.
        let published = Arc::new(StoreWork::new(
            Arc::clone(&core),
            standing(),
            Arc::new(|| 1_000_000),
        ));
        book.publish_runs(published, gov);
        drop(draining);
        hand_one(&book);
        assert!(matches!(book.commit().await, FlushPass::Applied));
        assert_eq!(
            book.runs.lock().unwrap().len(),
            1,
            "the draining generation left the money tick"
        );
        let ticker = book.bound.get().expect("bound").writer.lock().await;
        assert_eq!(
            ticker.runs.stats().closed,
            1,
            "the run the leaving generation found past its close time is closed once, in this \
             book, before its lane goes"
        );
    }

    /// W2 (designer 1A-switch 19:40): the binding read of a stated final runs BESIDE the money
    /// tick, never in it. A slow binding read (here under the quarter of the stall limit the tick
    /// used to wait) lengthens no tick; a later tick bills the final once the read answered. Red:
    /// the tick awaited the read after its watermark.
    #[tokio::test]
    async fn a_slow_binding_read_never_lengthens_the_money_tick() {
        let (faults, core, book) = run_book(9_405).await;
        attach(&book, &core).await;
        let run = RunId::new("widget-plane", *b"run-of-widgets-4").expect("a run id");
        let binding =
            RunBinding::new(vec!["acme".to_string()], "widgets", "key-1").expect("a binding");
        {
            let mut ticker = book.bound.get().expect("bound").writer.lock().await;
            assert!(
                ticker.runs.bind(run.clone(), binding),
                "the binding is held"
            );
        }
        assert!(matches!(book.commit().await, FlushPass::Applied));
        {
            // Only the store knows the binding now (as after a restart); its final is stated.
            let mut ticker = book.bound.get().expect("bound").writer.lock().await;
            assert!(
                ticker.runs.bound(run.instance(), run.reference()),
                "the binding committed"
            );
            ticker.runs.forget(&run);
            assert!(ticker.runs.state(
                RunUsage {
                    run: run.clone(),
                    evidence: [9; 32],
                    units: BTreeMap::new(),
                },
                RunReading::default(),
            ));
        }
        let slow = book.latch().expect("bound").limit() / 5;
        let target = binding_address(&run).expect("its binding address");
        *faults.on_read.lock().unwrap() = Some(Arc::new(move |read: Arc<Read>| -> ReadAnswer {
            if read.addresses.contains(&target) {
                Box::pin(async move {
                    tokio::time::sleep(slow).await;
                    Ok(())
                })
            } else {
                Box::pin(async { Ok(()) })
            }
        }));
        hand_one(&book);
        let started = tokio::time::Instant::now();
        assert!(matches!(book.commit().await, FlushPass::Applied));
        let took = started.elapsed();
        assert!(
            took < slow,
            "the money tick only queues the binding read: it took {took:?}, the read takes {slow:?}"
        );
        // Once the read answered, a later tick bills the final to the binding it read.
        tokio::time::sleep(slow * 2).await;
        assert!(matches!(book.commit().await, FlushPass::Applied));
        let ticker = book.bound.get().expect("bound").writer.lock().await;
        assert_eq!(
            ticker.runs.stated(),
            0,
            "the read answered: the final is resolved"
        );
        assert_eq!(
            ticker.runs.stats().billed,
            1,
            "and billed once, to the binding the read found"
        );
    }

    /// IX-J REVIEW 19:07 CHANGE 2 (designer 1A-switch): the hung-work-store case driven through
    /// the node's OWN tick (`TailBook::commit`, its lane spawned by the tick, not a step the test
    /// drives). While the work store hangs, money ticks go on past the stall limit, each applied
    /// within it, the latch never stalled; once the work store answers, the run keeps its order:
    /// its row is written only after its binding committed (its create may dispatch), and only
    /// its committed receipt settles it (its live slot frees after that, not before). Green at
    /// the base (coverage of the integration), kept green by W2.
    #[tokio::test]
    async fn a_hung_work_store_never_delays_the_nodes_money_tick_and_the_run_keeps_its_order() {
        const NODE: u64 = 9_406;
        let (_faults, core, book) = run_book(NODE).await;
        let rows = NativeFaults::open().await;
        let work = Arc::new(
            StoreWork::new(
                crate::root::real_store::core_over(rows.clone()).await,
                standing(),
                Arc::new(|| 1_000_000),
            )
            .with_bounds(WorkBounds {
                max_live: 1,
                ..WorkBounds::DEFAULT
            }),
        );
        work.set_recovery_ready(true);
        let gov = GovState::new_with_core(Arc::clone(&core), None, None)
            .await
            .expect("governance over the store");
        book.publish_runs(Arc::clone(&work), Arc::new(gov));
        let caller = widgets();
        let alice = alice();
        let opening = work
            .open_run(&caller, &alice, "/runs/1", 60)
            .expect("a run opens");
        let run = RunId::new("widgets", opening.run()).expect("a run id");
        let binding =
            RunBinding::new(vec!["acme".to_string()], "widgets", "key-1").expect("a binding");
        {
            let mut ticker = book.bound.get().expect("bound").writer.lock().await;
            assert!(ticker.runs.bind(run.clone(), binding.clone()), "held");
        }

        // The work store hangs from the tick that commits the binding on: the lane's step, beside
        // the writer, parks on its first call. The money ticks go on past the stall limit. The work
        // store's own startup writes are behind it: `applied` counts the lane's rows only.
        rows.clear_observations();
        rows.pause(true);
        let latch = Arc::clone(book.latch().expect("bound"));
        let limit = latch.limit();
        let hung = tokio::time::Instant::now();
        let mut ticks = 0;
        while hung.elapsed() <= limit + limit / 4 {
            hand_one(&book);
            let pass = tokio::time::timeout(limit, book.commit()).await;
            assert!(
                matches!(pass, Ok(FlushPass::Applied)),
                "the money tick goes on while the work store hangs: {pass:?}"
            );
            assert!(
                !latch.observe(tokio::time::Instant::now()),
                "the hung work store never feeds the money stall latch"
            );
            ticks += 1;
            tokio::time::sleep(limit / 8).await;
        }
        assert!(ticks > 1, "ticks ran while the work store hung");
        {
            let ticker = book.bound.get().expect("bound").writer.lock().await;
            assert!(
                ticker.runs.bound(run.instance(), run.reference()),
                "the binding committed on the first tick"
            );
        }
        assert_eq!(
            rows.applied(),
            0,
            "no work row is written while the store hangs"
        );

        rows.pause(false);
        assert!(
            book.run_lanes(limit).await,
            "the lane finishes once the store answers"
        );
        opening
            .committed(std::time::Instant::now() + Duration::from_secs(5))
            .await
            .expect("the run is recorded after its binding committed: its create may dispatch");

        // Its final: billed once; the slot is the run's until the lane settles its receipt.
        let fin = RunTail::stated(
            &binding,
            &RunUsage {
                run: run.clone(),
                evidence: [1; 32],
                units: BTreeMap::new(),
            },
            &RunReading::default(),
            NODE,
        )
        .expect("a final");
        {
            let mut ticker = book.bound.get().expect("bound").writer.lock().await;
            ticker.runs.close(fin);
        }
        assert!(matches!(book.commit().await, FlushPass::Applied));
        {
            let ticker = book.bound.get().expect("bound").writer.lock().await;
            assert_eq!(ticker.runs.stats().billed, 1, "the final billed once");
            assert_eq!(ticker.runs.stats().bound, 1, "the binding bound once");
        }
        assert!(
            work.open_run(&caller, &alice, "/runs/2", 60).is_err(),
            "the live slot is the run's until the lane's step settles its receipt"
        );
        assert!(
            book.run_lanes(limit).await,
            "the lane settles the receipted run"
        );
        work.open_run(&caller, &alice, "/runs/3", 60)
            .expect("the committed receipt settled the run and freed its slot");
    }
}

/// MAX_PENDING_TAILS is 262_144: the node's latch admits a request while the flusher's count of
/// held tails is 262_143 and refuses it from the count 262_144.
#[test]
fn max_pending_tails_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MAX_PENDING_TAILS, 262_144);
    let latch = super::new_latch();
    latch.publish_outbox(262_143);
    assert!(latch.admit(), "262143 held tails leave room for one more");
    latch.publish_outbox(262_144);
    assert!(!latch.admit(), "262144 held tails is the bound: refused");
    latch.publish_outbox(262_145);
    assert!(!latch.admit(), "past the bound stays refused");
    latch.publish_outbox(262_143);
    assert!(
        latch.admit(),
        "the flag clears when the count falls under the bound"
    );
}
