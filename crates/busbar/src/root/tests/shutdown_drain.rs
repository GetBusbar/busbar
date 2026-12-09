// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SHUTDOWN-HANG 8.6 `drain_deadline_never_cancels_and_recovers_exactly_once`, the variants
//! that reach `finish` without a live plane: a stall injected at a store write the drain owns
//! ends the drain within its budget, detaches the owner of the held write (it keeps running and
//! its write still lands: nothing is cancelled), and returns 75 or 70 by the custody rule, never
//! 1. `finish` returns the code instead of exiting; that is the test seam.
//!
//! The unit checkpoint variants of (a), (b) and (c) went with the root custody sinks (DEL6 D1:
//! nothing selects or deletes a `busbar.unitcp.v1` row); (d) the held budget flight and (j) the
//! unflushed metering or dirty cell went with THE SWITCH (no flight or dirty cell is custody: a
//! held money commit is `switch_money_hang.rs`, tails handed in the drain `switch_money_drain.rs`).
//! Not here (they need a running gateway, a live plane or a successor process): every
//! successor/adoption assertion, (g), (h) and its variants v2-v7, (i), the notary, the
//! predecessor fence cases and the slow-store backlog.

use super::tests::{coordinate_test, Fixture, FlushGate};
use super::*;

/// A budget whose cuts these tests wait out: C1 1.5 s, C2 1.75 s, C3 1.875 s.
const SHORT: Duration = Duration::from_secs(2);
/// The design's bound on every stalled case: the budget plus one second.
const SLACK: Duration = Duration::from_secs(1);

/// A control task may still own a capture producer when its join reaches C1. A failed
/// join is not permission to close the native journal underneath its eventual loss report.
#[tokio::test(flavor = "current_thread")]
async fn an_unquiesced_capture_producer_keeps_native_journal_intake_open() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    post.control_drain = Box::pin(std::future::pending());
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);

    let (code, _) = finished(post, &drain).await;
    assert_eq!(code, 75, "an unquiesced producer prevents clean retirement");
    seen.journal
        .stage_run(&[busbar_kernel_wal::Entry::new(
            busbar_kernel_wal::RecordClass::Load,
            vec![3; 24],
        )])
        .expect("native audit intake must remain open for the outstanding producer");
    seen.still_admitted().await;
}

#[tokio::test(flavor = "current_thread")]
async fn worker_failure_prevents_retirement() {
    for panics in [false, true] {
        let fixture = Fixture::new(16).await;
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
        post.threads.push(std::thread::spawn(move || {
            assert!(!panics, "test worker panic");
            false
        }));
        let drain = seen.drain(DrainClock::new(SHORT));
        coordinate_test(&drain, &shutdown_tx);
        assert_eq!(finished(post, &drain).await.0, 75);
        seen.still_admitted().await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_core_flusher_keeps_journal_staging_open() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let (release, held) = tokio::sync::oneshot::channel::<()>();
    post.core_flusher = tokio::spawn(async {
        let _ = held.await;
    });
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    assert_eq!(finished(post, &drain).await.0, 75);
    seen.journal
        .stage_run(&[busbar_kernel_wal::Entry::new(
            busbar_kernel_wal::RecordClass::Load,
            vec![3; 24],
        )])
        .expect("the flusher may still stage retained originals");
    release.send(()).unwrap();
    seen.still_admitted().await;
}

/// Runs `finish` and returns its code and how long it took.
async fn finished(post: PostServe<'static>, drain: &ShutdownDrain) -> (i32, Duration) {
    let started = std::time::Instant::now();
    let code = tokio::time::timeout(drain.clock().budget() + SLACK, finish(post, drain))
        .await
        .expect("the drain ends within its budget plus one second");
    (code, started.elapsed())
}

/// Waits until `done` holds; a detached owner's write lands after the drain returned.
async fn eventually<F, Fut>(what: &str, done: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// (e) A journal flush the store never answers: [5] detaches it at the deadline, the exit is
/// 75 (no completed spend is outside custody), and the held write still lands afterwards.
#[tokio::test(flavor = "current_thread")]
async fn a_held_journal_flush_is_detached_at_the_deadline_and_exits_75() {
    let fixture = Fixture::new(16).await;
    fixture.stage(2);
    let gate = Arc::new(FlushGate::default());
    *fixture.seen.backend.journal.lock().unwrap() = Some(gate.clone());
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let (code, took) = finished(post, &drain).await;
    assert_eq!(code, 75);
    assert!(drain.detached() >= 1, "the journal flush was detached");
    assert!(took >= SHORT - Duration::from_millis(100), "{took:?}");
    assert_eq!(seen.journal.pending_records(), 2);
    gate.release();
    let journal = Arc::clone(&seen.journal);
    eventually("the detached journal flush still lands", move || {
        let journal = Arc::clone(&journal);
        async move { journal.pending_records() == 0 }
    })
    .await;
    assert_eq!(
        seen.journal.read_records(seen.budget).await.unwrap().len(),
        2
    );
}

/// (f) The retirement's first write held: [6] is detached at the deadline, the writer is not
/// retired (it stays open for the next closer), and the exit is 75, never 0.
#[tokio::test(flavor = "current_thread")]
async fn a_held_retirement_write_is_detached_and_the_writer_stays_open() {
    let fixture = Fixture::new(16).await;
    let gate = Arc::new(FlushGate::default());
    *fixture.seen.backend.other.lock().unwrap() = Some(gate.clone());
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let mut finishing = std::pin::pin!(finish(post, &drain));
    let code = tokio::time::timeout(SHORT + SLACK, async {
        super::tests::until_entered(finishing.as_mut(), &gate).await;
        finishing.await
    })
    .await
    .expect("the blocked retirement ends within the drain budget plus slack");
    assert_eq!(code, 75, "an unconfirmed retirement is never a clean exit");
    assert!(drain.detached() >= 1, "the retirement was detached");
    // At exit the writer is open (the held write is the lease release, before retirement).
    seen.still_admitted().await;
    // The detached retirement is never cancelled: released, it goes on.
    gate.release();
}

/// A second signal while [1] waits on a connection that never finishes, with 15 s of the
/// budget left: the drain takes the deadline branch at once (within 100 ms of the signal).
#[tokio::test(flavor = "current_thread")]
async fn a_second_signal_ends_the_drain_at_once() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    // A graceful serve future that never ends: one connection is still in flight.
    post.admin = Some(Box::pin(std::future::pending::<()>()));
    let clock = DrainClock::new(Duration::from_secs(20));
    let drain = seen.drain(Arc::clone(&clock));
    coordinate_test(&drain, &shutdown_tx);
    let signalled = Arc::new(std::sync::Mutex::new(None::<std::time::Instant>));
    let signals = {
        let clock = Arc::clone(&clock);
        let signalled = Arc::clone(&signalled);
        tokio::spawn(async move {
            // The first signal arms the drain, as the boot subscriber does.
            tokio::time::sleep(Duration::from_millis(200)).await;
            clock.arm(Instant::now() + clock.budget());
            // The second, 15 s before C1 at the earliest.
            tokio::time::sleep(Duration::from_millis(300)).await;
            *signalled.lock().unwrap() = Some(std::time::Instant::now());
            clock.expire_now();
        })
    };
    let code = tokio::time::timeout(Duration::from_secs(5), finish(post, &drain))
        .await
        .expect("the second signal ends the drain long before its budget");
    let returned = std::time::Instant::now();
    signals.await.unwrap();
    let signalled = signalled.lock().unwrap().expect("the second signal fired");
    let elapsed = returned
        .checked_duration_since(signalled)
        .expect("the drain cannot finish before the second signal");
    assert!(
        elapsed < Duration::from_millis(100),
        "the deadline branch within 100 ms of the second signal: {elapsed:?}"
    );
    assert_eq!(code, 75);
    assert!(drain.clock().expired());
}

/// Drops set the flag: a task that is cancelled drops its state.
struct DroppedFlag(Arc<std::sync::atomic::AtomicBool>);
impl Drop for DroppedFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A work-recovery task that never stops is cut at C1 and detached, not aborted: the drain
/// goes on and exits 75 well before the deadline, and the task was never cancelled.
#[tokio::test(flavor = "current_thread")]
async fn a_stalled_work_recovery_is_cut_at_c1_and_never_cancelled() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = DroppedFlag(Arc::clone(&dropped));
    post.work_recovery = tokio::spawn(async move {
        let _flag = flag;
        std::future::pending::<()>().await;
    });
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let (code, took) = finished(post, &drain).await;
    assert_eq!(code, 75, "work recovery that did not stop is undrained");
    assert!(drain.detached() >= 1);
    assert!(
        took >= SHORT * 3 / 4 - Duration::from_millis(100),
        "held to C1: {took:?}"
    );
    assert!(
        !dropped.load(Ordering::SeqCst),
        "the detached task was never cancelled"
    );
}

/// Unarmed primitives: serving longer than the budget with no signal cuts nothing and detaches
/// nothing, because no limit exists before the first broadcast; then the drain runs normally
/// and the writer retires.
#[tokio::test(flavor = "current_thread")]
async fn serving_longer_than_the_budget_cuts_nothing_before_the_first_signal() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let budget = Duration::from_secs(3);
    post.admin = Some(Box::pin(async move {
        tokio::time::sleep(budget + Duration::from_secs(1)).await;
    }));
    let drain = seen.drain(DrainClock::new(budget));
    coordinate_test(&drain, &shutdown_tx);
    let started = std::time::Instant::now();
    let code = tokio::time::timeout(budget * 3, finish(post, &drain))
        .await
        .expect("the drain runs once serving ends");
    assert!(started.elapsed() >= budget + Duration::from_secs(1));
    assert_eq!(code, 0, "nothing was cut, so the writer retires");
    assert_eq!(drain.detached(), 0, "no detach before the first broadcast");
}

// ---- FIX ROUND 6 B (features doctor): the stop path writes the login audit gate's held count ----
//
// Ported onto dev's one writer (2B-features 20:15 P2, P3): the guard is kept in the process
// refresher, as `LoginGuard::kept` keeps the node's, so the drain's `refresh::last_pass` reaches it.

static LOGIN_STOP_ROWS: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

fn capture_login_stop(action: &str, resource: &str, _: &'static str, _: &str) {
    LOGIN_STOP_ROWS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((action.into(), resource.into()));
}

/// A guard holds a suppressed count of its current minute (so no sweep may write it yet); the
/// stop's audit drain, awaited, writes it as one `auth.login_throttled.suppressed` row before the
/// last audit flush. Its own result concerns the process's audit log, not this guard's sink.
#[tokio::test(flavor = "current_thread")]
async fn the_audit_drain_writes_a_login_count_the_gate_still_holds() {
    let guard = std::sync::Arc::new(busbar_kernel::auth::login_limits::LoginGuard::with_sink(
        capture_login_stop,
    ));
    let kept = std::sync::Arc::downgrade(&guard)
        as std::sync::Weak<dyn busbar_kernel::refresh::Refreshable>;
    busbar_kernel::refresh::keep(
        kept,
        std::time::Instant::now() + std::time::Duration::from_secs(3600),
    )
    .expect("the process refresher keeps the guard");
    let now = busbar_kernel::store::now();
    assert!(guard.admit_audit("auth.login_failed", "login:idp:declined:drain", now));
    for _ in 0..2 {
        assert!(!guard.admit_audit("auth.login_failed", "login:idp:declined:drain", now));
    }
    let _drained = drain_audit_queue().await;
    let summaries: Vec<String> = LOGIN_STOP_ROWS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(action, _)| action == "auth.login_throttled.suppressed")
        .map(|(_, count)| count.clone())
        .collect();
    assert_eq!(
        summaries,
        ["2"],
        "the stop's audit drain writes the count the gate still held, once"
    );
    drop(guard);
}

// ---- PD-ERR2B: the exit diagnostics BUSBAR-9019 (drain incomplete) and BUSBAR-9020 (spend unpersisted) ----

/// The diagnostics this thread emits while `future` runs, as the fmt layer prints them.
async fn logged<T>(future: impl Future<Output = T>) -> (T, String) {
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

/// The printed lines carrying `code`.
fn lines_of<'a>(text: &'a str, code: &str) -> Vec<&'a str> {
    let tag = format!("diag={code}");
    text.lines().filter(|line| line.contains(&tag)).collect()
}

/// BUSBAR-9019, cause=deadline: a second signal ends the drain at once; the exit is 75, the
/// diagnostic names the cause and the code, and no spend was lost so BUSBAR-9020 is not logged.
#[tokio::test(flavor = "current_thread")]
async fn a_second_signal_exit_logs_busbar_9019_with_cause_deadline_and_code_75() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    post.admin = Some(Box::pin(std::future::pending::<()>()));
    let clock = DrainClock::new(Duration::from_secs(20));
    let drain = seen.drain(Arc::clone(&clock));
    coordinate_test(&drain, &shutdown_tx);
    let signals = {
        let clock = Arc::clone(&clock);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            clock.arm(Instant::now() + clock.budget());
            tokio::time::sleep(Duration::from_millis(300)).await;
            clock.expire_now();
        })
    };
    let (code, text) = logged(async {
        tokio::time::timeout(Duration::from_secs(5), finish(post, &drain))
            .await
            .expect("the second signal ends the drain long before its budget")
    })
    .await;
    signals.await.unwrap();
    assert_eq!(code, 75);
    let lines = lines_of(&text, "BUSBAR-9019");
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("cause=\"deadline\""), "{lines:?}");
    assert!(lines[0].contains("code=75"), "{lines:?}");
    assert!(lines_of(&text, "BUSBAR-9020").is_empty(), "{text}");
}

/// BUSBAR-9019, cause=undrained: work that did not stop leaves the writer open; exit 75.
#[tokio::test(flavor = "current_thread")]
async fn an_undrained_exit_logs_busbar_9019_with_cause_undrained() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    post.work_recovery = tokio::spawn(std::future::pending::<()>());
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 75);
    let lines = lines_of(&text, "BUSBAR-9019");
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("cause=\"undrained\""), "{lines:?}");
    assert!(lines[0].contains("code=75"), "{lines:?}");
    assert!(lines_of(&text, "BUSBAR-9020").is_empty(), "{text}");
}

/// BUSBAR-9019, cause=deadline: the retirement write never answers; the writer stays
/// open and the exit is 75.
#[tokio::test(flavor = "current_thread")]
async fn a_retirement_that_never_answers_logs_busbar_9019_with_cause_deadline() {
    let fixture = Fixture::new(16).await;
    let gate = Arc::new(FlushGate::default());
    *fixture.seen.backend.other.lock().unwrap() = Some(gate.clone());
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let (code, text) = logged(async {
        let mut finishing = std::pin::pin!(finish(post, &drain));
        tokio::time::timeout(SHORT + SLACK, async {
            super::tests::until_entered(finishing.as_mut(), &gate).await;
            finishing.await
        })
        .await
        .expect("the blocked retirement ends within the drain budget plus slack")
    })
    .await;
    assert_eq!(code, 75);
    let lines = lines_of(&text, "BUSBAR-9019");
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("cause=\"deadline\""), "{lines:?}");
    gate.release();
}

/// BUSBAR-9020: a completed request's money tail the final batch could not commit is spend not
/// in durable custody: the exit is 70, BUSBAR-9019 and BUSBAR-9020 are each logged once, and the
/// 9020 line counts what was unsaved.
#[tokio::test(flavor = "current_thread")]
async fn unsaved_spend_at_exit_logs_busbar_9020_and_exits_70() {
    use busbar_kernel::governance::batch::final_flush::commit::MoneyWriter;
    use busbar_kernel::governance::batch::seam::{Built, TailEvent};
    use busbar_kernel::governance::batch::{CellKey, MoneyTail, Segment};
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let faults = crate::root::store_double::NativeFaults::open().await;
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let latch = crate::root::durability::money_tails::new_latch();
    let writer = MoneyWriter::open(core, 9400, Arc::clone(&latch))
        .await
        .expect("a fresh money node");
    seen.node.tails.bind(writer, latch).expect("bound once");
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
    faults.clear_observations();
    faults.pause(true);
    seen.node.tails.hand(Built {
        event: TailEvent::Alone,
        tail: Ok(tail),
    });
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 70, "unsaved spend: {text}");
    let lines = lines_of(&text, "BUSBAR-9019");
    assert_eq!(lines.len(), 1, "{text}");
    // [5]: the final batch could not commit the held tail, so the drain stops at final_flush and
    // the money it held decides the code: 70, not 75.
    assert!(lines[0].contains("cause=\"final_flush\""), "{lines:?}");
    assert!(lines[0].contains("code=70"), "{lines:?}");
    let spend = lines_of(&text, "BUSBAR-9020");
    assert_eq!(spend.len(), 1, "{text}");
    assert!(spend[0].contains("unpersisted="), "{spend:?}");
    assert!(seen.node.tails.holds(), "the money is still unsaved");
    faults.pause(false);
}

/// The one BUSBAR-9019 line of `text`: it names `cause` and `code`, and with no completed spend
/// outside durable custody BUSBAR-9020 is not logged.
fn assert_incomplete(text: &str, cause: &str, code: i32) {
    let lines = lines_of(text, "BUSBAR-9019");
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains(&format!("cause=\"{cause}\"")),
        "cause={cause}: {lines:?}"
    );
    assert!(lines[0].contains(&format!("code={code}")), "{lines:?}");
    if code == 75 {
        assert!(lines_of(text, "BUSBAR-9020").is_empty(), "{text}");
    }
}

/// BUSBAR-9019, cause=export_producers: a control task (a capture producer) that never drains
/// is cut at C1; [4] will not seal underneath it, so the drain stops before observation
/// settlement. No spend is outside custody: exit 75.
#[tokio::test(flavor = "current_thread")]
async fn an_unquiesced_capture_producer_logs_busbar_9019_with_cause_export_producers() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    post.control_drain = Box::pin(std::future::pending());
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 75, "{text}");
    assert_incomplete(&text, "export_producers", 75);
    seen.still_admitted().await;
}

/// BUSBAR-9019, cause=export_observations: an export callback that lands after observation
/// intake closed is never confirmed, so settlement fails and the writer is not retired; exit 75.
#[tokio::test(flavor = "current_thread")]
async fn a_late_export_observation_logs_busbar_9019_with_cause_export_observations() {
    use busbar_contract::export_calls::ExportObservation;
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let observers = Arc::clone(&post.export_observers);
    let generation = observers.reserve(["late-capture".into()]).unwrap().commit();
    observers.stop_intake();
    generation
        .observer("late-capture")
        .unwrap()
        .observe(ExportObservation::Held { lines: 1 });
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 75, "{text}");
    assert_incomplete(&text, "export_observations", 75);
    assert_eq!(observers.late_callbacks(), 1);
    seen.still_admitted().await;
}

/// BUSBAR-9019, cause=final_flush with exit 75: the final batch applies (no money is held) but
/// its journal flush never answers, so [5] detaches the batch at the deadline. Every completed
/// spend is in custody, so the exit is 75 (the 70 side is `unsaved_spend_at_exit_...`).
#[tokio::test(flavor = "current_thread")]
async fn a_final_batch_held_to_the_deadline_logs_busbar_9019_with_cause_final_flush() {
    let fixture = Fixture::new(16).await;
    fixture.stage(2);
    let gate = Arc::new(FlushGate::default());
    *fixture.seen.backend.journal.lock().unwrap() = Some(gate.clone());
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 75, "{text}");
    assert_incomplete(&text, "final_flush", 75);
    assert!(drain.detached() >= 1, "the final batch was detached");
    assert!(!seen.node.tails.holds(), "no money was held");
    gate.release();
}

/// BUSBAR-9019, cause=undrained: every producer quiesced and the final batch applied, but the
/// money driver failed (a recorded failure), so the drain refuses to retire; exit 75.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_money_driver_logs_busbar_9019_with_cause_undrained() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let mut stopping = shutdown_tx.subscribe();
    let flusher: JoinHandle<()> = tokio::spawn(async move {
        let _ = stopping.recv().await;
        panic!("planted panic in the money driver");
    });
    let (post, seen) = fixture.post(false, Some(flusher), &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 75, "{text}");
    assert_incomplete(&text, "undrained", 75);
    seen.still_admitted().await;
}

/// BUSBAR-9019, cause=retire_refused: an export callback arrives while [6] releases the lease, so
/// `retire_storage` refuses the retirement after its final observer check; exit 75.
#[tokio::test(flavor = "current_thread")]
async fn a_refused_retirement_logs_busbar_9019_with_cause_retire_refused() {
    use busbar_contract::export_calls::ExportObservation;
    let fixture = Fixture::new(16).await;
    let gate = Arc::new(FlushGate::default());
    *fixture.seen.backend.other.lock().unwrap() = Some(Arc::clone(&gate));
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let observers = Arc::clone(&post.export_observers);
    let generation = observers.reserve(["retiring".into()]).unwrap().commit();
    let drain = seen.drain(DrainClock::new(Duration::from_secs(5)));
    coordinate_test(&drain, &shutdown_tx);
    let (code, text) = logged(async {
        let late = async {
            gate.entered().await;
            assert!(observers.is_settled(), "the earlier receipt check passed");
            generation
                .observer("retiring")
                .unwrap()
                .observe(ExportObservation::Held { lines: 1 });
            gate.release();
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(finish(post, &drain), late).0
        })
        .await
        .expect("shutdown and lease release must both finish")
    })
    .await;
    assert_eq!(code, 75, "{text}");
    assert_incomplete(&text, "retire_refused", 75);
    assert_eq!(observers.late_callbacks(), 1);
    seen.still_admitted().await;
}

/// A BUSBAR-9019 line that names `cause` names it alone: the producer gate's own word must not
/// shadow it.
fn assert_not_shadowed(text: &str, cause: &str) {
    assert_incomplete(text, cause, 75);
    assert!(
        !text.contains("cause=\"export_producers\""),
        "cause={cause} is shadowed by export_producers: {text}"
    );
}

/// The published text: a second signal gives cause=deadline. It arrives while a connection is
/// still being served, which also leaves request work unquiesced; the deadline is still the
/// cause the exit names, never export_producers.
#[tokio::test(flavor = "current_thread")]
async fn a_second_signal_while_serving_names_cause_deadline_not_export_producers() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    post.admin = Some(Box::pin(std::future::pending::<()>()));
    let clock = DrainClock::new(Duration::from_secs(20));
    let drain = seen.drain(Arc::clone(&clock));
    coordinate_test(&drain, &shutdown_tx);
    let signals = {
        let clock = Arc::clone(&clock);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            clock.arm(Instant::now() + clock.budget());
            tokio::time::sleep(Duration::from_millis(300)).await;
            clock.expire_now();
        })
    };
    let (code, text) = logged(async {
        tokio::time::timeout(Duration::from_secs(5), finish(post, &drain))
            .await
            .expect("the second signal ends the drain long before its budget")
    })
    .await;
    signals.await.unwrap();
    assert_eq!(code, 75, "{text}");
    assert_not_shadowed(&text, "deadline");
}

/// The published text: request work still unsettled at its cut gives cause=undrained. Work
/// recovery that never stops is cut at C1 with the budget not yet spent; the exit names
/// undrained, never export_producers.
#[tokio::test(flavor = "current_thread")]
async fn a_stalled_work_recovery_names_cause_undrained_not_export_producers() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    post.work_recovery = tokio::spawn(std::future::pending::<()>());
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 75, "{text}");
    assert!(!drain.clock().expired(), "the budget was not spent: {text}");
    assert_not_shadowed(&text, "undrained");
}

/// The published text: request work still unsettled at its cut gives cause=undrained. A data
/// runtime thread that exceeded its detached-work grace is request work that did not settle;
/// the exit names undrained, never export_producers.
#[tokio::test(flavor = "current_thread")]
async fn a_request_thread_over_its_grace_names_cause_undrained_not_export_producers() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (mut post, seen) = fixture.post(false, None, &shutdown_tx, None);
    post.threads.push(std::thread::spawn(|| false));
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 75, "{text}");
    assert_not_shadowed(&text, "undrained");
}

/// Control: a clean drain that retires the writer logs neither BUSBAR-9019 nor BUSBAR-9020.
#[tokio::test(flavor = "current_thread")]
async fn a_clean_exit_logs_neither_busbar_9019_nor_9020() {
    let fixture = Fixture::new(16).await;
    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let (post, seen) = fixture.post(false, None, &shutdown_tx, None);
    let drain = seen.drain(DrainClock::new(SHORT));
    coordinate_test(&drain, &shutdown_tx);
    let ((code, _), text) = logged(finished(post, &drain)).await;
    assert_eq!(code, 0, "{text}");
    assert!(lines_of(&text, "BUSBAR-9019").is_empty(), "{text}");
    assert!(lines_of(&text, "BUSBAR-9020").is_empty(), "{text}");
}
