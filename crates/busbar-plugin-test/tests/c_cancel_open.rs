// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-CANCEL-OPEN (ABI-MIN3-INTERFACE §14): An `open` chain parked mid-NEED cancelled three ways (rounds 6, 8, 10).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use busbar_plugin_loader::instance::{OpenError, Registry};
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller};
use busbar_plugin_sdk::host_side::needs::{
    ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, Needs, OpenNeed, RecordNeed, TlsMode,
};
use busbar_plugin_sdk::host_side::out_bufs::{observe_bufs, BufEvent};
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_ports::CallCx;

use crate::min3_second::{self as fx, ParkNeeds, Step, PROBE};

/// The registry's step cap here: an `open` that NEEDs more often than this is cancelled `Steps`.
const MAX_STEPS: u32 = 4;

/// Waits (at most 10 s) until `needs` has parked one more SECRET than `before`.
pub(crate) fn parked_past(needs: &ParkNeeds, before: u32) {
    let until = Instant::now() + Duration::from_secs(10);
    while needs.parked() <= before {
        assert!(
            Instant::now() < until,
            "the open chain never parked on its SECRET"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The cancelled `open` of `tag`: its future was dropped exactly once, its plugin value never built, so no
/// Instance and no `close`.
pub(crate) fn cancelled_once(tag: &str) {
    assert_eq!(
        fx::count(tag, "open.future.drop"),
        1,
        "{tag}: exactly one cancel dropped the open future"
    );
    assert_eq!(fx::count(tag, "built"), 0, "{tag}: no instance was built");
    assert_eq!(fx::count(tag, "close"), 0, "{tag}: no close was issued");
}

/// The probe's `open` holds a counted guard across a SECRET that never answers (handle `ParkNeeds::PARK`), or
/// NEEDs SECRET of an answering handle for ever. Cancelled (a) by the caller's deadline (the open future dropped
/// by the timeout on the thread polling it), (b) by the registry's `max_steps` (the driver's `Err(Steps)`) and
/// (c) by dropping it on a tokio worker (the spawned open aborted while parked): each drops the plugin's future
/// exactly once, inline on the thread that drops or times out the chain for (a) and (b), builds no instance and
/// issues no close; the registry keeps serving.
#[test]
fn an_open_parked_mid_need_is_cancelled_three_ways_once_inline() {
    let me = std::thread::current().id();
    let needs = Arc::new(ParkNeeds::default());
    let registry: &'static Registry = Box::leak(Box::new(fx::registry(
        Arc::clone(&needs),
        MAX_STEPS,
        &[fx::probe::PLUGIN.plugin()],
    )));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime");

    // (a) The caller's deadline.
    let spec = fx::spec(
        PROBE,
        "cancel-deadline",
        br#"{"tag":"cancel-deadline","hold":true,"loop":1}"#,
    );
    // The timer is made inside the runtime: tokio's timeout needs the runtime when it is built.
    let timed_out = rt.block_on(async {
        tokio::time::timeout(
            Duration::from_millis(200),
            registry.open_secret(
                &spec,
                &needs,
                &busbar_plugin_test::suites::harness::no_refs(),
            ),
        )
        .await
    });
    assert!(timed_out.is_err(), "the parked open never finished");
    assert_eq!(needs.parked(), 1, "the open parked on its SECRET");
    cancelled_once("cancel-deadline");
    assert_eq!(
        fx::drop_threads("cancel-deadline"),
        vec![me],
        "cancelled inline"
    );

    // (b) The step cap: SECRET of handle 2 answers DENIED at once, the open asks again until `max_steps`.
    let spec = fx::spec(
        PROBE,
        "cancel-steps",
        br#"{"tag":"cancel-steps","hold":true,"loop":2}"#,
    );
    match rt.block_on(registry.open_secret(
        &spec,
        &needs,
        &busbar_plugin_test::suites::harness::no_refs(),
    )) {
        Err(OpenError::Call(CallError::Steps)) => {}
        Err(other) => panic!("the step cap ends the open: {other:?}"),
        Ok(_) => panic!("an open that NEEDs for ever opened"),
    }
    cancelled_once("cancel-steps");
    assert_eq!(
        fx::drop_threads("cancel-steps"),
        vec![me],
        "cancelled inline"
    );

    // (c) The open future dropped on a tokio worker.
    let workers = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a multi-thread runtime");
    let before = needs.parked();
    let worker_needs = Arc::clone(&needs);
    let task = workers.spawn(async move {
        let needs = worker_needs;
        let spec = fx::spec(
            PROBE,
            "cancel-dropped",
            br#"{"tag":"cancel-dropped","hold":true,"loop":1}"#,
        );
        registry
            .open_secret(
                &spec,
                &needs,
                &busbar_plugin_test::suites::harness::no_refs(),
            )
            .await
            .map(drop)
    });
    parked_past(&needs, before);
    task.abort();
    let joined = workers.block_on(task);
    assert!(
        matches!(&joined, Err(e) if e.is_cancelled()),
        "the open future was dropped, not finished: {joined:?}"
    );
    cancelled_once("cancel-dropped");

    // The registry still serves: a plain open builds and answers.
    let spec = fx::spec(PROBE, "cancel-after", br#"{"tag":"cancel-after"}"#);
    let port = rt
        .block_on(registry.open_secret(
            &spec,
            &needs,
            &busbar_plugin_test::suites::harness::no_refs(),
        ))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let cx = CallCx {
        deadline: Instant::now() + Duration::from_secs(10),
        request_id: 1,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    let answer = rt.block_on(port.resolve(cx, br#"{"name":"db"}"#)).ok();
    assert_eq!(
        answer.map(|a| a.value.as_slice().to_vec()).as_deref(),
        Some(&b"db"[..])
    );
    assert_eq!(fx::count("cancel-after", "built"), 1);
}

/// [`ParkNeeds`] that remembers the slot of the chain it parked: slots come from the process's one slot table,
/// and the fixture's trace names the slots of every test's chains, so only the Needs this test owns can say
/// which parked slot is this test's.
struct SlotNeeds(ParkNeeds);

/// The slot `SlotNeeds::secret` parked, `u32::MAX` before (one `SlotNeeds` per process).
static PARKED_SLOT: AtomicU32 = AtomicU32::new(u32::MAX);

impl SlotNeeds {
    fn slot(&self) -> Option<u32> {
        Some(PARKED_SLOT.load(Ordering::SeqCst)).filter(|&slot| slot != u32::MAX)
    }
}

impl Needs for SlotNeeds {
    fn open(
        &self,
        cx: &Caller<'_>,
        n: OpenNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.0.open(cx, n, res)
    }

    fn starttls(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        tls: TlsMode<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.0.starttls(cx, c, tls, res)
    }

    fn write(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        bytes: &[u8],
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.0.write(cx, c, bytes, res)
    }

    fn read(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        max: u32,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.0.read(cx, c, max, res)
    }

    fn close(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        reusable: bool,
    ) -> impl core::future::Future<Output = ()> + Send {
        self.0.close(cx, c, reusable)
    }

    fn fetch(
        &self,
        cx: &Caller<'_>,
        n: FetchNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.0.fetch(cx, n, res)
    }

    fn secret(
        &self,
        cx: &Caller<'_>,
        handle: u32,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        if handle == ParkNeeds::PARK {
            PARKED_SLOT.store(cx.slot, Ordering::SeqCst);
        }
        self.0.secret(cx, handle, res)
    }

    fn record(
        &self,
        cx: &Caller<'_>,
        n: RecordNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.0.record(cx, n, res)
    }

    fn directory(
        &self,
        cx: &Caller<'_>,
        n: DirNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.0.directory(cx, n, res)
    }

    fn release(&self, cx: &Caller<'_>) {
        self.0.release(cx);
    }
}

/// The registry the pool observer asks about the watched slot.
static WATCHED: OnceLock<&'static Registry> = OnceLock::new();
/// The parked chain's lease, once known: its slot and the scrub set that slot's record held. The slot table is
/// the process's, and a freed slot number is leased again at once by whichever test opens next, so "this lease
/// is held" means this very record (`Arc::ptr_eq`) is still the slot's, never merely that the slot is leased.
static LEASE: std::sync::Mutex<Option<(u32, Arc<Scrub>)>> = std::sync::Mutex::new(None);

/// Whether the parked chain's own lease is still held.
fn lease_held() -> bool {
    let lease = LEASE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match (lease.as_ref(), WATCHED.get()) {
        (Some((slot, scrub)), Some(registry)) => registry
            .scrub_of(*slot)
            .is_some_and(|now| Arc::ptr_eq(&now, scrub)),
        _ => false,
    }
}

/// The thread running the watching test. The observer is process-wide, so it records only the blocks this
/// thread's calls take and return: the pool is shared with every other test of the process, whose blocks are
/// none of this test's property (this call's buffers are released, zeroed, the lease last).
static OWNER: OnceLock<std::thread::ThreadId> = OnceLock::new();

/// The pool observer: every block this test's thread takes and returns, in the fixture's trace, each return
/// with whether its bytes were all zero and whether the watched slot was still leased (its record still in the
/// slot table).
fn observe(event: BufEvent<'_>) {
    if OWNER.get() != Some(&std::thread::current().id()) {
        return;
    }
    match event {
        BufEvent::Taken { block } => fx::step(Step::Taken(block)),
        BufEvent::Released { block, bytes } => {
            fx::step(Step::Returned {
                block,
                zeroed: bytes.iter().all(|&b| b == 0),
                leased: lease_held(),
            });
        }
    }
}

/// Round 8: the boot future dropped on this thread while the probe's `open` is parked on a SECRET that never
/// answers, with the pool instrumented (`out_bufs::observe_bufs`). The chain's four blocks (`req`, both OutBufs and
/// `results`) stay out of the pool, so nothing can take them again, until the cancel has dropped the plugin's
/// future and returned (the driver's `Needs::release` runs only after `cancel` returns); then each comes back
/// once, all zero, while the slot is still leased; the lease goes last.
#[test]
fn buffers_are_released_zeroed_after_cancel_returns_and_the_lease_last() {
    let me = std::thread::current().id();
    assert!(OWNER.set(me).is_ok(), "one watching test per process");
    observe_bufs(observe);
    let needs = Arc::new(SlotNeeds(ParkNeeds::default()));
    let registry: &'static Registry = Box::leak(Box::new(fx::registry(
        Arc::clone(&needs),
        MAX_STEPS,
        &[fx::probe::PLUGIN.plugin()],
    )));
    assert!(WATCHED.set(registry).is_ok());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime");

    let start = fx::trace().len();
    let spec = fx::spec(
        PROBE,
        "cancel-bufs",
        br#"{"tag":"cancel-bufs","hold":true,"loop":1}"#,
    );
    let mut boot = registry.open_secret(
        &spec,
        &needs,
        &busbar_plugin_test::suites::harness::no_refs(),
    );
    let polled =
        rt.block_on(async { tokio::time::timeout(Duration::from_millis(200), &mut boot).await });
    assert!(polled.is_err(), "the parked open never finished");
    let parked = fx::trace();
    // The trace is process-wide: other tests park chains into it. This test's chain is the slot its own
    // `SlotNeeds` saw park, and every block this thread took before this point was taken by this test's calls
    // (the observer records no other thread's blocks).
    let at_park = parked.len();
    let slot = needs.slot().expect("the open chain parked on its SECRET");
    let mut held: Vec<usize> = Vec::new();
    for s in &parked[start..at_park] {
        match s {
            Step::Taken(block) => held.push(*block),
            Step::Returned { block, .. } => held.retain(|b| b != block),
            _ => {}
        }
    }
    assert_eq!(
        held.len(),
        4,
        "req, both OutBufs and results are out of the pool while the chain is parked: {held:x?}"
    );
    let scrub = registry
        .scrub_of(slot)
        .expect("the chain's slot is leased while it is parked");
    *LEASE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((slot, scrub));
    assert!(lease_held(), "the chain's own lease is held while parked");

    drop(boot);
    let full = fx::trace();
    assert!(!lease_held(), "the slot lease was released by the drop");
    let after = |at: usize| full.iter().enumerate().skip(at);
    let dropped = after(at_park)
        .find(|(_, s)| **s == Step::Dropped("cancel-bufs".to_owned()))
        .map(|(at, _)| at)
        .expect("the cancel dropped the plugin's open future");
    let released = after(at_park)
        .find(|(_, s)| **s == Step::NeedsReleased(slot))
        .map(|(at, _)| at)
        .expect("the driver released the chain's Needs");
    assert!(
        dropped < released,
        "the plugin's future dropped inside the cancel, before the release that follows its return"
    );
    for block in &held {
        let returns: Vec<(usize, bool, bool)> = after(at_park)
            .filter_map(|(at, s)| match s {
                Step::Returned {
                    block: b,
                    zeroed,
                    leased,
                } if b == block => Some((at, *zeroed, *leased)),
                _ => None,
            })
            .collect();
        assert_eq!(
            returns.len(),
            1,
            "block {block:#x} came back exactly once: {returns:?}"
        );
        let (at, zeroed, leased) = returns[0];
        assert!(
            at > released,
            "block {block:#x} came back only after the cancel had returned"
        );
        assert!(
            !after(at_park)
                .take_while(|(i, _)| *i < at)
                .any(|(_, s)| *s == Step::Taken(*block)),
            "block {block:#x} was not taken again before it came back"
        );
        assert!(zeroed, "block {block:#x} came back zeroed");
        assert!(
            leased,
            "the slot lease was still held when block {block:#x} came back"
        );
    }
    cancelled_once("cancel-bufs");
    assert_eq!(
        fx::drop_threads("cancel-bufs"),
        vec![me],
        "cancelled inline"
    );
}

/// [`ParkNeeds`] that remembers the deadline every SECRET of its chains was handed.
#[derive(Default)]
struct DeadlineNeeds {
    inner: ParkNeeds,
    seen: std::sync::Mutex<Vec<Instant>>,
}

impl DeadlineNeeds {
    fn deadlines(&self) -> Vec<Instant> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Needs for DeadlineNeeds {
    fn open(
        &self,
        cx: &Caller<'_>,
        n: OpenNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.inner.open(cx, n, res)
    }

    fn starttls(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        tls: TlsMode<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.inner.starttls(cx, c, tls, res)
    }

    fn write(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        bytes: &[u8],
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.inner.write(cx, c, bytes, res)
    }

    fn read(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        max: u32,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.inner.read(cx, c, max, res)
    }

    fn close(
        &self,
        cx: &Caller<'_>,
        c: ConnId,
        reusable: bool,
    ) -> impl core::future::Future<Output = ()> + Send {
        self.inner.close(cx, c, reusable)
    }

    fn fetch(
        &self,
        cx: &Caller<'_>,
        n: FetchNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.inner.fetch(cx, n, res)
    }

    fn secret(
        &self,
        cx: &Caller<'_>,
        handle: u32,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(cx.deadline);
        self.inner.secret(cx, handle, res)
    }

    fn record(
        &self,
        cx: &Caller<'_>,
        n: RecordNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.inner.record(cx, n, res)
    }

    fn directory(
        &self,
        cx: &Caller<'_>,
        n: DirNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        self.inner.directory(cx, n, res)
    }

    fn release(&self, cx: &Caller<'_>) {
        self.inner.release(cx);
    }
}

/// LIM-OPEN_DEADLINE (`plugin-loader` `chains.rs` `OPEN_DEADLINE` = 3600 s): an `open` chain runs under one
/// deadline, 3600 s after the chain began, and every Need of the chain is handed it. The probe NEEDs SECRET of
/// a handle that answers DENIED until the step cap ends the chain; each SECRET saw the same deadline, no
/// earlier than 3600 s after the open was asked and no later than 3600 s after it ended.
#[test]
fn an_open_chain_runs_under_a_deadline_3600_s_after_it_began() {
    let needs = Arc::new(DeadlineNeeds::default());
    let registry = fx::registry(Arc::clone(&needs), MAX_STEPS, &[fx::probe::PLUGIN.plugin()]);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime");
    let spec = fx::spec(
        PROBE,
        "open-deadline",
        br#"{"tag":"open-deadline","loop":2}"#,
    );
    let began = Instant::now();
    let opened = rt.block_on(registry.open_secret(
        &spec,
        &needs,
        &busbar_plugin_test::suites::harness::no_refs(),
    ));
    let ended = Instant::now();
    match opened {
        Err(OpenError::Call(CallError::Steps)) => {}
        Err(other) => panic!("the step cap ends the open: {other:?}"),
        Ok(_) => panic!("an open that NEEDs for ever opened"),
    }
    let seen = needs.deadlines();
    assert!(
        seen.len() >= 2,
        "the open chain NEEDed SECRET more than once: {}",
        seen.len()
    );
    assert!(
        seen.iter().all(|deadline| *deadline == seen[0]),
        "every Need of one open chain is handed the one deadline"
    );
    let hour = Duration::from_secs(3_600);
    assert!(
        seen[0] >= began + hour,
        "the deadline is no earlier than 3600 s after the open was asked"
    );
    assert!(
        seen[0] <= ended + hour,
        "the deadline is no later than 3600 s after the open ended"
    );
}
