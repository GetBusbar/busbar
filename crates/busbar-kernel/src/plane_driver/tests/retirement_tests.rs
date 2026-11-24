// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use std::sync::atomic::AtomicPtr;

/// The rig's one member: the slot a watched far end's attempt holds is on it.
const WATCHED: DestinationId = DestinationId::new(1);

/// A pending wait on the watched member's slot.
type SlotWait = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError>,
            > + Send,
    >,
>;

struct Probe {
    state: AtomicPtr<Mutex<State>>,
    seen: Mutex<Vec<(&'static str, bool)>>,
    /// The watched member's one slot, shared with the far end's real permit store.
    slots: Arc<tokio::sync::Semaphore>,
}

impl Default for Probe {
    fn default() -> Self {
        Self {
            state: AtomicPtr::default(),
            seen: Mutex::default(),
            slots: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}

/// A waiter's wake, which the semaphore runs inside the release of the slot it waits on.
struct Wakes(Arc<Probe>, &'static str);

impl std::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.check(self.1);
    }
}

impl Probe {
    fn check(&self, effect: &'static str) {
        let state = self.state.load(Ordering::Acquire);
        assert!(
            !state.is_null(),
            "the pinned far end owns the checked mutex"
        );
        // SAFETY: each test installs this pointer only after pinning its owned EgressFarEnd,
        // invokes effects only through shared borrows while that owner is live, and clears
        // it immediately after the owner drops. No released or spare allocation is read.
        let available = unsafe { &*state }.try_lock().is_ok();
        self.seen.lock().unwrap().push((effect, available));
    }

    fn callback(self: &Arc<Self>, effect: &'static str) -> Arc<dyn Fn() + Send + Sync> {
        let probe = self.clone();
        Arc::new(move || probe.check(effect))
    }

    /// Queue behind the attempt's held slot, so the slot's release is checked as `effect` at the
    /// moment the far end returns it.
    fn watch_release(self: &Arc<Self>, effect: &'static str) -> SlotWait {
        let mut waiting: SlotWait = Box::pin(Arc::clone(&self.slots).acquire_owned());
        let waker = std::task::Waker::from(Arc::new(Wakes(self.clone(), effect)));
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending(),
            "the attempt holds the watched member's one slot"
        );
        waiting
    }

    fn assert_effects(&self, expected: &[&'static str]) {
        let seen = self.seen.lock().unwrap();
        assert!(seen.iter().all(|(_, available)| *available), "{seen:?}");
        assert_eq!(seen.len(), expected.len(), "{seen:?}");
        for expected in expected {
            assert_eq!(
                seen.iter().filter(|(effect, _)| effect == expected).count(),
                1,
                "{seen:?}"
            );
        }
    }
}

struct WatchingJournal(Arc<Probe>);

impl Journal for WatchingJournal {
    fn dispatched(&self, _: &Dispatched) -> Result<(), DurabilityUnavailable> {
        Ok(())
    }

    fn abandoned(&self, _: &Dispatched) {
        self.0.check("journal");
    }
}

fn watching(script: Script) -> (Rig, Arc<Probe>) {
    let mut r = rig(&[("a.test", script)], OnExhausted::Status503, None);
    let probe = Arc::new(Probe::default());
    r.egress.capacity = Arc::new(MemberPermits::new([(WATCHED, probe.slots.clone())]));
    r.egress.journal = Arc::new(WatchingJournal(probe.clone()));
    *r.table.on_close.lock().unwrap() = Some(probe.callback("close"));
    *r.book.on_refund.lock().unwrap() = Some(probe.callback("refund"));
    (r, probe)
}

#[tokio::test]
async fn settling_an_unanswered_attempt_retires_outside_the_state_mutex() {
    let (r, probe) = watching(Script::Silent);
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let _released = probe.watch_release("permit");
    assert!(far.send(&t, request()).await);
    far.settle();
    probe.assert_effects(&["close", "journal", "permit"]);
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
}

#[tokio::test]
async fn settling_a_buffered_success_refunds_outside_the_state_mutex() {
    let (r, probe) = watching(Script::Answer(200, None, vec![b"body"]));
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    let _ = far.member(&t, 1).await;
    let _released = probe.watch_release("permit");
    assert!(far.send(&t, request()).await);
    let head = far.next(&t).await.expect("the success head");
    assert!(!head.last);
    far.settle();
    probe.assert_effects(&["close", "refund", "permit"]);
    assert_eq!(r.book.refunded.load(Ordering::SeqCst), 1);
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
}

#[tokio::test]
async fn a_complete_attempt_retires_outside_the_state_mutex() {
    let (r, probe) = watching(Script::Answer(200, None, vec![b"body"]));
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    let _ = far.member(&t, 1).await;
    let _released = probe.watch_release("permit");
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert!(pieces.last().is_some_and(|piece| piece.last));
    probe.assert_effects(&["close", "permit"]);
    assert_eq!(r.book.refunded.load(Ordering::SeqCst), 0);
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
    probe.assert_effects(&["close", "permit"]);
}

#[tokio::test]
async fn a_cut_buffered_answer_refunds_and_closes_outside_the_state_mutex() {
    let (r, probe) = watching(Script::Broken(200, vec![b"body"]));
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    let _ = far.member(&t, 1).await;
    let _released = probe.watch_release("permit");
    assert!(far.send(&t, request()).await);
    let pieces = drain(&far, &t).await;
    assert!(pieces.last().is_some_and(|piece| piece.last && piece.cut));
    probe.assert_effects(&["close", "refund", "permit"]);
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
}

#[tokio::test]
async fn an_open_error_abandons_its_dispatch_outside_the_state_mutex() {
    let (r, probe) = watching(Script::Refused);
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    let _ = far.member(&t, 1).await;
    let _released = probe.watch_release("permit");
    assert!(!far.send(&t, request()).await);
    probe.assert_effects(&["journal", "permit"]);
    assert_eq!(r.table.closed.load(Ordering::SeqCst), 0);
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
}

#[tokio::test]
async fn an_unwinding_close_still_retires_the_detached_resources_outside_the_mutex() {
    let counters = WatchingCounters::default();
    let _recording = metrics::set_default_local_recorder(&counters);
    let (r, probe) = all_watching(Script::Silent, &counters);
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    let _ = far.member(&t, 1).await;
    let _released = probe.watch_release("permit");
    assert!(far.send(&t, request()).await);

    {
        let mut state = far.lock();
        let live = state.live.as_mut().unwrap();
        live.probe = Some(7);
        live.spent = true;
    }
    let on_close = probe.clone();
    *r.table.on_close.lock().unwrap() = Some(Arc::new(move || {
        on_close.check("close");
        panic!("the scripted connector close unwound");
    }));
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| far.settle()));
    assert!(unwound.is_err());
    // `all_watching` also watches the selection and the send (the breaker's admissible, ready
    // and admit, the attempts counter), and the book's refund behind the budget refund.
    probe.assert_effects(&[
        "admissible",
        "ready",
        "admit",
        "attempt",
        "close",
        "release_probe",
        "refund_budget",
        "refund",
        "journal",
        "permit",
    ]);
    assert_eq!(r.book.refunded.load(Ordering::SeqCst), 1);
    assert!(
        far.state.try_lock().is_ok(),
        "the state mutex is not poisoned"
    );
    assert_eq!(far.lock().retiring, 0, "unwinding restores selection");
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
}

#[tokio::test]
async fn dropping_an_unanswered_far_end_retires_its_live_attempt_once() {
    let (r, probe) = watching(Script::Silent);
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    let _released = probe.watch_release("permit");
    assert!(far.send(&t, request()).await);

    drop(far);
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    probe.assert_effects(&["close", "journal", "permit"]);
}

struct WatchingBreaker {
    inner: Arc<Book>,
    probe: Arc<Probe>,
}

impl Breaker for WatchingBreaker {
    fn try_admit(
        &self,
        pool: &str,
        destination: DestinationId,
        now: u64,
    ) -> Result<Admit, Unavailable> {
        self.probe.check("admit");
        self.inner.try_admit(pool, destination, now)
    }
    fn unavailable(
        &self,
        pool: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> Option<Unavailable> {
        self.probe.check("unavailable");
        self.inner.unavailable(pool, destination, now, token)
    }

    fn ready(&self, pool: &str, destination: DestinationId, now: u64, token: &Pass<Route>) -> bool {
        self.probe.check("ready");
        self.inner.ready(pool, destination, now, token)
    }
    fn admissible(&self, destination: DestinationId) -> bool {
        self.probe.check("admissible");
        self.inner.admissible(destination)
    }
    fn cooldown_remaining(
        &self,
        pool: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> u64 {
        self.probe.check("cooldown");
        self.inner.cooldown_remaining(pool, destination, now, token)
    }
    fn classify(&self, destination: DestinationId, status: UpstreamStatus) -> Classified {
        self.probe.check("classify");
        self.inner.classify(destination, status)
    }
    fn observe(
        &self,
        pool: &str,
        destination: DestinationId,
        outcome: Outcome,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        self.probe.check("observe");
        self.inner.observe(pool, destination, outcome, now, token)
    }
    fn suppressed_since(&self, destination: DestinationId, now: u64) -> Option<u64> {
        self.probe.check("suppressed_since");
        self.inner.suppressed_since(destination, now)
    }
    fn probed(&self, destination: DestinationId, outcome: Outcome, now: u64, token: &Pass<Route>) {
        self.probe.check("probed");
        self.inner.probed(destination, outcome, now, token);
    }
    fn release_probe(&self, pool: &str, destination: DestinationId, epoch: u64, now: u64) {
        self.probe.check("release_probe");
        self.inner.release_probe(pool, destination, epoch, now);
    }
    fn spend_budget(&self, destination: DestinationId) -> bool {
        self.probe.check("spend");
        self.inner.spend_budget(destination)
    }
    fn refund_budget(&self, destination: DestinationId) {
        self.probe.check("refund_budget");
        self.inner.refund_budget(destination);
    }
}

/// THE WALK'S COUNTERS, WATCHED: the far end's concrete `WalkTelemetry` moves the node's metric
/// families, so the test records them on a thread-local recorder and checks each move of a walk
/// counter or the depth gauge against the watched far end's state mutex. One recorder per test:
/// the counters keep the handles they first registered, so a test watching several far ends
/// points the same recorder at each far end's probe in turn.
#[derive(Clone, Default)]
struct WatchingCounters(Arc<Mutex<Option<Arc<Probe>>>>);

/// One of the walk's counters or its depth gauge, named for the effect a move of it checks.
struct Watched(WatchingCounters, &'static str);

impl WatchingCounters {
    /// Check every later move against `probe`'s far end.
    fn watch(&self, probe: &Arc<Probe>) {
        *self.0.lock().unwrap() = Some(Arc::clone(probe));
    }

    fn moved(&self, effect: &'static str) {
        let probe = self
            .0
            .lock()
            .unwrap()
            .clone()
            .expect("the walk's counters move only while a far end is watched");
        probe.check(effect);
    }

    /// The effect a series of `name` stands for: the walk's counters and its depth gauge.
    fn effect(name: &str) -> Option<&'static str> {
        match name {
            crate::telemetry::UPSTREAM_ATTEMPTS_TOTAL => Some("attempt"),
            crate::telemetry::UPSTREAM_FAILURES_TOTAL => Some("failure"),
            crate::snapshot::FAILOVERS_TOTAL => Some("failover"),
            crate::snapshot::BREAKER_TRIPS_TOTAL => Some("trip"),
            crate::snapshot::MEMBER_SET_QUEUED => Some("queued"),
            _ => None,
        }
    }

    fn watched(&self, key: &metrics::Key) -> Option<Arc<Watched>> {
        Self::effect(key.name()).map(|effect| Arc::new(Watched(self.clone(), effect)))
    }
}

impl metrics::CounterFn for Watched {
    fn increment(&self, _: u64) {
        self.0.moved(self.1);
    }
    fn absolute(&self, _: u64) {
        self.0.moved(self.1);
    }
}

impl metrics::GaugeFn for Watched {
    fn increment(&self, _: f64) {
        self.0.moved(self.1);
    }
    fn decrement(&self, _: f64) {
        self.0.moved(self.1);
    }
    fn set(&self, _: f64) {
        self.0.moved(self.1);
    }
}

impl metrics::Recorder for WatchingCounters {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        self.watched(key)
            .map_or_else(metrics::Counter::noop, metrics::Counter::from_arc)
    }
    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        self.watched(key)
            .map_or_else(metrics::Gauge::noop, metrics::Gauge::from_arc)
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

fn all_watching(script: Script, counters: &WatchingCounters) -> (Rig, Arc<Probe>) {
    let (mut rig, probe) = watching(script);
    rig.egress.breaker = fixed_breaker(Arc::new(WatchingBreaker {
        inner: rig.book.clone(),
        probe: probe.clone(),
    }));
    counters.watch(&probe);
    (rig, probe)
}

#[tokio::test]
async fn selection_classification_clock_and_telemetry_callbacks_leave_state_unlocked() {
    let counters = WatchingCounters::default();
    let _recording = metrics::set_default_local_recorder(&counters);
    let scripts = [
        Script::Answer(200, None, vec![b"body"]),
        Script::Answer(401, None, vec![b"denied"]),
        Script::Answer(529, Some(2), vec![b"retry"]),
        Script::Broken(200, vec![b"body"]),
        Script::Ended(
            401,
            WireStatusClass::CallerFault,
            Some(WireFault::Hard),
            vec![b"body"],
        ),
        Script::Refused,
    ];
    for script in scripts {
        let (rig, probe) = all_watching(script, &counters);
        let far = Box::pin(rig.egress.unit(route()));
        probe.state.store(
            (&far.state as *const Mutex<State>).cast_mut(),
            Ordering::Release,
        );
        let token = token();
        assert!(matches!(far.member(&token, 1).await, Pick::Member { .. }));
        if far.send(&token, request()).await {
            let _ = drain(&far, &token).await;
        }
        let _ = far.member_wait(&token, "m0");
        let _ = far.remaining(&token);
        far.settle();
        let seen = probe.seen.lock().unwrap();
        assert!(seen.iter().all(|(_, available)| *available), "{seen:?}");
        assert!(
            seen.iter().any(|(effect, _)| *effect == "admit"),
            "{seen:?}"
        );
        drop(seen);
        probe.state.store(std::ptr::null_mut(), Ordering::Release);
        drop(far);
    }
}

#[tokio::test]
async fn queued_selection_parking_waiting_and_recheck_leave_state_unlocked() {
    let counters = WatchingCounters::default();
    let _recording = metrics::set_default_local_recorder(&counters);
    let (mut rig, probe) = all_watching(Script::Answer(200, None, vec![b"body"]), &counters);
    rig.egress.member_sets.get_mut(POOL).unwrap().on_exhausted = OnExhausted::Queue { max_ms: 100 };
    let held = Arc::clone(&probe.slots)
        .try_acquire_owned()
        .expect("the watched member's one slot is free before the request");
    let far = Box::pin(rig.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let token = token();
    let mut pick = Box::pin(far.member(&token, 1));
    let first = std::future::poll_fn(|cx| Poll::Ready(pick.as_mut().poll(cx))).await;
    assert!(
        first.is_pending(),
        "a member at capacity parks the pick in the queue"
    );
    drop(held);
    assert!(matches!(pick.await, Pick::Member { .. }));
    far.settle();
    let seen = probe.seen.lock().unwrap();
    assert!(seen.iter().all(|(_, available)| *available), "{seen:?}");
    assert_eq!(
        seen.iter()
            .filter(|(effect, _)| *effect == "queued")
            .count(),
        2,
        "{seen:?}"
    );
    drop(seen);
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
}

#[tokio::test]
async fn returning_a_semaphore_permit_wakes_a_waiter_outside_the_state_mutex() {
    let (r, probe) = watching(Script::Silent);
    let far = Box::pin(r.egress.unit(route()));
    probe.state.store(
        (&far.state as *const Mutex<State>).cast_mut(),
        Ordering::Release,
    );
    let t = token();
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await);
    let mut waiting: SlotWait = Box::pin(Arc::clone(&probe.slots).acquire_owned());
    let waker = std::task::Waker::from(Arc::new(Wakes(probe.clone(), "permit_wake")));
    let mut cx = Context::from_waker(&waker);
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    far.settle();
    probe.assert_effects(&["close", "journal", "permit_wake"]);
    assert!(waiting.as_mut().poll(&mut cx).is_ready());
    probe.state.store(std::ptr::null_mut(), Ordering::Release);
    drop(far);
}
