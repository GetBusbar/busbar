// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_contract::clock::{HostClock, Manual, Reading};
use busbar_contract::conn::{ConnError, ConnId, InstanceId, OpenDesc, Piece, PieceKind};
use busbar_contract::ids::StreamId;
use busbar_contract::transport::wire::{WireFault, WireStatus, WireStatusClass};

use busbar_kernel_egress::ports::{
    disposition, Admit, Breaker, Classified, DestinationId, Dispatched, Disposition,
    DurabilityUnavailable, Journal, MemberPermits, Outcome, Permit, Unavailable, UpstreamStatus,
};

/// A clock on the harness's paused runtime, which a test can also move by hand: the host clock's manual mode,
/// moved on with the runtime's (paused) time by a ticker task, so the walk's absolute waits end when the
/// runtime's time reaches them.
pub struct TestClock {
    /// The host clock the egress is handed.
    pub host: HostClock,
    moved: Moved,
}

/// The manual clock and the runtime time it was last moved to.
#[derive(Clone)]
struct Moved {
    manual: Manual,
    handle: tokio::runtime::Handle,
    last: Arc<Mutex<tokio::time::Instant>>,
}

impl Moved {
    /// Move the manual clock on to the runtime's (paused) time.
    fn sync(&self) {
        let now = {
            let _in = self.handle.enter();
            tokio::time::Instant::now()
        };
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if now > *last {
            self.manual.advance(now.duration_since(*last));
            *last = now;
        }
    }
}

impl TestClock {
    pub fn at(handle: tokio::runtime::Handle, secs: u64) -> Self {
        let ns = secs * 1_000_000_000;
        let (host, manual) = HostClock::manual(Reading {
            wall_ns: ns,
            mono_ns: ns,
        });
        let start = {
            let _in = handle.enter();
            tokio::time::Instant::now()
        };
        let moved = Moved {
            manual,
            handle: handle.clone(),
            last: Arc::new(Mutex::new(start)),
        };
        let ticker = moved.clone();
        handle.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                ticker.sync();
            }
        });
        Self { host, moved }
    }

    pub fn advance_secs(&self, by: u64) {
        self.moved.manual.advance(Duration::from_secs(by));
    }

    pub fn now_secs(&self) -> u64 {
        self.moved.sync();
        self.host.now().wall_ns / 1_000_000_000
    }

    pub fn now_millis(&self) -> u128 {
        self.moved.sync();
        u128::from(self.host.now().mono_ns / 1_000_000)
    }

    /// One reading of the test's time.
    pub fn now(&self) -> Reading {
        self.moved.sync();
        self.host.now()
    }
}

/// One member's health, as a test states it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Health {
    /// Administratively down.
    pub dead: bool,
    /// Lifetime budget spent.
    pub budget_exhausted: bool,
    /// The cooldown still to run, in whole seconds. Non-zero means suppressed.
    pub cooldown: u64,
    /// A peer holds the recovery probe.
    pub probe_in_flight: bool,
    /// This member's cell is half-open and the next admission wins the probe.
    pub offers_probe: Option<u64>,
    /// How many units of lifetime budget are left. `None` is unbounded.
    pub budget_remaining: Option<i64>,
}

/// What the breaker was told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// One outcome against one cell.
    Observed(String, DestinationId, Outcome),
    /// A probe given back, owner-checked.
    ProbeReleased(String, DestinationId, u64),
    /// One unit of lifetime budget spent.
    Spent(DestinationId),
    /// One unit given back.
    Refunded(DestinationId),
}

/// A breaker whose every answer is a value the test set.
#[derive(Debug, Default)]
pub struct TestBreaker {
    health: Mutex<HashMap<DestinationId, Health>>,
    /// What the classifier answers, by the transport's fault reading.
    verdicts: Mutex<HashMap<Option<WireFault>, Classified>>,
    pub log: Mutex<Vec<Recorded>>,
    /// Cells that were admitted, in order, so a test can read the pick order off the breaker.
    pub admitted: Mutex<Vec<(String, DestinationId)>>,
    /// Every mutating admission call, including refusals.
    pub admission_attempts: Mutex<Vec<DestinationId>>,
    /// Every status the walk actually handed the classifier, in order — the only way a test can
    /// see WHAT crossed the seam rather than only what came back across it.
    pub classified: Mutex<Vec<UpstreamStatus>>,
}

impl TestBreaker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, destination: DestinationId, health: Health) {
        self.health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(destination, health);
    }

    pub fn set_verdict(&self, fault: Option<WireFault>, verdict: Classified) {
        self.verdicts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(fault, verdict);
    }

    fn health_of(&self, destination: DestinationId) -> Health {
        self.health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&destination)
            .copied()
            .unwrap_or_default()
    }

    fn record(&self, entry: Recorded) {
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(entry);
    }

    pub fn outcomes(&self, pool: &str, destination: DestinationId) -> Vec<Outcome> {
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|e| match e {
                Recorded::Observed(p, d, o) if p == pool && *d == destination => Some(*o),
                _ => None,
            })
            .collect()
    }

    pub fn pick_order(&self) -> Vec<DestinationId> {
        self.admitted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(_, d)| *d)
            .collect()
    }

    pub fn budget_net(&self, destination: DestinationId) -> i64 {
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|e| match e {
                Recorded::Spent(d) if *d == destination => 1,
                Recorded::Refunded(d) if *d == destination => -1,
                _ => 0,
            })
            .sum()
    }

    pub fn probe_releases(&self) -> Vec<(String, DestinationId, u64)> {
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|e| match e {
                Recorded::ProbeReleased(p, d, epoch) => Some((p.clone(), *d, *epoch)),
                _ => None,
            })
            .collect()
    }
}

impl Breaker for TestBreaker {
    fn try_admit(
        &self,
        pool: &str,
        destination: DestinationId,
        _now: u64,
    ) -> Result<Admit, Unavailable> {
        self.admission_attempts.lock().unwrap().push(destination);
        let health = self.health_of(destination);
        if health.dead {
            return Err(Unavailable::Dead);
        }
        if health.budget_exhausted {
            return Err(Unavailable::BudgetExhausted);
        }
        if health.probe_in_flight {
            return Err(Unavailable::ProbeInFlight);
        }
        if health.cooldown > 0 && health.offers_probe.is_none() {
            return Err(Unavailable::BreakerOpen {
                until: health.cooldown,
            });
        }
        self.admitted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((pool.to_string(), destination));

        if health.offers_probe.is_some() {
            self.health
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(destination)
                .or_default()
                .probe_in_flight = true;
        }
        Ok(Admit {
            probe_epoch: health.offers_probe,
        })
    }

    fn unavailable(
        &self,
        pool: &str,
        destination: DestinationId,
        now: u64,
        token: &busbar_contract::caps::Pass<busbar_contract::caps::Route>,
    ) -> Option<Unavailable> {
        let _ = (pool, now, token);
        let health = self.health_of(destination);
        if health.dead {
            Some(Unavailable::Dead)
        } else if health.budget_exhausted {
            Some(Unavailable::BudgetExhausted)
        } else if health.probe_in_flight {
            Some(Unavailable::ProbeInFlight)
        } else if health.cooldown > 0 && health.offers_probe.is_none() {
            Some(Unavailable::BreakerOpen {
                until: health.cooldown,
            })
        } else {
            None
        }
    }

    fn ready(
        &self,
        _set: &str,
        destination: DestinationId,
        _now: u64,
        _token: &busbar_contract::caps::Pass<busbar_contract::caps::Route>,
    ) -> bool {
        let health = self.health_of(destination);
        !health.dead
            && !health.budget_exhausted
            && !health.probe_in_flight
            && (health.cooldown == 0 || health.offers_probe.is_some())
    }

    fn admissible(&self, destination: DestinationId) -> bool {
        let health = self.health_of(destination);
        !health.dead && !health.budget_exhausted
    }

    fn cooldown_remaining(
        &self,
        _set: &str,
        destination: DestinationId,
        _now: u64,
        _token: &busbar_contract::caps::Pass<busbar_contract::caps::Route>,
    ) -> u64 {
        self.health_of(destination).cooldown
    }

    fn classify(&self, _destination: DestinationId, status: UpstreamStatus) -> Classified {
        self.classified
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(status.clone());

        if let Some(v) = self
            .verdicts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&status.fault)
        {
            return *v;
        }

        let transient = Classified {
            disposition: Disposition::TransientUpstream,
            outcome: Outcome::Transient {
                retry_after: status.retry_after,
            },
            label: disposition::TRANSIENT,
        };
        match (status.fault, status.class) {
            (Some(WireFault::Hard), _) => Classified {
                disposition: Disposition::HardDown,
                outcome: Outcome::HardDown,
                label: disposition::HARD_DOWN,
            },
            (Some(WireFault::Transient | WireFault::RateLimit), _) | (None, None) => transient,
            (Some(WireFault::Healthy), _) => Classified {
                disposition: Disposition::ClientFault,
                outcome: Outcome::Success,
                label: disposition::TRANSIENT,
            },
            (Some(WireFault::Caller), _) | (None, Some(_)) => Classified {
                disposition: Disposition::ClientFault,
                outcome: Outcome::RecordNothing,
                label: disposition::TRANSIENT,
            },
        }
    }

    fn observe(
        &self,
        pool: &str,
        destination: DestinationId,
        outcome: Outcome,
        _now: u64,
        _token: &busbar_contract::caps::Pass<busbar_contract::caps::Route>,
    ) -> bool {
        self.record(Recorded::Observed(pool.to_string(), destination, outcome));
        false
    }

    fn suppressed_since(&self, _destination: DestinationId, _now: u64) -> Option<u64> {
        unreachable!("the walk never asks: the health prober's trigger")
    }

    fn probed(
        &self,
        _destination: DestinationId,
        _outcome: Outcome,
        _now: u64,
        _token: &busbar_contract::caps::Pass<busbar_contract::caps::Route>,
    ) {
        unreachable!("the walk never probes: the health prober does")
    }

    fn release_probe(&self, pool: &str, destination: DestinationId, epoch: u64, _now: u64) {
        self.record(Recorded::ProbeReleased(
            pool.to_string(),
            destination,
            epoch,
        ));

        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(h) = health.get_mut(&destination) {
            if h.offers_probe == Some(epoch) {
                h.probe_in_flight = false;
            }
        }
    }

    fn spend_budget(&self, destination: DestinationId) -> bool {
        let health = self.health_of(destination);
        if matches!(health.budget_remaining, Some(0)) {
            return false;
        }
        self.record(Recorded::Spent(destination));
        true
    }

    fn refund_budget(&self, destination: DestinationId) {
        self.record(Recorded::Refunded(destination));
    }
}

/// The members' concurrency slots: a test sizes a member the way the sealed catalog does (one
/// semaphore per limited member), and every egress, walk and pick it runs reads the real
/// `MemberPermits` over those same semaphores. A member no test sized is never at capacity.
#[derive(Debug, Default)]
pub struct Slots {
    limits: Mutex<HashMap<DestinationId, Arc<tokio::sync::Semaphore>>>,
    /// Slots that are released once a waiter is queued on them, and not before.
    ///
    /// This is the only way to model "a slot freed while the request was parked" honestly: a slot
    /// dropped before the route runs is free at the PICK, so the walk dispatches on it and the wait
    /// terminal is never entered at all. Holding it until the wait has been polled once puts the
    /// release strictly after the pick recorded its at-capacity exclusions, after the depth gauge
    /// counted the waiter in, and after the waiter queued on the member's semaphore.
    free_on_wait: Mutex<Vec<Permit>>,
}

impl Slots {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_ceiling(&self, destination: DestinationId, ceiling: usize) {
        self.limits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(destination, Arc::new(tokio::sync::Semaphore::new(ceiling)));
    }

    /// The real permit store over the slots sized so far.
    pub fn permits(&self) -> MemberPermits {
        let limits = self.limits.lock().unwrap_or_else(|e| e.into_inner());
        MemberPermits::new(limits.iter().map(|(d, slots)| (*d, Arc::clone(slots))))
    }

    pub fn try_acquire(&self, destination: DestinationId) -> Option<Permit> {
        self.permits().try_acquire(destination)
    }

    pub fn saturate(&self, destination: DestinationId) -> Permit {
        self.try_acquire(destination)
            .expect("the member had a free slot to saturate")
    }

    pub fn saturate_until_waited(&self, destination: DestinationId) {
        let permit = self.saturate(destination);
        self.free_on_wait
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(permit);
    }

    /// Run a wait on the harness runtime, releasing the `saturate_until_waited` slots once the wait
    /// has queued (its first poll is pending), and not before.
    pub fn release_once_queued<F: Future>(
        &self,
        rt: &tokio::runtime::Runtime,
        wait: F,
    ) -> F::Output {
        rt.block_on(async {
            let mut wait = std::pin::pin!(wait);
            if let Poll::Ready(out) =
                std::future::poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx))).await
            {
                return out;
            }
            let released =
                std::mem::take(&mut *self.free_on_wait.lock().unwrap_or_else(|e| e.into_inner()));
            drop(released);
            wait.await
        })
    }
}

/// A journal that records every dispatch and can be told to fail.
#[derive(Debug, Default)]
pub struct TestJournal {
    pub dispatched: Mutex<Vec<Dispatched>>,
    pub abandoned: Mutex<Vec<Dispatched>>,
    pub fail: Mutex<bool>,
}

impl TestJournal {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Journal for TestJournal {
    fn dispatched(&self, record: &Dispatched) -> Result<(), DurabilityUnavailable> {
        if *self.fail.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(DurabilityUnavailable);
        }
        self.dispatched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record.clone());
        Ok(())
    }

    fn abandoned(&self, record: &Dispatched) {
        self.abandoned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record.clone());
    }
}

/// What the walk's counters were told. The far end moves the node's metric families through its
/// concrete `WalkTelemetry`; while a node runs, the harness records those families on a local
/// recorder ([`TestTelemetry::recording`]) and keeps what each move says, the member read back
/// from the lane label the node names it by (its index, [`super::Node::walk_telemetry`]).
#[derive(Debug, Default)]
pub struct TestTelemetry {
    pub attempts: Mutex<Vec<(String, DestinationId)>>,
    pub failures: Mutex<Vec<Failed>>,
    pub failovers: Mutex<Vec<FailedOver>>,
    pub trips: Mutex<Vec<(String, DestinationId)>>,
    pub queue_depth: Mutex<i64>,
    pub queue_parks: Mutex<usize>,
    /// Each pool's depth as the gauge last read it: a move up is a park, a move down a leave.
    depths: Mutex<HashMap<String, i64>>,
}

/// One counted upstream failure: its pool, its member and its disposition label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed(pub String, pub DestinationId, pub String);

impl PartialEq<(String, DestinationId, &str)> for Failed {
    fn eq(&self, other: &(String, DestinationId, &str)) -> bool {
        self.0 == other.0 && self.1 == other.1 && self.2 == other.2
    }
}

/// One counted failover: its pool and its reason label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedOver(pub String, pub String);

impl PartialEq<(String, &str)> for FailedOver {
    fn eq(&self, other: &(String, &str)) -> bool {
        self.0 == other.0 && self.1 == other.1
    }
}

/// One series of the walk's families, as its labels name it.
#[derive(Debug)]
enum Series {
    Attempt(String, DestinationId),
    Failure(String, DestinationId, String),
    Failover(String, String),
    Trip(String, DestinationId),
    Queued(String),
}

/// The recorder a node runs under: every series of the walk's families lands in its telemetry.
pub struct Recording(Arc<TestTelemetry>);

/// One registered series, moved by the far end.
struct Counted(Arc<TestTelemetry>, Series);

impl TestTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    /// The recorder to run a node under (`metrics::set_default_local_recorder`).
    pub fn recording(this: &Arc<Self>) -> Recording {
        Recording(Arc::clone(this))
    }

    fn counted(&self, series: &Series) {
        match series {
            Series::Attempt(pool, d) => lock(&self.attempts).push((pool.clone(), *d)),
            Series::Failure(pool, d, label) => {
                lock(&self.failures).push(Failed(pool.clone(), *d, label.clone()));
            }
            Series::Failover(pool, reason) => {
                lock(&self.failovers).push(FailedOver(pool.clone(), reason.clone()));
            }
            Series::Trip(pool, d) => lock(&self.trips).push((pool.clone(), *d)),
            Series::Queued(_) => {}
        }
    }

    fn depth(&self, pool: &str, depth: i64) {
        let mut depths = lock(&self.depths);
        let before = depths.insert(pool.to_owned(), depth).unwrap_or(0);
        *lock(&self.queue_depth) += depth - before;
        if depth > before {
            *lock(&self.queue_parks) += 1;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Series {
    /// The series `key` names, when it is one of the walk's families.
    fn of(key: &metrics::Key) -> Option<Self> {
        let label = |name: &str| {
            key.labels()
                .find(|l| l.key() == name)
                .map(|l| l.value().to_owned())
                .unwrap_or_default()
        };
        let member = || {
            let lane = label("lane");
            DestinationId::new(lane.parse().unwrap_or_else(|_| {
                panic!("the harness names each member by its index, got the lane {lane:?}")
            }))
        };
        Some(match key.name() {
            crate::telemetry::UPSTREAM_ATTEMPTS_TOTAL => Series::Attempt(label("pool"), member()),
            crate::telemetry::UPSTREAM_FAILURES_TOTAL => {
                Series::Failure(label("pool"), member(), label("disposition"))
            }
            crate::snapshot::FAILOVERS_TOTAL => Series::Failover(label("pool"), label("reason")),
            crate::snapshot::BREAKER_TRIPS_TOTAL => Series::Trip(label("pool"), member()),
            crate::snapshot::MEMBER_SET_QUEUED => Series::Queued(label("pool")),
            _ => return None,
        })
    }
}

impl metrics::CounterFn for Counted {
    fn increment(&self, by: u64) {
        for _ in 0..by {
            self.0.counted(&self.1);
        }
    }
    fn absolute(&self, _: u64) {
        panic!("the walk's counters only count up: {:?}", self.1);
    }
}

impl metrics::GaugeFn for Counted {
    fn increment(&self, _: f64) {
        panic!("the depth gauge is set, never stepped: {:?}", self.1);
    }
    fn decrement(&self, _: f64) {
        panic!("the depth gauge is set, never stepped: {:?}", self.1);
    }
    fn set(&self, value: f64) {
        let Series::Queued(pool) = &self.1 else {
            panic!("only the depth is a gauge: {:?}", self.1);
        };
        let depth = format!("{value}")
            .parse::<i64>()
            .unwrap_or_else(|_| panic!("a depth is a whole count, got {value}"));
        self.0.depth(pool, depth);
    }
}

impl Recording {
    fn counted(&self, key: &metrics::Key) -> Option<Arc<Counted>> {
        Series::of(key).map(|series| Arc::new(Counted(Arc::clone(&self.0), series)))
    }
}

impl metrics::Recorder for Recording {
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
        self.counted(key)
            .map_or_else(metrics::Counter::noop, metrics::Counter::from_arc)
    }
    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        self.counted(key)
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

/// One answering piece a scripted far end sends: the status class, the exact number and the wait
/// it asked for, on the answer's first piece; its body bytes.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: Option<WireStatusClass>,
    pub code: Option<WireStatus>,
    pub fault: Option<WireFault>,
    pub retry_after: Option<u64>,
    pub body: &'static str,
}

/// What one member's far end does when the walk opens a connection to it.
#[derive(Clone, Debug)]
pub enum Script {
    /// Answer with these pieces, then complete.
    Frames(Vec<Reply>),
    /// Refuse the open.
    DialError(ConnError),
    /// Open and then say nothing at all — the hang the per-attempt cap detects.
    Hang,
    /// Answer with a first piece and then drop the connection before the answer completes.
    Truncated(Reply),
    /// Answer with these pieces, `step_ms` of the runtime's time apart (the first one `step_ms`
    /// after the open): the trickle a far end produces when it sends just enough to look alive.
    /// `complete` ends the answer with its last piece; otherwise it never ends.
    Drip {
        replies: Vec<Reply>,
        step_ms: u64,
        complete: bool,
    },
}

pub fn frame(status: Option<WireStatusClass>, body: &'static str) -> Reply {
    let fault = match status {
        Some(WireStatusClass::FarEndFault) => Some(WireFault::Transient),
        Some(WireStatusClass::CallerFault) => Some(WireFault::Caller),
        _ => None,
    };
    frame_with_upstream(status, None, fault, None, body)
}

pub fn frame_with_upstream(
    status: Option<WireStatusClass>,
    code: Option<WireStatus>,
    fault: Option<WireFault>,
    retry_after: Option<u64>,
    body: &'static str,
) -> Reply {
    Reply {
        status,
        code,
        fault,
        retry_after,
        body,
    }
}

pub fn ok_frames() -> Vec<Reply> {
    vec![
        frame(Some(WireStatusClass::Success), "head"),
        frame(Some(WireStatusClass::Success), "end"),
    ]
}

/// What a read gets once a connection's scripted pieces are spent.
#[derive(Clone, Copy, Debug)]
enum Tail {
    /// Nothing more, ever (the answer completed, or the far end hangs).
    Silent,
    /// The connection drops.
    Reset,
}

struct Answer {
    pieces: VecDeque<(Piece, Vec<u8>, Option<tokio::time::Instant>)>,
    tail: Tail,

    timer: Option<(tokio::time::Instant, Pin<Box<tokio::time::Sleep>>)>,
}

fn body_piece(reply: &Reply) -> (Piece, Vec<u8>) {
    (
        Piece {
            kind: PieceKind::Body,
            stream: StreamId(0),
            len: reply.body.len(),
            end: false,
            status: reply.status,
            status_code: reply.code.as_ref().map(|c| c.code),
            status_namespace: reply.code.as_ref().map(|c| c.namespace.to_string().into()),
            retry_after_secs: reply.retry_after,
            fault: reply.fault,
            reason: None,
            declared_len: None,
        },
        reply.body.as_bytes().to_vec(),
    )
}

fn completion() -> (Piece, Vec<u8>) {
    (
        Piece {
            kind: PieceKind::Completion,
            stream: StreamId(0),
            len: 0,
            end: true,
            status: None,
            status_code: None,
            status_namespace: None,
            retry_after_secs: None,
            fault: None,
            reason: None,
            declared_len: None,
        },
        Vec::new(),
    )
}

/// A connection table whose far ends answer from a per-lane script (the target's host is
/// `<lane>.test`), recording every open.
#[derive(Default)]
pub struct TestConns {
    scripts: Mutex<HashMap<String, Script>>,
    /// Every open, in order: the lane it reached and the attempt cap it was handed, ms.
    pub opened: Mutex<Vec<(String, u64)>>,
    /// Where the body each open was handed lies: the same address is the same allocation.
    pub bodies_at: Mutex<Vec<usize>>,
    live: Mutex<HashMap<u64, Answer>>,
    next: AtomicU64,
    pub closed: AtomicU64,
    /// The test clock, moved on to the runtime's time at every read, so the far end's reading after a read is the
    /// read's own time.
    clock: Mutex<Option<Moved>>,
}

impl TestConns {
    pub fn new() -> Self {
        Self::default()
    }

    /// Keep `clock` on the runtime's time at every read.
    pub fn follow(&self, clock: &TestClock) {
        *self.clock.lock().unwrap_or_else(|e| e.into_inner()) = Some(clock.moved.clone());
    }

    pub fn script(&self, lane: &str, script: Script) {
        self.scripts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(lane.to_string(), script);
    }

    pub fn dialled(&self) -> Vec<String> {
        self.opened
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(lane, _)| lane.clone())
            .collect()
    }

    fn open(
        &self,
        _: InstanceId,
        _: busbar_contract::conn::NeedId,
        d: &OpenDesc<'_>,
    ) -> Result<ConnId, ConnError> {
        let lane = d
            .target
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .and_then(|h| h.strip_suffix(".test"))
            .unwrap_or_default()
            .to_string();
        self.opened
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((lane.clone(), d.timeout_ms));
        self.bodies_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(d.body.as_ptr() as usize);
        let script = self
            .scripts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&lane)
            .cloned()
            .unwrap_or_else(|| Script::Frames(ok_frames()));
        let now = tokio::time::Instant::now();
        let at = |p: (Piece, Vec<u8>), due: Option<tokio::time::Instant>| (p.0, p.1, due);
        let (pieces, tail) = match script {
            Script::DialError(e) => return Err(e),
            Script::Frames(replies) => {
                let mut pieces: VecDeque<_> =
                    replies.iter().map(|r| at(body_piece(r), None)).collect();
                pieces.push_back(at(completion(), None));
                (pieces, Tail::Silent)
            }
            Script::Hang => (VecDeque::new(), Tail::Silent),
            Script::Truncated(first) => {
                (VecDeque::from([at(body_piece(&first), None)]), Tail::Reset)
            }
            Script::Drip {
                replies,
                step_ms,
                complete,
            } => {
                let mut due = now;
                let mut pieces = VecDeque::new();
                for r in &replies {
                    due += Duration::from_millis(step_ms);
                    pieces.push_back(at(body_piece(r), Some(due)));
                }
                if complete {
                    pieces.push_back(at(completion(), Some(due)));
                }
                (pieces, Tail::Silent)
            }
        };
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        self.live.lock().unwrap_or_else(|e| e.into_inner()).insert(
            id,
            Answer {
                pieces,
                tail,
                timer: None,
            },
        );
        Ok(ConnId(id))
    }

    fn close(&self, _: InstanceId, conn: ConnId) -> Result<(), ConnError> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn.0);
        self.closed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn poll_read_fields(
        &self,
        _: InstanceId,
        conn: ConnId,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        fields: &mut busbar_contract::secure::SecureVec,
    ) -> Poll<Result<Piece, ConnError>> {
        if let Some(clock) = self
            .clock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            clock.sync();
        }
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let Some(answer) = live.get_mut(&conn.0) else {
            return Poll::Ready(Err(ConnError::Closed));
        };
        let Some(due) = answer.pieces.front().map(|p| p.2) else {
            return match answer.tail {
                Tail::Silent => Poll::Pending,
                Tail::Reset => Poll::Ready(Err(ConnError::Closed)),
            };
        };
        if let Some(due) = due {
            if tokio::time::Instant::now() < due {
                if answer.timer.as_ref().map(|(at, _)| *at) != Some(due) {
                    answer.timer = Some((due, Box::pin(tokio::time::sleep_until(due))));
                }
                if let Some((_, timer)) = answer.timer.as_mut() {
                    if timer.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
            }
        }
        let Some((piece, bytes, _)) = answer.pieces.pop_front() else {
            return Poll::Pending;
        };
        if piece.kind == PieceKind::Fields && bytes.len() > buf.len() {
            *fields = bytes.into();
        } else {
            buf[..bytes.len()].copy_from_slice(&bytes);
        }
        Poll::Ready(Ok(piece))
    }

    /// The walk's connection calls over this table, as the root builds them over the connector.
    /// The table states no framer defaults, no failure cause, no message kind and no close code,
    /// and refuses an open that requires connection security; an owned head is lent to the open
    /// as its fields.
    pub fn egress_conns(self: &Arc<Self>) -> Arc<crate::plane_driver::EgressConns> {
        let (open, read, close) = (Arc::clone(self), Arc::clone(self), Arc::clone(self));
        Arc::new(crate::plane_driver::EgressConns {
            locate_head: Box::new(
                |_: InstanceId, _: busbar_contract::conn::NeedId, _: &str, _: u64, _: u32| {
                    Ok((busbar_contract::conn::HeadDefaults::default(), None))
                },
            ),
            open_owned: Box::new(
                move |caller: InstanceId,
                      (need, _): (busbar_contract::conn::NeedId, u32),
                      desc: &OpenDesc<'_>,
                      head: busbar_contract::conn::OwnedHead,
                      require_secure: bool,
                      _: Option<&Arc<busbar_contract::conn::LocatedTarget>>| {
                    if require_secure {
                        return Err(ConnError::AuthRefused);
                    }
                    let fields = head.view();
                    open.open(
                        caller,
                        need,
                        &OpenDesc {
                            fields: &fields,
                            ..desc.clone()
                        },
                    )
                },
            ),
            write: Box::new(|_: InstanceId, _: ConnId, bytes: &[u8], _: bool, _: bool| {
                Ok(bytes.len())
            }),
            write_empty_message: Box::new(|_, _, _| Ok(0)),
            poll_read_fields: Box::new(move |caller, conn, cx, buf, fields| {
                read.poll_read_fields(caller, conn, cx, buf, fields)
            }),
            failed_before_send: Box::new(|_, _| false),
            failure_cause: Box::new(|_: InstanceId, _: ConnId| None),
            message_text: Box::new(|_: InstanceId, _: ConnId| None),
            close_code: Box::new(|_: InstanceId, _: ConnId| None),
            close: Box::new(move |caller: InstanceId, conn: ConnId| close.close(caller, conn)),
        })
    }
}
