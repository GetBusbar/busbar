// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The seams this unit is bound to, and nothing behind them.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;

use busbar_contract::caps::{Pass, Route};
use foldhash::HashMap;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

/// Which member of the verified set a call is about.
pub use busbar_contract::dest::DestinationId;

/// The one boxed future this crate's ports return.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a member cannot take a request right now.
///
/// This is the taxonomy every consumer in this crate speaks: selection excludes on it, the
/// least-bad terminal ranks on it, the wait terminal decides whether waiting could ever help from
/// it, and the shed's retry hint is computed from it. One list, so those five can never disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// Administratively down. Does not recover without a configuration change.
    Dead,
    /// The destination's lifetime request budget is spent. Does not recover.
    BudgetExhausted,
    /// The breaker is open, or a closed cell is still inside a pending cooldown. `until` is exact.
    BreakerOpen {
        /// When the cooldown ends, in whole seconds since the epoch.
        until: u64,
    },
    /// A peer holds the single-flight recovery probe. Resolves within one request.
    ProbeInFlight,
    /// Every concurrency permit is held. This is the only reason that waiting can cure, which is
    /// why the wait terminal tests for it by name.
    AtCapacity {
        /// An estimate of when a permit frees, where there is a basis for one.
        drain_hint_ms: Option<u64>,
    },
}

impl Unavailable {
    /// The stable name of this reason, for a diagnostic an operator reads.
    #[must_use]
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::Dead => "dead",
            Self::BudgetExhausted => "budget_exhausted",
            Self::BreakerOpen { .. } => "breaker_open",
            Self::ProbeInFlight => "probe_in_flight",
            Self::AtCapacity { .. } => "at_capacity",
        }
    }
}

/// What a successful admission hands over, what one attempt meant to the destination's breaker,
pub use busbar_kernel_breaker::port::Classified;
pub use busbar_kernel_breaker::{Admit, AttemptOutcome, Outcome, ProbeDispatch, ReportedHardDown};

/// What the upstream said, as the classifier reads it.
///
/// The transport's own class of the frame (the fee leg, which also tells a success from a failure),
/// its fault reading of the answer for the breaker, the upstream's numbered status in the numbering
/// that spelled it, and the wait the upstream asked for. THE BREAKER CLASSIFIES FROM THE FAULT
/// READING ALONE and never reads `code` (the kernel names no protocol); what a given code means to
/// the breaker is the transport's own declared table, read on the transport's side of the frame.
/// `code` crosses for provenance; retry policy reads the semantic fault instead of protocol numbers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpstreamStatus {
    /// The transport's own class of the frame, where it carries one.
    pub class: Option<busbar_contract::transport::wire::WireStatusClass>,
    /// The transport's fault reading of the answer, where it states one (`None` is read as the
    /// caller's). With no class and no reading at all, no answer came.
    pub fault: Option<busbar_contract::transport::wire::WireFault>,
    /// The upstream's numeric status AND the numbering that spelled it, where the transport
    /// reports one, carried across from the frame exactly as the transport named it. Never read by
    /// the breaker.
    pub code: Option<busbar_contract::transport::wire::WireStatus>,
    /// The wait the upstream asked for, in seconds.
    pub retry_after: Option<u64>,
}

/// Where a classified failure sends the request next: the contract's disposition, which the
pub use busbar_contract::upstream::Disposition;

/// `// contract:` the breaker unit, as this unit needs it.
pub trait Breaker: Send + Sync {
    /// Mutating admission: win or lose the single-flight probe on this cell. This call can transfer probe ownership.
    fn try_admit(
        &self,
        set: &str,
        destination: DestinationId,
        now: u64,
    ) -> Result<Admit, Unavailable>;

    /// Side-effect-free reason this member cannot admit now, or `None` if it is ready.
    fn unavailable(
        &self,
        set: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> Option<Unavailable>;

    /// Side-effect-free: could this cell take a request right now? The ordering filter.
    fn ready(&self, set: &str, destination: DestinationId, now: u64, token: &Pass<Route>) -> bool;

    /// Side-effect-free: is this destination enabled and within its lifetime budget?
    fn admissible(&self, destination: DestinationId) -> bool;

    /// Side-effect-free: how many whole seconds of genuine cooldown this cell has left, or zero.
    fn cooldown_remaining(
        &self,
        set: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> u64;

    /// Turn one upstream answer into a disposition and a breaker outcome.
    fn classify(&self, destination: DestinationId, status: UpstreamStatus) -> Classified;

    /// Record what one attempt meant. Returns true only on a fresh logical trip — which the caller reports once.
    fn observe(
        &self,
        set: &str,
        destination: DestinationId,
        outcome: Outcome,
        now: u64,
        token: &Pass<Route>,
    ) -> bool;

    /// [`Self::observe`] of an outcome the PLANE read, with the reason its reading states.
    fn observe_stated(
        &self,
        set: &str,
        destination: DestinationId,
        outcome: Outcome,
        reason: Option<&str>,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        let _ = reason;
        self.observe(set, destination, outcome, now, token)
    }

    /// Record an organic attempt with its admission's probe epoch.
    fn observe_attempt(
        &self,
        member_set: &str,
        destination: DestinationId,
        attempt: AttemptOutcome<'_>,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        self.observe_stated(
            member_set,
            destination,
            attempt.outcome,
            attempt.reason,
            now,
            token,
        )
    }

    /// A non-success answer judged and recorded: [`Self::classify`], then observe the classified outcome.
    fn judge(
        &self,
        set: &str,
        destination: DestinationId,
        status: UpstreamStatus,
        now: u64,
        token: &Pass<Route>,
    ) -> (Classified, bool) {
        let classified = self.classify(destination, status);
        let tripped = self.observe(set, destination, classified.outcome, now, token);
        (classified, tripped)
    }

    /// Side-effect-free: when the breaker began suppressing `destination` in ANY cell, in
    /// Unix seconds the suppression began, 0 when unknown (restored from a snapshot); `None`
    /// while no cell suppresses. Readiness states it as when the last usable lane went down.
    fn suppressed_since(&self, destination: DestinationId, now: u64) -> Option<u64>;

    /// Side-effect-free: whether the breaker suppresses `destination` in ANY cell — the health
    /// prober's trigger, read from [`Self::suppressed_since`].
    fn suppressing(&self, destination: DestinationId, now: u64) -> bool {
        self.suppressed_since(destination, now).is_some()
    }

    /// Side-effect-free: the reason the last hard-down of `destination` stated, in the plane's
    /// own words ([`Self::observe_stated`]); `None` while no hard-down stated one. A breaker that
    /// keeps no reason reads none.
    fn hard_down_reason(&self, destination: DestinationId) -> Option<String> {
        let _ = destination;
        None
    }

    /// Current reported hard-down causes for a member set and its destination. Older breaker
    /// implementations can continue supplying their diagnostic through `hard_down_reason`.
    fn reported_hard_down(&self, _set: &str, destination: DestinationId) -> ReportedHardDown {
        let reported = self.hard_down_reason(destination).is_some();
        ReportedHardDown {
            member_set: reported,
            destination: reported,
        }
    }

    /// THE NOT-TRUSTED HOLD (PM decision on OWNER RULING 6): a member's far end was refused at its
    /// handshake as not the destination configured, dialled for member set `set` at `now`. The member is
    /// held out of `set` under its own reason for the breaker's cooldown, never as a fault, and the hold
    /// closes itself (one re-dial per cooldown; one that serves lifts it). Cold: only a refusal calls it.
    /// A breaker that keeps no hold places none.
    fn hold_untrusted(&self, set: &str, destination: DestinationId, now: u64) {
        let _ = (set, destination, now);
    }

    /// Side-effect-free: whether `destination` is held out of member set `set` as not trusted
    /// ([`Self::hold_untrusted`]). A breaker that keeps no hold holds none.
    fn held_untrusted(&self, set: &str, destination: DestinationId) -> bool {
        let _ = (set, destination);
        false
    }

    /// A health probe's answer, already classified, recorded on every cell of the destination.
    fn probed(&self, destination: DestinationId, outcome: Outcome, now: u64, token: &Pass<Route>);

    /// Report a background probe with the boundary captured before its plane exchange.
    fn probed_after(
        &self,
        destination: DestinationId,
        outcome: Outcome,
        now: u64,
        token: &Pass<Route>,
        _dispatch: ProbeDispatch,
    ) {
        self.probed(destination, outcome, now, token);
    }

    /// Release a probe that was won but never dispatched. Owner-checked against the epoch granted to that owner.
    fn release_probe(&self, set: &str, destination: DestinationId, epoch: u64, now: u64);

    /// Spend one unit of the destination's lifetime request budget. Returns true when it took a unit that was left; only such a unit is refunded.
    fn spend_budget(&self, destination: DestinationId) -> bool;

    /// Give back one unit spent by a delivery that then failed to complete. Refund only a previously debited unit.
    fn refund_budget(&self, destination: DestinationId);

    /// Fold one answered attempt's time to its answer head (microseconds) into `destination`'s
    /// [`HeadTime`]. A breaker that keeps no head times records nothing.
    fn record_head_time(&self, destination: DestinationId, micros: u64) {
        let _ = (destination, micros);
    }

    /// Side-effect-free: `destination`'s average time to its answer head, in milliseconds (what the
    /// ordering hooks read as `latency_ms`). `None` before its first answer, or from a breaker that
    /// keeps no head times.
    fn head_time_ms(&self, destination: DestinationId) -> Option<f64> {
        let _ = destination;
        None
    }

    /// Side-effect-free: `destination`'s p95 time to its answer head over its recent answers, in
    /// whole milliseconds rounded up ([`HeadTime::p95_ms`]); read only for a hook that declared it.
    /// `None` before its first answer, or from a breaker that keeps no head times.
    fn head_time_p95_ms(&self, destination: DestinationId) -> Option<u64> {
        let _ = destination;
        None
    }

    /// Side-effect-free: what is left of `destination`'s lifetime request budget, read from the
    /// in-memory budget [`Self::spend_budget`] spends (one atomic load; no store read, no lock).
    /// `None` for an unlimited destination, or from a breaker that keeps no budgets.
    fn budget_remaining(&self, destination: DestinationId) -> Option<i64> {
        let _ = destination;
        None
    }

    /// Side-effect-free: `destination`'s standing in member set `set` at `now`, ONE reading of its
    /// cell for the opt-in candidate signals a hook declared: its breaker state when `state`, its
    /// recent error rate when `error_rate`. A breaker that keeps no cells reads nothing.
    fn member_reading(
        &self,
        set: &str,
        destination: DestinationId,
        now: u64,
        state: bool,
        error_rate: bool,
    ) -> MemberReading {
        let _ = (set, destination, now, state, error_rate);
        MemberReading::default()
    }
}

/// One member's cell in a member set, as the walk's breaker reads it for the ordering hooks'
/// opt-in signals ([`Breaker::member_reading`]): only what a hook declared is read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MemberReading {
    /// `closed` | `open` | `half_open`.
    pub state: Option<&'static str>,
    /// Errors over outcomes in the recent window; `None` with no outcome in it.
    pub error_rate: Option<f64>,
}

/// The weight of the newest sample in a [`HeadTime`]: 1.5.5's lane latency weight (v1.5.5
/// crates/busbar/src/store/in_memory/mod.rs:213).
const HEAD_TIME_WEIGHT: f64 = 0.2;

/// How many recent answers a [`HeadTime`] keeps for its p95: a bounded sample.
const HEAD_SAMPLES: usize = 32;

/// ONE MEMBER'S TIME TO ITS ANSWER HEAD: a moving average in ONE atomic (an `f64`'s bits; 0 = no
/// sample), folded on each answered attempt as 1.5.5 folded its lane's (v1.5.5
/// crates/busbar/src/proxy/engine/mod.rs:2158), beside a bounded ring of its last
/// [`HEAD_SAMPLES`] answers (whole milliseconds rounded up; 0 = an empty slot), written only for a
/// generation that holds a hook declaring the p95 (decided when it is assembled) and assembled
/// into the p95 only when such a hook asks. No lock, no retry and no allocation on either side.
#[derive(Debug, Default)]
pub struct HeadTime {
    average: AtomicU64,
    recent: [AtomicU32; HEAD_SAMPLES],
    next: AtomicU32,
}

impl HeadTime {
    /// Fold one sample, in microseconds (a zero reading counts as one: an answer took some time):
    /// ONE relaxed load and ONE relaxed store of the average, lossy under a race (two answers
    /// folded at once keep one of them, as an average of recent times may), and, when `sampled`
    /// (the generation holds a hook declaring the p95), one slot of the ring.
    pub fn record(&self, micros: u64, sampled: bool) {
        let micros = micros.max(1);
        if sampled {
            let whole_ms = u32::try_from(micros.div_ceil(1000)).unwrap_or(u32::MAX);
            let slot = self.next.fetch_add(1, Ordering::Relaxed) as usize % HEAD_SAMPLES;
            self.recent[slot].store(whole_ms, Ordering::Relaxed);
        }
        let sample = micros as f64 / 1000.0;
        let bits = self.average.load(Ordering::Relaxed);
        let next = if bits == 0 {
            sample
        } else {
            HEAD_TIME_WEIGHT * sample + (1.0 - HEAD_TIME_WEIGHT) * f64::from_bits(bits)
        };
        self.average.store(next.to_bits(), Ordering::Relaxed);
    }

    /// The average in milliseconds; `None` before the first sample.
    #[must_use]
    pub fn average_ms(&self) -> Option<f64> {
        let bits = self.average.load(Ordering::Relaxed);
        (bits != 0).then(|| f64::from_bits(bits))
    }

    /// The p95 of the recent answers held, in whole milliseconds rounded up (the nearest-rank
    /// p95, on a copy on the stack); `None` before the first sample.
    #[must_use]
    pub fn p95_ms(&self) -> Option<u64> {
        let mut held = [0u32; HEAD_SAMPLES];
        let mut n = 0;
        for slot in &self.recent {
            let ms = slot.load(Ordering::Relaxed);
            if ms != 0 {
                held[n] = ms;
                n += 1;
            }
        }
        if n == 0 {
            return None;
        }
        let held = &mut held[..n];
        held.sort_unstable();
        let rank = (n * 95).div_ceil(100);
        Some(u64::from(held[rank.saturating_sub(1)]))
    }
}

/// Concurrency shared by every serving generation of one configured catalog member.
#[derive(Debug)]
pub struct MemberSlots {
    state: std::sync::Mutex<SlotCounts>,
    queue: tokio::sync::Mutex<()>,
    changed: tokio::sync::Notify,
    /// The free slots, published under the counts' lock by every change to the limit or the slots
    /// in use, so a reader of them takes no lock.
    free: AtomicUsize,
}

#[derive(Debug)]
struct SlotCounts {
    limit: usize,
    used: usize,
    waiting: usize,
}

impl MemberSlots {
    /// Create the member's first generation of slots.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(SlotCounts {
                limit,
                used: 0,
                waiting: 0,
            }),
            queue: tokio::sync::Mutex::new(()),
            changed: tokio::sync::Notify::new(),
            free: AtomicUsize::new(limit),
        }
    }

    fn counts(&self) -> std::sync::MutexGuard<'_, SlotCounts> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish the free slots of `state` (held under the counts' lock).
    fn publish(&self, state: &SlotCounts) {
        self.free
            .store(state.limit.saturating_sub(state.used), Ordering::Relaxed);
    }

    /// Publish a new limit. Existing streams retain their slots until completion.
    pub fn set_limit(&self, limit: usize) {
        {
            let mut state = self.counts();
            state.limit = limit;
            self.publish(&state);
        }
        self.changed.notify_one();
    }

    /// Free slots under the published limit: one atomic read, no lock.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.free.load(Ordering::Relaxed)
    }

    /// Acquire immediately without passing a queued waiter.
    pub fn try_acquire(self: &Arc<Self>) -> Result<MemberSlot, tokio::sync::TryAcquireError> {
        let mut state = self.counts();
        if state.waiting != 0 || state.used >= state.limit {
            return Err(tokio::sync::TryAcquireError::NoPermits);
        }
        state.used += 1;
        self.publish(&state);
        Ok(MemberSlot(Arc::clone(self)))
    }

    async fn acquire(self: Arc<Self>) -> MemberSlot {
        struct Waiting<'a>(&'a MemberSlots);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.counts().waiting -= 1;
            }
        }

        self.counts().waiting += 1;
        let _registered = Waiting(&self);
        let _turn = self.queue.lock().await;
        loop {
            {
                let mut state = self.counts();
                if state.used < state.limit {
                    state.used += 1;
                    self.publish(&state);
                    return MemberSlot(Arc::clone(&self));
                }
            }
            self.changed.notified().await;
        }
    }
}

/// One charged slot, retained through the lifetime of the streamed answer.
#[derive(Debug)]
pub struct MemberSlot(Arc<MemberSlots>);

impl Drop for MemberSlot {
    fn drop(&mut self) {
        {
            let mut state = self.0.counts();
            state.used -= 1;
            self.0.publish(&state);
        }
        self.0.changed.notify_one();
    }
}

#[derive(Debug)]
enum Slots {
    Fixed(Arc<Semaphore>),
    Shared(Arc<MemberSlots>),
}

#[derive(Debug)]
enum Held {
    Fixed { _permit: OwnedSemaphorePermit },
    Shared { _permit: MemberSlot },
}

/// A held concurrency slot on one member.
///
/// Dropping it frees the slot. It is held for the whole life of a streamed answer and dropped on
/// every failure, which is why it is passed by value into the attempt and never borrowed.
#[derive(Debug)]
#[must_use = "a permit that is dropped immediately frees the slot the attempt was about to use"]
pub struct Permit {
    destination: DestinationId,
    /// `None` for a member with no limit.
    _held: Option<Held>,
}

impl Permit {
    /// Which member the slot is on.
    #[must_use]
    pub fn destination(&self) -> DestinationId {
        self.destination
    }
}

/// THE MEMBERS' CONCURRENCY PERMITS: a member with a `max_concurrent` holds that many slots, handed
/// out first come, first served (a freed slot goes to the longest waiter, once); a member with none
/// is never at capacity.
#[derive(Debug, Default)]
pub struct MemberPermits {
    limits: HashMap<DestinationId, Slots>,
}

/// A pending slot acquisition of a wait-for-any.
type Wait = Pin<Box<dyn Future<Output = Result<Held, AcquireError>> + Send>>;

impl MemberPermits {
    /// The limited members' slots, each shared with the sealed catalog that sized it.
    #[must_use]
    pub fn new(limits: impl IntoIterator<Item = (DestinationId, Arc<Semaphore>)>) -> Self {
        let mut held = HashMap::default();
        held.extend(
            limits
                .into_iter()
                .map(|(d, slots)| (d, Slots::Fixed(slots))),
        );
        Self { limits: held }
    }

    /// Route destinations to the member accounts shared by serving generations.
    #[must_use]
    pub fn shared(limits: impl IntoIterator<Item = (DestinationId, Arc<MemberSlots>)>) -> Self {
        Self {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "construction, not per request: built once per plane seat (busbar root egress_of) and the collected map is the returned MemberPermits"
                )
            )]
            limits: limits
                .into_iter()
                .map(|(d, slots)| (d, Slots::Shared(slots)))
                .collect(),
        }
    }

    /// Side-effect-free: the member's free slots now, one atomic read; `None` = the member has no
    /// limit and is never at capacity.
    #[must_use]
    pub fn available(&self, destination: DestinationId) -> Option<usize> {
        match self.limits.get(&destination)? {
            Slots::Fixed(slots) => Some(slots.available_permits()),
            Slots::Shared(slots) => Some(slots.available_permits()),
        }
    }

    fn slot(destination: DestinationId, held: Option<Held>) -> Permit {
        Permit {
            destination,
            _held: held,
        }
    }

    /// Take a slot on this member if one is free. Never blocks: the pick path holds no unbounded
    /// wait.
    pub fn try_acquire(&self, destination: DestinationId) -> Option<Permit> {
        match self.limits.get(&destination) {
            None => Some(Self::slot(destination, None)),
            Some(Slots::Fixed(slots)) => Arc::clone(slots)
                .try_acquire_owned()
                .ok()
                .map(|held| Self::slot(destination, Some(Held::Fixed { _permit: held }))),
            Some(Slots::Shared(slots)) => slots
                .try_acquire()
                .ok()
                .map(|held| Self::slot(destination, Some(Held::Shared { _permit: held }))),
        }
    }

    /// Wait for a slot to free on any of these members, in arrival order, resolving to `None` only
    /// when no named member can ever free one.
    pub fn acquire_any<'a>(
        &'a self,
        destinations: &'a [DestinationId],
    ) -> BoxFut<'a, Option<(DestinationId, Permit)>> {
        if let Some(free) = destinations.iter().find(|d| !self.limits.contains_key(d)) {
            let free = *free;
            return Box::pin(std::future::ready(Some((free, Self::slot(free, None)))));
        }
        let mut waits = self.waits(destinations);
        Box::pin(std::future::poll_fn(move |cx| {
            let mut i = 0;
            while i < waits.len() {
                match waits[i].1.as_mut().poll(cx) {
                    Poll::Ready(Ok(held)) => {
                        let d = waits[i].0;
                        return Poll::Ready(Some((d, Self::slot(d, Some(held)))));
                    }
                    Poll::Ready(Err(_)) => {
                        drop(waits.swap_remove(i));
                    }
                    Poll::Pending => i += 1,
                }
            }
            if waits.is_empty() {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        }))
    }

    /// A wait-for-any's pending acquisitions: one per limited destination, in the given order,
    /// built when the walk has to queue (every named member is at capacity).
    fn waits(&self, destinations: &[DestinationId]) -> Vec<(DestinationId, Wait)> {
        let mut waits = Vec::with_capacity(destinations.len());
        for d in destinations {
            if let Some(slots) = self.limits.get(d) {
                let wait: Wait = match slots {
                    Slots::Fixed(slots) => {
                        let slots = Arc::clone(slots);
                        Box::pin(async move {
                            Ok(Held::Fixed {
                                _permit: slots.acquire_owned().await?,
                            })
                        })
                    }
                    Slots::Shared(slots) => {
                        let slots = Arc::clone(slots);
                        Box::pin(async move {
                            Ok(Held::Shared {
                                _permit: slots.acquire().await,
                            })
                        })
                    }
                };
                waits.push((*d, wait));
            }
        }
        waits
    }
}

/// One dispatch, as the journal records it before the dial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dispatched {
    /// Which leg of the route plan this is.
    pub leg: u8,
    /// Which attempt of the walk this is, counted from one.
    pub attempt: u32,
    /// Which member set cell the attempt is recorded against: the member set's own shared name.
    pub member_set: busbar_contract::kept::Text,
    /// Which member of the verified set is being dialled.
    pub destination: DestinationId,
    /// The lane being dialled: the member's own lane key (its member set name, `plane<SEP>member`),
    /// shared with the member set (no copy). `None` only for a dial with no member behind it.
    pub lane: Option<busbar_contract::kept::Text>,
    /// The unit the walk serves: the record is written under that unit's facts.
    pub unit: busbar_contract::UnitKey,
}

/// `// contract:` the write-ahead journal, as the attempt needs it.
pub trait Journal: Send + Sync {
    /// Record that a dispatch is about to happen, and do not return until it is durable.
    fn dispatched(&self, record: &Dispatched) -> Result<(), DurabilityUnavailable>;

    /// Record that a dispatch which was journaled never produced an answer. The design requires an
    fn abandoned(&self, record: &Dispatched);
}

/// The journal could not make the record durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurabilityUnavailable;

impl std::fmt::Display for DurabilityUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the dispatch record could not be made durable")
    }
}

impl std::error::Error for DurabilityUnavailable {}

/// THE LABELS A PLANE STATED for one attempt's counters (its member-set and lane metric labels
/// on `OnPieceOut`): each `None` where it stated none. Words, never trusted: the counters take a
/// stated word only from the bound their implementation holds, and keep their own otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatedLabels {
    /// The member-set label the plane stated (the counter keeps its pinned label name).
    pub member_set: Option<String>,
    /// The `lane` label the plane stated.
    pub lane: Option<String>,
}

/// The disposition labels, verbatim.
pub mod disposition {
    use busbar_contract::upstream::Disposition;
    /// A transient upstream failure.
    pub const TRANSIENT: &str = Disposition::TransientUpstream.label();
    /// The per-attempt cap fired before response headers arrived.
    pub const ATTEMPT_TIMEOUT: &str = "attempt_timeout";
    /// A definitive signal about the shared destination.
    pub const HARD_DOWN: &str = Disposition::HardDown.label();
    /// The member refused the request for its size: not the member's fault, the walk continues. The
    /// label's bytes are the metric exposition's and never change.
    pub const CONTEXT_LENGTH: &str = Disposition::ContextLength.label();
}

/// The network failure labels the breaker records against, verbatim.
pub mod net {
    /// A connection that could not be made.
    pub const CONNECT: &str = "connect";
    /// A deadline that expired.
    pub const TIMEOUT: &str = "timeout";
    /// The operator's egress proxy failed or refused the tunnel: the member was never reached and is not
    /// charged.
    pub const PROXY: &str = "proxy";
    /// The far end was not the destination configured (its key moved from its pin, its certificate does
    /// not name the host, or it chains to no root the destination trusts): a possible interception, never an outage. The member is not charged; the unit,
    /// once no member serves it, is refused not trusted.
    pub const UNTRUSTED: &str = "untrusted";
}

#[cfg(test)]
mod member_slot_reload_tests {
    use super::MemberSlots;
    use std::sync::Arc;

    #[test]
    fn lowering_the_limit_charges_streams_until_each_completes() {
        let old = Arc::new(MemberSlots::new(2));
        let one = old.try_acquire().unwrap();
        let two = old.try_acquire().unwrap();
        let next = Arc::clone(&old);
        next.set_limit(1);
        drop(one);
        assert!(next.try_acquire().is_err());
        drop(two);
        let current = next.try_acquire().unwrap();
        assert!(old.try_acquire().is_err());
        next.set_limit(2);
        assert!(old.try_acquire().is_ok());
        drop(current);
    }
}

#[cfg(test)]
mod head_time_tests {
    use super::{HeadTime, HEAD_SAMPLES};

    #[test]
    fn the_p95_is_the_nearest_rank_of_the_recent_answers_in_whole_milliseconds_rounded_up() {
        let head = HeadTime::default();
        assert_eq!((head.average_ms(), head.p95_ms()), (None, None));
        head.record(1, true);
        assert_eq!(head.p95_ms(), Some(1), "a microsecond rounds up to one");
        for ms in 1..=20u64 {
            head.record(ms * 1000, true);
        }
        // 21 samples: 1, 1..=20; the nearest rank of p95 is the 20th of 21.
        assert_eq!(head.p95_ms(), Some(19));
        // The ring holds the last answers only: a burst of slow ones displaces them all.
        for _ in 0..HEAD_SAMPLES {
            head.record(500_000, true);
        }
        assert_eq!(head.p95_ms(), Some(500));
    }
}

#[cfg(test)]
mod head_time_unsampled_tests {
    use super::HeadTime;

    /// 1B (11:45) CHANGE c1: a generation with no hook declaring the p95 writes no slot of the
    /// ring, and the average is still kept.
    #[test]
    fn an_unsampled_answer_keeps_the_average_and_writes_no_ring_slot() {
        let head = HeadTime::default();
        head.record(40_000, false);
        head.record(90_000, false);
        assert_eq!(head.average_ms(), Some(50.0));
        assert_eq!(head.p95_ms(), None, "no p95 hook: the ring stays empty");
    }
}
