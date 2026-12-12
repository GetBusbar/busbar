// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-(member set, destination) circuit-breaker state machine.
//!
//! A [`BreakerCell`] stands alone: the unit keeps one per (member set, destination), and a plugin
//! instance keeps exactly one, built [`BreakerCell::escalating_on_reopen`] and configured by
//! [`crate::cfg::plugin_cell_cfg`] merged with its `plugins.breakers.<instance>` block.
//!
//! Which count escalates a cell's cooldown is a property of the cell, stated when it is built
//! ([`Escalation`]): a [`BreakerCell::new`] cell shifts its base by the failure streak; an
//! [`BreakerCell::escalating_on_reopen`] cell arms the base on a trip and doubles it for each
//! recovery probe that fails in a row.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::cfg::{BreakerCfg, TripMode};
use crate::increment_lifetime_count;

/// Cell state encoding for the atomic `breaker_state` field. Kept as plain `u64` constants (not a
const ST_CLOSED: u64 = 0;
const ST_OPEN: u64 = 1;
const ST_HALF_OPEN: u64 = 2;

/// Active probe dispatches share an ordering across cells, including member sets created mid-probe.
/// A suppression stamps the latest dispatch while holding the cell transition lock.
static LAST_PROBE: AtomicU64 = AtomicU64::new(0);

/// The dispatch boundary of an out-of-band health probe.
#[derive(Clone, Copy, Debug)]
pub struct ProbeDispatch(u64);

impl ProbeDispatch {
    /// Capture before asking the plane to probe.
    #[must_use]
    pub fn begin() -> Self {
        let previous = LAST_PROBE
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |epoch| {
                epoch.checked_add(1)
            })
            .unwrap_or(u64::MAX);
        Self(previous.saturating_add(1))
    }
}

/// Maximum number of occupied seconds retained in one cell's outcome window.
const OUTCOME_WINDOW_BUCKET_CAPACITY: usize = 1024;

#[cfg(test)]
type LockObserver = (usize, Box<dyn FnOnce()>);

#[cfg(test)]
std::thread_local! {
    static LOCK_OBSERVER: std::cell::RefCell<Option<LockObserver>> = const { std::cell::RefCell::new(None) };
}

/// Lock a mutex, recovering its value if a prior holder panicked.
fn lock_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    #[cfg(test)]
    LOCK_OBSERVER.with(|slot| {
        let observer = {
            let mut slot = slot.borrow_mut();
            if slot
                .as_ref()
                .is_some_and(|(address, _)| *address == std::ptr::from_ref(m) as usize)
            {
                slot.take().map(|(_, observer)| observer)
            } else {
                None
            }
        };
        if let Some(observer) = observer {
            observer();
        }
    });
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, Debug, Default)]
struct OutcomeCounts {
    total: u64,
    errors: u64,
}

#[derive(Clone, Debug)]
struct OutcomeBucket {
    second: u64,
    /// Cumulative outcome and error counts through this second.
    through: OutcomeCounts,
}

/// Recent outcomes for the error-rate trip signal. Every occupied second takes one bucket.
/// Dropping the oldest bucket at capacity is O(1). Window counts are two subtractions after one
/// binary search.
#[derive(Debug, Clone)]
struct OutcomeWindow {
    /// Buckets sorted by second, oldest at the front.
    buckets: VecDeque<OutcomeBucket>,
    capacity: usize,
    /// Cumulative counts through the most recently evicted bucket, or zero before any eviction.
    before_oldest: OutcomeCounts,
}

impl OutcomeWindow {
    fn new(capacity: usize) -> Self {
        Self {
            buckets: VecDeque::new(),
            capacity,
            before_oldest: OutcomeCounts::default(),
        }
    }

    fn push(&mut self, second: u64, is_error: bool) {
        let mut through = self
            .buckets
            .back()
            .map_or(self.before_oldest, |bucket| bucket.through);
        through.total = through.total.wrapping_add(1);
        through.errors = through.errors.wrapping_add(u64::from(is_error));

        if let Some(newest) = self.buckets.back_mut() {
            // An outcome stamped earlier than the newest one counts in the newest second.
            if second <= newest.second {
                newest.through = through;
                return;
            }
        }

        if self.buckets.len() == self.capacity {
            if let Some(oldest) = self.buckets.pop_front() {
                self.before_oldest = oldest.through;
            }
        }
        self.buckets.push_back(OutcomeBucket { second, through });
    }

    /// How many outcomes fall inside the window, and how many of those were errors, in one lookup.
    fn outcomes_in_window(&self, now: u64, window_s: u64) -> (usize, usize) {
        let Some(newest) = self.buckets.back() else {
            return (0, 0);
        };
        let start = now.saturating_sub(window_s);
        let first = self.buckets.partition_point(|bucket| bucket.second < start);
        let before = if first == 0 {
            self.before_oldest
        } else {
            self.buckets[first - 1].through
        };

        // Wrapping differences recover the window counts even if the lifetime prefixes rolled over.
        let total = newest.through.total.wrapping_sub(before.total);
        let errors = newest.through.errors.wrapping_sub(before.errors);
        (
            usize::try_from(total).unwrap_or(usize::MAX),
            usize::try_from(errors).unwrap_or(usize::MAX),
        )
    }

    fn clear(&mut self) {
        self.buckets.clear();
        self.before_oldest = OutcomeCounts::default();
    }
}

#[cfg(test)]
#[path = "tests/window.rs"]
mod window_tests;

#[derive(Clone, Copy)]
pub(crate) enum ProbeOwner {
    /// Direct cell operations can resolve the current probe.
    Current,
    /// An organic attempt can resolve only the probe it won at admission.
    Attempt(Option<u64>),
    /// A background probe may resolve the half-open state it saw at dispatch.
    Background(ProbeDispatch),
}

impl ProbeOwner {
    fn can_resolve(self, cell: &BreakerCell) -> bool {
        match self {
            Self::Current => true,
            Self::Background(dispatch) => {
                cell.last_suppression.load(Ordering::Relaxed) < dispatch.0
            }
            Self::Attempt(epoch) => epoch == Some(cell.probe_epoch()),
        }
    }
}

/// Which count shifts a cell's base cooldown. Fixed when the cell is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escalation {
    /// `base << streak`: the consecutive-failure streak, so a `Consecutive` trip arms
    /// `base << consecutive_n` at once. A member cell's rule ([`BreakerCell::new`]).
    Streak,
    /// `base << reopens`: the recovery probes that failed in a row since the trip, so a trip arms
    /// the base, each failed probe doubles it to the ceiling, and a recovery resets it
    /// ([`BreakerCell::escalating_on_reopen`]).
    Reopen,
}

/// One breaker cell: the FSM state for a single `(member set, destination)` pair.
pub struct BreakerCell {
    /// The count the escalating cooldown shifts by. Never changes after construction.
    escalation: Escalation,
    /// Failed recovery probes in a row since the last trip (read under [`Escalation::Reopen`]):
    /// zeroed by a trip and by a recovery, bumped by a reopen. Written under `transition_lock`.
    reopens: AtomicU32,
    breaker_state: AtomicU64,
    // Publishes the cooldown deadline together with the fact that the cell is Closed.
    // MAX directs readers to the transition lock. It also covers an actual MAX deadline.
    published_closed_deadline: AtomicU64,
    streak: AtomicU32,
    cooldown_until: AtomicU64,
    /// Unix seconds this cell last began suppressing (see [`Self::suppressed_since`]); 0 when
    /// unknown: never suppressed here, or restored suppressed from a snapshot.
    suppressed_since: AtomicU64,
    /// The current suppression includes a stated hard-down. Serialized with FSM transitions.
    reported_hard_down: AtomicBool,
    /// The current suppression is a NOT-TRUSTED HOLD ([`Self::hold_untrusted`]): the far end was refused at
    /// its handshake as not the destination configured. Set and cleared only on transitions, under
    /// `transition_lock`; never read on an admission or an answer.
    held_untrusted: AtomicBool,
    /// The hold's OWN count: how many not-trusted holds in a row the current hold is (its cooldown
    /// escalates on this). Never the fault `streak`: the trip rule never reads it, so a hold is never
    /// charged as a fault. Zeroed wherever the hold's name is cleared, under `transition_lock`.
    holds: AtomicU32,
    last_suppression: AtomicU64,
    probe_in_flight: AtomicBool,
    /// Monotonic single-flight probe generation, bumped each time a probe is WON (an Open→HalfOpen
    probe_epoch: AtomicU64,
    /// Lifetime error count on this cell. NOT reset by recovery (`cell_closed`) — mirrors the
    err: AtomicU64,
    /// Lifetime count of served successes on this cell ([`Self::count_ok`]), what `/stats` reports
    /// as `ok`. A health probe's success is no served answer and does not count. Not reset by
    /// recovery, like `err`.
    ok: AtomicU64,
    outcome_window: Mutex<OutcomeWindow>,
    /// Serializes every transition that touches BOTH `breaker_state` and `cooldown_until` as a
    transition_lock: Mutex<()>,
}

impl Default for BreakerCell {
    fn default() -> Self {
        Self::new()
    }
}

impl BreakerCell {
    /// A fresh, Closed cell with an empty outcome window, escalating by its failure streak
    /// ([`Escalation::Streak`]).
    pub fn new() -> Self {
        Self::with_escalation(Escalation::Streak)
    }

    /// A fresh, Closed cell that escalates on reopen ([`Escalation::Reopen`]): its first cooldown
    /// after a trip is the base, and each recovery probe that fails in a row doubles it.
    pub fn escalating_on_reopen() -> Self {
        Self::with_escalation(Escalation::Reopen)
    }

    /// A fresh, Closed cell escalating by `escalation`.
    fn with_escalation(escalation: Escalation) -> Self {
        Self {
            escalation,
            reopens: AtomicU32::new(0),
            breaker_state: AtomicU64::new(ST_CLOSED),
            published_closed_deadline: AtomicU64::new(0),
            streak: AtomicU32::new(0),
            cooldown_until: AtomicU64::new(0),
            suppressed_since: AtomicU64::new(0),
            reported_hard_down: AtomicBool::new(false),
            held_untrusted: AtomicBool::new(false),
            holds: AtomicU32::new(0),
            last_suppression: AtomicU64::new(0),
            probe_in_flight: AtomicBool::new(false),
            probe_epoch: AtomicU64::new(0),
            err: AtomicU64::new(0),
            ok: AtomicU64::new(0),
            outcome_window: Mutex::new(OutcomeWindow::new(OUTCOME_WINDOW_BUCKET_CAPACITY)),
            transition_lock: Mutex::new(()),
        }
    }

    /// Lifetime error count recorded against this cell (monotonic; not reset by recovery).
    pub fn err_count(&self) -> u64 {
        self.err.load(Ordering::Relaxed)
    }

    /// Lifetime count of served successes on this cell (monotonic; not reset by recovery).
    pub fn ok_count(&self) -> u64 {
        self.ok.load(Ordering::Relaxed)
    }

    /// Count one served success on this cell. The FSM is [`Self::record_success`]'s: this is the
    /// count alone, so a health probe that closes the cell is not counted as a served answer.
    pub fn count_ok(&self) {
        increment_lifetime_count(&self.ok);
    }

    /// The consecutive-failure streak (the escalating cooldown's shift under [`Escalation::Streak`]).
    pub fn streak(&self) -> u32 {
        self.streak.load(Ordering::Relaxed)
    }

    /// The raw cooldown deadline, in Unix seconds (0 when none is armed).
    pub fn cooldown_until(&self) -> u64 {
        self.cooldown_until.load(Ordering::Acquire)
    }

    /// The single-flight probe generation — the owner token the last probe winner holds.
    pub fn probe_epoch(&self) -> u64 {
        self.probe_epoch.load(Ordering::Acquire)
    }

    /// Unix seconds this cell began its current suppression (Open, HalfOpen, or Closed inside a
    /// soft cooldown), as `suppressed_at` recorded it; 0 = unknown (restored suppressed from a
    /// snapshot, which does not carry it). Meaningful only while the cell suppresses.
    pub fn suppressed_since(&self) -> u64 {
        self.suppressed_since.load(Ordering::Acquire)
    }

    fn stamp_transition(&self) {
        self.last_suppression
            .store(LAST_PROBE.load(Ordering::SeqCst), Ordering::Relaxed);
    }

    /// Under `transition_lock`, before arming a suppression at `now`: a cell not suppressing at
    /// `now` (Closed, its cooldown elapsed) begins one now; one already suppressing keeps its start.
    fn suppress_locked(&self, now: u64) {
        self.published_closed_deadline
            .store(u64::MAX, Ordering::Release);
        self.stamp_transition();
        if self.breaker_state.load(Ordering::Acquire) == ST_CLOSED
            && self.cooldown_until.load(Ordering::Acquire) <= now
        {
            self.suppressed_since.store(now, Ordering::Release);
        }
    }

    /// Whether a won recovery probe is still outstanding on this cell.
    pub fn probe_in_flight(&self) -> bool {
        self.probe_in_flight.load(Ordering::Acquire)
    }

    /// `(outcomes, errors)` since `now - window_s` inclusive, from the most recent 1,024 occupied
    /// seconds retained by the cell.
    pub fn outcomes_in_window(&self, now: u64, window_s: u64) -> (usize, usize) {
        lock_recover(&self.outcome_window).outcomes_in_window(now, window_s)
    }

    /// What survives a rebuild of this cell: its state and cooldown read as ONE pair under the
    pub fn snapshot(&self) -> CellSnapshot {
        let _tx = lock_recover(&self.transition_lock);
        self.snapshot_locked()
    }

    fn snapshot_locked(&self) -> CellSnapshot {
        CellSnapshot {
            state: self.breaker_state.load(Ordering::Acquire),
            cooldown_until: self.cooldown_until.load(Ordering::Acquire),
            streak: self.streak.load(Ordering::Relaxed),
            err: self.err.load(Ordering::Relaxed),
            ok: self.ok.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn reported_hard_down(&self) -> bool {
        self.reported_hard_down.load(Ordering::Acquire)
    }

    /// Carry a live default cell's state, suppression start and active diagnostic into a new member set.
    /// The new member set starts with zero lifetime counts.
    pub fn inherit_health(&self, default: &BreakerCell) {
        let (snapshot, reported, suppression, since) = {
            let _tx = lock_recover(&default.transition_lock);
            (
                default.snapshot_locked(),
                default.reported_hard_down(),
                default.last_suppression.load(Ordering::Relaxed),
                default.suppressed_since(),
            )
        };
        self.restore_with_cause(
            CellSnapshot {
                ok: 0,
                err: 0,
                ..snapshot
            },
            reported,
            Some(suppression),
            since,
        );
    }

    /// Hold the transition lock, for a test that must park a transition at it.
    #[cfg(test)]
    pub(crate) fn transition_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        lock_recover(&self.transition_lock)
    }

    /// Observe this thread's next acquisition of this cell's transition lock, before it blocks.
    #[cfg(test)]
    pub(crate) fn observe_transition_lock(&self, observer: impl FnOnce() + 'static) {
        LOCK_OBSERVER.with(|slot| {
            let mut slot = slot.borrow_mut();
            assert!(slot.is_none());
            *slot = Some((
                std::ptr::from_ref(&self.transition_lock) as usize,
                Box::new(observer),
            ));
        });
    }

    /// Carry a [`Self::snapshot`] into this cell. A snapshot taken mid-probe restores as Open.
    pub fn restore(&self, snap: CellSnapshot) {
        self.restore_with_cause(snap, false, None, 0);
    }

    fn restore_with_cause(
        &self,
        snap: CellSnapshot,
        reported: bool,
        inherited: Option<u64>,
        suppressed_since: u64,
    ) {
        let _tx = lock_recover(&self.transition_lock);
        self.last_suppression.store(
            inherited.unwrap_or_else(|| LAST_PROBE.load(Ordering::SeqCst)),
            Ordering::Relaxed,
        );
        let state = if snap.state == ST_HALF_OPEN {
            ST_OPEN
        } else {
            snap.state
        };
        self.published_closed_deadline
            .store(u64::MAX, Ordering::Release);
        self.held_untrusted.store(false, Ordering::Release);
        self.holds.store(0, Ordering::Relaxed);
        self.reported_hard_down.store(reported, Ordering::Release);
        self.cooldown_until
            .store(snap.cooldown_until, Ordering::Release);
        self.suppressed_since
            .store(suppressed_since, Ordering::Release);
        self.breaker_state.store(state, Ordering::Release);
        self.probe_in_flight.store(false, Ordering::Release);
        lock_recover(&self.outcome_window).clear();
        self.streak.store(snap.streak, Ordering::Relaxed);
        // A snapshot carries no reopen count: a restored cell's next failed probe is its first.
        self.reopens.store(0, Ordering::Relaxed);
        self.err.store(snap.err, Ordering::Relaxed);
        self.ok.store(snap.ok, Ordering::Relaxed);
        if state == ST_CLOSED {
            self.published_closed_deadline
                .store(snap.cooldown_until, Ordering::Release);
        }
    }
}

/// A cell's persisted form (see [`BreakerCell::snapshot`]). `state` is the cell's own encoding —
/// `0` Closed, `1` Open, `2` HalfOpen — the value a persisted health snapshot has always carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CellSnapshot {
    /// The FSM state, in the cell's own encoding.
    pub state: u64,
    /// The cooldown deadline, in Unix seconds.
    pub cooldown_until: u64,
    /// The consecutive-failure streak.
    pub streak: u32,
    /// The lifetime error count.
    pub err: u64,
    /// The lifetime served-success count.
    pub ok: u64,
}

impl CellSnapshot {
    /// The verdict a cell [`BreakerCell::restore`]d from this snapshot would give at `now`, read
    pub fn verdict(&self, now: u64) -> BreakerVerdict {
        let state = if self.state == ST_HALF_OPEN {
            ST_OPEN
        } else {
            self.state
        };
        decode(state, self.cooldown_until, now)
    }
}

/// A cell's verdict from its state and cooldown, the one decoding [`BreakerCell::verdict`] and
fn decode(state: u64, until: u64, now: u64) -> BreakerVerdict {
    match state {
        ST_CLOSED => {
            if now >= until {
                BreakerVerdict::Ready
            } else {
                BreakerVerdict::Open { until }
            }
        }
        ST_OPEN => {
            if now >= until {
                BreakerVerdict::ProbeWinnable
            } else {
                BreakerVerdict::Open { until }
            }
        }
        ST_HALF_OPEN => BreakerVerdict::HalfOpen,

        _ => BreakerVerdict::Open { until: u64::MAX },
    }
}

/// Public FSM state, independent of any pending soft cooldown detail beyond `until`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Admitting normally.
    Closed,
    /// Suppressed until the cooldown deadline (Unix seconds).
    Open {
        /// The cooldown deadline, in Unix seconds.
        until: u64,
    },
    /// A single-flight recovery probe is in flight; no one else may dispatch.
    HalfOpen,
}

impl BreakerState {
    /// The worse of two states, for a reading over several cells: open beats half-open beats
    /// closed, and of two open cells the later deadline holds.
    #[must_use]
    pub fn worse(self, other: Self) -> Self {
        match (self, other) {
            (Self::Open { until: a }, Self::Open { until: b }) => Self::Open { until: a.max(b) },
            (open @ Self::Open { .. }, _) | (_, open @ Self::Open { .. }) => open,
            (Self::HalfOpen, _) | (_, Self::HalfOpen) => Self::HalfOpen,
            (Self::Closed, Self::Closed) => Self::Closed,
        }
    }
}

/// The decoded breaker situation for one cell at an instant — the output of the single
/// [`BreakerCell::verdict`] decoder. Read-only: `ProbeWinnable` reports that a probe COULD be won,
/// it does not win one ([`BreakerCell::acquire`] owns that transition under its transition lock).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerVerdict {
    /// Closed and any pending soft cooldown has elapsed — admit without a probe.
    Ready,
    /// Suppressed: Open (or Closed still inside a soft cooldown) whose deadline has not elapsed.
    Open {
        /// The cooldown deadline, in Unix seconds.
        until: u64,
    },
    /// A peer holds the single-flight recovery probe — not winnable right now.
    HalfOpen,
    /// Expired-Open: a single-flight recovery probe could be won here (a mutating acquire is
    /// needed to actually win it).
    ProbeWinnable,
}

/// Why a probe acquisition was refused, decided by the same read that refused it.
///
/// A refusal has to carry its own reason: a caller that went back to the cell for one would be
/// reading a cell a peer may have moved in between, and could describe a refusal with a situation
/// that would have admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeniedBy {
    /// The cell is suppressed until the deadline — Open and still cooling, or Closed inside a
    /// lingering cooldown.
    Cooling {
        /// The cooldown deadline, in Unix seconds.
        until: u64,
    },
    /// The cell is HalfOpen: a peer holds the single-flight recovery probe.
    ProbeInFlight,
}

/// The outcome of a mutating probe-acquisition attempt ([`BreakerCell::acquire`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeAdmit {
    /// Refused, with the situation that refused it.
    Denied(DeniedBy),
    /// Admitted on a Closed-and-ready cell, checked under the transition lock; no probe to release.
    ReadyNoProbe,
    /// Won the single-flight recovery probe (Open→HalfOpen). Carries the owner-token epoch for a
    /// later owner-checked release.
    ProbeWon(u64),
}

/// What a recorded failure actually did to a cell ([`BreakerCell::record_failure`]).
///
/// The arm is decided under the cell's transition lock and reported from there, so a caller never
/// has to infer it from a state read taken before the call — a read a concurrent transition can
/// invalidate: a trip metric counts a fresh trip, and must not count a failed recovery probe's
/// reopen as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureEffect {
    /// A Closed cell reached its trip threshold and opened. The logical trip a metric counts.
    Tripped,
    /// A HalfOpen cell's recovery probe failed, so the cell reopened with a fresh cooldown. Not a
    /// fresh trip: the cell was already tripped.
    Reopened,
    /// A Closed cell stayed closed but was benched for a cooldown, below the trip threshold.
    Benched,
    /// No trip, reopen, or below-threshold bench was applied. Failure counters still advance,
    /// and an honored Retry-After may extend suppression even when this is returned.
    Nothing,
}

impl FailureEffect {
    /// Whether this was a logical Closed→Open trip — the boolean a trip metric counts.
    pub fn tripped(self) -> bool {
        matches!(self, FailureEffect::Tripped)
    }
}

impl BreakerCell {
    /// THE single decoder of a cell's breaker situation. Read-only — no Open→HalfOpen transition,
    pub fn verdict(&self, now: u64) -> BreakerVerdict {
        let until = self.published_closed_deadline.load(Ordering::Acquire);
        if until != u64::MAX {
            return decode(ST_CLOSED, until, now);
        }
        let _tx = lock_recover(&self.transition_lock);
        let state = self.breaker_state.load(Ordering::Acquire);
        let until = self.cooldown_until.load(Ordering::Acquire);
        decode(state, until, now)
    }

    /// Side-effect-free readiness: would this cell admit a request right now, without stealing the
    pub fn ready(&self, now: u64) -> bool {
        matches!(
            self.verdict(now),
            BreakerVerdict::Ready | BreakerVerdict::ProbeWinnable
        )
    }

    /// The cell's current [`BreakerState`], for observability.
    pub fn state(&self) -> BreakerState {
        if self.published_closed_deadline.load(Ordering::Acquire) != u64::MAX {
            return BreakerState::Closed;
        }
        let _tx = lock_recover(&self.transition_lock);
        match self.breaker_state.load(Ordering::Acquire) {
            ST_CLOSED => BreakerState::Closed,
            ST_OPEN => BreakerState::Open {
                until: self.cooldown_until.load(Ordering::Acquire),
            },
            ST_HALF_OPEN => BreakerState::HalfOpen,
            _ => BreakerState::Open { until: u64::MAX },
        }
    }

    pub(crate) fn suppression_start(&self, now: u64) -> Option<u64> {
        let until = self.published_closed_deadline.load(Ordering::Acquire);
        if until != u64::MAX && until <= now {
            return None;
        }
        let _tx = lock_recover(&self.transition_lock);
        let state = self.breaker_state.load(Ordering::Acquire);
        let until = self.cooldown_until.load(Ordering::Acquire);
        (state != ST_CLOSED || until > now).then(|| self.suppressed_since())
    }

    /// Evaluate the trip condition for a Closed → Open transition.
    fn should_trip(&self, now: u64, cfg: &BreakerCfg) -> bool {
        match cfg.trip.mode {
            TripMode::ErrorRate => {
                let window = lock_recover(&self.outcome_window);
                let (count, errors) = window.outcomes_in_window(now, cfg.trip.window_s);
                if count < cfg.trip.min_requests {
                    return false;
                }
                (errors as f64 / count as f64) >= cfg.trip.threshold
            }
            TripMode::Consecutive => self.streak.load(Ordering::Relaxed) >= cfg.trip.consecutive_n,
        }
    }

    /// Advance the failure streak while holding `transition_lock`.
    fn increment_streak_locked(&self) {
        let streak = self.streak.load(Ordering::Relaxed);
        self.streak
            .store(streak.saturating_add(1), Ordering::Relaxed);
    }

    /// Compute the escalating cooldown duration, with jitter and an optional requested-wait floor.
    pub fn compute_cooldown_with_retry_after(
        &self,
        now_time: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
        max_honored_retry_after_secs: u64,
    ) -> u64 {
        // The ladder rung this cell escalates by: the fault streak (member cells) or the failed
        // recovery probes since the trip (plugin cells, `Escalation::Reopen`), fixed at build.
        let escalated_by = match self.escalation {
            Escalation::Streak => self.streak.load(Ordering::Relaxed),
            Escalation::Reopen => self.reopens.load(Ordering::Relaxed),
        };
        self.cooldown_for(
            escalated_by,
            now_time,
            cfg,
            retry_after,
            max_honored_retry_after_secs,
        )
    }

    /// The escalating cooldown for `streak` suppressions in a row: the fault ladder rung on a fault,
    /// the hold's own count on a not-trusted hold.
    fn cooldown_for(
        &self,
        streak: u32,
        now_time: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
        max_honored_retry_after_secs: u64,
    ) -> u64 {
        let mut duration = if streak == 0 {
            cfg.base_cooldown_secs
        } else {
            let shift = streak.min(63);
            let shifted = (cfg.base_cooldown_secs as u128) << shift;
            u64::try_from(shifted)
                .unwrap_or(u64::MAX)
                .min(cfg.max_cooldown_secs)
        };

        {
            let jitter_range = (duration / 10).max(1);
            let time_seed = now_time as u128;
            let cell_id = self as *const _ as *const () as usize as u128;
            let jitter_seed = u128::from(std::hash::BuildHasher::hash_one(
                &foldhash::fast::FixedState::default(),
                (time_seed, cell_id, streak),
            ));

            let span = 2 * jitter_range as u128 + 1;
            let unbiased = (jitter_seed % span) as i64;
            let jitter = unbiased - jitter_range as i64;
            let jittered = if jitter >= 0 {
                duration.saturating_add(jitter as u64)
            } else {
                duration.saturating_sub(jitter.unsigned_abs())
            };

            let floor = (duration / 2).max(1).min(cfg.max_cooldown_secs);
            duration = jittered.clamp(floor, cfg.max_cooldown_secs);
        }

        match (cfg.honor_retry_after, retry_after) {
            (true, Some(ra)) => duration.max(ra.min(max_honored_retry_after_secs)),
            (false, Some(_)) | (true, None) | (false, None) => duration,
        }
    }

    /// `open` body, assuming the caller already holds `transition_lock` (used by the record paths
    fn open_locked(
        &self,
        now_time: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
        max_honored_retry_after_secs: u64,
    ) {
        let duration = self.compute_cooldown_with_retry_after(
            now_time,
            cfg,
            retry_after,
            max_honored_retry_after_secs,
        );

        // K3 standing ruling: a trip or a failed recovery probe makes this suppression transient,
        // so the active diagnostic no longer reports the stated hard-down.
        self.reported_hard_down.store(false, Ordering::Release);
        self.held_untrusted.store(false, Ordering::Release);
        self.holds.store(0, Ordering::Relaxed);
        self.suppress_locked(now_time);
        self.cooldown_until
            .fetch_max(now_time.saturating_add(duration), Ordering::Release);
        self.breaker_state.store(ST_OPEN, Ordering::Release);

        self.probe_in_flight.store(false, Ordering::Release);
    }

    /// Transition the cell to Open with an escalated cooldown. Acquires the transition lock.
    pub fn open(
        &self,
        now_time: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
        max_honored_retry_after_secs: u64,
    ) {
        let _tx = lock_recover(&self.transition_lock);
        self.open_locked(now_time, cfg, retry_after, max_honored_retry_after_secs);
    }

    /// `close` body, assuming the caller already holds `transition_lock`.
    fn close_locked(&self) {
        self.recover_locked(0);
    }

    fn recover_locked(&self, until: u64) {
        self.published_closed_deadline
            .store(u64::MAX, Ordering::Release);
        self.reported_hard_down.store(false, Ordering::Release);
        self.held_untrusted.store(false, Ordering::Release);
        self.holds.store(0, Ordering::Relaxed);
        self.streak.store(0, Ordering::Release);
        self.reopens.store(0, Ordering::Relaxed);

        lock_recover(&self.outcome_window).clear();
        self.cooldown_until.store(until, Ordering::Release);
        if until == 0 {
            self.suppressed_since.store(0, Ordering::Release);
        }
        self.breaker_state.store(ST_CLOSED, Ordering::Release);
        self.probe_in_flight.store(false, Ordering::Release);
        self.published_closed_deadline
            .store(until, Ordering::Release);
    }

    /// Full recovery to Closed: reset streak/window, clear the cooldown, release the probe.
    pub fn close(&self) {
        let _tx = lock_recover(&self.transition_lock);
        self.close_locked();
    }

    /// Recovery close for an out-of-band health probe: closes the cell ONLY if no peer has since
    pub fn close_if_recoverable(&self, now: u64, observed_cooldown: u64) -> bool {
        let _tx = lock_recover(&self.transition_lock);
        self.close_if_recoverable_locked(now, observed_cooldown)
    }

    fn close_if_recoverable_locked(&self, now: u64, observed_cooldown: u64) -> bool {
        if self.cooldown_until.load(Ordering::Acquire) > observed_cooldown {
            return false;
        }
        let suppressed = self.breaker_state.load(Ordering::Acquire) != ST_CLOSED
            || self.cooldown_until.load(Ordering::Acquire) > now;
        if suppressed {
            self.close_locked();
        }
        suppressed
    }

    /// Fold an active probe's success into the window even when a newer suppression vetoes recovery.
    pub(crate) fn record_background_success(&self, now: u64, dispatch: ProbeDispatch) {
        let _tx = lock_recover(&self.transition_lock);
        if self.last_suppression.load(Ordering::Relaxed) < dispatch.0 {
            if self.breaker_state.load(Ordering::Acquire) != ST_CLOSED
                || self.cooldown_until() > now
            {
                self.close_locked();
            } else {
                self.streak.store(0, Ordering::Release);
            }
        }
        lock_recover(&self.outcome_window).push(now, false);
    }

    /// Release an UNDISPATCHED single-flight probe (owner-checked): a strict no-op unless
    pub fn release_probe_owned(&self, owned_epoch: u64) {
        let _tx = lock_recover(&self.transition_lock);
        if self.probe_epoch.load(Ordering::Acquire) != owned_epoch {
            return;
        }
        let _ = self.breaker_state.compare_exchange(
            ST_HALF_OPEN,
            ST_OPEN,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.probe_in_flight.store(false, Ordering::Release);
    }

    /// The mutating probe-acquisition step, run only on the one destination a dispatch path
    pub fn acquire(&self, now: u64) -> ProbeAdmit {
        let _tx = lock_recover(&self.transition_lock);
        let until = self.cooldown_until.load(Ordering::Acquire);
        match self.breaker_state.load(Ordering::Acquire) {
            ST_CLOSED => {
                if now >= until {
                    ProbeAdmit::ReadyNoProbe
                } else {
                    ProbeAdmit::Denied(DeniedBy::Cooling { until })
                }
            }
            ST_OPEN => {
                if now < until {
                    return ProbeAdmit::Denied(DeniedBy::Cooling { until });
                }
                self.stamp_transition();
                self.breaker_state.store(ST_HALF_OPEN, Ordering::Release);

                self.probe_epoch.fetch_add(1, Ordering::AcqRel);
                self.probe_in_flight.store(true, Ordering::Release);
                ProbeAdmit::ProbeWon(self.probe_epoch.load(Ordering::Acquire))
            }
            ST_HALF_OPEN => ProbeAdmit::Denied(DeniedBy::ProbeInFlight),

            _ => ProbeAdmit::Denied(DeniedBy::Cooling { until: u64::MAX }),
        }
    }

    /// Record a failure (transient or rate-limit — identical breaker handling) against the cell:
    pub fn record_failure(
        &self,
        now_time: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
        max_honored_retry_after_secs: u64,
    ) -> FailureEffect {
        self.record_failure_from(
            now_time,
            cfg,
            retry_after,
            max_honored_retry_after_secs,
            ProbeOwner::Current,
        )
    }

    pub(crate) fn record_failure_from(
        &self,
        now_time: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
        max_honored_retry_after_secs: u64,
        owner: ProbeOwner,
    ) -> FailureEffect {
        increment_lifetime_count(&self.err);
        let _tx = lock_recover(&self.transition_lock);
        lock_recover(&self.outcome_window).push(now_time, true);
        // Decide ownership before this result stamps its own Retry-After.
        let can_resolve = owner.can_resolve(self);
        // A positive upstream wait applies to this cell regardless of which request observed it.
        let wait = if cfg.honor_retry_after {
            retry_after.unwrap_or(0).min(max_honored_retry_after_secs)
        } else {
            0
        };
        if wait > 0 {
            self.suppress_locked(now_time);
            self.cooldown_until
                .fetch_max(now_time.saturating_add(wait), Ordering::Release);
        }
        let effect = match self.breaker_state.load(Ordering::Acquire) {
            ST_CLOSED => {
                self.increment_streak_locked();
                if self.should_trip(now_time, cfg) {
                    // A trip starts a new ladder: under `Escalation::Reopen` it arms the base.
                    self.reopens.store(0, Ordering::Relaxed);
                    self.open_locked(now_time, cfg, retry_after, max_honored_retry_after_secs);
                    FailureEffect::Tripped
                } else if !cfg.bench_below_trip_threshold {
                    FailureEffect::Nothing
                } else {
                    let duration = self.compute_cooldown_with_retry_after(
                        now_time,
                        cfg,
                        retry_after,
                        max_honored_retry_after_secs,
                    );
                    self.suppress_locked(now_time);
                    self.cooldown_until
                        .fetch_max(now_time.saturating_add(duration), Ordering::Release);
                    FailureEffect::Benched
                }
            }

            ST_HALF_OPEN if can_resolve => {
                self.increment_streak_locked();
                // A failed probe climbs one rung of the ladder `Escalation::Reopen` reads.
                let reopens = self.reopens.load(Ordering::Relaxed);
                self.reopens
                    .store(reopens.saturating_add(1), Ordering::Relaxed);
                self.open_locked(now_time, cfg, retry_after, max_honored_retry_after_secs);
                FailureEffect::Reopened
            }

            _ => FailureEffect::Nothing,
        };
        // Publish only once, after applying any local bench and upstream wait.
        if (wait > 0 || effect == FailureEffect::Benched)
            && self.breaker_state.load(Ordering::Relaxed) == ST_CLOSED
        {
            self.published_closed_deadline.store(
                self.cooldown_until.load(Ordering::Relaxed),
                Ordering::Release,
            );
        }
        effect
    }

    /// Record a success against the cell: reset the streak (unless the cell is Open — see below),
    pub fn record_success(&self, now_time: u64) -> bool {
        self.record_success_from(now_time, ProbeOwner::Current)
    }

    pub(crate) fn record_success_from(&self, now_time: u64, owner: ProbeOwner) -> bool {
        if self.breaker_state.load(Ordering::Acquire) == ST_CLOSED
            && self.streak.load(Ordering::Acquire) == 0
        {
            lock_recover(&self.outcome_window).push(now_time, false);
            return false;
        }

        let _tx = lock_recover(&self.transition_lock);

        lock_recover(&self.outcome_window).push(now_time, false);
        match self.breaker_state.load(Ordering::Acquire) {
            ST_CLOSED => self.streak.store(0, Ordering::Release),
            ST_HALF_OPEN if owner.can_resolve(self) => {
                // A peer can receive Retry-After while the recovery probe is in flight.
                let until = self.cooldown_until();
                let keep_wait = matches!(owner, ProbeOwner::Attempt(_)) && until > now_time;
                self.recover_locked(if keep_wait { until } else { 0 });
                return true;
            }
            _ => {}
        }
        false
    }

    /// Trip this cell hard-down: a sticky cooldown of `hard_down_cooldown_secs`, unconditionally
    pub fn hard_down(&self, now_time: u64, hard_down_cooldown_secs: u64) -> bool {
        self.hard_down_reported(now_time, hard_down_cooldown_secs, false)
    }

    pub(crate) fn hard_down_reported(
        &self,
        now_time: u64,
        hard_down_cooldown_secs: u64,
        reported: bool,
    ) -> bool {
        let _tx = lock_recover(&self.transition_lock);
        if reported {
            self.reported_hard_down.store(true, Ordering::Release);
        }
        self.held_untrusted.store(false, Ordering::Release);
        self.holds.store(0, Ordering::Relaxed);
        let was_closed = self.breaker_state.load(Ordering::Acquire) == ST_CLOSED;
        self.suppress_locked(now_time);
        self.cooldown_until.fetch_max(
            now_time.saturating_add(hard_down_cooldown_secs),
            Ordering::Release,
        );
        self.breaker_state.store(ST_OPEN, Ordering::Release);
        self.probe_in_flight.store(false, Ordering::Release);
        was_closed
    }

    /// THE NOT-TRUSTED HOLD (PM decision on OWNER RULING 6): the far end was refused at its handshake
    /// as not the destination configured, at `now_time`. The cell opens for the breaker's own escalating
    /// cooldown (`cfg`'s base and cap, doubling on the hold's OWN count of holds in a row, never the fault
    /// streak the trip reads, and jitter; no requested wait), and its
    /// suppression is named a hold. It is NO FAULT: no error is counted, nothing enters the outcome
    /// window. It closes itself: once the cooldown ends, one request wins the single-flight probe and
    /// re-dials; a re-dial that serves recovers the cell as any probe does ([`Self::record_success`],
    /// [`Self::release_probe_served`]); one refused again holds it again, longer. `true` when this
    /// placed a fresh hold (the cell was not already held).
    pub fn hold_untrusted(
        &self,
        now_time: u64,
        cfg: &BreakerCfg,
        max_honored_retry_after_secs: u64,
    ) -> bool {
        let _tx = lock_recover(&self.transition_lock);
        let fresh = !self.held_untrusted.load(Ordering::Acquire);
        // The hold escalates on its OWN count, never the fault streak the trip reads (designer 2A L1).
        let holds = self.holds.load(Ordering::Relaxed);
        let duration = self.cooldown_for(holds, now_time, cfg, None, max_honored_retry_after_secs);
        self.holds.store(holds.saturating_add(1), Ordering::Relaxed);
        self.reported_hard_down.store(false, Ordering::Release);
        self.suppress_locked(now_time);
        self.cooldown_until
            .fetch_max(now_time.saturating_add(duration), Ordering::Release);
        self.breaker_state.store(ST_OPEN, Ordering::Release);
        self.probe_in_flight.store(false, Ordering::Release);
        self.held_untrusted.store(true, Ordering::Release);
        fresh
    }

    /// Whether the cell's suppression is a not-trusted hold ([`Self::hold_untrusted`]). Read off the
    /// request path only: a walk's exhaustion and the admin read.
    pub fn held_untrusted(&self) -> bool {
        self.held_untrusted.load(Ordering::Acquire)
    }

    /// The probe `owned_epoch` won on a cell no breaker policy grades, whose attempt SERVED: a held cell
    /// is lifted (its far end verified, so the hold closes); any other is released as
    /// [`Self::release_probe_owned`] releases it.
    pub fn release_probe_served(&self, owned_epoch: u64) {
        let _tx = lock_recover(&self.transition_lock);
        if self.probe_epoch.load(Ordering::Acquire) != owned_epoch {
            return;
        }
        if self.held_untrusted.load(Ordering::Acquire)
            && self.breaker_state.load(Ordering::Acquire) == ST_HALF_OPEN
        {
            self.recover_locked(0);
            return;
        }
        let _ = self.breaker_state.compare_exchange(
            ST_HALF_OPEN,
            ST_OPEN,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.probe_in_flight.store(false, Ordering::Release);
    }
}
