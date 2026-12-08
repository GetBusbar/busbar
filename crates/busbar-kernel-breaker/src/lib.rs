// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

//! # The breaker unit

pub mod budget;
pub mod cell;
pub mod cfg;
pub mod classify;
pub mod port;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use budget::LifetimeBudget;
use busbar_contract::caps::{Pass, Route};
use cell::{
    BreakerCell, BreakerState as CellState, BreakerVerdict, CellSnapshot, DeniedBy, ProbeAdmit,
    ProbeOwner,
};
use cfg::BreakerCfg;

/// The member locator, as the contract crate defines it. The egress unit names the same one,
pub use busbar_contract::dest::DestinationId;
pub use cell::ProbeDispatch;

/// The default sticky cooldown applied by a hard-down trip (1.5.5's `DEFAULT_HARD_DOWN_COOLDOWN_SECS`).
pub const DEFAULT_HARD_DOWN_COOLDOWN_SECS: u64 = 1800;

/// The default absolute ceiling on an honored upstream requested wait (1.5.5's
pub const DEFAULT_MAX_HONORED_RETRY_AFTER_SECS: u64 = 86_400;

/// The window a cell's recent error rate is read over for the ordering hooks: 1.5.5's fixed
/// window (`DEFAULT_ERROR_RATE_WINDOW_S`, v1.5.5 crates/busbar/src/store/in_memory/mod.rs:605).
pub const RECENT_ERROR_WINDOW_S: u64 = 30;

/// Lifetime counters saturate at their largest representable value. Keep increments atomic
/// so concurrent reports do not lose counts before reaching that limit.
fn increment_lifetime_count(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
}

/// Why a `(member set, destination)` cannot admit right now, from the BREAKER's own point of view —
/// deliberately narrower than the egress unit's lane-availability taxonomy (`Unavailable` in
/// 1.5.5's substrate), which also carries `AtCapacity`/`Shedding`/`Dead`: those are concurrency and
/// operator-declaration facts the egress/admission units own, not this one.
///
/// A member in any non-`Ready` state is EXCLUDED from the walk, never "ordered last and
/// attempted" — the egress unit's selection filter is expected to drop anything this reports as
/// not `Ready` before ordering, exactly as 1.5.5's `try_admit`/`lane_admissible` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneState {
    /// Would admit a request right now.
    Ready,
    /// Breaker-suppressed (Open, or Closed inside a pending soft cooldown) until the deadline.
    Suppressed {
        /// The cooldown deadline, in Unix seconds.
        until: u64,
    },
    /// A peer holds the single-flight recovery probe.
    ProbeInFlight,
    /// The destination's lifetime request budget is spent. Does not self-recover.
    BudgetExhausted,
}

fn lane_state_from_verdict(v: BreakerVerdict) -> LaneState {
    match v {
        BreakerVerdict::Ready | BreakerVerdict::ProbeWinnable => LaneState::Ready,
        BreakerVerdict::Open { until } => LaneState::Suppressed { until },
        BreakerVerdict::HalfOpen => LaneState::ProbeInFlight,
    }
}

/// The held resource a successful [`BreakerUnit::try_admit`] transfers to the caller: the
/// single-flight probe owner token, if this admission actually won a half-open recovery probe.
/// `None` means a plain Closed-and-ready admission, which owns nothing to release.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admit {
    /// `Some(epoch)` iff this admission won the half-open recovery probe.
    pub probe_epoch: Option<u64>,
}

/// The classified outcome of one attempt against a destination, as the breaker cares about it. A
/// disposition (see [`classify::Disposition`]) and wire reading select one of these five variants.
/// `ClientFault` and `ContextLength` both map to `RecordNothing`, which carries no retry wait;
/// throttling has its own `RateLimit` outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The attempt succeeded.
    Success,
    /// A transient upstream failure — cooldown + error counter. `retry_after` is the wait the
    /// answer's frame stated, in whole seconds, if any.
    Transient {
        /// The upstream's requested wait, in seconds, if any.
        retry_after: Option<u64>,
    },
    /// A throttled request: transient health with a distinct retry ladder.
    RateLimit {
        /// The upstream's requested wait, in seconds.
        retry_after: Option<u64>,
    },
    /// A definitive signal (bad key, billing exhausted): trips every member set cell for this
    /// destination, not just the one this attempt ran through — see [`BreakerUnit::hard_down_all`].
    HardDown,
    /// The request was too big for this destination, or the caller's own fault: record nothing,
    /// the destination is healthy either way.
    RecordNothing,
}

/// An organic request's classified answer and the single-flight probe it won, if any.
#[derive(Clone, Copy, Debug)]
pub struct AttemptOutcome<'a> {
    /// The breaker's reading of this attempt.
    pub outcome: Outcome,
    /// The epoch returned at admission. An ordinary request carries none.
    pub probe_epoch: Option<u64>,
    /// The plane's explanation of a hard-down, when supplied.
    pub reason: Option<&'a str>,
}

mod sealed {
    pub trait Sealed {}
}

/// The breaker unit's sealed trait shape (`docs/design/BUSBAR-1.6.0.md` THE DESIGN, §9: `Breaker::observe/
pub trait Breaker: sealed::Sealed {
    /// Record one classified [`Outcome`] against `(member set, destination)`, applying the state
    fn observe(
        &self,
        member_set: &str,
        destination: DestinationId,
        outcome: Outcome,
        cfg: &BreakerCfg,
        now: u64,
        token: &Pass<Route>,
    ) -> bool;

    /// This `(member set, destination)` cell's current [`LaneState`], folding in the destination's
    fn state(
        &self,
        member_set: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> LaneState;
}

/// One destination's breaker state: its lifetime budget, where one is declared, and its cells —
/// the default cell (direct/ad-hoc routes, member set `""`), exactly as 1.5.5's `LaneState`-embedded
/// default cell did, and one per named member set that has touched it, keyed by the member set name.
///
/// A lookup is one `foldhash` of the borrowed member set name (none for the default cell), never a scan,
/// and nothing on the hot path owns a copy of the name: only creating a cell spells it into a
/// `Box<str>`. Every cell lives here, so a cell is reachable exactly when it is registered for the
/// destination's hard-down fan-out ([`BreakerUnit::hard_down_all`]).
#[derive(Default)]
struct Destination {
    budget: Option<Arc<LifetimeBudget>>,
    /// Served successes counted for this destination where no cell records them: a member set with no
    /// breaker policy ([`BreakerUnit::count_ok`]). Lifetime, never reset; the cells keep their own.
    ok: AtomicU64,
    /// Answers the client caused (a 4xx the upstream blamed on the request), counted for
    /// `/stats` and never fed to a cell: a client fault is no upstream error and trips nothing
    /// ([`BreakerUnit::count_client_fault`]). Lifetime, never reset.
    client_fault: AtomicU64,
    default: Option<Arc<BreakerCell>>,
    member_sets: foldhash::HashMap<Box<str>, Arc<BreakerCell>>,
    /// What the reading of the destination's last stated hard-down said, in the plane's own
    /// words ([`BreakerUnit::hard_down_stated`]): core names no protocol.
    hard_down_reason: Option<Box<str>>,
}

impl Destination {
    fn cell(&self, member_set: &str) -> Option<&Arc<BreakerCell>> {
        if member_set.is_empty() {
            self.default.as_ref()
        } else {
            self.member_sets.get(member_set)
        }
    }
}

/// Whether a currently unresolved, stated hard-down affects the requested member set or any cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportedHardDown {
    /// The cell serving this member set, including the seed of a member set first encountered now.
    pub member_set: bool,
    /// At least one cell of the destination.
    pub destination: bool,
}

/// The destination map: a destination is a small integer, so `foldhash` spreads it over the table
/// with one folded multiply where the default SipHash would spend a keyed hash per admission.
type Destinations = foldhash::HashMap<DestinationId, Destination>;

/// The breaker unit: every `(member set, destination)` breaker cell plus every destination's lifetime
pub struct BreakerUnit {
    destinations: Arc<RwLock<Destinations>>,
    /// Limits belong to this handle. Standalone owners can update them with `set_limits`.
    hard_down_cooldown_secs: AtomicU64,
    max_honored_retry_after_secs: AtomicU64,
}

impl Default for BreakerUnit {
    fn default() -> Self {
        Self::new()
    }
}

impl BreakerUnit {
    /// A breaker unit with the ADR-0002 defaults.
    pub fn new() -> Self {
        Self {
            destinations: Arc::default(),
            hard_down_cooldown_secs: AtomicU64::new(DEFAULT_HARD_DOWN_COOLDOWN_SECS),
            max_honored_retry_after_secs: AtomicU64::new(DEFAULT_MAX_HONORED_RETRY_AFTER_SECS),
        }
    }

    /// Bind a generation's observation limits to the existing destination state. Each generation
    /// passes its own handle to organic and active-probe observations, including late results.
    #[must_use]
    pub fn for_generation(
        &self,
        hard_down_cooldown_secs: u64,
        max_honored_retry_after_secs: u64,
    ) -> Self {
        Self {
            destinations: Arc::clone(&self.destinations),
            hard_down_cooldown_secs: AtomicU64::new(hard_down_cooldown_secs),
            max_honored_retry_after_secs: AtomicU64::new(max_honored_retry_after_secs),
        }
    }

    /// Override the hard-down sticky cooldown and the absolute requested-wait honoring ceiling
    pub fn with_limits(
        self,
        hard_down_cooldown_secs: u64,
        max_honored_retry_after_secs: u64,
    ) -> Self {
        self.set_limits(hard_down_cooldown_secs, max_honored_retry_after_secs);
        self
    }

    /// [`Self::with_limits`] on a unit already in service: the next hard-down arms the new sticky
    pub fn set_limits(&self, hard_down_cooldown_secs: u64, max_honored_retry_after_secs: u64) {
        self.hard_down_cooldown_secs
            .store(hard_down_cooldown_secs, Ordering::Relaxed);
        self.max_honored_retry_after_secs
            .store(max_honored_retry_after_secs, Ordering::Relaxed);
    }

    /// The destination map, read. A poisoned lock is recovered: every write under it leaves the map
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Destinations> {
        self.destinations.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Declare a destination's lifetime request budget. `max_requests < 0` means unlimited
    pub fn set_budget(&self, destination: DestinationId, max_requests: i64) {
        self.share_budget(destination, Arc::new(LifetimeBudget::limited(max_requests)));
    }

    /// Declare `budget` as the destination's lifetime request budget, the same count every
    /// destination handed it draws on: one destination's `max_requests` is lane-global, spent and
    /// refunded across every member set the destination is a member of (docs/circuit-breaker.md).
    fn share_budget(&self, destination: DestinationId, budget: Arc<LifetimeBudget>) {
        self.destinations
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(destination)
            .or_default()
            .budget = Some(budget);
    }

    /// The destination's declared budget itself, shared rather than copied: a caller that
    pub fn budget(&self, destination: DestinationId) -> Option<Arc<LifetimeBudget>> {
        self.read().get(&destination)?.budget.clone()
    }

    /// The sticky cooldown a hard-down trip arms (see [`Self::with_limits`]).
    pub fn hard_down_cooldown_secs(&self) -> u64 {
        self.hard_down_cooldown_secs.load(Ordering::Relaxed)
    }

    /// The absolute ceiling on an honored upstream requested wait (see [`Self::with_limits`]).
    pub fn max_honored_retry_after_secs(&self) -> u64 {
        self.max_honored_retry_after_secs.load(Ordering::Relaxed)
    }

    /// Remaining lifetime budget for a destination, or `None` if unlimited or never declared
    pub fn budget_remaining(&self, destination: DestinationId) -> Option<i64> {
        self.read().get(&destination)?.budget.as_ref()?.remaining()
    }

    /// Whether the destination has nothing left to spend: the same test [`LifetimeBudget::spend`]
    fn budget_exhausted(&self, destination: DestinationId) -> bool {
        matches!(self.budget_remaining(destination), Some(remaining) if remaining <= 0)
    }

    /// Spend one unit of `destination`'s lifetime budget. `true` if spent (or the destination is
    #[must_use]
    pub fn spend_budget(&self, destination: DestinationId) -> bool {
        match self
            .read()
            .get(&destination)
            .and_then(|d| d.budget.as_ref())
        {
            Some(b) => b.spend(),
            None => true,
        }
    }

    /// Compensating refund of one unit previously spent (see [`budget::LifetimeBudget::refund`]).
    pub fn refund_budget(&self, destination: DestinationId) {
        if let Some(b) = self
            .read()
            .get(&destination)
            .and_then(|d| d.budget.as_ref())
        {
            b.refund();
        }
    }

    /// Count one served success of `destination` on a member set no breaker policy covers: the
    /// destination's own count, with no cell created (an unconfigured member set trips nothing).
    pub fn count_ok(&self, destination: DestinationId) {
        self.on_destination(destination, |d| increment_lifetime_count(&d.ok));
    }

    /// Count one client fault answered by `destination`: the count alone, in no cell, so it
    /// neither trips nor extends a streak.
    pub fn count_client_fault(&self, destination: DestinationId) {
        self.on_destination(destination, |d| increment_lifetime_count(&d.client_fault));
    }

    /// Put back `destination`'s client-fault count a snapshot carried (an apply or a restart).
    pub fn restore_client_faults(&self, destination: DestinationId, count: u64) {
        self.on_destination(destination, |d| {
            d.client_fault.store(count, Ordering::Relaxed)
        });
    }

    /// `destination`'s client faults over its lifetime ([`Self::count_client_fault`]); 0 for a
    /// destination the unit never recorded.
    pub fn client_faults(&self, destination: DestinationId) -> u64 {
        self.read()
            .get(&destination)
            .map_or(0, |d| d.client_fault.load(Ordering::Relaxed))
    }

    /// Run `f` on `destination`'s entry, registering the entry if the unit has none yet.
    fn on_destination<R>(
        &self,
        destination: DestinationId,
        f: impl FnOnce(&Destination) -> R,
    ) -> R {
        if let Some(d) = self.read().get(&destination) {
            return f(d);
        }
        f(self
            .destinations
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(destination)
            .or_default())
    }

    /// `(ok, err)` over `destination`'s lifetime, every member set together: served successes counted on
    /// its cells and by [`Self::count_ok`], errors counted on its cells. `None` for a destination
    /// the unit never recorded.
    pub fn lifetime(&self, destination: DestinationId) -> Option<(u64, u64)> {
        let read = self.read();
        let d = read.get(&destination)?;
        Some(d.default.iter().chain(d.member_sets.values()).fold(
            (d.ok.load(Ordering::Relaxed), 0),
            |(ok, err), cell| {
                (
                    ok.saturating_add(cell.ok_count()),
                    err.saturating_add(cell.err_count()),
                )
            },
        ))
    }

    /// `destination`'s breaker state, every member set together: open while any cell is (until the
    /// latest of their deadlines), half-open while any cell probes, closed otherwise. `None` for a
    /// destination the unit never recorded. Reads only.
    pub fn state(&self, destination: DestinationId) -> Option<CellState> {
        let read = self.read();
        let d = read.get(&destination)?;
        Some(
            d.default
                .iter()
                .chain(d.member_sets.values())
                .map(|cell| cell.state())
                .fold(CellState::Closed, CellState::worse),
        )
    }

    /// Read the counts and worst state for a stats row in one traversal of the destination.
    pub fn lifetime_state(&self, destination: DestinationId) -> Option<(u64, u64, CellState)> {
        let read = self.read();
        let d = read.get(&destination)?;
        Some(d.default.iter().chain(d.member_sets.values()).fold(
            (d.ok.load(Ordering::Relaxed), 0u64, CellState::Closed),
            |(ok, err, state), cell| {
                (
                    ok.saturating_add(cell.ok_count()),
                    err.saturating_add(cell.err_count()),
                    state.worse(cell.state()),
                )
            },
        ))
    }

    /// The `(member set, destination)` cell as the ordering hooks' opt-in signals read it, in ONE
    /// reading that creates nothing: its state when `state` (closed for a cell never recorded,
    /// as 1.5.5 read a fresh cell), and when `outcomes` its `(outcomes, errors)` over the
    /// [`RECENT_ERROR_WINDOW_S`] seconds to `now` (`None` for a cell never recorded).
    pub fn reading(
        &self,
        member_set: &str,
        destination: DestinationId,
        now: u64,
        state: bool,
        outcomes: bool,
    ) -> (Option<CellState>, Option<(usize, usize)>) {
        let read = self.read();
        let cell = read.get(&destination).and_then(|d| d.cell(member_set));
        (
            state.then(|| cell.map_or(CellState::Closed, |cell| cell.state())),
            cell.filter(|_| outcomes)
                .map(|cell| cell.outcomes_in_window(now, RECENT_ERROR_WINDOW_S)),
        )
    }

    /// Release the cells and counters of a destination whose owner retired its final binding.
    /// The owner must serialize retirement with ID allocation and never reassign this ID.
    pub fn retire_destination(&self, destination: DestinationId) {
        self.destinations
            .write()
            .unwrap_or_else(|err| err.into_inner())
            .remove(&destination);
    }

    /// The `(member set, destination)` cell, registered for the destination's hard-down fan-out
    pub fn cell(&self, member_set: &str, destination: DestinationId) -> Arc<BreakerCell> {
        self.cell_with(member_set, destination, |fresh, default| {
            if let Some(default) = default {
                fresh.inherit_health(default);
            }
        })
    }

    /// [`Self::cell`], with `seed` run on the cell exactly when THIS call creates it, before any
    pub fn cell_seeded(
        &self,
        member_set: &str,
        destination: DestinationId,
        seed: impl FnOnce(&BreakerCell),
    ) -> Arc<BreakerCell> {
        self.cell_with(member_set, destination, |fresh, _| seed(fresh))
    }

    /// The `(member set, destination)` cell if it exists, creating nothing.
    fn existing(&self, member_set: &str, destination: DestinationId) -> Option<Arc<BreakerCell>> {
        self.read().get(&destination)?.cell(member_set).cloned()
    }

    /// Run `f` on the `(member set, destination)` cell under the map's read lock, with no copy of the
    fn on_cell<R>(
        &self,
        member_set: &str,
        destination: DestinationId,
        f: impl Fn(&BreakerCell) -> R,
    ) -> R {
        if let Some(cell) = self
            .read()
            .get(&destination)
            .and_then(|d| d.cell(member_set))
        {
            return f(cell);
        }
        f(&self.cell(member_set, destination))
    }

    /// The one creation path. `seed` runs on the cell exactly when THIS call creates it, under the
    fn cell_with(
        &self,
        member_set: &str,
        destination: DestinationId,
        seed: impl FnOnce(&BreakerCell, Option<&BreakerCell>),
    ) -> Arc<BreakerCell> {
        if let Some(c) = self.existing(member_set, destination) {
            return c;
        }
        let mut destinations = self.destinations.write().unwrap_or_else(|e| e.into_inner());
        let dest = destinations.entry(destination).or_default();
        if let Some(c) = dest.cell(member_set) {
            return Arc::clone(c);
        }
        let cell = BreakerCell::new();
        seed(
            &cell,
            (!member_set.is_empty())
                .then(|| dest.cell(""))
                .flatten()
                .map(|c| &**c),
        );
        let cell = Arc::new(cell);
        if member_set.is_empty() {
            dest.default = Some(Arc::clone(&cell));
        } else {
            let key = Box::from(member_set);
            dest.member_sets.insert(key, Arc::clone(&cell));
        }
        cell
    }

    /// Whether a cell for this member set and destination already exists, without creating one.
    #[cfg(test)]
    pub(crate) fn has_cell(&self, member_set: &str, destination: DestinationId) -> bool {
        self.existing(member_set, destination).is_some()
    }

    /// Trip EVERY existing member set cell for `destination` hard-down at once (the default `""`
    pub fn hard_down_all(&self, destination: DestinationId, now: u64) -> bool {
        self.hard_down_stated(destination, None, now)
    }

    /// [`Self::hard_down_all`] on a definitive answer whose reading states `reason`: the reason is
    /// held on the destination, replacing the one before, for the health read to name
    /// ([`Self::hard_down_reason`]). A hard-down is rare, so it takes the map's write lock once.
    pub fn hard_down_stated(
        &self,
        destination: DestinationId,
        reason: Option<&str>,
        now: u64,
    ) -> bool {
        let cooldown = self.hard_down_cooldown_secs();
        self.fan_out(destination, reason, |_, cell| {
            cell.hard_down_reported(now, cooldown, reason.is_some())
        })
    }

    /// The reason the last stated hard-down of `destination` gave, if one did (an off-path read).
    pub fn hard_down_reason(&self, destination: DestinationId) -> Option<String> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "off-path read (health reporting, not per request): the owned copy is the answer"
            )
        )]
        self.read()
            .get(&destination)?
            .hard_down_reason
            .as_deref()
            .map(str::to_owned)
    }

    /// Current hard-down causes for health reporting, independent of the last diagnostic.
    pub fn reported_hard_down(
        &self,
        member_set: &str,
        destination: DestinationId,
    ) -> ReportedHardDown {
        let read = self.read();
        let Some(dest) = read.get(&destination) else {
            return ReportedHardDown::default();
        };
        let default = dest
            .default
            .as_ref()
            .is_some_and(|c| c.reported_hard_down());
        let member_set_down = dest
            .member_sets
            .get(member_set)
            .map_or(default, |c| c.reported_hard_down());
        ReportedHardDown {
            member_set: member_set_down,
            destination: default
                || member_set_down
                || dest.member_sets.values().any(|c| c.reported_hard_down()),
        }
    }

    /// Apply one result to the default cell and every named cell under the map's write lock.
    /// This orders destination-wide results and cell creation against each other. The callback
    /// operates on its cell and may look up policy. It must avoid re-entering this unit.
    fn fan_out<R>(
        &self,
        destination: DestinationId,
        hard_down_reason: Option<&str>,
        f: impl Fn(&str, &BreakerCell) -> R,
    ) -> R {
        let mut destinations = self.destinations.write().unwrap_or_else(|e| e.into_inner());
        let dest = destinations.entry(destination).or_default();
        if let Some(reason) = hard_down_reason {
            dest.hard_down_reason = Some(Box::from(reason));
        }
        let default = dest
            .default
            .get_or_insert_with(|| Arc::new(BreakerCell::new()));
        let result = f("", default);
        for (member_set, cell) in &dest.member_sets {
            let _ = f(member_set, cell);
        }
        result
    }

    /// THE HEALTH PROBER'S TRIGGER (1.5.5 `lane_needs_probe`): whether the breaker suppresses
    pub fn suppressing(&self, destination: DestinationId, now: u64) -> bool {
        self.read().get(&destination).is_some_and(|d| {
            d.default
                .iter()
                .chain(d.member_sets.values())
                .any(|cell| cell.suppression_start(now).is_some())
        })
    }

    /// Side-effect-free: when the breaker began suppressing `destination` (Unix seconds), `None`
    /// while no cell of it suppresses. The earliest start among its suppressing cells; 0 when one
    /// was restored suppressed from a snapshot (start unknown, see
    /// [`BreakerCell::suppressed_since`]).
    pub fn suppressed_since(&self, destination: DestinationId, now: u64) -> Option<u64> {
        self.read().get(&destination).and_then(|d| {
            d.default
                .iter()
                .chain(d.member_sets.values())
                .filter_map(|cell| cell.suppression_start(now))
                .min()
        })
    }

    /// ONE HEALTH PROBE'S ANSWER, folded into EVERY cell of `destination` — the default cell and
    pub fn probed(
        &self,
        destination: DestinationId,
        outcome: Outcome,
        cfg_of: &dyn Fn(&str) -> Option<BreakerCfg>,
        now: u64,
        token: &Pass<Route>,
    ) {
        self.probed_after(
            destination,
            outcome,
            cfg_of,
            now,
            token,
            ProbeDispatch::begin(),
        );
    }

    /// Record an active probe against the suppression state preceding its dispatch.
    pub fn probed_after(
        &self,
        destination: DestinationId,
        outcome: Outcome,
        cfg_of: &dyn Fn(&str) -> Option<BreakerCfg>,
        now: u64,
        _token: &Pass<Route>,
        dispatch: ProbeDispatch,
    ) {
        match outcome {
            Outcome::RecordNothing => {}
            Outcome::HardDown => {
                let _ = self.hard_down_all(destination, now);
            }
            Outcome::Success => self.fan_out(destination, None, |_, cell| {
                cell.record_background_success(now, dispatch);
            }),
            Outcome::Transient { retry_after } | Outcome::RateLimit { retry_after } => {
                let max_honored = self.max_honored_retry_after_secs();
                self.fan_out(destination, None, |member_set, cell| {
                    if let Some(cfg) = cfg_of(member_set) {
                        let _ = cell.record_failure_from(
                            now,
                            &cfg,
                            retry_after,
                            max_honored,
                            ProbeOwner::Background(dispatch),
                        );
                    }
                });
            }
        }
    }

    /// Record a dispatched request. Only a matching admission may resolve a half-open probe.
    pub fn observe_attempt(
        &self,
        member_set: &str,
        destination: DestinationId,
        attempt: AttemptOutcome<'_>,
        cfg: &BreakerCfg,
        now: u64,
        _token: &Pass<Route>,
    ) -> bool {
        if attempt.outcome == Outcome::HardDown {
            return self.hard_down_stated(destination, attempt.reason, now);
        }
        self.record_outcome(
            member_set,
            destination,
            attempt.outcome,
            cfg,
            now,
            ProbeOwner::Attempt(attempt.probe_epoch),
        )
    }

    fn record_outcome(
        &self,
        member_set: &str,
        destination: DestinationId,
        outcome: Outcome,
        cfg: &BreakerCfg,
        now: u64,
        owner: ProbeOwner,
    ) -> bool {
        match outcome {
            Outcome::RecordNothing => {
                // A caller's fault: counted beside the breaker (the `client_fault` count), never
                // charged to it.
                self.count_client_fault(destination);
                false
            }
            Outcome::HardDown => self.hard_down_all(destination, now),
            Outcome::Success => {
                let _ = self.on_cell(member_set, destination, |cell| {
                    cell.count_ok();
                    cell.record_success_from(now, owner)
                });
                false
            }

            Outcome::Transient { retry_after } | Outcome::RateLimit { retry_after } => {
                let max_honored = self.max_honored_retry_after_secs();
                self.on_cell(member_set, destination, |cell| {
                    cell.record_failure_from(now, cfg, retry_after, max_honored, owner)
                        .tripped()
                })
            }
        }
    }

    /// Mutating admission attempt: wins-or-loses the single-flight probe, checking the destination's
    pub fn try_admit(
        &self,
        member_set: &str,
        destination: DestinationId,
        now: u64,
    ) -> Result<Admit, LaneState> {
        if self.budget_exhausted(destination) {
            return Err(LaneState::BudgetExhausted);
        }
        self.on_cell(member_set, destination, |cell| match cell.acquire(now) {
            ProbeAdmit::Denied(DeniedBy::Cooling { until }) => Err(LaneState::Suppressed { until }),
            ProbeAdmit::Denied(DeniedBy::ProbeInFlight) => Err(LaneState::ProbeInFlight),
            ProbeAdmit::ReadyNoProbe => Ok(Admit { probe_epoch: None }),
            ProbeAdmit::ProbeWon(epoch) => Ok(Admit {
                probe_epoch: Some(epoch),
            }),
        })
    }

    /// Release a probe won by [`Self::try_admit`] but never dispatched (owner-checked: a stale,
    pub fn release_probe(&self, member_set: &str, destination: DestinationId, owned_epoch: u64) {
        if let Some(cell) = self
            .read()
            .get(&destination)
            .and_then(|d| d.cell(member_set))
        {
            cell.release_probe_owned(owned_epoch);
        }
    }

    /// THE NOT-TRUSTED HOLD (PM decision on OWNER RULING 6): `destination`'s far end, dialled for
    /// `member_set` (graded by `cfg`), was refused at its handshake as not the destination configured.
    /// The `(member_set, destination)` cell is held out under its own reason for the breaker's own
    /// cooldown, never as a fault ([`BreakerCell::hold_untrusted`]): the walk passes the member over
    /// as it passes over an open cell, with no new test on the admission, and the hold closes itself
    /// with one re-dial per cooldown. Another member set dialling the same far end meets it on its own
    /// dial and is held in turn. `true` when the hold is fresh. A refusal is rare, so this takes the
    /// map's lock once (cold).
    pub fn hold_untrusted(
        &self,
        member_set: &str,
        destination: DestinationId,
        cfg: &BreakerCfg,
        now: u64,
    ) -> bool {
        let max_honored = self.max_honored_retry_after_secs();
        self.on_cell(member_set, destination, |cell| {
            cell.hold_untrusted(now, cfg, max_honored)
        })
    }

    /// Whether `destination` is held out of `member_set` as not trusted ([`Self::hold_untrusted`]).
    /// Off the request path only: a walk's exhaustion and the admin read.
    pub fn held_untrusted(&self, member_set: &str, destination: DestinationId) -> bool {
        self.existing(member_set, destination)
            .is_some_and(|cell| cell.held_untrusted())
    }

    /// A probe won by [`Self::try_admit`] on a member set no breaker policy grades, whose attempt
    /// SERVED: a cell held as not trusted is lifted (its far end verified); any other probe is released
    /// as [`Self::release_probe`] releases it (no policy grades it).
    pub fn release_probe_served(
        &self,
        member_set: &str,
        destination: DestinationId,
        owned_epoch: u64,
    ) {
        if let Some(cell) = self
            .read()
            .get(&destination)
            .and_then(|d| d.cell(member_set))
        {
            cell.release_probe_served(owned_epoch);
        }
    }
}

/// What a named member set's cell is created carrying from the destination's default cell: its state,
fn inherited(default: &BreakerCell) -> CellSnapshot {
    CellSnapshot {
        err: 0,
        ok: 0,
        ..default.snapshot()
    }
}

impl sealed::Sealed for BreakerUnit {}

impl Breaker for BreakerUnit {
    fn observe(
        &self,
        member_set: &str,
        destination: DestinationId,
        outcome: Outcome,
        cfg: &BreakerCfg,
        now: u64,
        _token: &Pass<Route>,
    ) -> bool {
        self.record_outcome(
            member_set,
            destination,
            outcome,
            cfg,
            now,
            ProbeOwner::Current,
        )
    }

    fn state(
        &self,
        member_set: &str,
        destination: DestinationId,
        now: u64,
        _token: &Pass<Route>,
    ) -> LaneState {
        if self.budget_exhausted(destination) {
            return LaneState::BudgetExhausted;
        }
        if let Some(cell) = self.existing(member_set, destination) {
            return lane_state_from_verdict(cell.verdict(now));
        }

        let unborn = match (member_set.is_empty(), self.existing("", destination)) {
            (false, Some(default)) => inherited(&default),
            _ => CellSnapshot::default(),
        };
        lane_state_from_verdict(unborn.verdict(now))
    }
}

#[cfg(test)]
mod tests;
