// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Process-local selected-resource rates. These ephemeral cells never enter the money ledger.
//! A request count is reserved until handoff; a unit count observes high-water usage and explicit
//! uncertainty.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLockWriteGuard};

use busbar_contract::Count;
use busbar_ports::codec::fallback_wire::class_text;
use foldhash::HashMap;

use super::selected_policy::ResolvedSelectedRules;
use super::sharded::Sharded;
use crate::plane_driver::PreparedRateAttempt;

const CELL_CAPACITY: usize = 262_144;
const MAX_RULES: usize = 32;
const MAX_CLASSES: usize = 64;
const MINUTE_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RateMetric {
    Requests,
    /// A count of one ledgered unit, by the name the rule gives it (the declaration's own text).
    Unit(&'static str),
}

#[derive(Clone, Debug)]
pub(crate) struct RateTerms {
    // Shared with the current policy and the resolved request: a hold clones the handles, never the text.
    pub(crate) group_id: Arc<str>,
    pub(crate) rule_id: Arc<str>,
    pub(crate) key_id: Arc<str>,
    pub(crate) instance: Arc<str>,
    pub(crate) resource: Arc<str>,
    pub(crate) metric: RateMetric,
    pub(crate) threshold: u64,
}

/// One rate scope's identity: the terms' shared handles and the metric, compared part by part.
/// Structured parts cannot alias the way joined text could, and a capture shares the handles
/// instead of writing their bytes into a fresh key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ScopeKey {
    group_id: Arc<str>,
    rule_id: Arc<str>,
    key_id: Arc<str>,
    instance: Arc<str>,
    resource: Arc<str>,
    metric: RateMetric,
}

impl RateTerms {
    fn scope_key(&self) -> ScopeKey {
        ScopeKey {
            group_id: Arc::clone(&self.group_id),
            rule_id: Arc::clone(&self.rule_id),
            key_id: Arc::clone(&self.key_id),
            instance: Arc::clone(&self.instance),
            resource: Arc::clone(&self.resource),
            metric: self.metric,
        }
    }

    fn valid(&self) -> bool {
        [
            self.group_id.as_ref(),
            self.rule_id.as_ref(),
            self.key_id.as_ref(),
            self.instance.as_ref(),
            self.resource.as_ref(),
        ]
        .iter()
        .all(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RateSnapshot {
    pub(crate) provisional_requests: u64,
    pub(crate) committed_requests: u64,
    pub(crate) known: Count,
    pub(crate) uncertain: bool,
    pub(crate) exhausted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RateRefusalKind {
    Requests,
    Unit,
    Uncertain,
    ExhaustedArithmetic,
    StateCapacity,
    InvalidBinding,
    ExpiredReservation,
    ClockUnavailable,
}

#[derive(Debug)]
pub(crate) struct RateRefusal {
    pub(crate) kind: RateRefusalKind,
}

impl RateRefusal {
    fn bare(kind: RateRefusalKind) -> Self {
        Self { kind }
    }
}

/// Owns the original preparation only after any provisional charges have been released.
#[derive(Debug)]
pub(crate) struct RateRejected {
    pub(crate) reason: RateRefusal,
    pub(crate) prepared: PreparedRateAttempt,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EffectiveCount<'a> {
    pub(crate) class: &'a str,
    pub(crate) quantity: Option<Count>,
    /// The class's rate high-water this attempt has already counted: the attempt's own usage
    /// facts before this batch. Only the rise above it is new known usage.
    pub(crate) counted: Count,
    pub(crate) authoritative: bool,
}

/// One complete declaration-aligned view, after the money consumer selects each source.
pub(crate) struct EffectiveCountView<'a>(pub(crate) Vec<EffectiveCount<'a>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Coverage {
    Complete,
    Partial,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RateObservationError {
    InvalidView,
    Incomplete,
    Arithmetic,
    Sealed,
}

/// The rate windows' clock: wall time at boot plus monotonic time since, so a wall-clock step
/// cannot move a window. Anchored by one reading of both clocks.
struct RateClock {
    epoch: [u8; 16],
    /// The anchor's wall reading in milliseconds; `None` when the wall clock read the epoch or
    /// earlier (unavailable).
    boot_ms: Option<u64>,
    /// The anchor's monotonic reading in nanoseconds.
    started_ns: u64,
    #[cfg(test)]
    elapsed: Option<Arc<AtomicU64>>,
}

impl RateClock {
    fn new() -> Self {
        let at = crate::store::Stamp::now();
        Self {
            epoch: crate::snapshot::boot_nonce(),
            boot_ms: (at.wall_ns != 0).then_some(at.wall_ns / 1_000_000),
            started_ns: at.mono_ns,
            #[cfg(test)]
            elapsed: None,
        }
    }

    /// The current minute, read on the monotonic clock against the anchor (once per call; a test
    /// steps `elapsed` in its place).
    fn minute(&self) -> Option<u64> {
        if self.epoch == [0; 16] {
            return None;
        }
        #[cfg(test)]
        if let Some(elapsed) = &self.elapsed {
            return self.minute_after(elapsed.load(Ordering::Relaxed));
        }
        self.minute_after(crate::store::monotonic_ns().saturating_sub(self.started_ns) / 1_000_000)
    }

    /// The minute `elapsed` milliseconds after the anchor.
    fn minute_after(&self, elapsed: u64) -> Option<u64> {
        let minute = self.boot_ms?.checked_add(elapsed)? / MINUTE_MS;
        minute.checked_add(1)?.checked_mul(MINUTE_MS)?;
        Some(minute)
    }
}

#[derive(Default)]
struct MinuteCell {
    provisional: u64,
    committed: u64,
    known: Count,
    exhausted: bool,
    references: usize,
    live_incomplete: u64,
    terminal_unknown_through: Option<u64>,
}

#[derive(Default)]
struct Scope {
    windows: BTreeMap<u64, MinuteCell>,
    /// The minutes whose window still has a committed unit-count attempt observing (its
    /// `live_incomplete` is not zero), kept as attempts commit and seal.
    incomplete: BTreeSet<u64>,
    /// The latest minute an unknown terminal of this scope reaches, kept as terminals seal. A
    /// window expires only once its own reach is before the expiring minute, and every minute
    /// read under the shard lock is at or after that one, so this answers what the windows'
    /// own reaches would.
    unknown_through: Option<u64>,
}

/// Drop every window before `minute` that holds no reference and no unknown terminal reaching
/// `minute`, by key; returns how many it dropped. A window at or after `minute` is always kept,
/// so only the range before `minute` is read.
fn expire_windows(windows: &mut BTreeMap<u64, MinuteCell>, minute: u64) -> usize {
    let mut released = 0;
    let mut from = 0;
    while let Some(at) = windows
        .range(from..minute)
        .find(|(_, cell)| {
            cell.references == 0
                && !cell
                    .terminal_unknown_through
                    .is_some_and(|through| through >= minute)
        })
        .map(|(&at, _)| at)
    {
        windows.remove(&at);
        released += 1;
        from = at + 1;
    }
    released
}

impl Scope {
    /// An earlier window still observing, or an unknown terminal reaching `minute`: two keyed
    /// reads of the aggregates, never a pass over the windows.
    fn uncertain(&self, minute: u64) -> bool {
        self.incomplete.first().is_some_and(|&at| at < minute)
            || self
                .unknown_through
                .is_some_and(|through| through >= minute)
    }

    fn window(&mut self, minute: u64) -> &mut MinuteCell {
        self.windows
            .get_mut(&minute)
            .expect("live rate guard retains its captured cell")
    }

    /// A committed unit-count attempt of the `minute` window starts observing.
    fn observing(&mut self, minute: u64) {
        self.window(minute).live_incomplete += 1;
        self.incomplete.insert(minute);
    }

    /// A unit-count attempt of the `minute` window seals; `unknown` is the minute its unknown
    /// terminal reaches, when its usage is not completely known.
    fn sealed(&mut self, minute: u64, unknown: Option<u64>) {
        let cell = self
            .windows
            .get_mut(&minute)
            .expect("live rate guard retains its captured cell");
        if let Some(now) = unknown {
            cell.terminal_unknown_through = Some(
                cell.terminal_unknown_through
                    .map_or(now, |old| old.max(now)),
            );
            self.unknown_through = Some(self.unknown_through.map_or(now, |old| old.max(now)));
        }
        cell.live_incomplete -= 1;
        if cell.live_incomplete == 0 {
            self.incomplete.remove(&minute);
        }
    }
}

/// The write guards of the shards one hold's scopes live in (one per shard; eight inline).
type Locked<'a> = smallvec::SmallVec<[(usize, RwLockWriteGuard<'a, HashMap<ScopeKey, Scope>>); 8]>;

/// One hold's captured scopes (at most MAX_RULES). A Vec: inline storage would grow every reservation
/// and the refusals that return one.
type Captures = Vec<Captured>;

struct Captured {
    terms: RateTerms,
    key: ScopeKey,
    shard: usize,
}

impl Captured {
    fn map<'a, 'b>(&self, locks: &'b mut Locked<'a>) -> &'b mut HashMap<ScopeKey, Scope> {
        &mut locks
            .iter_mut()
            .find(|(shard, _)| *shard == self.shard)
            .expect("captured shard is locked")
            .1
    }

    fn scope<'a, 'b>(&self, locks: &'b mut Locked<'a>) -> &'b mut Scope {
        self.map(locks)
            .get_mut(&self.key)
            .expect("live rate guard retains its captured scope")
    }

    fn cell<'a, 'b>(&self, locks: &'b mut Locked<'a>, minute: u64) -> &'b mut MinuteCell {
        self.scope(locks).window(minute)
    }
}

/// The serving GovState retains this owner across policy reloads. No rate state is durable.
pub(crate) struct SelectedRates {
    cells: Sharded<Scope, ScopeKey>,
    clock: RateClock,
    unavailable: AtomicBool,
    capacity: usize,
    leases: AtomicUsize,
    sweep_cursor: AtomicUsize,
}

impl super::GovState {
    pub(crate) fn selected_rates(&self) -> &Arc<SelectedRates> {
        &self.selected_rates
    }
}

impl SelectedRates {
    pub(super) fn new() -> Self {
        Self {
            cells: Sharded::new(),
            clock: RateClock::new(),
            unavailable: AtomicBool::new(false),
            capacity: CELL_CAPACITY,
            leases: AtomicUsize::new(0),
            sweep_cursor: AtomicUsize::new(0),
        }
    }

    fn minute(&self) -> Result<u64, RateRefusal> {
        if !self.unavailable.load(Ordering::Acquire) {
            if let Some(minute) = self.clock.minute() {
                return Ok(minute);
            }
            self.unavailable.store(true, Ordering::Release);
        }
        Err(RateRefusal::bare(RateRefusalKind::ClockUnavailable))
    }

    /// Policy publication stamps activation on the same monotonic window clock as admission.
    pub(crate) fn activation_minute(&self) -> Result<u64, RateRefusal> {
        self.minute()
    }

    /// The rules' terms, built as `capture` takes them (no intermediate Vec).
    fn terms(
        resolved: &ResolvedSelectedRules,
    ) -> Result<impl ExactSizeIterator<Item = RateTerms> + '_, RateRefusal> {
        if resolved.rows().len() > MAX_RULES
            || (resolved.resource().is_none() && !resolved.rows().is_empty())
        {
            return Err(RateRefusal::bare(RateRefusalKind::InvalidBinding));
        }
        Ok(resolved.rows().iter().map(|row| RateTerms {
            group_id: Arc::clone(row.group_handle()),
            rule_id: Arc::clone(row.rule_handle()),
            key_id: Arc::clone(resolved.key_handle()),
            instance: Arc::clone(resolved.instance_handle()),
            resource: resolved.resource_handle().cloned().unwrap_or_default(),
            metric: row.metric(),
            threshold: row.threshold(),
        }))
    }

    pub(crate) fn reserve(
        self: &Arc<Self>,
        resolved: &ResolvedSelectedRules,
        prepared: PreparedRateAttempt,
    ) -> Result<RateReservation, Box<RateRejected>> {
        if resolved.key_id() != prepared.key_id()
            || resolved.instance() != prepared.instance()
            || resolved.resource() != prepared.resource()
        {
            return Err(Box::new(RateRejected {
                reason: RateRefusal::bare(RateRefusalKind::InvalidBinding),
                prepared,
            }));
        }
        let result = Self::terms(resolved).and_then(|terms| {
            self.sweep_next();
            self.reserve_shared(terms, prepared.physical_classes(), resolved.lane())
        });
        match result {
            Ok(hold) => Ok(RateReservation { hold, prepared }),
            Err(reason) => Err(Box::new(RateRejected { reason, prepared })),
        }
    }

    fn capture(
        &self,
        terms: impl IntoIterator<Item = RateTerms, IntoIter: ExactSizeIterator>,
    ) -> Result<Captures, RateRefusal> {
        let terms = terms.into_iter();
        if terms.len() > MAX_RULES {
            return Err(RateRefusal::bare(RateRefusalKind::InvalidBinding));
        }
        let mut captures = Captures::with_capacity(terms.len());
        for terms in terms {
            if !terms.valid() {
                return Err(RateRefusal::bare(RateRefusalKind::InvalidBinding));
            }
            let key = terms.scope_key();
            if captures.iter().any(|held| held.key == key) {
                return Err(RateRefusal::bare(RateRefusalKind::InvalidBinding));
            }
            captures.push(Captured {
                shard: self.cells.shard_index(&terms.key_id),
                key,
                terms,
            });
        }
        Ok(captures)
    }

    fn lock(&self, captures: &[Captured]) -> Locked<'_> {
        let mut mask = captures
            .iter()
            .fold(0u64, |mask, row| mask | (1u64 << row.shard));
        let mut locks = Locked::new();
        while mask != 0 {
            let index = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            locks.push((index, self.cells.shard_at(index).write()));
        }
        locks
    }

    fn prune_scope(&self, map: &mut HashMap<ScopeKey, Scope>, key: &ScopeKey, minute: u64) {
        let Some(scope) = map.get_mut(key) else {
            return;
        };
        let released = expire_windows(&mut scope.windows, minute);
        if scope.windows.is_empty() {
            map.remove(key);
        }
        // The last scope/key is physically removed before its last lease is returned.
        self.leases.fetch_sub(released, Ordering::AcqRel);
    }

    fn sweep_map(&self, map: &mut HashMap<ScopeKey, Scope>, minute: u64) {
        let mut released = 0;
        map.retain(|_, scope| {
            released += expire_windows(&mut scope.windows, minute);
            !scope.windows.is_empty()
        });
        self.leases.fetch_sub(released, Ordering::AcqRel);
    }

    fn sweep_next(&self) {
        // A bounded rotating pass; capacity safety never relies on this pass making progress.
        let cursor = self.sweep_cursor.fetch_add(1, Ordering::Relaxed);
        if !cursor.is_multiple_of(64) {
            return;
        }
        if let Ok(minute) = self.minute() {
            let index = (cursor / 64) % super::GOV_SHARDS;
            self.sweep_map(&mut self.cells.shard_at(index).write(), minute);
        }
    }

    #[cfg(test)]
    fn sweep_all(&self) {
        let minute = self.minute().unwrap();
        for index in 0..super::GOV_SHARDS {
            self.sweep_map(&mut self.cells.shard_at(index).write(), minute);
        }
    }

    fn lease(&self, count: usize) -> bool {
        self.leases
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(count)
                    .filter(|total| *total <= self.capacity)
            })
            .is_ok()
    }

    fn snapshot(
        &self,
        row: &Captured,
        locks: &mut Locked<'_>,
        cell_minute: u64,
        now: u64,
    ) -> RateSnapshot {
        let scope = row.map(locks).get(&row.key);
        let cell = scope.and_then(|scope| scope.windows.get(&cell_minute));
        RateSnapshot {
            provisional_requests: cell.map_or(0, |cell| cell.provisional),
            committed_requests: cell.map_or(0, |cell| cell.committed),
            known: cell.map_or(Count::ZERO, |cell| cell.known),
            uncertain: scope.is_some_and(|scope| scope.uncertain(now)),
            exhausted: cell.is_some_and(|cell| cell.exhausted),
        }
    }

    fn blocked(
        &self,
        row: &Captured,
        locks: &mut Locked<'_>,
        minute: u64,
        reserve: bool,
    ) -> Option<RateRefusal> {
        let snapshot = self.snapshot(row, locks, minute, minute);
        let kind = if snapshot.exhausted {
            Some(RateRefusalKind::ExhaustedArithmetic)
        } else {
            match row.terms.metric {
                RateMetric::Requests if reserve => match snapshot
                    .committed_requests
                    .checked_add(snapshot.provisional_requests)
                    .and_then(|n| n.checked_add(1))
                {
                    None => Some(RateRefusalKind::ExhaustedArithmetic),
                    Some(total) if total > row.terms.threshold => Some(RateRefusalKind::Requests),
                    Some(_) => None,
                },
                RateMetric::Unit(_) if snapshot.uncertain => Some(RateRefusalKind::Uncertain),
                // `known` adds the physical classes of the prepared attempts that count toward
                // the rule's unit on the instance's lane (`units::counts_toward`).
                RateMetric::Unit(_)
                    if snapshot.known
                        >= Count::from_micros(i128::from(row.terms.threshold) * 1_000_000) =>
                {
                    Some(RateRefusalKind::Unit)
                }
                _ => None,
            }
        };
        kind.map(|kind| RateRefusal { kind })
    }

    /// Reserve over `classes`, the prepared attempt's physical class names. The list is shared
    /// (the checkpoint's own), so the hold names its classes without copying one; each class's
    /// counted high-water lives in the attempt's own usage facts, never in the hold. `lane`: the
    /// instance's own lane, shared into the hold: a unit-count row counts only the classes that
    /// count toward its unit there.
    fn reserve_shared(
        self: &Arc<Self>,
        terms: impl IntoIterator<Item = RateTerms, IntoIter: ExactSizeIterator>,
        classes: &Arc<[busbar_contract::kept::Text]>,
        lane: &busbar_contract::kept::Text,
    ) -> Result<RateHold, RateRefusal> {
        if classes.len() > MAX_CLASSES
            || classes.iter().enumerate().any(|(at, class)| {
                class_text(class.as_bytes()).is_err()
                    || classes[..at].iter().any(|old| old == class)
            })
        {
            return Err(RateRefusal::bare(RateRefusalKind::InvalidBinding));
        }
        let captures = self.capture(terms)?;
        let mut locks = self.lock(&captures);
        let minute = if captures.is_empty() {
            0
        } else {
            self.minute()?
        };
        let mut missing = 0;
        for row in &captures {
            self.prune_scope(row.map(&mut locks), &row.key, minute);
            if let Some(refusal) = self.blocked(row, &mut locks, minute, true) {
                return Err(refusal);
            }
            if let Some(cell) = row
                .map(&mut locks)
                .get(&row.key)
                .and_then(|s| s.windows.get(&minute))
            {
                if cell.references == usize::MAX {
                    return Err(RateRefusal::bare(RateRefusalKind::ExhaustedArithmetic));
                }
            } else {
                missing += 1;
            }
        }
        if !self.lease(missing) {
            return Err(RateRefusal::bare(RateRefusalKind::StateCapacity));
        }
        for row in &captures {
            let cell = row
                .map(&mut locks)
                .entry(row.key.clone())
                .or_default()
                .windows
                .entry(minute)
                .or_default();
            cell.references += 1;
            if row.terms.metric == RateMetric::Requests {
                cell.provisional += 1;
            }
        }
        drop(locks);
        Ok(RateHold {
            rates: self.clone(),
            captures,
            minute,
            phase: Phase::Reserved,
            classes: Arc::clone(classes),
            lane: lane.clone(),
            // No class to report is every class reported.
            authoritative: classes.is_empty(),
        })
    }

    // A hold's rows: the owner of the cells does each row's work under the hold's locks, over
    // the hold's own captured rows (at most MAX_RULES), as `reserve_shared` does.

    /// Return the provisional charge and reference of each reserved row of `captures` (reserved
    /// at `minute`), then prune each scope at `now`.
    fn release_rows(&self, captures: &[Captured], locks: &mut Locked<'_>, minute: u64, now: u64) {
        for row in captures {
            let cell = row.cell(locks, minute);
            if row.terms.metric == RateMetric::Requests {
                cell.provisional -= 1;
            }
            cell.references -= 1;
            self.prune_scope(row.map(locks), &row.key, now);
        }
    }

    /// The first refusal committing `captures` in their own `minute` meets, if any.
    fn commit_refusal(
        &self,
        captures: &[Captured],
        locks: &mut Locked<'_>,
        minute: u64,
    ) -> Option<RateRefusal> {
        captures.iter().find_map(|row| {
            self.blocked(row, locks, minute, false).or_else(|| {
                let cell = row.cell(locks, minute);
                let overflow = match row.terms.metric {
                    RateMetric::Requests => cell.committed == u64::MAX,
                    RateMetric::Unit(_) => cell.live_incomplete == u64::MAX,
                };
                overflow.then(|| RateRefusal::bare(RateRefusalKind::ExhaustedArithmetic))
            })
        })
    }

    /// Move each row of `captures` from provisional to committed (requests) or observing (unit counts).
    fn commit_rows(captures: &[Captured], locks: &mut Locked<'_>, minute: u64) {
        for row in captures {
            match row.terms.metric {
                RateMetric::Requests => {
                    let cell = row.cell(locks, minute);
                    cell.provisional -= 1;
                    cell.committed += 1;
                }
                RateMetric::Unit(_) => row.scope(locks).observing(minute),
            }
        }
    }

    fn exhaust_rows(captures: &[Captured], locks: &mut Locked<'_>, minute: u64) {
        for row in captures {
            if matches!(row.terms.metric, RateMetric::Unit(_)) {
                row.cell(locks, minute).exhausted = true;
            }
        }
    }

    /// Add to every unit-count row of `captures` the rise of `view` that counts toward the row's
    /// unit on `lane` ([`unit_rise`]), all or none: one row that cannot take its rise exhausts
    /// them all.
    fn add_known(
        captures: &[Captured],
        locks: &mut Locked<'_>,
        minute: u64,
        lane: &str,
        view: &EffectiveCountView<'_>,
    ) -> Result<(), RateObservationError> {
        if captures.iter().any(|row| match row.terms.metric {
            RateMetric::Unit(unit) => match unit_rise(unit, lane, view) {
                Ok(rise) => row.cell(locks, minute).known.checked_add(rise).is_err(),
                Err(_) => true,
            },
            RateMetric::Requests => false,
        }) {
            Self::exhaust_rows(captures, locks, minute);
            return Err(RateObservationError::Arithmetic);
        }
        for row in captures {
            if let RateMetric::Unit(unit) = row.terms.metric {
                let rise = unit_rise(unit, lane, view).expect("all-row checked unit rise");
                let cell = row.cell(locks, minute);
                cell.known = cell
                    .known
                    .checked_add(rise)
                    .expect("all-row checked unit addition");
            }
        }
        Ok(())
    }

    /// Seal each row of `captures` at `now` (an unknown terminal when `unknown`), return its
    /// reference, then prune each scope.
    fn seal_rows(
        &self,
        captures: &[Captured],
        locks: &mut Locked<'_>,
        minute: u64,
        now: u64,
        unknown: bool,
    ) {
        for row in captures {
            if matches!(row.terms.metric, RateMetric::Unit(_)) {
                row.scope(locks).sealed(minute, unknown.then_some(now));
            }
            row.cell(locks, minute).references -= 1;
        }
        for row in captures {
            self.prune_scope(row.map(locks), &row.key, now);
        }
    }
}

/// The rise of `view` that counts toward `unit` on `lane`: for each class of the unit
/// (`units::counts_toward`), its quantity above the high-water its attempt already counted. A
/// class outside the unit adds nothing. `Err`: the sum leaves the count range.
fn unit_rise(
    unit: &str,
    lane: &str,
    view: &EffectiveCountView<'_>,
) -> Result<Count, busbar_contract::count::CountError> {
    Count::total(
        view.0
            .iter()
            .filter(|value| super::units::counts_toward(unit, lane, value.class))
            .map(|value| {
                // Both values are nonnegative; subtracting the smaller is exact and cannot
                // overflow.
                value
                    .quantity
                    .unwrap_or(Count::ZERO)
                    .max(value.counted)
                    .checked_sub(value.counted)
                    .expect("nonnegative high-water difference")
            }),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reserved,
    Committed,
    Finished,
}

struct RateHold {
    rates: Arc<SelectedRates>,
    captures: Captures,
    minute: u64,
    phase: Phase,
    /// The prepared attempt's physical classes (its shared list), in declaration order.
    classes: Arc<[busbar_contract::kept::Text]>,
    /// The instance's own lane (its seat's shared text): a unit-count row counts the classes
    /// that count toward its unit on this lane's plane.
    lane: busbar_contract::kept::Text,
    /// Whether the last observed view reported every class (kept as each view is observed).
    authoritative: bool,
}

impl RateHold {
    fn release_reserved(&mut self, locks: &mut Locked<'_>, now: u64) {
        self.rates
            .release_rows(&self.captures, locks, self.minute, now);
        self.phase = Phase::Finished;
    }

    fn commit(&mut self) -> Result<(), RateRefusal> {
        if self.phase != Phase::Reserved {
            return Err(RateRefusal::bare(RateRefusalKind::InvalidBinding));
        }
        if self.captures.is_empty() {
            self.phase = Phase::Committed;
            return Ok(());
        }
        let rates = self.rates.clone();
        let mut locks = rates.lock(&self.captures);
        let now = rates.minute();
        let refusal = match &now {
            Err(_) => Some(RateRefusal::bare(RateRefusalKind::ClockUnavailable)),
            Ok(now) if *now != self.minute => {
                Some(RateRefusal::bare(RateRefusalKind::ExpiredReservation))
            }
            Ok(now) => rates.commit_refusal(&self.captures, &mut locks, *now),
        };
        if let Some(refusal) = refusal {
            self.release_reserved(&mut locks, now.unwrap_or(self.minute));
            return Err(refusal);
        }
        SelectedRates::commit_rows(&self.captures, &mut locks, self.minute);
        self.phase = Phase::Committed;
        Ok(())
    }

    /// Observe a declaration-aligned view: entry `i` is the hold's class `i`, so each class is
    /// matched by its position, never searched for. Each entry carries the high-water its
    /// attempt has already counted, so only the rise above it is added, and each unit-count row
    /// adds only the rise of the classes of its own unit.
    fn observe(&mut self, view: &EffectiveCountView<'_>) -> Result<(), RateObservationError> {
        if self.phase != Phase::Committed {
            return Err(RateObservationError::Sealed);
        }
        if view.0.len() != self.classes.len()
            || view.0.iter().zip(&*self.classes).any(|(value, class)| {
                value.class != class.as_ref()
                    || value.quantity.is_some_and(Count::is_negative)
                    || value.counted.is_negative()
                    || (value.authoritative && value.quantity.is_none())
            })
        {
            return Err(RateObservationError::InvalidView);
        }
        let rates = self.rates.clone();
        let mut locks = rates.lock(&self.captures);
        SelectedRates::add_known(&self.captures, &mut locks, self.minute, &self.lane, view)?;
        self.authoritative = view.0.iter().all(|value| value.authoritative);
        Ok(())
    }

    fn finish(&mut self, coverage: Coverage) -> Result<(), RateObservationError> {
        if self.phase != Phase::Committed {
            return Err(RateObservationError::Sealed);
        }
        let invalid = coverage == Coverage::Complete && !self.authoritative;
        let unknown = invalid || coverage != Coverage::Complete;
        let rates = self.rates.clone();
        let mut locks = rates.lock(&self.captures);
        // Clock failure latches the entire governor unavailable; it cannot reopen headroom.
        let now = rates.minute().unwrap_or(self.minute);
        rates.seal_rows(&self.captures, &mut locks, self.minute, now, unknown);
        self.phase = Phase::Finished;
        if invalid {
            return Err(RateObservationError::Incomplete);
        }
        Ok(())
    }
}

impl Drop for RateHold {
    fn drop(&mut self) {
        match self.phase {
            Phase::Reserved => {
                let rates = self.rates.clone();
                let mut locks = rates.lock(&self.captures);
                self.release_reserved(&mut locks, rates.minute().unwrap_or(self.minute));
            }
            Phase::Committed => {
                let _ = self.finish(Coverage::Unknown);
            }
            Phase::Finished => {}
        }
    }
}

pub(crate) struct RateReservation {
    hold: RateHold,
    prepared: PreparedRateAttempt,
}

impl RateReservation {
    pub(crate) fn prepared(&self) -> &PreparedRateAttempt {
        &self.prepared
    }

    /// Releases the unsent hold before returning the original preparation for no-send
    /// finalization or a permitted retry within the same prepared partition.
    pub(crate) fn cancel(self) -> PreparedRateAttempt {
        let Self { hold, prepared } = self;
        drop(hold);
        prepared
    }

    pub(crate) fn try_commit(self) -> Result<CommittedRate, Box<RateRejected>> {
        let Self { mut hold, prepared } = self;
        match hold.commit() {
            Ok(()) => Ok(CommittedRate { hold, prepared }),
            Err(reason) => Err(Box::new(RateRejected { reason, prepared })),
        }
    }
}

pub(crate) struct CommittedRate {
    hold: RateHold,
    prepared: PreparedRateAttempt,
}

impl CommittedRate {
    pub(crate) fn prepared(&self) -> &PreparedRateAttempt {
        &self.prepared
    }

    pub(crate) fn observe(
        &mut self,
        view: &EffectiveCountView<'_>,
    ) -> Result<(), RateObservationError> {
        self.hold.observe(view)
    }

    pub(crate) fn seal(mut self, coverage: Coverage) -> Result<(), RateObservationError> {
        self.hold.finish(coverage)
    }
}

#[cfg(test)]
#[path = "selected_resource_tests.rs"]
mod tests;
