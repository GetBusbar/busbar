// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The seams where two units name the same object at two widths.
//!
//! ## Why these exist at all, and why none of them is a defect
//!
//! A unit names no other unit. That is what makes each one testable on its own and what stops a
//! change in one from reaching through into another. The price is that when two units genuinely do
//! talk about the same thing — a group member, a failure disposition — neither can name the other's
//! type, and something has to hold the mapping. That something is the composition root, and this
//! file is where it holds it.
//!
//! So an adapter here is not a workaround for a mistake in either crate. It is the seam the shape
//! predicted, and each one has a reference in the tree that proved the two real APIs meet.
//!
//! The breaker adapter below is the production binding of the seam that
//! `busbar-unit-egress/tests/breaker_adapter.rs` proved was implementable. That file stays where it
//! is: it lives under the egress unit's own tests so it can never be reached from that crate's
//! source, and it is what keeps the egress unit's port honest if this file ever stops existing. The
//! difference between the two is the one that matters — the reference closes over a default
//! configuration, and this one refuses to.
//!
//! ## The two
//!
//! 1. **Breaker to egress.** The egress unit's port takes no configuration and the breaker unit's
//!    method requires it, because the cooldown ladder is a per-group declaration and the walk has no
//!    business knowing about ladders. The adapter closes over the configuration. **The one thing it
//!    must not do is close over a default**, which is the hazard the whole adapter exists around:
//!    a default ladder silently applies the wrong cooldowns, a lane recovers early or stays down,
//!    and nothing about the code looks wrong. So the configuration is per-group, supplied, and
//!    missing-means-refuse rather than missing-means-default.
//!
//! 2. **Trust to breaker.** The trust unit's pre-walk filter keys on a lane's index in the group's
//!    own table; the breaker and egress units key on a destination. Both name the group member, from
//!    two sides, and the root holds the one mapping. This is not a width that could have been
//!    unified away: the trust unit's filter runs BEFORE a candidate set exists, so at that point
//!    there is nothing to have a destination identity yet.
//!
//! The metric labels the two units record a disposition under are both read off the contract's
//! one disposition table (`Disposition::label`), so there is no second bank to keep in step.

use busbar_contract::caps::{Pass, Route};
use busbar_kernel_breaker::budget::LifetimeBudget;
use busbar_kernel_breaker::cell::BreakerState as CellState;
use busbar_kernel_breaker::cfg::BreakerCfg;
use busbar_kernel_breaker::classify::Reading;
use busbar_kernel_breaker::{
    Breaker as BreakerUnitTrait, BreakerUnit, DestinationId, LaneState, ProbeDispatch,
    ReportedHardDown,
};
use busbar_kernel_egress::ports::{
    Admit, AttemptOutcome, Breaker, Classified, HeadTime, MemberReading, MemberSlots, Outcome,
    Unavailable, UpstreamStatus,
};
use foldhash::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

/// The per-group breaker configuration the adapter closes over.
///
/// A group with no entry is a refusal to guess, not a fall back to the defaults. The whole hazard
/// this adapter is written around is a stale or default ladder applying the wrong cooldowns
/// invisibly, so an unconfigured group is something a reader can see went wrong rather than
/// something that quietly behaves like a configured one.
#[derive(Debug, Default, Clone)]
pub struct BreakerPolicy {
    per_group: HashMap<String, BreakerCfg>,
    fallback: Option<BreakerCfg>,
}

impl BreakerPolicy {
    #[must_use]
    pub fn new() -> Self {
        BreakerPolicy::default()
    }

    #[must_use]
    pub fn with_group(mut self, group: impl Into<String>, cfg: BreakerCfg) -> Self {
        self.per_group.insert(group.into(), cfg);
        self
    }

    #[must_use]
    pub(crate) fn with_default_cell(mut self, cfg: BreakerCfg) -> Self {
        self.fallback = Some(cfg);
        self
    }

    #[must_use]
    pub(crate) fn for_group(&self, group: &str) -> Option<&BreakerCfg> {
        if group.is_empty() {
            self.fallback.as_ref()
        } else {
            self.per_group.get(group)
        }
    }
}

pub struct BreakerAdapter {
    unit: Arc<BreakerUnit>,
    policy: BreakerPolicy,
    /// Per-generation budget bindings, independent of the retained unit's health destinations.
    budgets: HashMap<DestinationId, Arc<LifetimeBudget>>,
    /// `Some` for one generation over a plane instance's [`RetainedBreaker`]: each of the
    /// generation's destinations to the retained destination of the same route. A destination it
    /// does not hold is no route of this generation: it is refused, and nothing is recorded for it.
    retained: Option<Arc<GenerationRoutes>>,
    /// Each retained destination to the shared list of retained destinations of this generation that dial
    /// the same member of the same upstream endpoint from another walk group (a member sitting in
    /// several walk groups): a definitive hard-down is a fact about the shared upstream, so it trips
    /// them all (docs/circuit-breaker.md "Breaker cell"). Empty for an adapter of its own
    /// destinations.
    siblings: foldhash::HashMap<DestinationId, Arc<[DestinationId]>>,
    /// Where a trip this adapter records is counted: the retained breaker's, read by `/stats` and
    /// the admin rows. `None` for an adapter of its own destinations.
    trips: Option<Arc<Trips>>,
    /// Whether this generation holds a hook declaring the p95 head time
    /// (`candidate_latency_p95_ms`), decided when it is assembled: only then does an answer write a
    /// slot of its route's p95 ring ([`HeadTime::record`]).
    samples_head_times: bool,
}

/// Each retained destination's breaker trips: how many, and the Unix second of the latest. A
/// trip is the `tripped` verdict of a recorded attempt (a closed cell opening, a hard-down
/// included); the counts follow the destination across applies and go with it.
#[derive(Default)]
struct Trips(Mutex<HashMap<DestinationId, (u64, u64)>>);

impl Trips {
    fn record(&self, at: DestinationId, now: u64) {
        let mut trips = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (count, last) = trips.entry(at).or_default();
        *count = count.saturating_add(1);
        *last = (*last).max(now);
    }

    /// `at`'s trips and the second of its latest (0 = it never tripped).
    fn read(&self, at: DestinationId) -> (u64, u64) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&at)
            .copied()
            .unwrap_or_default()
    }

    fn forget(&self, at: DestinationId) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&at);
    }
}

impl BreakerAdapter {
    /// An adapter over `unit`, whose destinations are the adapter's own (tests only: production
    /// composes every adapter over the instance's retained unit).
    #[cfg(test)]
    #[must_use]
    pub fn new(unit: impl Into<Arc<BreakerUnit>>, policy: BreakerPolicy) -> Self {
        BreakerAdapter {
            unit: unit.into(),
            policy,
            budgets: HashMap::default(),
            retained: None,
            siblings: foldhash::HashMap::default(),
            trips: None,
            samples_head_times: false,
        }
    }

    /// This generation's answers write their routes' p95 ring when `samples` (its configuration
    /// holds a hook declaring `candidate_latency_p95_ms`): decided once, at assembly.
    #[must_use]
    pub(crate) fn sampling_head_times(mut self, samples: bool) -> Self {
        self.samples_head_times = samples;
        self
    }

    /// The unit's destination for one of this adapter's: itself on a unit of the adapter's own; on
    /// a retained unit, the retained destination of the same route, or `None`.
    pub(crate) fn at(&self, destination: DestinationId) -> Option<DestinationId> {
        match &self.retained {
            None => Some(destination),
            Some(routes) => routes.get(&destination).map(|route| route.at),
        }
    }

    fn exhausted(&self, destination: DestinationId) -> bool {
        self.budgets
            .get(&destination)
            .is_some_and(|budget| budget.remaining() == Some(0))
    }

    /// Count a trip of retained destination `at` at `now` where this adapter counts trips; the
    /// verdict passes through.
    fn count_trip(&self, tripped: bool, at: DestinationId, now: u64) -> bool {
        if tripped {
            if let Some(trips) = &self.trips {
                trips.record(at, now);
            }
        }
        tripped
    }

    fn with_policy(
        &self,
        group: &str,
        destination: DestinationId,
        attempt: AttemptOutcome<'_>,
        now: u64,
        record: impl FnOnce(&BreakerUnit, DestinationId, &BreakerCfg) -> bool,
    ) -> bool {
        let Some(at) = self.at(destination) else {
            return false;
        };
        let Some(cfg) = self.policy.for_group(group) else {
            // The group may have inherited a probe from the default cell. No policy grades it; a probe
            // that served lifts a not-trusted hold (its far end verified), any other is released.
            if let Some(epoch) = attempt.probe_epoch {
                if matches!(attempt.outcome, Outcome::Success) {
                    self.unit.release_probe_served(group, at, epoch);
                } else {
                    self.unit.release_probe(group, at, epoch);
                }
            }
            if matches!(attempt.outcome, Outcome::Success) {
                self.unit.count_ok(at);
            }
            return false;
        };
        let unit = &self.unit;
        if matches!(attempt.outcome, Outcome::HardDown) {
            let tripped = unit.hard_down_stated(at, attempt.reason, now);
            // The same member reached through another group shares the definitive failure.
            for sibling in self
                .siblings
                .get(&at)
                .into_iter()
                .flat_map(|group| group.iter())
                .filter(|&&other| other != at)
            {
                let sibling_tripped = unit.hard_down_stated(*sibling, attempt.reason, now);
                self.count_trip(sibling_tripped, *sibling, now);
            }
            return self.count_trip(tripped, at, now);
        }
        let tripped = record(unit, at, cfg);
        self.count_trip(tripped, at, now)
    }
}

/// What one destination is across configuration generations, so its learned health follows it
/// whatever destination an apply gives it (docs/admin-api.md: "surviving lanes keep their learned
/// health (breakers, latency) by identity"). Where it dials is part of it: a route an apply
/// re-points at another endpoint starts with no history. No `Debug`: the endpoint is a URL, and a
/// URL is never printed.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RouteIdentity {
    /// A registration, by its upstream's configured name.
    Registration { upstream: String, base_url: String },
    /// A member route, by its walk group and fully qualified member, and its provider.
    Member {
        group: String,
        member: String,
        provider: String,
        base_url: String,
    },
}

/// The retained destinations of one plane instance's routes. A destination is never reused for
/// another route.
#[derive(Default)]
struct RetainedRoutes {
    by_identity: std::collections::BTreeMap<Arc<RouteIdentity>, Weak<RetainedRoute>>,
    next: u64,
}

type GenerationRoutes = HashMap<DestinationId, Arc<RetainedRoute>>;

/// Each generation that can address a route holds this binding through its adapter or stats view.
struct RetainedRoute {
    at: DestinationId,
    identity: Arc<RouteIdentity>,
    registry: Arc<Mutex<RetainedRoutes>>,
    unit: Arc<BreakerUnit>,
    trips: Arc<Trips>,
    /// The route's time to its answer head, as every generation that dials it records it: one copy,
    /// kept across applies with the route's breaker and gone with it.
    head: HeadTime,
}

impl Drop for RetainedRoute {
    fn drop(&mut self) {
        let mut routes = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        // Another generation can acquire this identity after our strong count reaches zero
        // and before this destructor obtains the lock. Its replacement has a distinct ID.
        if routes
            .by_identity
            .get(&self.identity)
            .is_some_and(|route| std::ptr::eq(route.as_ptr(), self))
        {
            routes.by_identity.remove(&self.identity);
        }
        drop(routes);
        self.unit.retire_destination(self.at);
        self.trips.forget(self.at);
    }
}

#[derive(Default)]
struct NamedLanes {
    by_name: HashMap<Box<str>, Vec<DestinationId>>,
    /// Each lane's capped members' slots, the ones the walk takes (each once, however many of the
    /// lane's destinations dial its member).
    slots: HashMap<Box<str>, Vec<Arc<MemberSlots>>>,
    /// Each lane's routes, whose head times its row averages (each route once).
    heads: HashMap<Box<str>, Vec<Arc<RetainedRoute>>>,
    // The stats reader may outlive the serving adapter between generations.
    _routes: Option<Arc<GenerationRoutes>>,
}

/// One plane instance's breaker unit, held by the root across serving generations as the
/// instance's channel account is: every generation's egress records into it and reads it, each
/// through its own [`BreakerAdapter`] that maps its positional destinations onto the retained
/// destination of the same [`RouteIdentity`]. A walk that spans an apply records where the live
/// generation reads the route, and a route an apply removes is read by no later generation.
pub(crate) struct RetainedBreaker {
    unit: Arc<BreakerUnit>,
    routes: Arc<Mutex<RetainedRoutes>>,
    /// The live generation's lanes: each walked member's registration to its retained destinations, what
    /// `/stats` reads by ([`SeatBreakers`]). Replaced whole by each generation's [`Self::name_lanes_with_slots`].
    lanes: Mutex<NamedLanes>,
    /// The trips every generation's adapter records on the retained destinations.
    trips: Arc<Trips>,
}

impl RetainedBreaker {
    #[must_use]
    pub(crate) fn new() -> Self {
        RetainedBreaker {
            unit: Arc::new(BreakerUnit::new()),
            routes: Arc::default(),
            lanes: Mutex::default(),
            trips: Arc::default(),
        }
    }

    pub(crate) fn is_shared(&self) -> bool {
        Arc::strong_count(&self.unit) > 1
    }

    /// Isolate a candidate's lane names from every serving generation while sharing route health.
    pub(crate) fn generation_view(&self) -> Self {
        Self {
            unit: Arc::clone(&self.unit),
            routes: Arc::clone(&self.routes),
            lanes: Mutex::default(),
            trips: Arc::clone(&self.trips),
        }
    }

    fn bind(&self, identity: RouteIdentity) -> Result<Arc<RetainedRoute>, String> {
        let mut registry = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(route) = registry.by_identity.get(&identity).and_then(Weak::upgrade) {
            return Ok(route);
        }
        let at = DestinationId::new(registry.next);
        registry.next = registry
            .next
            .checked_add(1)
            .ok_or("retained breaker destinations exhausted")?;
        let identity = Arc::new(identity);
        let route = Arc::new(RetainedRoute {
            at,
            identity: Arc::clone(&identity),
            registry: Arc::clone(&self.routes),
            unit: Arc::clone(&self.unit),
            trips: Arc::clone(&self.trips),
            head: HeadTime::default(),
        });
        registry
            .by_identity
            .insert(identity, Arc::downgrade(&route));
        Ok(route)
    }

    /// [`Self::name_lanes_with_slots`] with no capped member.
    #[cfg(test)]
    pub(crate) fn name_lanes<'a>(
        &self,
        breaker: &BreakerAdapter,
        members: impl IntoIterator<Item = (DestinationId, &'a str)>,
    ) {
        self.name_lanes_with_slots(breaker, members, &std::collections::BTreeMap::new());
    }

    /// Name the live generation's lanes: each walked member's registration with the retained destination
    /// `breaker` (that generation's adapter) records it under, and the slots `capacity` (the
    /// generation's destinations to the slots its walk takes) gives the lane's capped members. The
    /// previous generation's naming is dropped whole: a lane an apply removes is read by no later `/stats`.
    pub(crate) fn name_lanes_with_slots<'a>(
        &self,
        breaker: &BreakerAdapter,
        members: impl IntoIterator<Item = (DestinationId, &'a str)>,
        capacity: &std::collections::BTreeMap<DestinationId, Arc<MemberSlots>>,
    ) {
        let mut lanes: HashMap<Box<str>, Vec<DestinationId>> = HashMap::default();
        let mut slots: HashMap<Box<str>, Vec<Arc<MemberSlots>>> = HashMap::default();
        let mut heads: HashMap<Box<str>, Vec<Arc<RetainedRoute>>> = HashMap::default();
        for (destination, name) in members {
            let Some(at) = breaker.at(destination) else {
                continue;
            };
            // A member is `<instance> SEP <registration>`; the lane is read by the registration it names.
            let registration = name
                .rsplit(busbar_kernel::governance::PLANE_LANE_SEP)
                .next()
                .unwrap_or(name);
            lanes.entry(registration.into()).or_default().push(at);
            if let Some(held) = capacity.get(&destination) {
                let lane = slots.entry(registration.into()).or_default();
                if !lane.iter().any(|known| Arc::ptr_eq(known, held)) {
                    lane.push(Arc::clone(held));
                }
            }
            if let Some(route) = breaker
                .retained
                .as_ref()
                .and_then(|routes| routes.get(&destination))
            {
                let lane = heads.entry(registration.into()).or_default();
                if !lane.iter().any(|known| Arc::ptr_eq(known, route)) {
                    lane.push(Arc::clone(route));
                }
            }
        }
        for destinations in lanes.values_mut() {
            destinations.sort_unstable();
            destinations.dedup();
        }
        *self.lanes.lock().unwrap_or_else(PoisonError::into_inner) = NamedLanes {
            by_name: lanes,
            slots,
            heads,
            _routes: breaker.retained.clone(),
        };
    }

    /// The head times of the lane keyed `key`'s routes that hold one, added to `(sum, count)`.
    fn lane_head_times(&self, key: &str, into: &mut (f64, u32)) {
        let lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        for route in lanes.heads.get(key).into_iter().flatten() {
            if let Some(ms) = route.head.average_ms() {
                into.0 += ms;
                into.1 += 1;
            }
        }
    }

    /// The lane keyed `key` as this instance's unit holds it: counts summed, the worst state and
    /// the latest trip over the lane's destinations. `None` = no walk of this instance serves it.
    fn read_lane(&self, key: &str) -> Option<HeldLane> {
        let lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        let destinations = lanes.by_name.get(key)?;
        Some(destinations.iter().fold(HeldLane::default(), |held, &at| {
            let (trips, last_trip_at) = self.trips.read(at);
            let (ok, err, state) =
                self.unit
                    .lifetime_state(at)
                    .unwrap_or((0, 0, CellState::Closed));
            held.and(HeldLane {
                ok,
                err,
                state,
                trips,
                last_trip_at,
            })
        }))
    }

    /// The slots of the lane keyed `key`'s capped members, each added to `into` once.
    fn lane_slots(&self, key: &str, into: &mut Vec<Arc<MemberSlots>>) {
        let lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        for held in lanes.slots.get(key).into_iter().flatten() {
            if !into.iter().any(|known| Arc::ptr_eq(known, held)) {
                into.push(Arc::clone(held));
            }
        }
    }
}

/// One lane as one or more retained breakers hold it.
#[derive(Clone, Copy)]
struct HeldLane {
    ok: u64,
    err: u64,
    state: CellState,
    trips: u64,
    /// Unix second of the latest trip, 0 = none.
    last_trip_at: u64,
}

impl Default for HeldLane {
    fn default() -> Self {
        HeldLane {
            ok: 0,
            err: 0,
            state: CellState::Closed,
            trips: 0,
            last_trip_at: 0,
        }
    }
}

impl HeldLane {
    /// Counts summed, the worse state, the later trip.
    fn and(self, other: HeldLane) -> HeldLane {
        HeldLane {
            ok: self.ok.saturating_add(other.ok),
            err: self.err.saturating_add(other.err),
            state: self.state.worse(other.state),
            trips: self.trips.saturating_add(other.trips),
            last_trip_at: self.last_trip_at.max(other.last_trip_at),
        }
    }
}

/// Every plane instance's retained breaker, as `/stats` reads the served path through them
/// ([`busbar_kernel::breaker_readout::BreakerReadout`], D5008): registered on the App by the root
/// with the seats that record into them.
pub(crate) struct SeatBreakers(HashMap<Box<str>, Vec<Arc<RetainedBreaker>>>);

impl SeatBreakers {
    pub(crate) fn new(seats: impl IntoIterator<Item = Arc<RetainedBreaker>>) -> Self {
        let mut index = HashMap::<Box<str>, Vec<Arc<RetainedBreaker>>>::default();
        for seat in seats {
            let lanes = seat.lanes.lock().unwrap_or_else(PoisonError::into_inner);
            for lane in lanes.by_name.keys() {
                index
                    .entry(lane.clone())
                    .or_default()
                    .push(Arc::clone(&seat));
            }
        }
        Self(index)
    }
}

impl busbar_kernel::breaker_readout::BreakerReadout for SeatBreakers {
    fn lane(&self, key: &str) -> Option<busbar_kernel::breaker_readout::LaneReading> {
        let seats = self.0.get(key)?;
        let held = seats
            .iter()
            .filter_map(|retained| retained.read_lane(key))
            .reduce(HeldLane::and)?;
        let mut slots = Vec::new();
        let mut heads = (0.0, 0u32);
        for retained in seats {
            retained.lane_slots(key, &mut slots);
            retained.lane_head_times(key, &mut heads);
        }
        Some(busbar_kernel::breaker_readout::LaneReading {
            latency_ms: (heads.1 > 0).then(|| heads.0 / f64::from(heads.1)),
            ok: held.ok,
            err: held.err,
            state: kernel_state(held.state),
            trips: held.trips,
            last_trip_at: (held.last_trip_at > 0).then_some(held.last_trip_at),
            free_slots: (!slots.is_empty())
                .then(|| slots.iter().map(|held| held.available_permits()).sum()),
        })
    }
}

/// A breaker cell's state in the words `/stats` reports.
fn kernel_state(state: CellState) -> busbar_kernel::store::BreakerState {
    use busbar_kernel::store::BreakerState;
    match state {
        CellState::Closed => BreakerState::Closed,
        CellState::Open { until } => BreakerState::Open { until },
        CellState::HalfOpen => BreakerState::HalfOpen,
    }
}

impl RetainedBreaker {
    /// Trip every route this breaker retains hard-down at Unix second `now`: the lane an upstream
    /// refusing every call takes, through the unit the seats and `/readyz` read.
    #[cfg(test)]
    #[allow(dead_code)] // TODO(lint-debt): test-only helper with no remaining caller; delete with its callers.
    pub(crate) fn hard_down_every_route(&self, now: u64) {
        let routes: Vec<_> = self
            .routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_identity
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for route in routes {
            self.unit.hard_down_all(route.at, now);
        }
    }

    /// One generation's breaker over the retained unit: `routes` is each of the generation's
    /// destinations with its route, `policy` the generation's cells, `limits` its
    /// `(hard_down_cooldown_secs, max_honored_retry_after_secs)`.
    ///
    /// # Errors
    /// One destination stated twice, two destinations of one route (their health would merge),
    /// or the retained destinations exhausted.
    pub(crate) fn generation(
        &self,
        routes: impl IntoIterator<Item = (DestinationId, RouteIdentity)>,
        policy: BreakerPolicy,
        limits: (u64, u64),
        budgets: HashMap<DestinationId, Arc<LifetimeBudget>>,
    ) -> Result<BreakerAdapter, String> {
        let mut mapped = foldhash::HashMap::default();
        let mut held = foldhash::HashSet::default();
        // The retained destinations of one member endpoint across this generation's walk groups.
        let mut shared: std::collections::BTreeMap<(String, String, String), Vec<DestinationId>> =
            std::collections::BTreeMap::new();
        for (destination, identity) in routes {
            let endpoint = match &identity {
                RouteIdentity::Member {
                    member,
                    provider,
                    base_url,
                    ..
                } => Some((member.clone(), provider.clone(), base_url.clone())),
                RouteIdentity::Registration { .. } => None,
            };
            let route = self.bind(identity)?;
            let at = route.at;
            if !held.insert(at) {
                return Err(crate::root::cold::route_stated_twice(destination));
            }
            if mapped.insert(destination, route).is_some() {
                return Err(crate::root::cold::destination_names_two_routes(destination));
            }
            if let Some(endpoint) = endpoint {
                shared.entry(endpoint).or_default().push(at);
            }
        }
        let mut siblings: foldhash::HashMap<DestinationId, Arc<[DestinationId]>> =
            foldhash::HashMap::default();
        for group in shared.into_values().filter(|group| group.len() > 1) {
            let group: Arc<[DestinationId]> = group.into();
            for &at in group.iter() {
                siblings.insert(at, Arc::clone(&group));
            }
        }
        if let Some(destination) = budgets
            .keys()
            .find(|destination| !mapped.contains_key(*destination))
        {
            return Err(crate::root::cold::budget_names_no_route(*destination));
        }
        let (hard_down, max_honored) = limits;
        Ok(BreakerAdapter {
            unit: Arc::new(self.unit.for_generation(hard_down, max_honored)),
            policy,
            budgets,
            retained: Some(Arc::new(mapped)),
            siblings,
            trips: Some(Arc::clone(&self.trips)),
            samples_head_times: false,
        })
    }
}

pub(crate) fn try_admit(
    unit: &BreakerUnit,
    group: &str,
    destination: DestinationId,
    now: u64,
) -> Result<Admit, Unavailable> {
    unit.try_admit(group, destination, now)
        .map_err(|state| match state {
            LaneState::Suppressed { until } => Unavailable::BreakerOpen { until },
            LaneState::ProbeInFlight => Unavailable::ProbeInFlight,
            LaneState::BudgetExhausted => Unavailable::BudgetExhausted,

            LaneState::Ready => Unavailable::ProbeInFlight,
        })
}

pub(crate) fn unavailable(
    unit: &BreakerUnit,
    group: &str,
    destination: DestinationId,
    now: u64,
    token: &Pass<Route>,
) -> Option<Unavailable> {
    match busbar_kernel_breaker::Breaker::state(unit, group, destination, now, token) {
        busbar_kernel_breaker::LaneState::Ready => None,
        busbar_kernel_breaker::LaneState::Suppressed { until } => {
            Some(Unavailable::BreakerOpen { until })
        }
        busbar_kernel_breaker::LaneState::BudgetExhausted => Some(Unavailable::BudgetExhausted),
        busbar_kernel_breaker::LaneState::ProbeInFlight => Some(Unavailable::ProbeInFlight),
    }
}

pub(crate) fn classify(status: &UpstreamStatus) -> Classified {
    busbar_kernel_breaker::port::classify_upstream(busbar_kernel_breaker::port::UpstreamStatus {
        retry_after: status.retry_after,
        reading: reading(status),
    })
}

fn reading(status: &UpstreamStatus) -> Reading {
    if status.class.is_none() && status.fault.is_none() {
        return Reading::NoAnswer;
    }
    Reading::Answered(status.fault)
}

impl Breaker for BreakerAdapter {
    fn try_admit(
        &self,
        group: &str,
        destination: DestinationId,
        now: u64,
    ) -> Result<Admit, Unavailable> {
        let at = self.at(destination).ok_or(Unavailable::Dead)?;
        if self.exhausted(destination) {
            return Err(Unavailable::BudgetExhausted);
        }
        try_admit(&self.unit, group, at, now)
    }

    fn unavailable(
        &self,
        group: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> Option<Unavailable> {
        if self.exhausted(destination) {
            return Some(Unavailable::BudgetExhausted);
        }
        match self.at(destination) {
            Some(at) => unavailable(&self.unit, group, at, now, token),
            None => Some(Unavailable::Dead),
        }
    }

    fn ready(
        &self,
        group: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        self.unavailable(group, destination, now, token).is_none()
    }

    fn admissible(&self, destination: DestinationId) -> bool {
        match &self.retained {
            Some(routes) => routes.contains_key(&destination) && !self.exhausted(destination),
            None => self.unit.budget_remaining(destination) != Some(0),
        }
    }

    fn cooldown_remaining(
        &self,
        group: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> u64 {
        match self.unavailable(group, destination, now, token) {
            Some(Unavailable::BreakerOpen { until }) => until.saturating_sub(now),
            _ => 0,
        }
    }

    fn classify(&self, _destination: DestinationId, status: UpstreamStatus) -> Classified {
        classify(&status)
    }

    fn observe(
        &self,
        group: &str,
        destination: DestinationId,
        outcome: Outcome,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        self.observe_stated(group, destination, outcome, None, now, token)
    }

    /// A hard-down the plane read keeps the reason its reading states on the unit's destination;
    /// every other outcome is [`Self::observe`].
    fn observe_stated(
        &self,
        group: &str,
        destination: DestinationId,
        outcome: Outcome,
        reason: Option<&str>,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        self.with_policy(
            group,
            destination,
            AttemptOutcome {
                outcome,
                reason,
                probe_epoch: None,
            },
            now,
            |unit, at, cfg| unit.observe(group, at, outcome, cfg, now, token),
        )
    }

    fn observe_attempt(
        &self,
        group: &str,
        destination: DestinationId,
        attempt: AttemptOutcome<'_>,
        now: u64,
        token: &Pass<Route>,
    ) -> bool {
        self.with_policy(group, destination, attempt, now, |unit, at, cfg| {
            unit.observe_attempt(group, at, attempt, cfg, now, token)
        })
    }

    fn suppressed_since(&self, destination: DestinationId, now: u64) -> Option<u64> {
        self.at(destination)
            .and_then(|at| self.unit.suppressed_since(at, now))
    }

    fn hard_down_reason(&self, destination: DestinationId) -> Option<String> {
        self.unit.hard_down_reason(self.at(destination)?)
    }

    /// The not-trusted hold on `group`'s cell for the member, graded by `group`'s policy (the breaker's
    /// defaults where none grades it). Rare by nature, so cold.
    fn hold_untrusted(&self, group: &str, destination: DestinationId, now: u64) {
        let Some(at) = self.at(destination) else {
            return;
        };
        let defaults;
        let cfg = match self.policy.for_group(group) {
            Some(cfg) => cfg,
            None => {
                defaults = BreakerCfg::default();
                &defaults
            }
        };
        let _ = self.unit.hold_untrusted(group, at, cfg, now);
    }

    fn held_untrusted(&self, group: &str, destination: DestinationId) -> bool {
        self.at(destination)
            .is_some_and(|at| self.unit.held_untrusted(group, at))
    }

    fn reported_hard_down(&self, group: &str, destination: DestinationId) -> ReportedHardDown {
        self.at(destination)
            .map_or_else(ReportedHardDown::default, |at| {
                self.unit.reported_hard_down(group, at)
            })
    }

    fn probed(&self, destination: DestinationId, outcome: Outcome, now: u64, token: &Pass<Route>) {
        self.probed_after(destination, outcome, now, token, ProbeDispatch::begin());
    }

    fn probed_after(
        &self,
        destination: DestinationId,
        outcome: Outcome,
        now: u64,
        token: &Pass<Route>,
        dispatch: ProbeDispatch,
    ) {
        if let Some(at) = self.at(destination) {
            self.unit.probed_after(
                at,
                outcome,
                &|group| self.policy.for_group(group).cloned(),
                now,
                token,
                dispatch,
            );
        }
    }

    fn release_probe(&self, group: &str, destination: DestinationId, epoch: u64, _now: u64) {
        if let Some(at) = self.at(destination) {
            self.unit.release_probe(group, at, epoch);
        }
    }

    /// Every admitted request is debited, even past the last slot (AUDIT-RING-AND-SPEND-BUDGET);
    /// `true` only when it took a unit that was left, so only such a unit is ever refunded.
    fn spend_budget(&self, destination: DestinationId) -> bool {
        match &self.retained {
            Some(routes) => {
                routes.contains_key(&destination)
                    && self
                        .budgets
                        .get(&destination)
                        .is_none_or(|budget| budget.debit_admitted())
            }
            None => self
                .unit
                .budget(destination)
                .is_none_or(|budget| budget.debit_admitted()),
        }
    }

    fn refund_budget(&self, destination: DestinationId) {
        if let Some(budget) = self.budgets.get(&destination) {
            budget.refund();
        } else if self.retained.is_none() {
            self.unit.refund_budget(destination);
        }
    }

    /// Kept on the retained route, so a member's head time follows it across applies as its
    /// breaker does, and goes with it.
    fn record_head_time(&self, destination: DestinationId, micros: u64) {
        if let Some(route) = self
            .retained
            .as_ref()
            .and_then(|routes| routes.get(&destination))
        {
            route.head.record(micros, self.samples_head_times);
        }
    }

    fn head_time_ms(&self, destination: DestinationId) -> Option<f64> {
        self.retained.as_ref()?.get(&destination)?.head.average_ms()
    }

    fn head_time_p95_ms(&self, destination: DestinationId) -> Option<u64> {
        self.retained.as_ref()?.get(&destination)?.head.p95_ms()
    }

    /// The generation's own budget binding, the one [`Self::spend_budget`] debits: one atomic load.
    fn budget_remaining(&self, destination: DestinationId) -> Option<i64> {
        match &self.retained {
            Some(_) => self.budgets.get(&destination)?.remaining(),
            None => self.unit.budget_remaining(destination),
        }
    }

    /// The cell the walk records the member's outcomes in for `group`, read once by the unit.
    fn member_reading(
        &self,
        group: &str,
        destination: DestinationId,
        now: u64,
        state: bool,
        error_rate: bool,
    ) -> MemberReading {
        let Some(at) = self.at(destination) else {
            return MemberReading::default();
        };
        let (cell, outcomes) = self.unit.reading(group, at, now, state, error_rate);
        MemberReading {
            state: cell.map(state_word),
            error_rate: outcomes
                .filter(|(count, _)| *count > 0)
                .map(|(count, errors)| errors as f64 / count as f64),
        }
    }
}

/// A breaker cell's state in the words the ordering hooks read (`candidate_breaker_state`).
fn state_word(state: CellState) -> &'static str {
    match state {
        CellState::Closed => "closed",
        CellState::Open { .. } => "open",
        CellState::HalfOpen => "half_open",
    }
}

#[cfg(test)]
#[path = "tests/adapters.rs"]
mod tests;

#[cfg(test)]
mod retained_breaker_lifecycle_tests {
    use super::RetainedBreaker;

    #[test]
    fn draining_generation_view_keeps_a_breaker_live() {
        let retained = RetainedBreaker::new();
        assert!(!retained.is_shared());
        let generation = retained.generation_view();
        assert!(retained.is_shared());
        drop(generation);
        assert!(!retained.is_shared());
    }
}
