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
use busbar_kernel_breaker::cell::BreakerState as CellState;
use busbar_kernel_breaker::cfg::BreakerCfg;
use busbar_kernel_breaker::classify::Reading;
use busbar_kernel_breaker::{Breaker as BreakerUnitTrait, BreakerUnit, DestinationId, LaneState};
use busbar_kernel_egress::ports::{
    Admit, Breaker, Classified, Outcome, Unavailable, UpstreamStatus,
};
use foldhash::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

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
    /// `Some` for one generation over a plane instance's [`RetainedBreaker`]: each of the
    /// generation's destinations to the retained destination of the same route. A destination it
    /// does not hold is no route of this generation: it is refused, and nothing is recorded for it.
    retained: Option<foldhash::HashMap<DestinationId, DestinationId>>,
    /// Each retained destination to the OTHER retained destinations of this generation that dial
    /// the same member of the same upstream endpoint from another walk group (a member sitting in
    /// several walk groups): a definitive hard-down is a fact about the shared upstream, so it trips
    /// them all (docs/circuit-breaker.md "Breaker cell"). Empty for an adapter of its own
    /// destinations.
    siblings: foldhash::HashMap<DestinationId, Vec<DestinationId>>,
    /// `Some` for a generation over a retained unit: its `limits.hard_down_cooldown_secs` and
    /// `limits.max_honored_retry_after_secs`, held on the unit for every record this generation
    /// makes, so a candidate that never goes live never changes them.
    limits: Option<(u64, u64)>,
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
            retained: None,
            siblings: foldhash::HashMap::default(),
            limits: None,
        }
    }

    /// The unit's destination for one of this adapter's: itself on a unit of the adapter's own; on
    /// a retained unit, the retained destination of the same route, or `None`.
    pub(crate) fn at(&self, destination: DestinationId) -> Option<DestinationId> {
        match &self.retained {
            None => Some(destination),
            Some(routes) => routes.get(&destination).copied(),
        }
    }

    /// Declare `budget` as `destination`'s lifetime request budget on the unit.
    ///
    /// # Errors
    /// `destination` is no route of this generation.
    pub(crate) fn share_budget(
        &self,
        destination: DestinationId,
        budget: Arc<busbar_kernel_breaker::budget::LifetimeBudget>,
    ) -> Result<(), String> {
        let at = self
            .at(destination)
            .ok_or_else(|| crate::root::cold::budget_names_no_route(destination))?;
        self.unit.share_budget(at, budget);
        Ok(())
    }

    /// A definitive hard-down of `at` is a fact about the upstream it dials, so the same member of
    /// the same endpoint in this generation's other walk groups is hard-down with it, carrying the
    /// reason.
    fn hard_down_siblings(&self, at: DestinationId, reason: Option<&str>, now: u64) {
        for sibling in self.siblings.get(&at).into_iter().flatten() {
            self.recording().hard_down_stated(*sibling, reason, now);
        }
    }

    /// The unit, holding this generation's limits for the record about to be made.
    fn recording(&self) -> &BreakerUnit {
        if let Some((hard_down, max_honored)) = self.limits {
            if self.unit.hard_down_cooldown_secs() != hard_down
                || self.unit.max_honored_retry_after_secs() != max_honored
            {
                self.unit.set_limits(hard_down, max_honored);
            }
        }
        &self.unit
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
    by_identity: std::collections::BTreeMap<RouteIdentity, DestinationId>,
    next: u64,
}

/// One plane instance's breaker unit, held by the root across serving generations as the
/// instance's channel account is: every generation's egress records into it and reads it, each
/// through its own [`BreakerAdapter`] that maps its positional destinations onto the retained
/// destination of the same [`RouteIdentity`]. A walk that spans an apply records where the live
/// generation reads the route, and a route an apply removes is read by no later generation.
pub(crate) struct RetainedBreaker {
    unit: Arc<BreakerUnit>,
    routes: Mutex<RetainedRoutes>,
    /// The live generation's lanes: each walked member's registration to its retained destinations, what
    /// `/stats` reads by ([`SeatBreakers`]). Replaced whole by each generation's [`Self::name_lanes`].
    lanes: Mutex<foldhash::HashMap<Box<str>, Vec<DestinationId>>>,
    /// Each capped member's lifetime request budget, by member name, carried across applies: an
    /// apply never refills a cap (1.5.5 carried `min(old remaining, new cap)`).
    budgets: Mutex<
        std::collections::BTreeMap<String, Arc<busbar_kernel_breaker::budget::LifetimeBudget>>,
    >,
}

impl RetainedBreaker {
    #[must_use]
    pub(crate) fn new() -> Self {
        RetainedBreaker {
            unit: Arc::new(BreakerUnit::new()),
            routes: Mutex::default(),
            lanes: Mutex::default(),
            budgets: Mutex::default(),
        }
    }

    /// Name the live generation's lanes: each walked member's registration with the retained destination
    /// `breaker` (that generation's adapter) records it under. The previous generation's naming is
    /// dropped whole: a lane an apply removes is read by no later `/stats`.
    pub(crate) fn name_lanes<'a>(
        &self,
        breaker: &BreakerAdapter,
        members: impl IntoIterator<Item = (DestinationId, &'a str)>,
    ) {
        let mut lanes: HashMap<Box<str>, Vec<DestinationId>> = HashMap::default();
        for (destination, name) in members {
            let Some(at) = breaker.at(destination) else {
                continue;
            };
            // A member is `<instance> SEP <registration>`; the lane is read by the registration it names.
            let registration = name
                .rsplit(busbar_kernel::governance::PLANE_LANE_SEP)
                .next()
                .unwrap_or(name);
            let held = lanes.entry(registration.into()).or_default();
            if !held.contains(&at) {
                held.push(at);
            }
        }
        *self.lanes.lock().unwrap_or_else(PoisonError::into_inner) = lanes;
    }

    /// The lane keyed `key` as this instance's unit holds it: counts summed and the
    /// worst state over the lane's destinations. `None` = no walk of this instance serves it.
    fn read_lane(&self, key: &str) -> Option<(u64, u64, CellState)> {
        let lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        let destinations = lanes.get(key)?;
        Some(
            destinations
                .iter()
                .fold((0, 0, CellState::Closed), |(ok, err, state), &at| {
                    let (o, e) = self.unit.lifetime(at).unwrap_or_default();
                    (
                        ok.saturating_add(o),
                        err.saturating_add(e),
                        self.unit.state(at).map_or(state, |held| state.worse(held)),
                    )
                }),
        )
    }
}

/// Every plane instance's retained breaker, as `/stats` reads the served path through them
/// ([`busbar_kernel::breaker_readout::BreakerReadout`], D5008): registered on the App by the root
/// with the seats that record into them.
pub(crate) struct SeatBreakers(pub(crate) std::collections::BTreeMap<String, Arc<RetainedBreaker>>);

impl busbar_kernel::breaker_readout::BreakerReadout for SeatBreakers {
    fn lane(&self, key: &str) -> Option<busbar_kernel::breaker_readout::LaneReading> {
        let (ok, err, state) = self
            .0
            .values()
            .filter_map(|retained| retained.read_lane(key))
            .reduce(|(ok, err, state), (o, e, s)| {
                (ok.saturating_add(o), err.saturating_add(e), state.worse(s))
            })?;
        Some(busbar_kernel::breaker_readout::LaneReading {
            ok,
            err,
            state: kernel_state(state),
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
    pub(crate) fn hard_down_every_route(&self, now: u64) {
        let routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        for at in routes.by_identity.values() {
            self.unit.hard_down_all(*at, now);
        }
    }

    /// The lifetime budget of `member` under a cap of `max_requests`: the budget the member already
    /// holds, its remaining count lowered to `min(remaining, max_requests)`, or a fresh one for a
    /// member not capped before. Never refilled.
    pub(crate) fn carried_budget(
        &self,
        member: &str,
        max_requests: i64,
    ) -> Arc<busbar_kernel_breaker::budget::LifetimeBudget> {
        let mut budgets = self.budgets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = budgets.get(member) {
            if let Some(remaining) = held.remaining() {
                held.restore(remaining.min(max_requests));
                return Arc::clone(held);
            }
        }
        let fresh = Arc::new(busbar_kernel_breaker::budget::LifetimeBudget::limited(
            max_requests,
        ));
        budgets.insert(member.to_owned(), Arc::clone(&fresh));
        fresh
    }

    /// A member no longer capped holds no budget: capped again later, it starts fresh.
    pub(crate) fn keep_budgets_of(&self, members: &std::collections::BTreeSet<&str>) {
        self.budgets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|member, _| members.contains(member.as_str()));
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
    ) -> Result<BreakerAdapter, String> {
        let mut retained = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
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
            let at = match retained.by_identity.get(&identity) {
                Some(at) => *at,
                None => {
                    let at = DestinationId::new(retained.next);
                    retained.next = retained
                        .next
                        .checked_add(1)
                        .ok_or("retained breaker destinations exhausted")?;
                    retained.by_identity.insert(identity, at);
                    at
                }
            };
            if !held.insert(at) {
                return Err(crate::root::cold::route_stated_twice(destination));
            }
            if mapped.insert(destination, at).is_some() {
                return Err(crate::root::cold::destination_names_two_routes(destination));
            }
            if let Some(endpoint) = endpoint {
                shared.entry(endpoint).or_default().push(at);
            }
        }
        let mut siblings: foldhash::HashMap<DestinationId, Vec<DestinationId>> =
            foldhash::HashMap::default();
        for ats in shared.values().filter(|ats| ats.len() > 1) {
            for at in ats {
                siblings.insert(
                    *at,
                    ats.iter().copied().filter(|other| other != at).collect(),
                );
            }
        }
        Ok(BreakerAdapter {
            unit: Arc::clone(&self.unit),
            policy,
            retained: Some(mapped),
            siblings,
            limits: Some(limits),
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

pub(crate) fn ready(
    unit: &BreakerUnit,
    group: &str,
    destination: DestinationId,
    now: u64,
    token: &Pass<Route>,
) -> bool {
    matches!(
        busbar_kernel_breaker::Breaker::state(unit, group, destination, now, token),
        LaneState::Ready
    )
}

pub(crate) fn admissible(unit: &BreakerUnit, destination: DestinationId) -> bool {
    unit.budget_remaining(destination) != Some(0)
}

pub(crate) fn cooldown_remaining(
    unit: &BreakerUnit,
    group: &str,
    destination: DestinationId,
    now: u64,
    token: &Pass<Route>,
) -> u64 {
    match busbar_kernel_breaker::Breaker::state(unit, group, destination, now, token) {
        LaneState::Suppressed { until } => until.saturating_sub(now),
        _ => 0,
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
        try_admit(&self.unit, group, at, now)
    }

    fn unavailable(
        &self,
        group: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> Option<Unavailable> {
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
        self.at(destination)
            .is_some_and(|at| ready(&self.unit, group, at, now, token))
    }

    fn admissible(&self, destination: DestinationId) -> bool {
        self.at(destination)
            .is_some_and(|at| admissible(&self.unit, at))
    }

    fn cooldown_remaining(
        &self,
        group: &str,
        destination: DestinationId,
        now: u64,
        token: &Pass<Route>,
    ) -> u64 {
        self.at(destination).map_or(0, |at| {
            cooldown_remaining(&self.unit, group, at, now, token)
        })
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
        let Some(at) = self.at(destination) else {
            return false;
        };
        let Some(cfg) = self.policy.for_group(group) else {
            // No policy for the group: nothing to trip, but a served answer still counts.
            if matches!(outcome, Outcome::Success) {
                self.unit.count_ok(at);
            }
            return false;
        };
        let tripped = self
            .recording()
            .observe(group, at, outcome, cfg, now, token);
        if matches!(outcome, Outcome::HardDown) {
            self.hard_down_siblings(at, None, now);
        }
        tripped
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
        if !matches!(outcome, Outcome::HardDown) {
            return self.observe(group, destination, outcome, now, token);
        }
        if self.policy.for_group(group).is_none() {
            return false;
        }
        let Some(at) = self.at(destination) else {
            return false;
        };
        let tripped = self.recording().hard_down_stated(at, reason, now);
        self.hard_down_siblings(at, reason, now);
        tripped
    }

    fn suppressed_since(&self, destination: DestinationId, now: u64) -> Option<u64> {
        self.at(destination)
            .and_then(|at| self.unit.suppressed_since(at, now))
    }

    fn hard_down_reason(&self, destination: DestinationId) -> Option<String> {
        self.unit.hard_down_reason(self.at(destination)?)
    }

    fn probed(&self, destination: DestinationId, outcome: Outcome, now: u64, token: &Pass<Route>) {
        if let Some(at) = self.at(destination) {
            self.recording().probed(
                at,
                outcome,
                &|group| self.policy.for_group(group).cloned(),
                now,
                token,
            );
        }
    }

    fn release_probe(&self, group: &str, destination: DestinationId, epoch: u64, _now: u64) {
        if let Some(at) = self.at(destination) {
            self.unit.release_probe(group, at, epoch);
        }
    }

    fn spend_budget(&self, destination: DestinationId) -> bool {
        self.at(destination)
            .is_some_and(|at| self.unit.spend_budget(at))
    }

    fn refund_budget(&self, destination: DestinationId) {
        if let Some(at) = self.at(destination) {
            self.unit.refund_budget(at);
        }
    }
}

#[cfg(test)]
#[path = "tests/adapters.rs"]
mod tests;
