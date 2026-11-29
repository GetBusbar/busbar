// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Choose the next member for a request or report its final refusal.

use std::time::Duration;

use busbar_contract::caps::{Pass, Route};
use busbar_contract::clock::{Deadline, HostClock, Reading, Wake};
use busbar_contract::kept::Text;
use foldhash::HashMap;

use crate::exhaustion::{least_bad, retry_after_secs};
use crate::member_set::{Member, MemberSet, OnExhausted};
use crate::ports::{Breaker, DestinationId, MemberPermits, Permit, Unavailable};
use crate::select::{pick_unexpired, PickInput, ProbeGuard, RequestCtx};
use crate::wire::Shed;

/// Everything the walk borrows for a step from the serving generation.
pub struct WalkPorts<'p> {
    /// The breaker unit.
    pub breaker: &'p dyn Breaker,
    /// The member sets' permit store.
    pub capacity: &'p MemberPermits,
    /// The host clock: the walk's waits sleep on it; the walk reads it only as the wake of a wait.
    pub clock: &'p HostClock,
    /// The member sets, by name. The key is shared text, made once when the member sets are built: a walk
    /// that names a member set (its phase, its visited set) shares the key and copies no name.
    pub sets: &'p HashMap<Text, MemberSet>,
}

/// Routing hooks may restrict, re-tier or order the members offered for one pick.
pub trait Shape {
    /// Shape a primary or fallback member set.
    /// The members are lent: a unit whose hooks leave them as they are answers
    /// [`Shaped::AsLent`] and copies nothing; a narrowed or re-tiered list is written into
    /// `kept`, the walk's own list, lent empty, and the answer is [`Shaped::Kept`]. `order` is the
    /// walk's own list, lent empty: the hooks' order of the members, written into it (left empty,
    /// the pick is the walk's own). `None`: no member of the member set may serve the unit.
    fn shape(
        &self,
        set: &str,
        members: &[Member],
        primary: bool,
        order: &mut Vec<DestinationId>,
        kept: &mut Vec<Member>,
    ) -> Option<Shaped>;
}

/// Which list a [`Shape::shape`] answer names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shaped {
    /// The members as they were lent.
    AsLent,
    /// The list the hooks wrote into the walk's lent `kept`.
    Kept,
}

impl Shaped {
    /// The members this answer names: `members` as lent, or the hooks' `kept` list.
    #[must_use]
    pub fn of<'a>(self, members: &'a [Member], kept: &'a [Member]) -> &'a [Member] {
        match self {
            Shaped::AsLent => members,
            Shaped::Kept => kept,
        }
    }
}

/// The walk's whole budget over `set`, seconds: the configured timeout, or zero for an unknown set.
#[must_use]
pub fn budget_secs(sets: &HashMap<Text, MemberSet>, set: &str) -> u64 {
    sets.get(set).map_or(0, |p| p.failover().timeout_secs)
}

/// Where the walk is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// The ordered walk over the unit's member set.
    Primary(Text),
    /// The member set's members are spent: its terminal runs next. `true` = the walk's own member set,
    /// `false` = a member set it spilled into; the terminal shapes the members as that member set's picks did.
    Terminal(Text, bool),
    /// A spill into this member set (degraded).
    Spill(Text),
    /// Every path is spent: every step from here answers this shed.
    Shed(Shed),
    /// One terminal dispatch was admitted. Only that completed exchange may continue on its member.
    Served {
        shed: Shed,
        set: Text,
        primary: bool,
        destination: DestinationId,
    },
}

/// A member the walk took for the next attempt. It is excluded from every pick of the unit after it,
/// and the caller owns its permit and the probe it may have won until the attempt records an
/// outcome.
#[derive(Debug)]
pub struct Taken {
    /// The member set it was taken from: the member set's own shared name.
    pub set: busbar_contract::kept::Text,
    /// The member.
    pub member: Member,
    /// Its concurrency slot.
    pub permit: Permit,
    /// The recovery probe this take won, owned by the attempt until it records an outcome.
    pub probe: Option<u64>,
    /// A terminal's dispatch (a spill, the one breaker bypass, a queued slot): an answered failure
    /// is relayed, never failed over.
    pub degraded: bool,
    /// The dispatch record's attempt number, counted from one across every member the walk takes
    /// (its own member set and every terminal), as 1.5.5 numbered its attempts (v1.5.5
    /// `crates/busbar/src/proxy/engine/mod.rs:1364`, `:1448`).
    pub attempt: u32,
}

/// The member set's bounded wait, answered by [`Walk::next`] for the caller to run outside its lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wait {
    set: Text,
    max_ms: u64,
    /// The member set's members as the unit's hooks kept them: the shed this wait may end on reads its
    /// wait off these and no others.
    members: Kept,
}

/// The members a wait keeps across its park: a run of the member set's own admissible members the
/// hooks left as they were, named by its place there (copied nowhere), or the list the hooks made,
/// moved in.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kept {
    /// These admissible members of the member set.
    Run(std::ops::Range<usize>),
    /// The unit's own list.
    Own(Vec<Member>),
}

impl Kept {
    /// What a wait keeps of a shape's answer over `admissible`: all of them as lent, or the
    /// hooks' `kept` list, moved in (the walk's lent list starts empty again).
    fn of(shaped: Shaped, admissible: &[Member], kept: &mut Vec<Member>) -> Self {
        match shaped {
            Shaped::AsLent => Kept::Run(0..admissible.len()),
            Shaped::Kept => Kept::Own(std::mem::take(kept)),
        }
    }

    /// The kept members, read against the member set's `admissible` members they were kept from.
    fn members<'a>(&'a self, admissible: &'a [Member]) -> &'a [Member] {
        match self {
            Kept::Run(run) => admissible.get(run.clone()).unwrap_or_default(),
            Kept::Own(own) => own,
        }
    }
}

/// What one step of the walk answers.
#[derive(Debug)]
pub enum Step {
    /// The member to attempt next.
    Take(Taken),
    /// The refusal the caller is told.
    Shed(Shed),
    /// The queue terminal: [`Walk::park`], then [`Parked::wait`], then [`Walk::waited`].
    Wait(Wait),
}

/// A parked wait: the members passed over AT CAPACITY on the last pick, the bounded deadline, and its starting reading.
pub struct Parked<'p> {
    breaker: &'p dyn Breaker,
    /// The member set's name, as the walk keys it.
    name: Text,
    set: &'p MemberSet,
    /// The members the hooks kept ([`Wait`]'s), handed on to the shed.
    members: Kept,
    waiting: Vec<DestinationId>,
    /// When the wait gives up: the member set's bound from the park, capped by the walk's deadline.
    until: Deadline,
    /// The reading the park was made at.
    at: Reading,
}

/// What a wait came back with: the member that freed a slot, its permit and any recovery probe its breaker granted.
pub struct Waited<'p> {
    name: Text,
    set: &'p MemberSet,
    members: Kept,
    won: Option<(Member, Permit, Option<ProbeGuard<'p>>)>,
    /// The reading of the wake that ended the wait: the wake's own, or the deadline's time when it ran out.
    at: Reading,
}

impl Waited<'_> {
    /// The reading of the wake that ended the wait (the deadline's time when the wait ran out): the time
    /// [`Walk::waited`] is judged at.
    #[must_use]
    pub fn at(&self) -> Reading {
        self.at
    }
}

/// ONE UNIT'S WALK: its request context (deadline, every member tried, every member set visited), where
/// it is, and how many hops it has taken.
#[derive(Debug, Clone)]
pub struct Walk {
    ctx: RequestCtx,
    phase: Phase,
    hops: usize,
    max_hops: usize,
    /// Members taken so far, every path counted.
    taken: u32,
    /// The hooks' order of the current pick's members ([`Shape::shape`]): one list, cleared and
    /// refilled pick to pick.
    order: Vec<DestinationId>,
    /// The hooks' own list of the current pick's members ([`Shape::shape`]), when they narrow or
    /// re-tier them: one list, cleared and refilled pick to pick.
    kept: Vec<Member>,
}

impl Walk {
    /// A walk over `set` starting now: its budget is the member set's request timeout. The name is the
    /// unit's own shared one: the walk holds it and copies nothing.
    #[must_use]
    pub fn start(ports: &WalkPorts<'_>, set: &Text, at: Reading) -> Self {
        Self {
            ctx: RequestCtx::from_reading(budget_secs(ports.sets, set), at),
            phase: if ports.sets.contains_key(set) {
                Phase::Primary(set.clone())
            } else {
                Phase::Shed(Shed::empty_set())
            },
            max_hops: ports.sets.get(set).map_or(0, |set| set.failover().max_hops),
            hops: 0,
            taken: 0,
            order: Vec::new(),
            kept: Vec::new(),
        }
    }

    /// A walk with no member set to walk, bounded by `budget_secs` from now: for one health probe.
    #[must_use]
    pub fn pinned(budget_secs: u64, at: Reading) -> Self {
        Self {
            ctx: RequestCtx::from_reading(budget_secs, at),
            phase: Phase::Shed(Shed::empty_set()),
            max_hops: 0,
            hops: 0,
            taken: 0,
            order: Vec::new(),
            kept: Vec::new(),
        }
    }

    /// The request context: the deadline and everything the walk has excluded.
    #[must_use]
    pub fn ctx(&self) -> &RequestCtx {
        &self.ctx
    }

    /// The member set the walk is in and whether it is the walk's own (`true`) rather than a spill.
    #[must_use]
    pub fn walking(&self) -> Option<(&str, bool)> {
        match &self.phase {
            Phase::Primary(name) => Some((name.as_str(), true)),
            Phase::Spill(name) => Some((name.as_str(), false)),
            Phase::Terminal(name, primary) => Some((name.as_str(), *primary)),
            Phase::Shed(_) | Phase::Served { .. } => None,
        }
    }

    /// How many of `set`'s admissible members, as the unit's hooks `shape` them, the walk has not
    /// excluded: `0` when the hooks leave none. A reading only: the walk's phase is left as it is.
    pub fn untried(&mut self, set: &MemberSet, shape: &dyn Shape, primary: bool) -> usize {
        self.order.clear();
        self.kept.clear();
        let admissible = set.admissible_members();
        let Some(shaped) = shape.shape(
            &set.name,
            admissible,
            primary,
            &mut self.order,
            &mut self.kept,
        ) else {
            return 0;
        };
        let members = shaped.of(admissible, &self.kept);
        members
            .iter()
            .filter(|m| !self.ctx.is_excluded(m.destination))
            .count()
    }

    /// The walk ends here, before its member set's terminal: every step from now answers `shed`.
    pub fn refuse(&mut self, shed: Shed) {
        self.phase = Phase::Shed(shed);
    }

    /// THE WALK'S NEXT STEP: a member, the member set's terminal's refusal, or its bounded wait.
    pub fn next(
        &mut self,
        ports: &WalkPorts<'_>,
        affinity: Option<u64>,
        token: &Pass<Route>,
        at: Reading,
    ) -> Step {
        self.next_shaped(ports, affinity, None, token, at)
    }

    /// [`Self::next`], each pick's members as the unit's hooks `shape` them.
    pub fn next_shaped(
        &mut self,
        ports: &WalkPorts<'_>,
        affinity: Option<u64>,
        shape: Option<&dyn Shape>,
        token: &Pass<Route>,
        at: Reading,
    ) -> Step {
        let now = secs(at);
        loop {
            match self.phase.clone() {
                Phase::Shed(shed) | Phase::Served { shed, .. } => return Step::Shed(shed),
                _ if self.ctx.elapsed(at) => return Step::Shed(Shed::request_timeout()),
                Phase::Primary(name) => {
                    let Some(set) = ports.sets.get(&name) else {
                        return Step::Shed(Shed::empty_set());
                    };
                    if set.members().is_empty() {
                        return Step::Shed(Shed::empty_set());
                    }
                    if self.hops > self.max_hops {
                        self.phase = Phase::Terminal(name, true);
                        continue;
                    }
                    match self.pick(
                        ports,
                        set,
                        PickAt {
                            affinity,
                            shape,
                            primary: true,
                            now,
                        },
                        token,
                    ) {
                        Ok(Some(taken)) => {
                            self.hops = self.hops.saturating_add(1);
                            return Step::Take(taken);
                        }
                        Ok(None) => {}
                        Err(shed) => return Step::Shed(shed),
                    }
                    self.phase = Phase::Terminal(name, true);
                }
                Phase::Spill(name) => {
                    let Some(set) = ports.sets.get(&name) else {
                        return Step::Shed(set_shed(ports, &name, &[], now, token));
                    };
                    if self.hops > self.max_hops {
                        self.phase = Phase::Terminal(name, false);
                        continue;
                    }
                    match self.pick(
                        ports,
                        set,
                        PickAt {
                            affinity: None,
                            shape,
                            primary: false,
                            now,
                        },
                        token,
                    ) {
                        Ok(Some(taken)) => {
                            self.hops = self.hops.saturating_add(1);
                            return Step::Take(taken);
                        }
                        Ok(None) => {}
                        Err(shed) => return Step::Shed(shed),
                    }
                    self.phase = Phase::Terminal(name, false);
                }
                Phase::Terminal(name, primary) => {
                    self.ctx.mark_set_visited(&name);
                    let Some(set) = ports.sets.get(&name) else {
                        return Step::Shed(set_shed(ports, &name, &[], now, token));
                    };

                    let kept = |walk: &mut Self| walk.shaped(set, shape, primary);
                    let admissible = set.admissible_members();
                    if self.hops > self.max_hops {
                        let shed = match kept(self) {
                            Ok(shaped) => set_shed(
                                ports,
                                &name,
                                shaped.of(admissible, &self.kept),
                                now,
                                token,
                            ),
                            Err(shed) => shed,
                        };
                        self.refuse(shed.clone());
                        return Step::Shed(shed);
                    }
                    match &set.on_exhausted {
                        OnExhausted::Status503 => {
                            return Step::Shed(match kept(self) {
                                Ok(shaped) => {
                                    let members = shaped.of(admissible, &self.kept);
                                    set_shed(ports, &name, members, now, token)
                                }
                                Err(shed) => shed,
                            });
                        }
                        OnExhausted::FallbackMemberSet(target) => {
                            // The spill is named by the member sets' own key for it: shared, not copied.
                            let spill = ports
                                .sets
                                .get_key_value(target.as_str())
                                .map(|(key, _)| key)
                                .filter(|_| !self.ctx.is_set_visited(target));
                            let Some(spill) = spill else {
                                let secs = retry_after_secs(ports.breaker, &[], target, now, token);
                                return Step::Shed(Shed::overloaded(secs));
                            };
                            self.ctx.mark_set_visited(spill);
                            self.phase = Phase::Spill(spill.clone());
                        }
                        OnExhausted::LeastBad => {
                            let members = match kept(self) {
                                Ok(shaped) => shaped.of(admissible, &self.kept),
                                Err(shed) => return Step::Shed(shed),
                            };

                            let shed = set_shed(ports, &name, members, now, token);
                            self.phase = Phase::Shed(shed.clone());
                            return match least_bad(ports, set.name.as_str(), members, now, token) {
                                Some((member, permit)) => {
                                    self.phase = Phase::Served {
                                        shed,
                                        set: name,
                                        primary,
                                        destination: member.destination,
                                    };
                                    Step::Take(self.take(&set.name, member, permit, None, true))
                                }
                                None => Step::Shed(shed),
                            };
                        }
                        OnExhausted::Queue { max_ms } => {
                            return match kept(self) {
                                // The wait keeps its members across the park: their run of the
                                // member set, or the list the hooks made, moved in.
                                Ok(shaped) => Step::Wait(Wait {
                                    set: name,
                                    max_ms: *max_ms,
                                    members: Kept::of(shaped, admissible, &mut self.kept),
                                }),
                                Err(shed) => Step::Shed(shed),
                            };
                        }
                    }
                }
            }
        }
    }

    /// Admit a new exchange on a completed exchange's destination, without treating it as
    /// failover. The caller supplies only its previously admitted member. Capacity, breaker,
    /// hook restrictions and the original deadline all apply again.
    pub fn continue_member(
        &mut self,
        ports: &WalkPorts<'_>,
        set_name: &str,
        destination: DestinationId,
        shape: &dyn Shape,
        token: &Pass<Route>,
        at: Reading,
    ) -> Option<Taken> {
        let now = secs(at);
        if self.ctx.elapsed(at) || !self.ctx.is_excluded(destination) {
            return None;
        }
        let set = ports.sets.get(set_name)?;
        let (primary, degraded) = match &self.phase {
            Phase::Shed(_) => return None,
            Phase::Served {
                set,
                primary,
                destination: served,
                ..
            } if set.as_str() == set_name && *served == destination => (*primary, true),
            Phase::Served { .. } => return None,
            Phase::Primary(name) => (name.as_str() == set_name, name.as_str() != set_name),
            Phase::Terminal(_, primary) => (*primary, !*primary),
            Phase::Spill(_) => (false, true),
        };
        let members = self
            .shaped(set, Some(shape), primary)
            .ok()?
            .of(set.admissible_members(), &self.kept);
        let member = members
            .iter()
            .find(|m| m.destination == destination)?
            .clone();
        let mut ctx = self.ctx.single_member_continuation();
        let mut picked = pick_unexpired(
            &PickInput {
                breaker: ports.breaker,
                capacity: ports.capacity,
                floor: &set.floor,
                set: set_name,
                members: std::slice::from_ref(&member),
                affinity: None,
                preference: None,
                now,
                token,
            },
            &mut ctx,
        )?;
        let probe = picked.take_probe_epoch();
        Some(self.take(&set.name, member.clone(), picked.permit, probe, degraded))
    }

    /// Pick from the untried members of the shaped set.
    fn pick(
        &mut self,
        ports: &WalkPorts<'_>,
        set: &MemberSet,
        at: PickAt<'_>,
        token: &Pass<Route>,
    ) -> Result<Option<Taken>, Shed> {
        let PickAt {
            affinity,
            shape,
            primary,
            now,
        } = at;
        let members = self
            .shaped(set, shape, primary)?
            .of(set.admissible_members(), &self.kept);
        // The hooks' order is lent to the pick out of the walk, and handed back after it.
        let order = std::mem::take(&mut self.order);
        let picked = pick_unexpired(
            &PickInput {
                breaker: ports.breaker,
                capacity: ports.capacity,
                floor: &set.floor,
                set: &set.name,
                members,
                affinity,
                preference: (!order.is_empty()).then_some(order.as_slice()),
                now,
                token,
            },
            &mut self.ctx,
        );
        let chosen = picked.and_then(|mut picked| {
            let member = members
                .iter()
                .find(|m| m.destination == picked.destination)
                .cloned()?;
            let probe = picked.take_probe_epoch();
            Some((member, picked.permit, probe))
        });
        self.order = order;
        let Some((member, permit, probe)) = chosen else {
            return Ok(None);
        };
        Ok(Some(self.take(&set.name, member, permit, probe, !primary)))
    }

    /// Shape the set for a primary or fallback pick.
    /// The member set's own list is lent: a pick with no shape, or one whose hooks leave the members as
    /// they are, copies no member.
    /// The answer names the member set's own list or the walk's `kept` ([`Shaped::of`]).
    fn shaped(
        &mut self,
        set: &MemberSet,
        shape: Option<&dyn Shape>,
        primary: bool,
    ) -> Result<Shaped, Shed> {
        self.order.clear();
        self.kept.clear();
        let Some(shape) = shape else {
            return Ok(Shaped::AsLent);
        };
        shape
            .shape(
                &set.name,
                set.admissible_members(),
                primary,
                &mut self.order,
                &mut self.kept,
            )
            .ok_or_else(|| {
                let shed = Shed::restrict_no_lane();
                self.phase = Phase::Shed(shed.clone());
                shed
            })
    }

    /// Take `member` of `set` for the next attempt: excluded from every pick of the unit after it.
    fn take(
        &mut self,
        set: &busbar_contract::kept::Text,
        member: Member,
        permit: Permit,
        probe: Option<u64>,
        degraded: bool,
    ) -> Taken {
        self.ctx.exclude(member.destination);
        self.taken = self.taken.saturating_add(1);
        Taken {
            set: set.clone(),
            member,
            permit,
            probe,
            degraded,
            attempt: self.taken,
        }
    }

    /// Park on members that the last pick passed over because all their concurrency slots were held.
    pub fn park<'p>(
        &mut self,
        ports: &WalkPorts<'p>,
        wait: &Wait,
        token: &Pass<Route>,
        at: Reading,
    ) -> Result<Parked<'p>, Shed> {
        self.park_wait(ports, std::borrow::Cow::Borrowed(wait), token, at)
    }

    /// Park with an owned wait, moving any shaped member list into the parked state.
    pub fn park_owned<'p>(
        &mut self,
        ports: &WalkPorts<'p>,
        wait: Wait,
        token: &Pass<Route>,
        at: Reading,
    ) -> Result<Parked<'p>, Shed> {
        self.park_wait(ports, std::borrow::Cow::Owned(wait), token, at)
    }

    fn park_wait<'p>(
        &mut self,
        ports: &WalkPorts<'p>,
        wait: std::borrow::Cow<'_, Wait>,
        token: &Pass<Route>,
        at: Reading,
    ) -> Result<Parked<'p>, Shed> {
        let now = secs(at);
        let Some(set) = ports.sets.get(&wait.set) else {
            return Err(set_shed(ports, &wait.set, &[], now, token));
        };
        let members = wait.members.members(set.admissible_members());
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "the queue exhaustion terminal, parked at most once per member set and only after it refused every member: the waiting list and the owned wait (name, kept members) are moved into the returned Parked, and the eligible set is bounded by the set's members"
            )
        )]
        let mut eligible: std::collections::BTreeSet<_> = members
            .iter()
            .filter(|member| member.weight != 0)
            .map(|member| member.destination)
            .collect();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "the queue exhaustion terminal, parked at most once per member set and only after it refused every member: the waiting list and the owned wait (name, kept members) are moved into the returned Parked, and the eligible set is bounded by the set's members"
            )
        )]
        let waiting = self
            .ctx
            .excluded_reasons()
            .iter()
            .filter_map(|(destination, reason)| {
                (matches!(reason, Unavailable::AtCapacity { .. }) && eligible.remove(destination))
                    .then_some(*destination)
            })
            .collect::<Vec<_>>();
        if waiting.is_empty() {
            let shed = set_shed(ports, &wait.set, members, now, token);
            self.phase = Phase::Shed(shed.clone());
            return Err(shed);
        }
        let until =
            Deadline::after(at, Duration::from_millis(wait.max_ms)).min(self.ctx.deadline());
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "the queue exhaustion terminal, parked at most once per member set and only after it refused every member: the waiting list and the owned wait (name, kept members) are moved into the returned Parked, and the eligible set is bounded by the set's members"
            )
        )]
        let wait = wait.into_owned();
        Ok(Parked {
            breaker: ports.breaker,
            name: wait.set,
            set,
            members: wait.members,
            waiting,
            until,
            at,
        })
    }

    /// Take a queued member as a degraded dispatch. Subsequent picks return the terminal shed.
    pub fn waited(
        &mut self,
        ports: &WalkPorts<'_>,
        waited: Waited<'_>,
        token: &Pass<Route>,
        at: Reading,
    ) -> Result<Taken, Shed> {
        if let Phase::Shed(shed) | Phase::Served { shed, .. } = &self.phase {
            return Err(shed.clone());
        }
        if waited.won.is_some() && self.ctx.elapsed(ports.clock.now()) {
            let shed = Shed::request_timeout();
            self.refuse(shed.clone());
            return Err(shed);
        }
        let primary = matches!(&self.phase, Phase::Terminal(_, true));
        let taken = waited.won.map(|(member, permit, probe)| {
            self.take(
                &waited.set.name,
                member,
                permit,
                probe.map(|mut guard| guard.take_epoch()),
                true,
            )
        });
        let shed = set_shed(
            ports,
            &waited.name,
            waited.members.members(waited.set.admissible_members()),
            secs(at),
            token,
        );
        if let Some(taken) = taken {
            self.phase = Phase::Served {
                shed,
                set: waited.name,
                primary,
                destination: taken.member.destination,
            };
            Ok(taken)
        } else {
            self.refuse(shed.clone());
            Err(shed)
        }
    }
}

impl<'p> Parked<'p> {
    /// The member set this wait parked in, as the walk names it.
    #[must_use]
    pub fn set(&self) -> &'p str {
        let set: &'p MemberSet = self.set;
        &set.name
    }

    /// THE BOUNDED WAIT for a slot on a member passed over AT CAPACITY, then the breaker rechecked.
    /// The caller holds the waiter's place in the node's depth across it: the walk counts nothing.
    pub async fn wait(mut self, ports: &WalkPorts<'_>) -> Waited<'p> {
        let set = self.set;
        let members = self.members.members(set.admissible_members());
        let mut at = self.at;
        let won = loop {
            if self.waiting.is_empty() {
                break None;
            }
            let Ok(woke) = busbar_contract::clock::until(
                ports.clock,
                self.until,
                ports.capacity.acquire_any(&self.waiting),
            )
            .await
            else {
                // The deadline's timer finished first: the time is the deadline's, read nowhere.
                at = due(at, self.until);
                break None;
            };
            at = woke.at;
            let Some((destination, permit)) = timely_permit(woke, self.until) else {
                break None;
            };
            let Some(member) = members.iter().find(|m| m.destination == destination) else {
                crate::cold::drop_waiting(&mut self.waiting, destination);
                continue;
            };
            let now = secs(at);
            match self.breaker.try_admit(&set.name, destination, now) {
                Ok(admit) => {
                    let probe = admit.probe_epoch.map(|epoch| {
                        ProbeGuard::new(self.breaker, &set.name, destination, epoch, now)
                    });
                    break Some((member.clone(), permit, probe));
                }
                Err(_) => {
                    drop(permit);
                    crate::cold::drop_waiting(&mut self.waiting, destination);
                }
            }
        };
        Waited {
            name: self.name,
            set,
            members: self.members,
            won,
            at,
        }
    }
}

/// The timer and permit are polled in order. The wake reading includes time spent acquiring the permit.
fn timely_permit(
    wake: Wake<Option<(DestinationId, Permit)>>,
    deadline: Deadline,
) -> Option<(DestinationId, Permit)> {
    wake.value.filter(|_| !deadline.passed(wake.at))
}

/// The time a deadline names, as a reading: its monotonic point, and the wall clock moved on from `from` by as much.
fn due(from: Reading, until: Deadline) -> Reading {
    let by = until.mono_ns().saturating_sub(from.mono_ns);
    Reading {
        wall_ns: from.wall_ns.saturating_add(by),
        mono_ns: from.mono_ns.max(until.mono_ns()),
    }
}

/// What one [`Walk::pick`] is over: the affinity and the hooks' shape, whether the member set is the walk's
/// own, and the step's one clock reading.
#[derive(Clone, Copy)]
struct PickAt<'s> {
    affinity: Option<u64>,
    shape: Option<&'s dyn Shape>,
    primary: bool,
    now: u64,
}

/// Refuse the set with a wait computed from its shaped members.
fn set_shed(
    ports: &WalkPorts<'_>,
    set: &str,
    members: &[Member],
    now: u64,
    token: &Pass<Route>,
) -> Shed {
    Shed::overloaded(retry_after_secs(ports.breaker, members, set, now, token))
}

/// A reading's whole wall seconds: used by the breaker for cooldowns and probe ownership.
fn secs(at: Reading) -> u64 {
    at.wall_ns / 1_000_000_000
}

#[cfg(test)]
#[path = "tests/queue_deadline_tests.rs"]
mod queue_deadline_tests;
