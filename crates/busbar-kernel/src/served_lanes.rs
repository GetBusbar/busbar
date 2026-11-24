// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LANES AS SERVING HOLDS THEM (D228, LANE-HEALTH-FROM-SERVING): every seat's member-set members
//! folded once per read from the breaker serving records into
//! ([`crate::plane_driver::port_egress::PortUpstream::lane_breakers`]), keyed by the configured
//! lane (member, provider) and, where asked, by the member-set cell too. `/stats` and the scrape gauges
//! read a lane's breaker here; a lane no seat walks keeps the lane store's reading.

use busbar_kernel::store::{BreakerState, LaneSnapshot, Unavailable};

use crate::plane_driver::port_egress::LaneBreaker;
use crate::state::App;

/// One breaker reading of a lane or of one member set's cell of it, folded over every member that
/// serves it (best case across members). A lane's member is usable while no cell of it is
/// suppressed; a cell's while that cell admits a request now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServedBreaker {
    /// Some member is usable.
    pub usable: bool,
    /// The longest cooldown any member has left, in whole seconds.
    pub cooldown_remaining_s: u64,
    /// Some suppressed member's stated hard-down gave a reason.
    pub hard_down: bool,
}

impl ServedBreaker {
    fn fold(&mut self, usable: bool, reported_hard_down: bool, lane: &LaneBreaker<'_>) {
        self.usable |= usable;
        self.cooldown_remaining_s = self.cooldown_remaining_s.max(lane.cooldown_remaining_s);
        self.hard_down |= reported_hard_down;
    }

    /// Dead: no member is usable and a hard-down stated why.
    #[must_use]
    pub fn dead(self) -> bool {
        !self.usable && self.hard_down
    }

    /// The breaker state the reading amounts to at `t`: closed while usable, open while a
    /// cooldown runs, half-open once it ran out with the lane still suppressed.
    #[must_use]
    pub fn state(self, t: u64) -> BreakerState {
        if self.usable {
            BreakerState::Closed
        } else if self.cooldown_remaining_s > 0 {
            BreakerState::Open {
                until: t.saturating_add(self.cooldown_remaining_s),
            }
        } else {
            BreakerState::HalfOpen
        }
    }
}

/// One configured lane as serving holds it, over every seat and member set that walks it.
#[derive(Debug, Default)]
pub struct ServedLane {
    /// The lane's breaker reading.
    pub breaker: ServedBreaker,
    /// The operator diagnostic from a suppressed member's stated hard-down.
    pub reason: Option<String>,
    /// Why a member is on its not-trusted hold (its key moved from its pin, its certificate does not name
    /// the host, or it chains to no root the destination trusts), while the hold stands: named in
    /// `dead_reason` under its own word (`untrusted (<trigger>): ...`), never "upstream hard-down", so a
    /// possible interception is never read as an outage.
    pub untrusted: Option<String>,
}

impl ServedLane {
    /// `snap`'s breaker reading replaced by this one at `t`. A hard-down is recoverable (its
    /// sticky cooldown ends in a probe), so it never sets the permanent `dead` latch: while no
    /// member is usable, `dead_reason` gives the host's label for a reported hard-down (else, while
    /// a member is on its not-trusted hold, that hold's words). The plane's
    /// reason is an operator diagnostic. Availability follows the lane store's precedence: dead
    /// and budget gates, then the served breaker, then capacity.
    pub fn overlay(self, snap: &mut LaneSnapshot, t: u64) {
        let state = self.breaker.state(t);
        snap.usable = self.breaker.usable;
        snap.dead_reason.clear();
        if self.breaker.dead() {
            snap.dead_reason.push_str("upstream hard-down");
        } else if let Some(untrusted) = self.untrusted {
            snap.dead_reason.push_str(&untrusted);
        }
        snap.cooldown_remaining_s = self.breaker.cooldown_remaining_s;
        snap.breaker_state = state;
        snap.availability = match (snap.availability, state) {
            (Err(gate @ (Unavailable::Dead | Unavailable::BudgetExhausted)), _) => Err(gate),
            (_, BreakerState::Open { until }) => Err(Unavailable::BreakerOpen { until }),
            _ if snap.at_capacity => Err(Unavailable::AtCapacity {
                drain_hint_ms: None,
            }),
            _ => Ok(()),
        };
    }
}

/// The lanes the serving seats of one generation walk at one instant: built per read, dropped
/// with it.
#[derive(Default)]
pub struct ServedLanes<'s> {
    /// By the lane's configured (member, provider).
    lanes: foldhash::HashMap<(&'s str, &'s str), ServedLane>,
    /// By (set, member, provider): filled only by [`Self::by_cell`].
    cells: foldhash::HashMap<(&'s str, &'s str, &'s str), ServedBreaker>,
}

impl<'s> ServedLanes<'s> {
    /// Every seat of `app` folded by lane at `now` (whole wall seconds).
    #[must_use]
    pub fn by_lane(app: &'s App, now: u64) -> Self {
        Self::folded(app, now, false)
    }

    /// Every seat of `app` folded by lane and by member-set cell at `now` (whole wall seconds).
    #[must_use]
    pub fn by_cell(app: &'s App, now: u64) -> Self {
        Self::folded(app, now, true)
    }

    fn folded(app: &'s App, now: u64, cells: bool) -> Self {
        let mut served = Self::default();
        for upstream in app
            .port_seats
            .iter()
            .filter_map(|seat| seat.upstream.as_ref())
        {
            upstream.lane_breakers_with_causes(now, &mut |lane, reported| {
                if cells {
                    served
                        .cells
                        .entry((
                            crate::off_path::plane_provider_catalog::walk_key_name(lane.set),
                            lane.lane,
                            lane.provider,
                        ))
                        .or_default()
                        .fold(lane.ready, reported.member_set, &lane);
                }
                let held = served.lanes.entry((lane.lane, lane.provider)).or_default();
                held.breaker
                    .fold(lane.suppressed_since.is_none(), reported.destination, &lane);
                if held.reason.is_none() {
                    held.reason = lane.reason;
                }
                if held.untrusted.is_none() {
                    held.untrusted = lane.untrusted;
                }
            });
        }
        served
    }

    /// The lane (`member`, `provider`) as serving holds it, taken out of the read: `None` where
    /// no seat walks it.
    pub fn take(&mut self, member: &'s str, provider: &'s str) -> Option<ServedLane> {
        self.lanes.remove(&(member, provider))
    }

    /// The breaker reading of `set`'s cell of the lane (`member`, `provider`): the lane's own
    /// where no seat walks it in `set`, `None` where no seat walks it at all.
    #[must_use]
    pub fn cell(&self, set: &'s str, member: &'s str, provider: &'s str) -> Option<ServedBreaker> {
        self.cells
            .get(&(set, member, provider))
            .copied()
            .or_else(|| self.lane(member, provider))
    }

    /// The breaker reading of the lane (`member`, `provider`) over every member set: `None` where no
    /// seat walks it.
    #[must_use]
    pub fn lane(&self, member: &'s str, provider: &'s str) -> Option<ServedBreaker> {
        self.lanes.get(&(member, provider)).map(|lane| lane.breaker)
    }
}
