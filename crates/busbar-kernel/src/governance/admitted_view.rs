// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Read ordinary request budgets from the actual admitted monetary authority.
use super::GovState;
use crate::plane_driver::request_admission::AdmittedRequest;

pub struct AdmittedView {
    pub budgets: Vec<busbar_contract::hooks::BudgetBucketState>,
    /// The least of `budgets` remaining, split by what a dry limit does to a live session unit.
    pub session: SessionRemaining,
    /// Ordinary original-chain headroom, not the selected-resource governor's current policy.
    pub rate_headroom: Option<f64>,
}

/// The least budget remaining, in micros, over a unit's budget limits, split by what a limit running
/// dry does to a live SESSION or STREAM unit: a `hard` limit (the default) cuts it at the checkpoint,
/// a `finish` limit (`on_exhaustion: finish`) lets it finish. `None` = no such capped limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionRemaining {
    pub hard: Option<i64>,
    pub finish: Option<i64>,
    /// The id of the `finish` limit `finish` was read from (its group bucket,
    /// `group:<name>@<window>[#<member set>]`): the limit a session's overshoot is recorded against.
    pub finish_limit: Option<busbar_contract::kept::Text>,
    /// The same split for every budget of a unit on the chain (`{ budget: N, of: <unit> }`), one
    /// entry per unit name in chain order: the least remaining COUNT of that unit, beside the
    /// money micros above. Empty when the chain holds no budget of a unit.
    pub units: smallvec::SmallVec<[UnitRemaining; 1]>,
}

/// The least remaining count of one unit over the budgets of that unit a unit's chain holds,
/// split as [`SessionRemaining`] splits money: `hard` budgets cut a live session unit at the
/// checkpoint its usage of the unit reaches the remaining count; `finish` budgets let it finish
/// and record the overshoot against `finish_limit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitRemaining {
    /// The unit's name, as the registry states it.
    pub unit: &'static str,
    pub hard: Option<busbar_contract::count::Count>,
    pub finish: Option<busbar_contract::count::Count>,
    /// The id of the `finish` budget `finish` was read from (its group bucket): the limit a
    /// session's overshoot of the unit is recorded against.
    pub finish_limit: Option<busbar_contract::kept::Text>,
}

impl UnitRemaining {
    /// Fold one budget's remaining count `left` into `units`: the least per unit, split by the
    /// budget's `finish` fact; a `finish` budget keeps the id of the bucket holding the least.
    fn fold(
        units: &mut smallvec::SmallVec<[Self; 1]>,
        budget: &crate::cost::UnitBudget,
        left: busbar_contract::count::Count,
        limit: Option<&busbar_contract::kept::Text>,
    ) {
        let at = match units.iter().position(|held| held.unit == budget.unit) {
            Some(at) => at,
            None => {
                units.push(Self {
                    unit: budget.unit,
                    hard: None,
                    finish: None,
                    finish_limit: None,
                });
                units.len() - 1
            }
        };
        let held = &mut units[at];
        if !budget.finish {
            held.hard = Some(held.hard.map_or(left, |least| least.min(left)));
        } else if held.finish.is_none_or(|least| left < least) {
            held.finish = Some(left);
            held.finish_limit = limit.cloned();
        }
    }
}

impl SessionRemaining {
    /// Split each limit's remaining by the `finish` flag of the chain bucket it was read from
    /// (`None` remaining: not a capped limit).
    fn of<'a>(limits: impl Iterator<Item = (Option<i64>, crate::cost::ChainBucket<'a>)>) -> Self {
        let mut out = Self::default();
        for (remaining, bucket) in limits {
            let Some(remaining) = remaining else {
                continue;
            };
            if !bucket.budget_finish {
                out.hard = Some(out.hard.map_or(remaining, |held| held.min(remaining)));
            } else if out.finish.is_none_or(|held| remaining < held) {
                out.finish = Some(remaining);
                out.finish_limit = bucket.bucket_text.cloned();
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionViewUnavailable {
    Stale,
    ForeignGovernor,
    MissingChain,
    WrongChain,
}

impl GovState {
    /// The [`SessionRemaining`] of `states`, read off `buckets` in order. On a store the fleet
    /// shares (BUDGET-FLEET-CAP) a node's own buckets hold only its own spend, so each capped
    /// budget is further bounded by what this node can still spend on it across the fleet: a
    /// session on one node stops once the fleet's budget is dry, not only its node's share.
    /// The remaining count of each budget of a unit ([`SessionRemaining::units`]) is read from this
    /// node's own cells: a fleet bound for counts is not applied here.
    pub(crate) fn session_remaining<'a>(
        &self,
        cost: &crate::cost::CostBasis,
        states: &[busbar_contract::hooks::BudgetBucketState],
        buckets: impl Iterator<Item = crate::cost::ChainBucket<'a>>,
    ) -> SessionRemaining {
        let mut units = smallvec::SmallVec::<[UnitRemaining; 1]>::new();
        let mut out = SessionRemaining::of(states.iter().zip(buckets).map(|(state, bucket)| {
            self.each_unit_remaining(&bucket, state.window_start, |budget, left| {
                UnitRemaining::fold(&mut units, budget, left, bucket.bucket_text);
            });
            let remaining = state.remaining_micros.map(|remaining| {
                self.fleet_session_room_micros(cost, &bucket, state.window_start)
                    .map_or(remaining, |fleet| remaining.min(fleet))
            });
            (remaining, bucket)
        }));
        out.units = units;
        out
    }

    /// Call `each` with every budget of a unit `bucket` holds and its remaining count in the
    /// window starting `window_start`: the cap less the unit's settled count in the bucket's cell
    /// of that window (the count admission judges, `unit_used`), never below zero. A cell
    /// of another window counts nothing, as the money figures read it. Reads one cell under a read
    /// guard and allocates nothing.
    fn each_unit_remaining(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        window_start: u64,
        mut each: impl FnMut(&crate::cost::UnitBudget, busbar_contract::count::Count),
    ) {
        if bucket.unit_budgets.is_empty() {
            return;
        }
        let map = self.budget.read(bucket.bucket_id);
        let live = map
            .get(bucket.bucket_id)
            .filter(|cell| cell.window_start == window_start);
        for budget in bucket.unit_budgets {
            let left = crate::governance::whole_count(budget.cap)
                .checked_sub(super::unit_used(live, budget.unit))
                .map_or(busbar_contract::count::Count::ZERO, |left| {
                    left.max(busbar_contract::count::Count::ZERO)
                });
            each(budget, left);
        }
    }

    /// No key/member set/time overrides: all identity and window facts come from the same admission.
    /// The shared synchronous observation cache has the same custody limits as `budget_state`.
    pub fn admitted_view(
        &self,
        request: &AdmittedRequest,
    ) -> Result<AdmittedView, AdmissionViewUnavailable> {
        if !request.is_live() {
            return Err(AdmissionViewUnavailable::Stale);
        }
        if !request.matches_governance(self) {
            return Err(AdmissionViewUnavailable::ForeignGovernor);
        }
        let plan = request
            .charge()
            .chain()
            .ok_or(AdmissionViewUnavailable::MissingChain)?;
        let chain = request
            .cost()
            .admitted_chain(request.key(), plan)
            .ok_or(AdmissionViewUnavailable::WrongChain)?;
        let (plane, member_set) =
            busbar_kernel_ledger::cost::split_plane_lane(request.member_set());
        let buckets = || {
            chain
                .iter()
                .copied()
                .filter(|bucket| bucket.applies_to(plane, member_set))
        };
        let mut budgets =
            self.ordinary_budget_state_buckets(request.cost(), buckets(), request.arrived());
        self.apply_observation_liability(&mut budgets);
        let session = self.session_remaining(request.cost(), &budgets, buckets());
        let rate_headroom = self.rate_headroom_on(buckets(), request.arrived());
        // A record can be retired during a synchronous lookup; do not publish its view then.
        if !request.is_live() {
            return Err(AdmissionViewUnavailable::Stale);
        }
        Ok(AdmittedView {
            budgets,
            session,
            rate_headroom,
        })
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/admitted_view_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/unit_session_remaining_tests.rs"]
mod unit_session_remaining_tests;
