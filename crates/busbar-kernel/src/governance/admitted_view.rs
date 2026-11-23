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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionRemaining {
    pub hard: Option<i64>,
    pub finish: Option<i64>,
}

impl SessionRemaining {
    /// Split `states` by the `finish` flag of the chain bucket each was read from, in order.
    pub(crate) fn of(
        states: &[busbar_contract::hooks::BudgetBucketState],
        finish: impl Iterator<Item = bool>,
    ) -> Self {
        let mut out = Self::default();
        for (state, finish) in states.iter().zip(finish) {
            let Some(remaining) = state.remaining_micros else {
                continue;
            };
            let slot = if finish {
                &mut out.finish
            } else {
                &mut out.hard
            };
            *slot = Some(slot.map_or(remaining, |held| held.min(remaining)));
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
        let (_, member_set) = busbar_kernel_ledger::cost::split_plane_lane(request.pool());
        let buckets = || {
            chain
                .iter()
                .copied()
                .filter(|bucket| bucket.applies_to_pool(member_set))
        };
        let mut budgets =
            self.ordinary_budget_state_buckets(request.cost(), buckets(), request.arrived());
        self.apply_observation_liability(&mut budgets);
        let session = SessionRemaining::of(&budgets, buckets().map(|bucket| bucket.budget_finish));
        let rate_headroom = self.rate_headroom_on(buckets(), request.arrived());
        // A record can be retired during a synchronous cache read; do not publish its view then.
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
#[path = "tests/admitted_view_tests.rs"]
mod tests;
