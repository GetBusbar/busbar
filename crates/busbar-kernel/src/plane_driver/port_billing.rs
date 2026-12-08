// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A request a plane serves over the port is a billed unit (IF §12.4; PLANE-DRIVER.md slice 4's "no production
//! owner" gap). [`PortBilling`] is that owner: the process's plane money ([`PlaneMoney`]), the governance book
//! and the unit-key allocator. [`PortBilling::open`] admits one request through its caller key's budget chain
//! and opens it as a unit, handing back the [`Unit`] `PortDriver::serve` runs the session's books against
//! ([`PortMoney`] checkpoints and posts the cancel table's end through the existing money seam);
//! [`PortBilling::settle`] closes it when the answer is out.
//!
//! The same shape as the old driver's admission with what a port session does not know yet left out, each a
//! stated simplification (the smallest design consistent with the old behaviour; PLANE-DRIVER.md):
//! the unit is admitted before the session runs, so there is no EXPECT estimate (admission charges the request
//! fee and takes its concurrency hold; usage is settled from what the plane reports); its member set and lane are the
//! plane-qualified instance name (the serving member's lane is not known until the egress walk is ported); and
//! the instance names no fee units, so no flat-fee refund rule applies.
//!
//! Configured native routing instead uses [`PortBilling::allocate`] before the retained task
//! resolves its route, then [`PortBilling::admit_existing`] with the resulting checked receipt.
//! The allocation and monetary insertion keep the same unit; attempt selection never re-admits it.

use std::sync::Arc;

use busbar_contract::caps::{CallId, OriginKind, ReasonCode};
use busbar_contract::records::VirtualKey;
use busbar_contract::{Count, UnitKey};

pub use super::money::NativeOrdinaryTerminalSlot;
use super::money::{FeeRefund, PlaneMoney, UnitEnd, UnitMoney};
use super::port::{PortSeat, Unit};
use super::port_money::PortMoney;
use super::request_admission::{AdmittedRequest, CommittingRequest};
use super::usage::UnitEstimates;
use super::AuditSink;
use super::NativeAdmissionError;
use crate::cost::CostBasis;
use crate::door::UnitKeyMint;
use crate::governance::{AdmitGrant, GovState, HoldAt, LimitBlocked};
use crate::host_services::InvocationContext;
use crate::registry::Generation;
use crate::teller::UnitCtx;
use busbar_kernel_ledger::cost::FeeUnits;

/// What admitting one request needs.
pub struct Admit {
    /// The serving seat's instance lane ([`super::port::PortSeat::lane`]): the unit's member set
    /// and its first lane, shared with the seat and never spelled per request.
    pub lane: busbar_contract::kept::Text,
    /// The instance's declared usage classes, in its Statement's order: a count's class indexes them.
    pub classes: Arc<[String]>,
    /// The fee units the instance declares ([`super::port::PortDriver::declared_fee_units`]),
    /// decided once as its driver binds: the only fee units its request is charged.
    pub fee_units: FeeUnits,
    /// The resolved caller key (the balance and the budget chain).
    pub key: Arc<VirtualKey>,
    /// The generation's cost table the request was admitted under.
    pub cost: Arc<CostBasis>,
    /// The arrival epoch, seconds.
    pub arrived: u64,
}

/// The process's billing of plane requests served over ports.
#[derive(Clone)]
pub struct PortBilling {
    money: Arc<PlaneMoney>,
    gov: Arc<GovState>,
    keys: Arc<UnitKeyMint>,
    audit: Arc<dyn AuditSink>,
    /// Where a unit's end user goes (`records.user`, ADMIN-API-1.6 §3.5); `None` keeps none.
    journal: Option<Arc<dyn super::HookJournal>>,
}

impl std::fmt::Debug for PortBilling {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortBilling").finish_non_exhaustive()
    }
}

impl PortBilling {
    pub fn admission_rollback(
        &self,
        request: &AdmittedRequest,
    ) -> Result<super::AdmissionRollback, NativeAdmissionError> {
        self.money.admission_rollback(request)
    }

    pub fn settle_admitted(
        &self,
        request: &AdmittedRequest,
        end: UnitEnd,
    ) -> Result<bool, NativeAdmissionError> {
        self.money.settle_admitted(request, end)
    }

    #[must_use]
    pub fn new(
        money: Arc<PlaneMoney>,
        gov: Arc<GovState>,
        keys: Arc<UnitKeyMint>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            money,
            gov,
            keys,
            audit,
            journal: None,
        }
    }

    /// The node's journal, told the end user a plane projects for each unit it opens.
    #[must_use]
    pub fn with_journal(mut self, journal: Arc<dyn super::HookJournal>) -> Self {
        self.journal = Some(journal);
        self
    }

    /// The governance book this billing admits on: the one that judges a walk's
    /// `on_exhaust: downgrade` (`RequestAllocation::with_downgrades`), so the walk is re-routed
    /// by the same budgets its admission then charges.
    #[must_use]
    pub fn governance(&self) -> Arc<GovState> {
        Arc::clone(&self.gov)
    }

    /// Allocate the real unit before route resolution. This creates no monetary Open, charge
    /// or grant. Root registers this same key in the checked pre-admission invocation phase.
    #[must_use]
    pub fn allocate(&self, classes: Arc<[String]>) -> Unit {
        self.unit(self.keys.mint(), classes)
    }

    /// Attach books to the DATA allocation's original registered unit without minting another.
    pub fn allocated_data(
        &self,
        allocation: &crate::auth::native_data::NativeDataAllocation,
        classes: Arc<[String]>,
    ) -> Result<Unit, NativeAdmissionError> {
        let context = allocation.context();
        if !context.is_live() || context.principal().is_none() {
            return Err(NativeAdmissionError::NotLive);
        }
        let generation = context
            .generation()
            .routing_generation()
            .ok_or(NativeAdmissionError::NotLive)?;
        let mut unit = self.unit(UnitKey::new(context.unit()), classes);
        unit.ctx.generation = generation;
        Ok(unit)
    }

    /// Bind billing to the original call minted by the allocation's audit registration.
    pub fn allocated_data_audited(
        &self,
        allocation: &crate::auth::native_data::NativeDataAllocation,
        owner: &crate::teller::native_data_audit::NativeAuditOwner,
        classes: Arc<[String]>,
    ) -> Result<Unit, NativeAdmissionError> {
        if !owner.invocation().same_unit(allocation.context()) || owner.slot().is_none() {
            return Err(NativeAdmissionError::NotLive);
        }
        let mut unit = self.allocated_data(allocation, classes)?;
        unit.ctx = owner.context().clone();
        Ok(unit)
    }

    pub fn admit_existing(
        &self,
        request: CommittingRequest,
        classes: Arc<[String]>,
        fee: FeeRefund,
    ) -> Result<AdmittedRequest, NativeAdmissionError> {
        self.money.admit_existing(request, classes, fee)
    }

    /// The native ordinary route: the Node-owned original slot must own the admission.
    pub fn admit_existing_ordinary(
        &self,
        request: CommittingRequest,
        slot: &Arc<NativeOrdinaryTerminalSlot>,
        classes: Arc<[String]>,
        fee: FeeRefund,
    ) -> Result<AdmittedRequest, NativeAdmissionError> {
        self.money
            .admit_existing_ordinary(request, slot, classes, fee)
    }

    /// Transfer the slot's elected original intent once; `Ok(false)` means no intent yet.
    pub fn drive_ordinary_terminal(
        &self,
        slot: &Arc<NativeOrdinaryTerminalSlot>,
    ) -> Result<bool, NativeAdmissionError> {
        // THE SWITCH (A1, one-way): the cold terminal bills today's facts inline and hands ONE
        // tail off (SWA); the custody terminal is never taken again (UNW-06 residue).
        self.money.drive_ordinary_terminal_cold(slot)
    }

    /// Whether the original checkpoint's actual R acknowledgement confirmed this slot's receipt.
    pub fn ordinary_checkpoint_confirmed(
        &self,
        slot: &NativeOrdinaryTerminalSlot,
    ) -> Result<bool, NativeAdmissionError> {
        slot.checkpoint_confirmed(&self.money)
    }

    /// Admits the request and opens it as a unit. A refusal (`LimitBlocked`) opened nothing and charged nothing.
    #[expect(
        clippy::result_large_err,
        reason = "LimitBlocked is a public enum matched repo-wide; boxing it is a pt2 row"
    )]
    pub fn open(&self, admit: Admit) -> Result<Unit, LimitBlocked> {
        let Admit {
            lane,
            classes,
            fee_units,
            key,
            cost,
            arrived,
        } = admit;
        // The seat's instance lane is the unit's member set and its first lane: the lane shares it.
        let member_set: Arc<str> = Arc::from(lane.as_str());
        let grant = admit_declared(&self.gov, &cost, &key, &member_set, arrived, fee_units)?;
        let money = UnitMoney {
            key,
            cost,
            lane: super::money::Lane::shared(lane),
            member_set,
            classes,
            arrived,
            fee: FeeRefund::PlaneFeeUnits(Arc::default()),
            charge: Default::default(),
        };
        Ok(self.opened(money, grant))
    }

    /// A fresh unit, open on `grant` (whose charge is the unit's).
    fn opened(&self, money: UnitMoney, grant: AdmitGrant) -> Unit {
        let unit = self.unit(self.keys.mint(), Arc::clone(&money.classes));
        self.money
            .open_admitted(unit.ctx.key, money, Arc::new(grant));
        unit
    }

    fn unit(&self, unit: UnitKey, classes: Arc<[String]>) -> Unit {
        Unit {
            money: PortMoney::new(
                Arc::clone(&self.money) as Arc<dyn super::cancel::MoneySeam>,
                classes,
                Arc::clone(&self.audit),
            ),
            ctx: UnitCtx {
                call: CallId::UNBOUND,
                key: unit,
                origin: OriginKind::Client,
                session: None,
                generation: Generation::FIRST,
                admin_listener: false,
                kernel_verb_only: false,
            },
            journal: self.journal.clone(),
        }
    }

    /// Open an ordinary child under its live parent's actual admission and rate era. The
    /// money book checks the complete verified key and parent provenance before sharing its
    /// fee participation and governor hold. A missing, ended or foreign parent opens nothing.
    /// A parent that is itself a live child (a grandchild's nest) shares its original's
    /// admission, which its child rides too: no second admission, fee or hold
    /// ([`PlaneMoney::lineage_money`]).
    pub fn child(
        &self,
        parent: UnitKey,
        key: &VirtualKey,
        lane: &busbar_contract::kept::Text,
        classes: Arc<[String]>,
    ) -> Result<Unit, busbar_contract::caps::ReasonCode> {
        let admitted = self.money.lineage_money(parent, key)?;
        // v1.5.5: a child nested after its parent's budget is spent is refused and charged
        // nothing. The child shares the parent's admission, so only the budget is read.
        if admitted.budget_spent(&self.gov).is_some() {
            return Err(busbar_contract::caps::ReasonCode::OverBudget);
        }
        let child = self.keys.mint();
        self.money.open_child(
            &admitted,
            child,
            super::money::Lane::shared(lane.clone()),
            Arc::clone(&classes),
            FeeRefund::PlaneFeeUnits(Arc::default()),
        )?;
        let mut unit = self.unit(child, classes);
        unit.ctx.origin = OriginKind::Nested { parent };
        Ok(unit)
    }

    /// Open the one child a hook of `parent` asked for, walking `member` alone on `seat`'s `route`.
    ///
    /// Asked while the parent's money is admitted, it shares that admission ([`Self::child`]). A gate asks before
    /// then, when there is nothing to share: the child is a request of the caller's own, admitted as one that names
    /// `member` is. Every limit of the key's chain is judged for it, the estimates are held at the member's price, its
    /// route's fees are charged, and it is settled and billed whatever its parent comes to.
    ///
    /// # Errors
    /// The limit that refuses it, or a member the rate card in force does not price. Nothing was opened or charged.
    pub fn hook_child(
        &self,
        parent: &InvocationContext,
        seat: &PortSeat,
        route: u32,
        member: &str,
    ) -> Result<Unit, ReasonCode> {
        let key = parent.principal().ok_or(ReasonCode::Unpriced)?;
        let classes = seat.driver.usage_classes();
        let parent_unit = UnitKey::new(parent.unit());
        let Some((cost, arrived)) = parent.unasked_terms() else {
            return self.child(parent_unit, key, &seat.lane, classes);
        };
        let mounted = seat.driver.mounted.get(&route);
        let record = &mounted.ok_or(ReasonCode::Unpriced)?.record;
        let charges = record.charges_money();
        let walk = seat.upstream.as_ref().ok_or(ReasonCode::Unpriced)?;
        let lane = walk.bound_lane(member).ok_or(ReasonCode::Unpriced)?;
        if charges && cost.lane_unpriced(&lane) {
            return Err(ReasonCode::Unpriced);
        }
        let estimates = UnitEstimates::of(&seat.driver.classes);
        let mut held = smallvec::SmallVec::<[(&str, Count); 8]>::new();
        held.extend(estimates.each());
        let grant = self
            .gov
            .try_admit_route_held(
                cost,
                key,
                &lane,
                *arrived,
                None,
                record.fee_units(),
                charges,
                &held,
                HoldAt::Member(&lane),
            )
            .map_err(|blocked| blocked.reason())?;
        let money = UnitMoney {
            key: Arc::clone(key),
            cost: Arc::clone(cost),
            lane: super::money::Lane::shared(seat.lane.clone()),
            member_set: lane,
            classes,
            arrived: *arrived,
            fee: FeeRefund::PlaneFeeUnits(seat.driver.fee_units_charged(&record.charges)),
            charge: Default::default(),
        };
        let mut unit = self.opened(money, grant);
        unit.ctx.origin = OriginKind::Nested {
            parent: parent_unit,
        };
        unit.money.bind_charges(record.charges.clone());
        Ok(unit)
    }

    /// Caps one freshly opened unit's spend at `ceiling_micros` ([`PlaneMoney::limit_unit_spend`]): a
    /// host-bound child's grant (`max_budget_micros`). Refused for a unit that is not open, already
    /// capped or already spending, so a cap is never set late.
    ///
    /// # Errors
    /// As [`PlaneMoney::limit_unit_spend`].
    pub fn limit_spend(
        &self,
        unit: UnitKey,
        ceiling_micros: u64,
    ) -> Result<(), busbar_contract::caps::ReasonCode> {
        self.money.limit_unit_spend(unit, ceiling_micros)
    }

    /// Closes the unit once its answer is out: what the books left open is billed at `end`, the hold released.
    /// A second settlement of the same unit finds nothing open and does nothing.
    pub fn settle(&self, unit: UnitKey, end: UnitEnd) {
        self.money.settle_end_as(unit, end);
    }
}

/// One request of a plane's seat (a unit [`PortBilling::open`] opens, a line of its line
/// session) admitted on `key`'s budget chain at the seat's lane `member_set`, charged only the
/// fee units its plane declares (`declared`,
/// [`super::port::PortDriver::declared_fee_units`]): never a zero-priced leg of one it does not
/// declare (reviewer 1, RULED 06:27 (3)).
///
/// # Errors
/// The admission's refusal ([`GovState::try_admit`]); a refusal charged nothing.
#[expect(
    clippy::result_large_err,
    reason = "LimitBlocked is a public enum matched repo-wide; boxing it is a pt2 row"
)]
pub fn admit_declared(
    gov: &GovState,
    cost: &CostBasis,
    key: &VirtualKey,
    member_set: &str,
    now: u64,
    declared: FeeUnits,
) -> Result<AdmitGrant, LimitBlocked> {
    gov.try_admit_route(cost, key, member_set, now, None, declared, true, &[])
}

/// The unit's end for a request answered `caller_status`. `ran` = the session ran; a request that was refused
/// before it (admission, or the plane's own refusal) spent nothing, so its end releases the request count.
#[must_use]
pub fn end_of(caller_status: u32, ran: bool) -> UnitEnd {
    UnitEnd {
        caller_status,
        cut: false,
        refused_unspent: !ran,
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_billing_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_retirement_money.rs"]
mod retirement_money;
