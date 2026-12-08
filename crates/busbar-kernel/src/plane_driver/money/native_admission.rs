// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Checked installation of the one native request admission into its existing allocation.

use super::*;
use crate::governance::LimitBlocked;
use crate::plane_driver::request_admission::{AdmissionError, AdmittedRequest, CommittingRequest};

#[derive(Debug)]
pub enum NativeAdmissionError {
    NotLive,
    Occupied,
    Blocked(Box<LimitBlocked>),
    Phase(AdmissionError),
    Parent(ReasonCode),
    Declaration,
    StorageCapacity,
}

impl From<ReasonCode> for NativeAdmissionError {
    fn from(reason: ReasonCode) -> Self {
        Self::Parent(reason)
    }
}

/// Owns an ordinary callback's admission until physical startup and Pending validation succeed.
/// The factory checks the actual book/Open/grant; no caller-supplied cleanup closure is accepted.
pub struct AdmissionRollback {
    money: Arc<PlaneMoney>,
    request: Option<AdmittedRequest>,
    // The Node-owned original slot. Drop records intent there and takes no other lock.
    ordinary: Option<Arc<super::NativeOrdinaryTerminalSlot>>,
}

impl AdmissionRollback {
    pub fn accepts(&self, request: &AdmittedRequest) -> bool {
        let Some(held) = &self.request else {
            return false;
        };
        if held.unit() != request.unit() {
            return false;
        }
        let all = self.money.shard(held.unit());
        let Some(open) = all.get(&held.unit()) else {
            return false;
        };
        let Some(grant) = &open.grant else {
            return false;
        };
        held.matches_money_identity(&self.money.book, &open.identity, grant)
            && request.matches_money_identity(&self.money.book, &open.identity, grant)
            && request.matches_governance(&self.money.gov)
    }

    /// Transfer ongoing settlement responsibility to the existing retained response owner.
    pub fn commit(mut self) {
        self.request.take();
    }
}

impl Drop for AdmissionRollback {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            if let Some(slot) = &self.ordinary {
                // Native ordinary startup cancellation: retain Open, fee participation and the
                // original registration for the Node driver's single original transfer.
                slot.startup_cancelled(&request);
                return;
            }
            let _ = self.money.settle_admitted(
                &request,
                UnitEnd {
                    caller_status: 500,
                    cut: false,
                    refused_unspent: true,
                },
            );
            request.context().retire();
        }
    }
}

/// Until installation commits, only this owner refunds the newly acquired admission.
/// It is never a fee participant, and it cannot refund an existing Open's charge.
struct PendingAdmission {
    gov: Arc<GovState>,
    admission: Option<(Arc<UnitMoney>, Arc<AdmitGrant>)>,
}

impl PendingAdmission {
    fn new(gov: Arc<GovState>, mut money: UnitMoney, grant: AdmitGrant) -> Self {
        money.charge = grant.charge().clone();
        Self {
            gov,
            admission: Some((Arc::new(money), Arc::new(grant))),
        }
    }

    fn facts(&self) -> &(Arc<UnitMoney>, Arc<AdmitGrant>) {
        self.admission.as_ref().expect("uncommitted admission")
    }

    fn commit(&mut self) {
        self.admission.take();
    }
}

impl Drop for PendingAdmission {
    fn drop(&mut self) {
        if let Some((_, grant)) = &self.admission {
            // ONE admission, ONE tail (designer 1A-SWITCH SW-NET BLOCKER): the rolled-back
            // admission's charge (reported here, once; the grant's drop then reports nothing),
            // its refund and its release ride one tail: the unit end open here, or one tail of
            // their own, which they net to empty, so nothing is handed. Three tails could commit
            // apart and a crash after the charge's would bill a unit that never was.
            let _one = crate::governance::batch::seam::grouped();
            grant.end_charge_in_tail();
            self.gov.refund_charge(grant.charge());
            self.gov.release_request(grant.charge());
        }
        // The final grant reference then releases the actual concurrency and shutdown hold.
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "../tests/admission_one_tail_tests.rs"]
mod admission_one_tail_tests;

impl PlaneMoney {
    pub fn admission_rollback(
        self: &Arc<Self>,
        request: &AdmittedRequest,
    ) -> Result<AdmissionRollback, NativeAdmissionError> {
        let all = self.shard(request.unit());
        let open = all
            .get(&request.unit())
            .ok_or(NativeAdmissionError::NotLive)?;
        let grant = open.grant.as_ref().ok_or(NativeAdmissionError::NotLive)?;
        if !request.matches_money_identity(&self.book, &open.identity, grant)
            || !request.matches_governance(&self.gov)
            || open.finished
            || open.ledgered
            || open.abandoned
            || open.last.iter().any(|count| count.amount != 0)
        {
            return Err(NativeAdmissionError::NotLive);
        }
        Ok(AdmissionRollback {
            money: self.clone(),
            request: Some(request.clone()),
            ordinary: open.ordinary_terminal.clone(),
        })
    }

    /// Activate a child's own checked route while retaining its actual parent's monetary
    /// scope, grant and fee participation. This path never acquires another admission.
    pub fn admit_existing_child(
        &self,
        request: CommittingRequest,
        parent: &ParentMoney,
        classes: Arc<[String]>,
        fee: FeeRefund,
    ) -> Result<AdmittedRequest, NativeAdmissionError> {
        if !request.is_live() {
            return Err(NativeAdmissionError::NotLive);
        }
        if !request.accepts_governance(&self.gov) {
            return Err(NativeAdmissionError::Phase(AdmissionError::Principal));
        }
        let unit = request.unit();
        let lane = super::Lane::shared(request.context().instance_lane().clone());
        self.install_child_with(
            parent,
            unit,
            lane,
            classes,
            fee,
            |money, grant, identity| {
                request
                    .admitted_child(
                        parent,
                        money,
                        grant,
                        self.gov.clone(),
                        self.book.clone(),
                        identity,
                    )
                    .map_err(NativeAdmissionError::Phase)
            },
        )
    }

    /// Complete the actual pre-money allocation. `begin` already won its one-shot phase before
    /// this method can acquire a grant; no numeric key or copied route metadata enters here.
    pub fn admit_existing(
        &self,
        request: CommittingRequest,
        classes: Arc<[String]>,
        fee: FeeRefund,
    ) -> Result<AdmittedRequest, NativeAdmissionError> {
        self.admit_existing_with(request, classes, fee, None)
    }

    fn admit_existing_with(
        &self,
        request: CommittingRequest,
        classes: Arc<[String]>,
        fee: FeeRefund,
        ordinary: Option<(
            &Arc<super::NativeOrdinaryTerminalSlot>,
            &mut super::native_ordinary::OrdinaryState,
        )>,
    ) -> Result<AdmittedRequest, NativeAdmissionError> {
        if !request.is_live() {
            return Err(NativeAdmissionError::NotLive);
        }
        if !request.accepts_governance(&self.gov) {
            return Err(NativeAdmissionError::Phase(AdmissionError::Principal));
        }
        // FAIL-CLOSED (v1.5.5 `LimitBlocked::MissingGroup`): a key bound to a group this node's
        // config does not have (removed by an apply) is not admitted. It is refused as that
        // limit, naming the missing group, so the caller is given its protocol's quota answer,
        // never a failure that reads as no upstream.
        let plan = request
            .cost()
            .chain_for(request.key())
            .map(|chain| chain.plan(None))
            .map_err(|missing| {
                NativeAdmissionError::Blocked(Box::new(
                    crate::cold::governance::state::state_missing_group(missing),
                ))
            })?;
        // The money owner still allocates its member-set text once here. Shared storage
        // replaces the former String so frozen audit inputs can retain it without a second copy.
        let money = UnitMoney {
            key: request.key().clone(),
            cost: request.cost().clone(),
            member_set: Arc::from(request.member_set()),
            lane: super::Lane::shared(request.context().instance_lane().clone()),
            classes,
            arrived: request.arrived(),
            fee,
            charge: Default::default(),
        };
        // A counted unit's route charges no money unit: its budget is not judged (DESIGN-REFINE
        // MONEY-DECLARED-UNITS); its limits and its one request are, as any unit's.
        let charges = request.charges_money();
        // HARD BUDGETS: the unit of work's estimates, known before its money is asked, are held on
        // every budget of a unit they reach and, priced at the member its walk chose, on every
        // spend budget, inside the admission's critical section. The hold rides the grant: the
        // admission's last fee participant gives it back in the step that publishes its counts,
        // under the same shard guards (`Open::settling_grant`), else it is given back when that
        // participant ends, every count posted first (`FeeParticipation::drop`). No estimate
        // holds nothing.
        let grant = {
            let mut estimates = smallvec::SmallVec::<[(&str, Count); 8]>::new();
            estimates.extend(request.estimates().each());
            // The admission fee is the route's: the sum of the fees of the units it charges
            // (designer 1A CHANGE (a)).
            self.gov
                .try_admit_route_held(
                    &money.cost,
                    &money.key,
                    &money.member_set,
                    money.arrived,
                    Some(&plan),
                    request.fee_units(),
                    charges,
                    &estimates,
                    request.hold().at(),
                )
                .map_err(|blocked| NativeAdmissionError::Blocked(Box::new(blocked)))?
        };
        let pending = PendingAdmission::new(self.gov.clone(), money, grant);
        let key = request.unit();
        self.install_native_pending_with(key, pending, |open| {
            let admitted = request
                .admitted(
                    open.money.clone(),
                    open.grant
                        .as_ref()
                        .expect("new admission holds its grant")
                        .clone(),
                    self.gov.clone(),
                    self.book.clone(),
                    open.identity.clone(),
                )
                .map_err(NativeAdmissionError::Phase)?;
            // The same non-awaiting installation binds the exact admitted identity into the
            // Node-owned slot; no admitted Open escapes without its original owner.
            if let Some((slot, state)) = ordinary {
                open.ordinary_terminal = Some(Arc::clone(slot));
                state.request = Some(admitted.clone());
            }
            Ok(admitted)
        })
    }

    /// The native ordinary route: admission requires the original funded Node slot, validated
    /// before the Open exists. Lock order is slot -> money shard, matching the terminal driver.
    pub fn admit_existing_ordinary(
        &self,
        request: CommittingRequest,
        slot: &Arc<super::NativeOrdinaryTerminalSlot>,
        classes: Arc<[String]>,
        fee: FeeRefund,
    ) -> Result<AdmittedRequest, NativeAdmissionError> {
        let mut state = locked(&slot.state);
        if !slot.accepts(&request)
            || state.request.is_some()
            || state.intent.is_some()
            || state.has_terminal()
        {
            return Err(NativeAdmissionError::NotLive);
        }
        self.admit_existing_with(request, classes, fee, Some((slot, &mut state)))
    }

    // The installation tests drive the transaction through this scalar form; production supplies
    // the typed phase transition through `install_native_pending_with` only.
    #[cfg(test)]
    fn install_native_pending<R>(
        &self,
        key: UnitKey,
        pending: PendingAdmission,
        activate: impl FnOnce(
            Arc<UnitMoney>,
            Arc<AdmitGrant>,
            Arc<()>,
        ) -> Result<R, NativeAdmissionError>,
    ) -> Result<R, NativeAdmissionError> {
        self.install_native_pending_with(key, pending, |open| {
            activate(
                open.money.clone(),
                open.grant
                    .as_ref()
                    .expect("new admission holds its grant")
                    .clone(),
                open.identity.clone(),
            )
        })
    }

    fn install_native_pending_with<R>(
        &self,
        key: UnitKey,
        mut pending: PendingAdmission,
        activate: impl FnOnce(&mut Open) -> Result<R, NativeAdmissionError>,
    ) -> Result<R, NativeAdmissionError> {
        if !Arc::ptr_eq(&self.gov, &pending.gov) {
            return Err(NativeAdmissionError::NotLive);
        }
        let checkpoint_audit = super::captured_facts(self.post.as_ref(), key);
        let mut removed = None;
        let result = {
            let mut all = self.shard(key);
            let open_count = all.open.clone();
            if let std::collections::hash_map::Entry::Vacant(vacant) = all.entry(key) {
                let (money, grant) = pending.facts();
                let account = Arc::new(FeeAccount {
                    gov: self.gov.clone(),
                    money: money.clone(),
                    state: Mutex::new(FeeState {
                        children: 0,
                        parent_refund: None,
                        children_refund: busbar_kernel_ledger::cost::FeeUnits::EVERY,
                        release_owed: false,
                    }),
                    completion: Arc::default(),
                    grant: Arc::downgrade(grant),
                });
                let mut open = Open::new(
                    money.clone(),
                    Some(grant.clone()),
                    // Rollback is owned by PendingAdmission until activation succeeds.
                    FeeParticipation::new(
                        account,
                        true,
                        busbar_kernel_ledger::cost::FeeUnits::NONE,
                    ),
                    checkpoint_audit,
                );
                open.ledger = busbar_ports::ledger::held(key.get());
                open_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match activate(vacant.insert(open)) {
                    Ok(receipt) => {
                        pending.commit();
                        Ok(receipt)
                    }
                    Err(error) => {
                        // The shard stayed locked since the vacant check: this is exactly our
                        // new Open. Its fee participant cannot itself refund the charge.
                        removed = all.remove(&key);
                        Err(error)
                    }
                }
            } else {
                Err(NativeAdmissionError::Occupied)
            }
        };
        // No governor refund, concurrency release or participant drop under a money shard.
        drop(removed);
        drop(pending);
        result
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "native_admission_tests.rs"]
mod tests;
