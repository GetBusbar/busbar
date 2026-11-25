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
    MissingChain,
    Blocked(Box<LimitBlocked>),
    Phase(AdmissionError),
    Parent(ReasonCode),
    Declaration,
    StorageCapacity,
    SelectedTerminalRequired,
    /// A selected unit declares a session class its own request's rate card cannot price on the
    /// lane session usage is filed on: refused before any money is held, never served unpriced.
    SelectedSessionUnpriced,
    Custody(busbar_contract::records::RecordStoreError),
}

impl From<ReasonCode> for NativeAdmissionError {
    fn from(reason: ReasonCode) -> Self {
        Self::Parent(reason)
    }
}

impl From<crate::governance::fee_debt::FeeDebtRefusal> for NativeAdmissionError {
    fn from(reason: crate::governance::fee_debt::FeeDebtRefusal) -> Self {
        use crate::governance::fee_debt::FeeDebtRefusal;
        match reason {
            FeeDebtRefusal::Capacity => Self::StorageCapacity,
            FeeDebtRefusal::Identity => Self::Declaration,
        }
    }
}

/// Owns an ordinary callback's admission until physical startup and Pending validation succeed.
/// The factory checks the actual book/Open/grant; no caller-supplied cleanup closure is accepted.
pub struct AdmissionRollback {
    money: Arc<PlaneMoney>,
    request: Option<AdmittedRequest>,
    selected: Option<Arc<super::native_terminal::TerminalSlot>>,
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
            if let Some(slot) = &self.selected {
                if let Err(error) = self.money.abort_selected_startup(&request, slot) {
                    // Refusal leaves the exact Open and checkpoint owner intact. Surface the
                    // failure to the existing response confirmation rather than losing facts.
                    slot.publish(Err(crate::cold::selected_startup_refusal(&error)));
                }
            } else {
                let _ = self.money.settle_admitted(
                    &request,
                    UnitEnd {
                        caller_status: 500,
                        cut: false,
                        refused_unspent: true,
                    },
                );
            }
            request.context().retire();
        }
    }
}

/// Until installation commits, only this owner refunds the newly acquired admission.
/// It is never a fee participant, and it cannot refund an existing Open's charge.
struct PendingAdmission {
    gov: Arc<GovState>,
    admission: Option<(Arc<UnitMoney>, Arc<AdmitGrant>)>,
    // FEE-DEBT r1: the original nonparticipating observer, moved into the FeeAccount on install.
    observer: Option<Arc<crate::governance::fee_debt::FeeDebtObserver>>,
}

impl PendingAdmission {
    fn new(gov: Arc<GovState>, mut money: UnitMoney, grant: AdmitGrant) -> Self {
        money.charge = grant.charge().clone();
        Self {
            gov,
            admission: Some((Arc::new(money), Arc::new(grant))),
            observer: None,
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
            let observer = self.observer.as_deref();
            // ONE admission, ONE tail (designer 1A-SWITCH SW-NET BLOCKER): the rolled-back
            // admission's charge (reported here, once; the grant's drop then reports nothing),
            // its refund and its release ride one tail: the unit end open here, or one tail of
            // their own, which they net to empty, so nothing is handed. Three tails could commit
            // apart and a crash after the charge's would bill a unit that never was.
            let _one = crate::governance::batch::seam::grouped();
            grant.end_charge_in_tail();
            self.gov.refund_charge_observed(grant.charge(), observer);
            self.gov.release_request_observed(grant.charge(), observer);
        }
        // The final grant reference then releases the actual concurrency and shutdown hold.
    }
}

#[cfg(test)]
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
        let selected = if let Some(native) = &open.native {
            if native.work.is_some() {
                return Err(NativeAdmissionError::SelectedTerminalRequired);
            }
            let parts = native
                .checkpoint()
                .partitions
                .as_ref()
                .ok_or(NativeAdmissionError::Declaration)?;
            if parts.disposition
                != crate::governance::unit_checkpoint::partitions::Disposition::Running
                || !parts.attempts.is_empty()
                || parts.session.is_some()
                || parts.far_end_answered
                || parts.caller_bytes_committed
                || parts.final_target.is_some()
            {
                return Err(NativeAdmissionError::SelectedTerminalRequired);
            }
            Some(native.terminal.clone())
        } else {
            None
        };
        Ok(AdmissionRollback {
            money: self.clone(),
            request: Some(request.clone()),
            selected,
            ordinary: open.ordinary_terminal.clone(),
        })
    }

    /// Bind the retained Task's declaration before the admitted phase can expose host effects.
    /// Routing supplies its actual captured generation and complete reachable attempt ceiling;
    /// neither value substitutes for the checked allocation or the original monetary grant.
    pub fn admit_existing_selected(
        self: &Arc<Self>,
        request: CommittingRequest,
        declaration: super::super::port_session::RequestDeclaration,
        routing_generation: crate::registry::Generation,
        attempt_limit: std::num::NonZeroU32,
        fee: FeeRefund,
    ) -> Result<native_attempt::NativeRequestMoney, NativeAdmissionError> {
        use crate::governance::unit_checkpoint::{
            partitions::{Disposition, PartitionedUsageV1, SessionOrigin, MAX_PREPARATIONS},
            SelectedActivationError,
        };
        if !request.is_live()
            || !request.context().same_unit(declaration.context())
            || !declaration.context().is_live()
            || request.context().generation().routing_generation() != Some(routing_generation)
        {
            return Err(NativeAdmissionError::NotLive);
        }
        if !request.accepts_governance(&self.gov) {
            return Err(NativeAdmissionError::Phase(AdmissionError::Principal));
        }
        if !declaration.selected() || attempt_limit.get() as usize > MAX_PREPARATIONS {
            return Err(NativeAdmissionError::Declaration);
        }
        let declared = declaration.declaration();
        let classes: Arc<[String]> = declaration
            .classes()
            .iter()
            .map(|class| class.class.to_string())
            .collect();
        // The checkpoint's class names are made shared text once, here: the attempt and physical
        // sets share the declared set's names, and every later copy of the checkpoint (each
        // accepted update starts from one) copies no name.
        let shared = |name: &str| busbar_contract::kept::Text::from(Arc::<str>::from(name));
        let declared_classes: std::collections::BTreeSet<busbar_contract::kept::Text> =
            classes.iter().map(|class| shared(class)).collect();
        let attempt_classes = declared_classes
            .iter()
            .filter(|class| declared.is_attempt_class(class))
            .cloned()
            .collect();
        let physical_classes = declared
            .physical_classes()
            .filter(|class| declared.is_attempt_class(class))
            .map(|class| {
                declared_classes
                    .get(class)
                    .cloned()
                    .unwrap_or_else(|| shared(class))
            })
            .collect();
        // The instance's name is the caller's own, shared.
        let instance = request.context().instance_name();
        // The instance's lane is the one its admission spelled: the unit's money and its session
        // origin read that same text.
        let session_lane = request.context().instance_lane().clone();
        // A SELECTED SESSION IS NEVER SERVED UNPRICED. Session usage is filed on `session_lane`
        // (`observe_session`); every class the plane may report there (each declared class that
        // is neither an attempt class nor an original fee class) must price on that lane under
        // this request's own rate card, by the one resolution the checkpoint and settlement use
        // (`lane_pricing`/`class_price`). Otherwise the unit is refused here, before any hold,
        // Open or checkpoint exists. A request that charges no money is priced at nothing.
        if request.charges_money() {
            let pricing = request
                .cost()
                .rate_card()
                .lane_pricing(session_lane.as_str());
            let unpriced = classes.iter().enumerate().any(|(index, class)| {
                !u32::try_from(index).is_ok_and(|index| fee.is_fee(index))
                    && !declared.is_attempt_class(class)
                    && matches!(
                        pricing.class_price(class),
                        busbar_kernel_ledger::cost::ClassPrice::Unpriced
                    )
            });
            if unpriced {
                return Err(NativeAdmissionError::SelectedSessionUnpriced);
            }
        }
        let lane = super::Lane::shared(session_lane.clone());
        let request_set = shared(request.member_set());
        let plan = request
            .cost()
            .plan_chain(request.key())
            .ok_or(NativeAdmissionError::MissingChain)?;
        let money = UnitMoney {
            key: request.key().clone(),
            cost: request.cost().clone(),
            member_set: request.member_set().to_owned(),
            lane,
            classes,
            arrived: request.arrived(),
            fee,
            charge: Default::default(),
        };
        // HARD BUDGETS OF A UNIT (design d): the unit of work's estimates, stated by its plane
        // before its money is asked, are reserved on every budget of a unit they reach, inside
        // the admission's critical section; each attempt then resizes the one hold to its own
        // stated estimates (`NativeRequestMoney::prepare`). A selected unit's counts may post
        // after its last fee participant ended (its terminal checkpoint is kept pending while
        // its fee is), so the hold does not stay with the grant to the end: the terminal transfer
        // hands it to the checkpoint entry, and the apply that posts the counts gives it back
        // under the shard guards that publish them (`finish_selected_checkpoint_held`). No
        // estimate holds nothing.
        let grant = {
            let mut estimates = smallvec::SmallVec::<[(&str, Count); 8]>::new();
            estimates.extend(request.estimates().each());
            self.gov
                .try_admit_estimated_as(
                    &money.cost,
                    &money.key,
                    &money.member_set,
                    money.arrived,
                    Some(&plan),
                    request.charges_money(),
                    &estimates,
                )
                .map_err(|blocked| NativeAdmissionError::Blocked(Box::new(blocked)))?
        };
        let key = request.unit();
        let pending = PendingAdmission::new(self.gov.clone(), money, grant);
        self.install_native_pending_with(key, pending, |open| {
            let parts = PartitionedUsageV1 {
                version: 1,
                request_set,
                routing_generation: routing_generation.get(),
                attempt_limit: attempt_limit.get(),
                declared_classes,
                attempt_classes,
                physical_classes,
                session_origin: SessionOrigin {
                    instance,
                    lane: session_lane,
                    provider: None,
                },
                fee: open.fee.selected_fee().0,
                session: None,
                attempts: Vec::new(),
                far_end_answered: false,
                caller_bytes_committed: false,
                disposition: Disposition::Running,
                final_target: None,
            };
            let snapshot = self
                .selected_checkpoint_snapshot(key, open, parts)
                .map_err(NativeAdmissionError::Custody)?;
            self.gov
                .activate_selected_checkpoint(snapshot, |accepted| {
                    open.native =
                        Some(native_attempt::NativeMoney::admitted(accepted, declaration));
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
                    Ok(native_attempt::NativeRequestMoney {
                        terminal: open
                            .native
                            .as_ref()
                            .expect("selected checkpoint installed")
                            .terminal
                            .clone(),
                        money: self.clone(),
                        request: admitted,
                    })
                })
                .map_err(|error| match error {
                    SelectedActivationError::Custody(error) => NativeAdmissionError::Custody(error),
                    SelectedActivationError::Publish(error) => error,
                })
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
        let plan = request
            .cost()
            .plan_chain(request.key())
            .ok_or(NativeAdmissionError::MissingChain)?;
        let money = UnitMoney {
            key: request.key().clone(),
            cost: request.cost().clone(),
            member_set: request.member_set().to_owned(),
            lane: super::Lane::shared(request.context().instance_lane().clone()),
            classes,
            arrived: request.arrived(),
            fee,
            charge: Default::default(),
        };
        // FEE-DEBT r1: the native ordinary route funds its observer from the original request
        // before the first charge; refusal leaves the admission gate closed.
        let observer = match &ordinary {
            Some((slot, _)) => Some(crate::governance::fee_debt::FeeDebtObserver::reserve(
                &self.gov,
                slot.source(),
            )?),
            None => None,
        };
        // A counted unit's route charges no money unit: its budget is not judged (DESIGN-REFINE
        // MONEY-DECLARED-UNITS); its limits and its one request are, as any unit's.
        let charges = request.charges_money();
        // HARD BUDGETS OF A UNIT (design d): the unit of work's estimates, stated by its plane
        // before its money is asked, are reserved on every budget of a unit they reach, inside
        // the admission's critical section. The hold rides the grant: the admission's last fee
        // participant gives it back in the step that publishes its counts, under the same shard
        // guards (`Open::settling_grant`), else it is given back when that participant ends,
        // every count posted first (`FeeParticipation::drop`). No estimate holds nothing.
        let grant = {
            let mut estimates = smallvec::SmallVec::<[(&str, Count); 8]>::new();
            estimates.extend(request.estimates().each());
            match &observer {
                Some(observer) => self
                    .gov
                    .try_admit_observed_as(
                        &money.cost,
                        &money.key,
                        &money.member_set,
                        money.arrived,
                        Some(&plan),
                        observer,
                        charges,
                        &estimates,
                    )
                    .map_err(|refused| match refused {
                        crate::governance::fee_debt::ObservedAdmission::Blocked(blocked) => {
                            NativeAdmissionError::Blocked(Box::new(blocked))
                        }
                        crate::governance::fee_debt::ObservedAdmission::Observer(reason) => {
                            NativeAdmissionError::from(reason)
                        }
                    })?,
                None if charges => self
                    .gov
                    .try_admit_estimated(
                        &money.cost,
                        &money.key,
                        &money.member_set,
                        money.arrived,
                        Some(&plan),
                        &estimates,
                    )
                    .map_err(|blocked| NativeAdmissionError::Blocked(Box::new(blocked)))?,
                // A counted unit stating no estimate is admitted exactly as before.
                None if estimates.is_empty() => self
                    .gov
                    .try_admit_counted(
                        &money.cost,
                        &money.key,
                        &money.member_set,
                        money.arrived,
                        Some(&plan),
                    )
                    .map_err(|blocked| NativeAdmissionError::Blocked(Box::new(blocked)))?,
                None => self
                    .gov
                    .try_admit_estimated_as(
                        &money.cost,
                        &money.key,
                        &money.member_set,
                        money.arrived,
                        Some(&plan),
                        false,
                        &estimates,
                    )
                    .map_err(|blocked| NativeAdmissionError::Blocked(Box::new(blocked)))?,
            }
        };
        let mut pending = PendingAdmission::new(self.gov.clone(), money, grant);
        pending.observer = observer;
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
                state.fee.clone_from(&open.fee.account.observer);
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
                    observer: pending.observer.clone(),
                    state: Mutex::new(FeeState {
                        children: 0,
                        parent_refund: None,
                        child_incurred: false,
                        release_owed: false,
                    }),
                    completion: Arc::default(),
                    grant: Arc::downgrade(grant),
                });
                let open = Open::new(
                    money.clone(),
                    Some(grant.clone()),
                    FeeParticipation {
                        account,
                        owner: true,
                        // Rollback is owned by PendingAdmission until activation succeeds.
                        refundable: false,
                    },
                    checkpoint_audit,
                );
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
#[path = "native_admission_tests.rs"]
mod tests;
