// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::host_services::VerifiedTicketIdentity;
use crate::persistence::facade::CoreStore;
use busbar_contract::caps::{Admittance, CallId, Grant, PrincipalId, ReasonCode};
use busbar_contract::measurement::units_bill;
use busbar_contract::measurement::UnitCount;
use busbar_contract::records::VirtualKey;
use busbar_contract::{Count, UnitKey};

use super::cancel::{CancelBill, Checkpoint, MoneySeam};
use super::AuditSink as _;
use crate::cost::CostBasis;
use crate::governance::selected::AuditFacts;
use crate::governance::{AdmitGrant, GovState};
use crate::teller::{Ended, UnitCtx};

mod native_admission;
pub use native_admission::{AdmissionRollback, NativeAdmissionError};
mod native_ordinary;
pub use native_ordinary::NativeOrdinaryTerminalSlot;

/// The original money owner's report of a transferred native ordinary terminal
/// ([`NativeOrdinaryTerminalSlot::ordinary_usage`]): the serving lane, the recipe attribution and
/// the exact usage fold captured from the verified Open.
pub enum UsageView {
    Legacy {
        lane: String,
        attribution: String,
        usage: Arc<UsageFold>,
    },
}
mod observations;
pub(crate) use observations::budget_id as observation_budget_id;
pub use observations::{ObservationPolicy, ObservationRuntimeError};

const NANOS_PER_MICRO: u128 = 1_000;

/// The audit action of a live session or stream unit whose priced usage crossed an `on_exhaustion:
/// finish` budget limit it was let run past (SESSION-BUDGET-CUT): one row per unit and limit.
const ACTION_BUDGET_OVERSHOOT: &str = "budget_overshoot";

/// The unit's captured audit facts, written by `post` straight into the buffer that keeps them.
fn captured_facts(post: &dyn EndPost, key: UnitKey) -> Option<AuditFacts> {
    let mut facts = Vec::new();
    post.checkpoint_facts(key, &mut facts)
        .then(|| AuditFacts::from(facts))
}

pub trait EndPost: Send + Sync {
    fn post(&self, ctx: &UnitCtx, ended: Ended);
    /// Writes the unit's captured audit facts into `out`, the caller's buffer, handed in empty;
    /// `false` (with `out` left empty) when the unit has none.
    fn checkpoint_facts(&self, _key: UnitKey, _out: &mut Vec<u8>) -> bool {
        false
    }
    fn checkpoint_decoded(&self, _key: UnitKey, _class: busbar_contract::caps::OpClassId) {}
    /// One audit row about a unit: the kernel's own audit chain unless the root names another.
    fn audit(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        super::CoreAudit.record(action, resource, outcome, principal);
    }
    /// One audit row about unit `unit` (PERF-1-AUDIT C.2): a root that keeps units holds it in the
    /// unit's custody until its retirement; by default it is written as [`Self::audit`] writes it.
    fn audit_unit(&self, _unit: UnitKey, row: crate::audit::auditlog::UnitAuditRow) {
        self.audit(row.action(), row.resource(), row.outcome(), row.principal());
    }
}

/// HOW A UNIT'S ANSWER ENDED, as the composition root hands it to [`PlaneMoney::settle_end_as`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitEnd {
    /// The status the unit's caller was answered with (its head's, once a head went out).
    pub caller_status: u32,
    /// The far end CUT the unit's streamed answer after its head: its connection failed, or its
    /// send's deadline passed, before it completed (the driver's `cut` fact,
    /// `DriverSteps::answered`, on a unit whose caller asked for a stream). It never changes the
    /// bill: what the plane ledgered for the unit is final, cut or not.
    pub cut: bool,
    /// THE UNIT WAS REFUSED WITH NOTHING SPENT (R10 grant ruling): the plane's first answer to it
    /// was a refusal it audited (an `AUDIT_REJECTED` `RECORD_AUDIT` row written with the answer that
    /// carried the caller's head), and nothing was dialled for it before that answer
    /// ([`super::PlaneUnits::refused_unspent`]). With no units reported, its end releases the
    /// request count admission took ([`crate::governance::GovState::release_request`]).
    pub refused_unspent: bool,
}

/// Whether a caller answered `caller_status` was given its answer: a 2xx head, or the 101 that
/// commits an upgraded session (such a session is answered by its switch of protocols;
/// what it states after it is the session, cut or not). The ONE rule for every fact it decides: the
/// unit is one metered request (`settle_removed`, the cold ordinary terminal) and a caller-status
/// fee is kept ([`FeeRefund::CallerStatus`]).
fn delivered(caller_status: u32) -> bool {
    (200..=299).contains(&caller_status) || caller_status == 101
}

/// One unit's money facts, as the composition root knows them when it admits the unit.
#[derive(Clone)]
pub struct UnitMoney {
    /// The caller's key (the balance and the budget chain).
    pub key: Arc<VirtualKey>,
    /// The generation's cost table (the rate card and the budget chain).
    pub cost: Arc<CostBasis>,
    /// The member set the unit routes over (a member set-scoped budget applies only to it).
    pub member_set: Arc<str>,
    /// The lane the unit's counts are priced, ledgered and metered under: the serving member's
    /// name, or the ledger lane the plane named ([`MoneySeam::laned`]). An opaque key to the
    /// kernel; the rate card and the metering row are keyed by it.
    pub lane: Lane,
    /// The plane's billable class names, in its tail's order: a [`UnitCount::class`] indexes them.
    pub classes: Arc<[String]>,
    /// The unit's arrival epoch, seconds: the window every figure of the unit files under.
    pub arrived: u64,
    /// Who decides the unit's flat-fee refund, chosen by the root for the unit's plane.
    pub fee: FeeRefund,
    /// What the unit's admission charged ([`AdmitGrant::charge`](crate::governance::AdmitGrant::charge)):
    /// the one input its fee refund reads.
    pub charge: crate::governance::FeeCharge,
}

/// A unit's lane text: the instance's own lane, shared by every unit of the instance and never
/// rebuilt per unit, until the unit writes a lane of its own (the serving member, or the ledger
/// lane the plane named) into its own buffer. Read as one `str` either way.
#[derive(Clone, Default)]
pub struct Lane {
    /// The shared text the unit reads while it has written none of its own.
    shared: Option<busbar_contract::kept::Text>,
    /// The unit's own lane, written in place (read only while `shared` is `None`).
    own: String,
}

impl Lane {
    /// The instance's lane text, shared: the unit copies nothing.
    #[must_use]
    pub fn shared(text: busbar_contract::kept::Text) -> Self {
        Self {
            shared: Some(text),
            own: String::new(),
        }
    }

    /// The lane as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.shared {
            Some(text) => text.as_str(),
            None => &self.own,
        }
    }

    /// The unit's own buffer, emptied, to write a whole new lane into.
    fn write(&mut self) -> &mut String {
        self.shared = None;
        self.own.clear();
        &mut self.own
    }

    /// The unit's own buffer holding the current text, to edit in place: the shared text is
    /// copied in the first time the unit edits it.
    fn edit(&mut self) -> &mut String {
        if let Some(text) = self.shared.take() {
            self.own.clear();
            self.own.push_str(text.as_str());
        }
        &mut self.own
    }
}

impl std::ops::Deref for Lane {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Lane {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<String> for Lane {
    fn from(own: String) -> Self {
        Self { shared: None, own }
    }
}

impl From<&str> for Lane {
    fn from(text: &str) -> Self {
        Self::from(String::from(text))
    }
}

impl PartialEq for Lane {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Lane {}

impl PartialEq<str> for Lane {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Lane {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl std::fmt::Debug for Lane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl std::fmt::Display for Lane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// WHO DECIDES A UNIT'S FLAT-FEE REFUND. The design's money section: the plane reports the units it
/// did "and whether a fee unit was incurred"; the one fee decider is the plane's report. A plane
/// that kept 1.5.5's caller-status rule keeps it byte-identical until it runs on the driver, where
/// it moves to its fee-unit report, so the end state has one decider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeeRefund {
    /// 1.5.5's rule (`busbar-kernel/src/ingress/mod.rs`, the finish's `refund_on_non_2xx`): an end
    /// whose caller status is not a success refunds the fee charged at admission.
    CallerStatus,
    /// The plane decides: these indices into [`UnitMoney::classes`] are its declared fee units,
    /// each also a billable class (the tail check holds `fee_units ⊆ billable_classes`) reported as a
    /// billing count ([`units_bill`]) of 0 or 1. An end whose fee units report no count above zero
    /// refunds the fee. A fee unit's count is never ledgered as usage: the fee itself was charged
    /// at admission (#21).
    PlaneFeeUnits(Arc<[u32]>),
}

impl FeeRefund {
    /// Whether `class` is one of the plane's declared fee units: the fee charged at admission,
    /// never a usage line (#21).
    #[must_use]
    pub fn is_fee(&self, class: u32) -> bool {
        match self {
            FeeRefund::CallerStatus => false,
            FeeRefund::PlaneFeeUnits(fees) => fees.contains(&class),
        }
    }

    /// The fee units a unit's end gives back, leg by leg (reviewer 1 r1, designer 1A CHANGE (a)):
    /// under the caller-status rule every fee on an undelivered end, else none; under the plane's
    /// report every fee unit the unit did not report a count above zero of (`classes` names the
    /// reported classes). An end that reports none of its fee units gives back the whole fee, as
    /// before; one that reports some keeps those and gives back the rest.
    fn refunds(
        &self,
        caller_status: u32,
        last: &[UnitCount],
        classes: &[String],
    ) -> busbar_kernel_ledger::cost::FeeUnits {
        use busbar_kernel_ledger::cost::FeeUnits;
        match self {
            FeeRefund::CallerStatus if delivered(caller_status) => FeeUnits::NONE,
            FeeRefund::CallerStatus => FeeUnits::EVERY,
            FeeRefund::PlaneFeeUnits(fees) => FeeUnits::EVERY.without(FeeUnits::of(
                last.iter()
                    .filter(|u| units_bill(u.source) && u.amount > 0 && fees.contains(&u.class))
                    .filter_map(|u| classes.get(usize::try_from(u.class).ok()?))
                    .map(String::as_str),
            )),
        }
    }
}

/// Host-held provenance of a live admission. It cannot be constructed from a billing key.
#[derive(Clone)]
pub struct ParentMoney {
    parent: UnitKey,
    identity: Arc<()>,
    money: Arc<UnitMoney>,
    grant: Arc<AdmitGrant>,
    account: Arc<FeeAccount>,
    /// The captured unit is not the admission's fee owner but a live unit sharing it (a native
    /// nest's child): its own children ride the same original admission.
    descendant: bool,
}

impl ParentMoney {
    /// The frozen monetary generation a child inherits, independently of its destination route.
    pub fn cost(&self) -> &Arc<CostBasis> {
        &self.money.cost
    }

    /// Whether the budget this parent was admitted on is spent, judged in the parent's own
    /// window (its one arrival reading: a child takes no clock reading of its own).
    pub(in crate::plane_driver) fn budget_spent(
        &self,
        gov: &GovState,
    ) -> Option<crate::governance::LimitBlocked> {
        gov.budget_spent(
            &self.money.cost,
            &self.money.key,
            &self.money.member_set,
            self.money.arrived,
        )
    }

    pub(in crate::plane_driver) fn matches_child_money(
        &self,
        money: &UnitMoney,
        grant: &Arc<AdmitGrant>,
    ) -> bool {
        Arc::ptr_eq(&self.money.key, &money.key)
            && Arc::ptr_eq(&self.money.cost, &money.cost)
            && Arc::ptr_eq(&self.grant, grant)
            && self.money.member_set == money.member_set
            && self.money.arrived == money.arrived
            && self.money.charge == money.charge
    }
}

/// One actual admission reserved for a later child. Its financial participation is linear:
pub struct ReservationMoney {
    money: Arc<UnitMoney>,
    /// Declared before `grant` (as `Open::fee` is). The order is no longer what keeps the money
    /// whole: the participation carries its own grant reference (`FeeParticipation::grant`), so
    /// its charge and the refund it settles ride ONE tail whatever drops first (designer
    /// 1A-SWITCH SW-NET; freeze item N1).
    fee: FeeParticipation,
    grant: Arc<AdmitGrant>,
    book: Arc<()>,
}

/// Linear host reservation bound to a verified ticket and actual source provenance.
pub struct TicketReservation {
    money: ReservationMoney,
    id: String,
    expires_at: u64,
    key: Arc<VirtualKey>,
    store: Arc<CoreStore>,
    source_call: CallId,
    source_unit: UnitKey,
    node_nonce: Arc<()>,
    instance_nonce: Arc<()>,
}

/// Durable redemption has succeeded. Only kernel authentication can mint this wrapper.
pub struct SpentTicketReservation(TicketReservation);

pub struct ReturnedTicketReservation {
    reason: ReasonCode,
    reservation: Box<TicketReservation>,
}

impl ReturnedTicketReservation {
    pub fn into_parts(self) -> (ReasonCode, TicketReservation) {
        (self.reason, *self.reservation)
    }
}

/// Proof of an already committed reserved admission, usable by one terminal posting.
pub struct ReservedRequestLineage {
    call: CallId,
    unit: UnitKey,
    principal: PrincipalId,
}

impl ReservedRequestLineage {
    pub fn consume(self, ctx: &UnitCtx, principal: &PrincipalId) -> Result<(), ReasonCode> {
        if self.call == ctx.call && self.unit == ctx.key && &self.principal == principal {
            Ok(())
        } else {
            Err(ReasonCode::Unpriced)
        }
    }
}

impl TicketReservation {
    pub fn matches(&self, identity: &VerifiedTicketIdentity) -> bool {
        self.id == identity.id()
            && self.expires_at == identity.expires_at()
            && self.key.as_ref() == identity.principal().as_ref()
            && Arc::ptr_eq(&self.store, identity.store())
    }
}

/// Where and by whom a spent ticket's reservation is adopted: the receiving unit and its admission,
/// and the source identity (principal, key, node, instance, store) the reservation must match.
#[derive(Clone, Copy)]
pub struct TicketAdoption<'a> {
    pub money: &'a PlaneMoney,
    pub ctx: &'a UnitCtx,
    pub admit: &'a Grant<Admittance>,
    pub principal: &'a PrincipalId,
    pub expected_key: &'a VirtualKey,
    pub node_nonce: &'a Arc<()>,
    pub instance_nonce: &'a Arc<()>,
    pub store: &'a Arc<CoreStore>,
}

impl SpentTicketReservation {
    pub(crate) fn after_redemption(
        reservation: TicketReservation,
        principal: &VirtualKey,
    ) -> Result<Self, ReturnedTicketReservation> {
        if reservation.key.as_ref() != principal {
            return Err(ReturnedTicketReservation {
                reason: ReasonCode::Unpriced,
                reservation: Box::new(reservation),
            });
        }
        Ok(Self(reservation))
    }

    pub fn adopt(
        self,
        at: &TicketAdoption<'_>,
        lane: Lane,
        classes: Arc<[String]>,
        fee: FeeRefund,
    ) -> Result<ReservedRequestLineage, ReturnedTicketReservation> {
        let TicketAdoption {
            money,
            ctx,
            admit,
            principal,
            expected_key,
            node_nonce,
            instance_nonce,
            store,
        } = *at;
        let reservation = self.0;
        if !admit.bound_to(ctx.call)
            || reservation.source_call == CallId::UNBOUND
            || reservation.source_unit == ctx.key
            || reservation.source_call == ctx.call
            || principal != &PrincipalId::new(expected_key.id.clone())
            || reservation.key.as_ref() != expected_key
            || !Arc::ptr_eq(&reservation.node_nonce, node_nonce)
            || !Arc::ptr_eq(&reservation.instance_nonce, instance_nonce)
            || !Arc::ptr_eq(&reservation.store, store)
            || !Arc::ptr_eq(&reservation.money.book, &money.book)
        {
            return Err(ReturnedTicketReservation {
                reason: ReasonCode::Unpriced,
                reservation: Box::new(reservation),
            });
        }
        let TicketReservation {
            money: reserved,
            id,
            expires_at,
            key,
            store,
            source_call,
            source_unit,
            node_nonce,
            instance_nonce,
        } = reservation;
        match money.adopt_reserved(reserved, ctx.key, lane, classes, fee, expected_key) {
            Ok(()) => Ok(ReservedRequestLineage {
                call: ctx.call,
                unit: ctx.key,
                principal: principal.clone(),
            }),
            Err(returned) => {
                let (reason, reserved) = returned.into_parts();
                Err(ReturnedTicketReservation {
                    reason,
                    reservation: Box::new(TicketReservation {
                        money: reserved,
                        id,
                        expires_at,
                        key,
                        store,
                        source_call,
                        source_unit,
                        node_nonce,
                        instance_nonce,
                    }),
                })
            }
        }
    }
}

/// An unsuccessful adoption returns the unchanged financial reservation for retry or cleanup.
pub struct ReturnedReservation {
    reason: ReasonCode,
    reservation: ReservationMoney,
}

impl ReturnedReservation {
    pub fn into_parts(self) -> (ReasonCode, ReservationMoney) {
        (self.reason, self.reservation)
    }
}

struct FeeState {
    children: usize,
    /// The fee units the owner gives back at its end (`None` until it ended).
    parent_refund: Option<busbar_kernel_ledger::cost::FeeUnits>,
    /// The fee units every ended child gives back too: a unit a child incurred is kept.
    children_refund: busbar_kernel_ledger::cost::FeeUnits,
    /// SW-SEG: the fee owner ended refused with nothing spent, so the request its admission took
    /// is released; the release is a reversal of the admission's charge, so it is applied by the
    /// LAST participant, inside the end that reports the charge ([`FeeParticipation`]'s drop).
    release_owed: bool,
}

struct FeeAccount {
    gov: Arc<GovState>,
    money: Arc<UnitMoney>,
    state: Mutex<FeeState>,
    /// Where the final fee result is published (read by the native ordinary terminal without participating).
    completion: Arc<crate::governance::selected::partitions::SelectedFeeCompletion>,
    /// The admission's grant, whose `concurrent` slots are freed when its last participant (the
    /// owner and every child or reservation sharing it) has settled: the same step that settles
    /// the fee (SESSION-SLOT-ORDER). Weak: the account never keeps the grant, nor its drain hold;
    /// each participant keeps it ([`FeeParticipation::grant`], taken from here when it joins).
    grant: std::sync::Weak<AdmitGrant>,
}

struct FeeParticipation {
    account: Arc<FeeAccount>,
    owner: bool,
    /// The fee units this participant gives back at its end (none until its end decides).
    refund: busbar_kernel_ledger::cost::FeeUnits,
    /// FREEZE ITEM N1: the admission's grant, held by the participation ITSELF (strong), so the
    /// last participant to end always finds it alive in its drop, whatever other holder (its
    /// `Open` or `ReservationMoney` sibling, a native slot, a node entry) went first: the charge
    /// is carried into the grouped scope beside the release and the refund, and leaves in their
    /// ONE tail; no grant drop can hand it alone before them. A field drops after `Drop::drop`
    /// runs, so this reference is the last thing the participation lets go. `None` only for an
    /// admission with no grant (`PlaneMoney::open`), which charges nothing.
    grant: Option<Arc<AdmitGrant>>,
}

impl FeeParticipation {
    /// A participant of `account`'s admission, holding the admission's grant (taken from the
    /// account's link while the joining caller still holds a strong reference: the new `Open`'s
    /// grant, the parent `Open`'s in the shard, the captured `ParentMoney`'s, or the pending
    /// native admission's).
    fn new(
        account: Arc<FeeAccount>,
        owner: bool,
        refund: busbar_kernel_ledger::cost::FeeUnits,
    ) -> Self {
        let grant = account.grant.upgrade();
        Self {
            account,
            owner,
            refund,
            grant,
        }
    }
}

impl Drop for FeeParticipation {
    fn drop(&mut self) {
        use crate::governance::selected::partitions::FeeResult;
        // ONE admission, ONE tail (designer 1A-SWITCH SW-NET BLOCKER): the charge, the owed
        // release and the refund the last participant applies below ride the unit end open here,
        // or, with none open (a reservation or a child ending last outside a unit end), ONE tail
        // of their own, handed when this drop ends: never apart, so no money commit can fall
        // between a charge and its give-back.
        let _one = crate::governance::batch::seam::grouped();
        let (result, release, refund) = {
            let mut state = locked(&self.account.state);
            if self.owner {
                state.parent_refund = Some(self.refund);
            } else {
                state.children -= 1;
                state.children_refund = state.children_refund.and(self.refund);
            }
            // PER LEG (reviewer 1 r1): a fee unit comes back when the owner and every child give
            // it back, and only one the admission charged. The result is Refunded when something
            // is given back and nothing charged is kept (a charge of no fee unit, as before, when
            // its participants give back the fee).
            let charged = self.account.money.charge.fee_units();
            let given = state
                .parent_refund
                .filter(|_| state.children == 0)
                .map(|owner| owner.and(state.children_refund));
            // With it, what the admission KEEPS (R12-FILED, reviewer 1 c1): what it charged and
            // its participants did not give back, decided here, once per admission.
            let result = given.map(|given| {
                let none = busbar_kernel_ledger::cost::FeeUnits::NONE;
                let kept = charged.without(given);
                let result = if given != none && kept == none {
                    FeeResult::Refunded
                } else {
                    FeeResult::Charged
                };
                (result, kept)
            });
            let refund = given.map(|given| given.and(charged));
            // SW-SEG: the owner's owed release, taken once, by the last participant only.
            let release = result.is_some() && std::mem::take(&mut state.release_owed);
            (result, release, refund)
        };
        // M10 net at end: the admission's last participant ended here, inside its end: its charge
        // rides that ONE tail now, netted with the refund below, even when a holder (a native
        // slot's request, a node entry) keeps the grant past this end (`end_charge_in_tail`:
        // once; the grant's drop then reports nothing). Reported before the refund, so outside a
        // unit end the charge's tail never follows its refund's. The grant is this
        // participation's own (N1): alive here even when every other holder already went.
        let grant = result.and(self.grant.as_ref());
        if let Some(grant) = grant {
            grant.end_charge_in_tail();
        }
        // SW-SEG: the request the refused-unspent owner released, in this same end, after the
        // charge it reverses: the two always net in one tail (a release can never commit a batch
        // before its charge and be repaired away). Only the money release is here; the grant's
        // concurrency slots and drain hold are released as before (below, and at its drop).
        if release {
            self.account.gov.release_request(&self.account.money.charge);
        }
        if let Some(refund) =
            refund.filter(|refund| *refund != busbar_kernel_ledger::cost::FeeUnits::NONE)
        {
            // Fee reports decide which of its fees this admission earned. Only the charge receipt
            // identifies which counts this owner actually paid on each wallet.
            self.account
                .gov
                .refund_fee_legs(&self.account.money.charge, refund);
        }
        // Counts alone are not completion: publish only after the existing refund mutations.
        if let Some((result, kept)) = result {
            // R12-FILED (reviewer 1 c1): the fee units the admission keeps are filed on its
            // plane's fee lane, where the usage page prices them, once, by its last participant,
            // in this same tail: the end bill drops fee classes (the admission charged the
            // budget), so without this the usage page prices a kept fee at nothing.
            let m = &self.account.money;
            if let Err(error) = self
                .account
                .gov
                .meter_kept_fee_units(&m.key, &m.charge, kept, m.arrived)
            {
                tracing::error!(%error, "kept fee metering refused");
            }
            // Every participant has settled: the admission's slots are free in this same step,
            // never before (SESSION-SLOT-ORDER); since R10-LEASE at the close of this step's tail,
            // once it is handed (below), so on this thread the settlement returns with them free.
            if let Some(grant) = grant {
                // HARD BUDGETS OF A UNIT (design d): the last participant to post normally gave
                // the admission's hold on capped windows back in the step that published its
                // counts ([`Open::settling_grant`]). A hold still held here (the last to end posted
                // nothing: a reservation, a refused post, or a child that posted while the owner
                // still ran) is given back now, under the budget shard guards: every participant
                // posted its counts before it ended.
                self.account
                    .gov
                    .settle_unit_hold(&m.cost, &m.key, grant, &m.member_set);
                // R10-LEASE (designer 1A FLEET-FIRST-LEASE (iii)): the admission's slots and its
                // governed place are freed once this end's tail (`_one`, or the unit end it
                // joins) has closed and been handed, never inside it: the drain's Settle wait
                // (live admissions 0) cannot let the final pass start ahead of the last tail. The
                // deferred call holds the grant, so its last drop also falls after the hand.
                let grant = Arc::clone(grant);
                crate::governance::batch::seam::after_handed(move || grant.settled());
            }
            self.account.completion.complete(result);
        }
    }
}

pub(super) struct Open {
    ordinary_terminal: Option<Arc<NativeOrdinaryTerminalSlot>>,
    spend_ceiling_micros: Option<u64>,
    observation: Option<Arc<crate::persistence::observations::BoundScope>>,
    observation_started: bool,
    // A committed create remains recoverable until all attachment reads succeed.
    observation_created: Option<busbar_contract::observation::ScopeId>,
    observation_binding: Option<Arc<crate::persistence::observations::Binding>>,
    // One exact pending operation per unit; serialize across backend awaits.
    observation_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    observation_pending: Option<observations::PendingObservation>,
    pub(super) observation_classes: std::collections::BTreeSet<u32>,
    checkpoint_id: [u8; 16],
    /// The unit's last captured audit facts, shared with every checkpoint taken from them.
    checkpoint_audit: Option<AuditFacts>,
    identity: Arc<()>,
    /// Declared before `grant`, so it drops first: the last participant finds the
    /// admission's grant alive and gives any hold on capped windows still held back under the
    /// budget shard guards ([`FeeParticipation`]'s drop), after this Open posted its counts.
    fee: FeeParticipation,
    grant: Option<Arc<AdmitGrant>>,
    pub(super) money: Arc<UnitMoney>,
    last: Vec<UnitCount>,
    /// SDK rc.2: the request's generic ledger (`busbar_ports::ledger`): the rows the request's non-plane calls stated,
    /// posted onto this unit's account when it settles ([`super::ledger_post::post_unit`]). Taken when the unit is
    /// inserted; `None` when the request opened none.
    ledger: Option<Arc<busbar_ports::ledger::OpenLedger>>,
    /// Bumped whenever a checkpoint replaces [`Self::last`].
    rev: u32,
    /// The fold of [`Self::last`] at the revision it was taken (SP-M1).
    fold: Option<(u32, Arc<UsageFold>)>,
    /// The last changed piece's running checkpoint could not be built (SP-M2): an equal piece
    /// is judged again rather than passed as unchanged.
    snapshot_refused: bool,
    ledgered: bool,
    abandoned: bool,

    finished: bool,

    pub(super) session: bool,

    /// The unit committed a live message session on the port driver ([`MoneySeam::session_live`]):
    /// a running checkpoint that dries a hard budget limit cuts it, as it cuts a session opened
    /// by [`MoneySeam::session_opened`]; its end is billed by the port driver's own end.
    live: bool,

    provider: Option<String>,

    laned: bool,

    /// The unit's far end was dialled: it ran, so its end never releases the request count.
    dialled: bool,

    /// Why the provider's final stated usage was not accepted (`BUSBAR-5046`): the unit's terminal
    /// checkpoint record carries it, and the unit bills only [`Self::last`], the usage accepted.
    unread: Option<ReasonCode>,

    /// The unit was told its usage went unread ([`MoneySeam::unread`]): its one
    /// `plane-usage-unread` row is written. Apart from [`Self::unread`], which an already ledgered
    /// unit's record can no longer carry: a ledgered unit is told once too.
    unread_told: bool,

    /// The `on_exhaustion: finish` limit this live session last ran past, and the overshoot in micros
    /// already counted against it: a crossing is audited once, and each checkpoint counts only
    /// what it adds.
    pub(super) overshoot: Option<(busbar_contract::kept::Text, u64)>,

    /// Per `on_exhaustion: finish` budget of a UNIT this live session ran past: the limit, the
    /// unit, and the overshoot of that unit already recorded. A crossing is audited once per
    /// (limit, unit), as [`Self::overshoot`] keeps it for money.
    pub(super) unit_overshoot:
        smallvec::SmallVec<[(busbar_contract::kept::Text, &'static str, Count); 1]>,

    /// M10 B2b: the usage counts this held session's accepted running reports already published
    /// to the cells, by class name ([`PlaneMoney::publish_running`]). Its end bills only the
    /// SIGNED remainder over them. Empty for every unit that is not a held session.
    published: crate::governance::batch::SessionCursor,

    /// M10 net at end: the tail an ORDINARY unit's cancel billed, held until the unit finishes.
    /// The Open is dropped inside its settlement's end, so the held tail joins that ONE tail there
    /// (designer ruling: one tail per ordinary unit). Declared last: it drops after the fee
    /// participation reported the admission's charge into the same end.
    held_tail: HeldTail,
}

/// An ordinary unit's tail held from its cancel to its settlement ([`Open::held_tail`]). Dropped
/// with its Open, inside the settlement's `seam::unit_end`, it joins that tail; dropped where no
/// end is open, it is a tail-only item of its own, never lost.
#[derive(Default)]
struct HeldTail(
    Option<Result<crate::governance::batch::MoneyTail, crate::governance::batch::TailError>>,
);

impl HeldTail {
    fn keep(
        &mut self,
        built: Result<crate::governance::batch::MoneyTail, crate::governance::batch::TailError>,
    ) {
        self.0 = Some(match (self.0.take(), built) {
            (None, built) => built,
            (Some(Ok(mut held)), Ok(more)) => held.absorb(&more).map(|()| held),
            (Some(Err(error)), _) | (_, Err(error)) => Err(error),
        });
    }
}

impl Drop for HeldTail {
    fn drop(&mut self) {
        if let Some(held) = self.0.take() {
            crate::governance::batch::seam::add_held(held);
        }
    }
}

impl Open {
    fn releases_request(&self, end: UnitEnd) -> bool {
        end.refused_unspent
            && !self.dialled
            && !self.ledgered
            && self.last.iter().all(|unit| unit.amount == 0)
    }

    fn new(
        money: Arc<UnitMoney>,
        grant: Option<Arc<AdmitGrant>>,
        fee: FeeParticipation,
        checkpoint_audit: Option<AuditFacts>,
    ) -> Self {
        Self {
            ordinary_terminal: None,
            ledger: None,
            spend_ceiling_micros: None,
            observation: None,
            observation_started: false,
            observation_created: None,
            observation_binding: None,
            observation_lock: None,
            observation_pending: None,
            observation_classes: Default::default(),
            checkpoint_id: crate::door::op_id().0,
            checkpoint_audit,
            identity: Arc::new(()),
            grant,
            fee,
            money,
            last: Vec::new(),
            rev: 0,
            fold: None,
            snapshot_refused: false,
            ledgered: false,
            abandoned: false,
            finished: false,
            session: false,
            live: false,
            provider: None,
            laned: false,
            dialled: false,
            unread: None,
            unread_told: false,
            overshoot: None,
            unit_overshoot: smallvec::SmallVec::new(),
            published: crate::governance::batch::SessionCursor::new(),
            held_tail: HeldTail::default(),
        }
    }

    /// The admission's grant when this Open is the last of its fee participants (the owner with
    /// no child or reservation left, or the one child left after the owner ended): its terminal
    /// counts are the admission's last, so the step that posts them also gives the admission's
    /// hold on capped windows back, under the same shard guards (design d). Called once the Open
    /// can take no new participant (removed, or ledgered), so the answer cannot change after.
    /// `None`: another participant still runs, and the last one to end gives the hold back.
    fn settling_grant(&self) -> Option<&Arc<AdmitGrant>> {
        let grant = self.grant.as_ref()?;
        let last = {
            let state = locked(&self.fee.account.state);
            if self.fee.owner {
                state.children == 0
            } else {
                state.children == 1 && state.parent_refund.is_some()
            }
        };
        last.then_some(grant)
    }

    /// The unit's usage folded at its current revision: the cached fold while no checkpoint has
    /// replaced the counts since, else a fresh fold that replaces the cache.
    fn usage_fold(&mut self) -> Arc<UsageFold> {
        if let Some((rev, fold)) = &self.fold {
            if *rev == self.rev {
                return Arc::clone(fold);
            }
        }
        let fold = Arc::new(UsageFold::of(&self.last));
        self.fold = Some((self.rev, Arc::clone(&fold)));
        fold
    }
}

/// ONE UNIT'S LAST REPORTED USAGE, FOLDED ONCE (SP-M1). The meter gate folds it; the late
/// accrual's report and the settlement carry it while the unit's counts have not moved since.
pub struct UsageFold {
    /// The billing counts, in report order: what the settlement ledgers.
    counts: Vec<(u32, Count)>,
    /// Each billing class's checked sum; `None` when the sum does not fit a `Count`.
    by_class: BTreeMap<u32, Option<Count>>,
}

impl UsageFold {
    fn of(last: &[UnitCount]) -> Self {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::UsageFold);
        let counts = reported(last);
        let mut by_class = BTreeMap::<u32, Option<Count>>::new();
        for (class, count) in &counts {
            let sum = by_class.entry(*class).or_insert(Some(Count::ZERO));
            *sum = (*sum).and_then(|n| n.checked_add(*count).ok());
        }
        Self { counts, by_class }
    }

    /// The billing counts, in report order.
    #[must_use]
    pub fn counts(&self) -> &[(u32, Count)] {
        &self.counts
    }

    /// Each billing class with its checked sum, in class order; `None` when the sum overflowed.
    pub fn by_class(&self) -> impl Iterator<Item = (u32, Option<Count>)> + '_ {
        self.by_class.iter().map(|(class, sum)| (*class, *sum))
    }
}

const SHARDS: usize = 16;

pub(super) struct Shard {
    units: foldhash::HashMap<UnitKey, Open>,
    /// The count of open units over all shards, kept current by this shard's insert and remove.
    open: Arc<std::sync::atomic::AtomicUsize>,
}
impl std::ops::Deref for Shard {
    type Target = foldhash::HashMap<UnitKey, Open>;
    fn deref(&self) -> &Self::Target {
        &self.units
    }
}
impl std::ops::DerefMut for Shard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.units
    }
}
impl Shard {
    fn new(open: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        Shard {
            units: foldhash::HashMap::default(),
            open,
        }
    }

    fn insert(&mut self, key: UnitKey, mut open: Open) -> Option<Open> {
        open.ledger = busbar_ports::ledger::held(key.get());
        let replaced = self.units.insert(key, open);
        if replaced.is_none() {
            self.open.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        replaced
    }

    fn remove(&mut self, key: &UnitKey) -> Option<Open> {
        let removed = self.units.remove(key);
        if removed.is_some() {
            self.open.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
        removed
    }
}

pub struct PlaneMoney {
    book: Arc<()>,
    gov: Arc<GovState>,
    post: Arc<dyn EndPost>,

    units: [Mutex<Shard>; SHARDS],
    /// The open units over all shards, the shards' own running count.
    open: Arc<std::sync::atomic::AtomicUsize>,
}

impl PlaneMoney {
    #[must_use]
    pub fn new(gov: Arc<GovState>, post: Arc<dyn EndPost>) -> Self {
        let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        PlaneMoney {
            book: Arc::new(()),
            gov,
            post,
            units: std::array::from_fn(|_| Mutex::new(Shard::new(open.clone()))),
            open,
        }
    }

    #[must_use]
    pub fn caller_refs(&self) -> Option<super::CallerRefs> {
        Some(self.gov.caller_ref_slot())
    }

    // The request-admission tests (plane_driver::tests) hold a unit's shard to stage its open state (the
    // Shard, Open and the five Open fields they set or read are pub(super) for them, plane_driver only).
    pub(super) fn shard(&self, key: UnitKey) -> std::sync::MutexGuard<'_, Shard> {
        // A shard holds the units of every core whose key falls in it: shared work (`work_count`,
        // test builds only).
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
        locked(&self.units[(key.get() % SHARDS as u64) as usize])
    }

    pub fn open(&self, key: UnitKey, money: UnitMoney) {
        self.open_with_grant(key, money, None);
    }

    /// Register the actual governor admission, retaining its concurrency custody.
    pub fn open_admitted(&self, key: UnitKey, mut money: UnitMoney, grant: Arc<AdmitGrant>) {
        money.charge = grant.charge().clone();
        self.open_with_grant(key, money, Some(grant));
    }

    /// Bound additional dispatch/output for one admitted unit. Actual incurred usage is
    /// still settled even if a provider response crosses the configured ceiling.
    pub fn limit_unit_spend(&self, key: UnitKey, ceiling_micros: u64) -> Result<(), ReasonCode> {
        let mut units = self.shard(key);
        let open = units.get_mut(&key).ok_or(ReasonCode::Unpriced)?;
        if ceiling_micros == 0
            || open.spend_ceiling_micros.is_some()
            || open.ledgered
            || open.finished
            || !open.last.is_empty()
        {
            return Err(ReasonCode::Unpriced);
        }
        open.spend_ceiling_micros = Some(ceiling_micros);
        Ok(())
    }

    fn open_with_grant(&self, key: UnitKey, money: UnitMoney, grant: Option<Arc<AdmitGrant>>) {
        let money = Arc::new(money);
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
            grant: grant
                .as_ref()
                .map_or_else(std::sync::Weak::new, Arc::downgrade),
        });
        let open = Open::new(
            money,
            grant,
            FeeParticipation::new(account, true, busbar_kernel_ledger::cost::FeeUnits::NONE),
            captured_facts(self.post.as_ref(), key),
        );
        let replaced = {
            let mut all = self.shard(key);
            all.insert(key, open)
        };
        drop(replaced);
    }

    /// Capture a live, governor-backed parent for an already authenticated matching key.
    pub fn parent_money(
        &self,
        parent: UnitKey,
        expected_key: &VirtualKey,
    ) -> Result<ParentMoney, ReasonCode> {
        let all = self.shard(parent);
        let open = all.get(&parent).ok_or(ReasonCode::Unpriced)?;
        if open.finished
            || open.ledgered
            || open.abandoned
            || !open.fee.owner
            || open.money.key.as_ref() != expected_key
        {
            return Err(ReasonCode::Unpriced);
        }
        let grant = open.grant.as_ref().ok_or(ReasonCode::Unpriced)?;
        Ok(ParentMoney {
            parent,
            identity: open.identity.clone(),
            money: open.money.clone(),
            grant: grant.clone(),
            account: open.fee.account.clone(),
            descendant: false,
        })
    }

    /// The admission a native nest's child of `unit` opens under: `unit`'s own when it is a live
    /// original (as [`Self::parent_money`]), or, when `unit` is itself a live unit sharing an
    /// original's admission (an accrued child), that very admission: its governor grant (and so
    /// its concurrency hold), fee account and rate era. A descendant never takes a second request
    /// admission or fee. A unit of another book is not found here; a finished, ledgered,
    /// abandoned, unadmitted or foreign-keyed one is refused.
    pub fn lineage_money(
        &self,
        unit: UnitKey,
        expected_key: &VirtualKey,
    ) -> Result<ParentMoney, ReasonCode> {
        let all = self.shard(unit);
        let open = all.get(&unit).ok_or(ReasonCode::Unpriced)?;
        if open.finished
            || open.ledgered
            || open.abandoned
            || open.money.key.as_ref() != expected_key
        {
            return Err(ReasonCode::Unpriced);
        }
        let grant = open.grant.as_ref().ok_or(ReasonCode::Unpriced)?;
        Ok(ParentMoney {
            parent: unit,
            identity: open.identity.clone(),
            money: open.money.clone(),
            grant: grant.clone(),
            account: open.fee.account.clone(),
            descendant: !open.fee.owner,
        })
    }

    /// Reserve real admission custody while the original unit remains live. The reservation
    pub fn reserve_admission(
        &self,
        parent: UnitKey,
        expected_key: &VirtualKey,
    ) -> Result<ReservationMoney, ReasonCode> {
        let all = self.shard(parent);
        let open = all.get(&parent).ok_or(ReasonCode::Unpriced)?;
        if open.finished
            || open.ledgered
            || open.abandoned
            || !open.fee.owner
            || open.money.key.as_ref() != expected_key
        {
            return Err(ReasonCode::Unpriced);
        }
        let grant = open.grant.as_ref().ok_or(ReasonCode::Unpriced)?;
        let account = open.fee.account.clone();
        locked(&account.state).children += 1;
        Ok(ReservationMoney {
            money: open.money.clone(),
            grant: grant.clone(),
            fee: FeeParticipation::new(account, false, busbar_kernel_ledger::cost::FeeUnits::EVERY),
            book: self.book.clone(),
        })
    }

    /// Must run inside the source cell's `with_admitted_call` transaction and once latch.
    pub fn reserve_ticket_admission(
        &self,
        parent: UnitKey,
        source_call: CallId,
        expected_key: &VirtualKey,
        identity: &VerifiedTicketIdentity,
        node_nonce: Arc<()>,
        instance_nonce: Arc<()>,
    ) -> Result<TicketReservation, ReasonCode> {
        if source_call == CallId::UNBOUND || identity.principal().as_ref() != expected_key {
            return Err(ReasonCode::Unpriced);
        }
        let reserved = self.reserve_admission(parent, expected_key)?;
        Ok(TicketReservation {
            money: reserved,
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per ticket reservation, sized by the core-issued ticket id (prefix plus core-minted id); the reservation owns it past the borrowed identity"
                )
            )]
            id: identity.id().to_owned(),
            expires_at: identity.expires_at(),
            key: identity.principal().clone(),
            store: identity.store().clone(),
            source_call,
            source_unit: parent,
            node_nonce,
            instance_nonce,
        })
    }

    /// Consume a real reserved admission once, without another governor admission. Errors
    pub fn adopt_reserved(
        &self,
        reservation: ReservationMoney,
        child: UnitKey,
        lane: Lane,
        classes: Arc<[String]>,
        fee: FeeRefund,
        expected_key: &VirtualKey,
    ) -> Result<(), ReturnedReservation> {
        if !Arc::ptr_eq(&self.book, &reservation.book)
            || reservation.money.key.as_ref() != expected_key
        {
            return Err(ReturnedReservation {
                reason: ReasonCode::Unpriced,
                reservation,
            });
        }
        let mut all = self.shard(child);
        if all.contains_key(&child) {
            drop(all);
            return Err(ReturnedReservation {
                reason: ReasonCode::Unpriced,
                reservation,
            });
        }
        let mut money = reservation.money.as_ref().clone();
        money.lane = lane;
        money.classes = classes;
        money.fee = fee;
        let ReservationMoney { grant, mut fee, .. } = reservation;

        fee.refund = busbar_kernel_ledger::cost::FeeUnits::NONE;
        let open = Open::new(
            Arc::new(money),
            Some(grant),
            fee,
            captured_facts(self.post.as_ref(), child),
        );
        all.insert(child, open);
        drop(all);
        Ok(())
    }

    /// Revalidate the captured parent's actual live admission and complete billing identity.
    pub fn validate_parent(
        &self,
        parent: &ParentMoney,
        expected_key: &VirtualKey,
    ) -> Result<(), ReasonCode> {
        let all = self.shard(parent.parent);
        let open = all.get(&parent.parent).ok_or(ReasonCode::Unpriced)?;
        if open.finished
            || open.ledgered
            || open.abandoned
            || !open.fee.owner
            || open.money.key.as_ref() != expected_key
            || !Arc::ptr_eq(&open.identity, &parent.identity)
            || !Arc::ptr_eq(&open.fee.account, &parent.account)
            || !open
                .grant
                .as_ref()
                .is_some_and(|g| Arc::ptr_eq(g, &parent.grant))
        {
            return Err(ReasonCode::Unpriced);
        }
        Ok(())
    }

    /// Verify a unit's own governor admission at the teller's terminal authority check.
    pub fn validate_admitted(
        &self,
        unit: UnitKey,
        expected_key: &VirtualKey,
        grant: &Arc<AdmitGrant>,
    ) -> Result<(), ReasonCode> {
        let all = self.shard(unit);
        let open = all.get(&unit).ok_or(ReasonCode::Unpriced)?;
        if open.ledgered
            || open.abandoned
            || !open.fee.owner
            || open.money.key.as_ref() != expected_key
            || !open.grant.as_ref().is_some_and(|g| Arc::ptr_eq(g, grant))
        {
            return Err(ReasonCode::Unpriced);
        }
        Ok(())
    }

    /// A registered child keeps its real admission after the parent closes. The driver marks
    pub fn validate_child(
        &self,
        parent: &ParentMoney,
        child: UnitKey,
        expected_key: &VirtualKey,
    ) -> Result<(), ReasonCode> {
        let all = self.shard(child);
        let open = all.get(&child).ok_or(ReasonCode::Unpriced)?;
        if open.ledgered
            || open.abandoned
            || open.fee.owner
            || open.money.key.as_ref() != expected_key
            || !Arc::ptr_eq(&open.fee.account, &parent.account)
            || !open
                .grant
                .as_ref()
                .is_some_and(|g| Arc::ptr_eq(g, &parent.grant))
        {
            return Err(ReasonCode::Unpriced);
        }
        Ok(())
    }

    /// Register ordinary child usage under the actual parent's admission and rate era.
    pub fn open_child(
        &self,
        parent: &ParentMoney,
        child: UnitKey,
        lane: Lane,
        classes: Arc<[String]>,
        fee: FeeRefund,
    ) -> Result<(), ReasonCode> {
        self.install_child_with(parent, child, lane, classes, fee, |_, _, _| Ok(()))
    }

    /// The same checked parent/child transaction, with activation before the child is visible.
    fn install_child_with<R, E: From<ReasonCode>>(
        &self,
        parent: &ParentMoney,
        child: UnitKey,
        lane: Lane,
        classes: Arc<[String]>,
        fee: FeeRefund,
        activate: impl FnOnce(Arc<UnitMoney>, Arc<AdmitGrant>, Arc<()>) -> Result<R, E>,
    ) -> Result<R, E> {
        if parent.parent == child {
            return Err(ReasonCode::Unpriced.into());
        }
        let checkpoint_audit = captured_facts(self.post.as_ref(), child);
        let make_child = |open: &Open| -> Result<Open, ReasonCode> {
            // An original parent must still own its fee; a descendant's parent must still be
            // the very non-owning unit captured, sharing the original's fee account.
            if !Arc::ptr_eq(&open.identity, &parent.identity)
                || open.finished
                || open.ledgered
                || open.abandoned
                || open.fee.owner == parent.descendant
                || !Arc::ptr_eq(&open.fee.account, &parent.account)
                || !open
                    .grant
                    .as_ref()
                    .is_some_and(|g| Arc::ptr_eq(g, &parent.grant))
            {
                return Err(ReasonCode::Unpriced);
            }
            let mut money = parent.money.as_ref().clone();
            money.lane = lane;
            money.classes = classes;
            money.fee = fee;
            let account = open.fee.account.clone();
            {
                let mut state = locked(&account.state);
                state.children = state.children.checked_add(1).ok_or(ReasonCode::Unpriced)?;
            }
            Ok(Open::new(
                Arc::new(money),
                Some(parent.grant.clone()),
                // No child effects are admitted until activation succeeds. A failed
                // insertion must not mark an otherwise refundable parent fee incurred.
                FeeParticipation::new(account, false, busbar_kernel_ledger::cost::FeeUnits::EVERY),
                checkpoint_audit,
            ))
        };
        let mut removed = None;
        let install = |children: &mut Shard, open: Open| {
            let money = open.money.clone();
            let grant = open.grant.as_ref().expect("parent-backed child").clone();
            let identity = open.identity.clone();
            children.insert(child, open);
            match activate(money, grant, identity) {
                Ok(receipt) => {
                    children
                        .get_mut(&child)
                        .expect("new locked child")
                        .fee
                        .refund = busbar_kernel_ledger::cost::FeeUnits::NONE;
                    Ok(receipt)
                }
                Err(error) => {
                    removed = children.remove(&child);
                    Err(error)
                }
            }
        };
        let parent_shard = (parent.parent.get() % SHARDS as u64) as usize;
        let child_shard = (child.get() % SHARDS as u64) as usize;
        let result = if parent_shard == child_shard {
            let mut all = self.shard(child);
            if all.contains_key(&child) {
                return Err(ReasonCode::Unpriced.into());
            }
            let open = make_child(all.get(&parent.parent).ok_or(ReasonCode::Unpriced)?)?;
            install(&mut all, open)
        } else {
            let (mut first, mut second) = if parent_shard < child_shard {
                (self.shard(parent.parent), self.shard(child))
            } else {
                (self.shard(child), self.shard(parent.parent))
            };
            let (parents, children) = if parent_shard < child_shard {
                (&mut first, &mut second)
            } else {
                (&mut second, &mut first)
            };
            if children.contains_key(&child) {
                return Err(ReasonCode::Unpriced.into());
            }
            let open = make_child(parents.get(&parent.parent).ok_or(ReasonCode::Unpriced)?)?;
            install(children, open)
        };
        // Dropping a child can finalize/refund the parent account. Never do it under shards.
        drop(removed);
        result
    }

    pub fn settle_end(&self, key: UnitKey, caller_status: u32) {
        self.settle_end_as(
            key,
            UnitEnd {
                caller_status,
                cut: false,
                refused_unspent: false,
            },
        );
    }

    pub fn settle_end_as(&self, key: UnitKey, end: UnitEnd) {
        let removed = {
            busbar_contract::stage_probe::tick(
                busbar_contract::stage_probe::Derive::MoneyShardLock,
            );
            let mut all = self.shard(key);
            if all
                .get(&key)
                .is_some_and(|open| open.ordinary_terminal.is_some())
            {
                return;
            }
            all.remove(&key)
        };
        let Some(open) = removed else {
            return;
        };
        self.settle_removed(key, open, end);
    }

    /// Terminal cleanup checks and removes the exact admitted Open in the same critical section.
    /// Retiring its invocation cannot prevent cleanup, and reusing a numeric unit cannot redirect it.
    pub fn settle_admitted(
        &self,
        request: &super::request_admission::AdmittedRequest,
        end: UnitEnd,
    ) -> Result<bool, NativeAdmissionError> {
        let removed = {
            let mut all = self.shard(request.unit());
            let Some(open) = all.get(&request.unit()) else {
                return Ok(false);
            };
            let Some(grant) = &open.grant else {
                return Err(NativeAdmissionError::NotLive);
            };
            if !request.matches_money_identity(&self.book, &open.identity, grant)
                || !request.matches_governance(&self.gov)
            {
                return Err(NativeAdmissionError::NotLive);
            }
            // A funded native ordinary Open transfers only through its original slot; the
            // boolean removal is not a terminal receipt.
            if open.ordinary_terminal.is_some() {
                return Err(NativeAdmissionError::NotLive);
            }
            all.remove(&request.unit())
        };
        if let Some(open) = removed {
            self.settle_removed(request.unit(), open, end);
        }
        Ok(true)
    }

    fn settle_removed(&self, key: UnitKey, mut open: Open, end: UnitEnd) {
        // M10 dark seam: what this end applies is the unit's tail (off until SW).
        let tail = crate::governance::batch::seam::unit_end(key.get());
        let caller_status = end.caller_status;
        // Only the charge's owner releases its request count: a child or reservation shares
        // the parent's admission (and a copy of its charge) but took no request of its own.
        if open.fee.owner && open.releases_request(end) {
            // SW-SEG: the release reverses the admission's request, so it rides the ONE tail of
            // the charge it reverses: it is OWED here and applied by the admission's last
            // participant, beside the charge and the refund ([`FeeParticipation`]'s drop). With
            // no child that is this unit's own participation, dropped below inside this end;
            // with a child still live, the in-memory request count drops when the child ends.
            locked(&open.fee.account.state).release_owed = true;
        }
        if !open.ledgered {
            let delivered = delivered(caller_status);
            let fold = open.usage_fold();
            let counts = fold.counts();
            let settling = open.settling_grant().map(Arc::as_ref);
            self.bill(
                &open.money,
                open.provider.as_deref(),
                counts,
                &open.published,
                settling,
                || delivered,
            );
        }
        // SDK rc.2: the request's non-plane LEDGER rows (latest total per stater and thing), posted once, onto
        // this unit's account.
        if let Some(ledger) = open.ledger.take() {
            super::ledger_post::post_unit(&self.gov, &open.money, ledger.take());
        }
        open.fee.refund = open
            .money
            .fee
            .refunds(caller_status, &open.last, &open.money.classes);
        // Its participation ends here, as before: a refund it completes is in the unit's tail.
        drop(open);
        drop(tail);
    }

    /// TEST ONLY (FX-B9B's NEEDS, the port of the custody book's revision bound): set the open
    /// unit's checkpoint revision, so a test reaches its wrap (`u32`, `wrapping_add` per replacing
    /// checkpoint) without 2^32 reports. `false`: no such open unit.
    #[cfg(test)]
    pub(crate) fn set_revision_for_test(&self, key: UnitKey, rev: u32) -> bool {
        self.shard(key)
            .get_mut(&key)
            .map(|open| open.rev = rev)
            .is_some()
    }

    /// The unit's last reported counts by class (tests read what the unit last reported).
    #[cfg(test)]
    #[must_use]
    pub fn last_counts(&self, key: UnitKey) -> Option<Vec<(u32, Count)>> {
        self.usage_fold(key)?
            .by_class()
            .map(|(class, count)| count.map(|count| (class, count)))
            .collect()
    }

    /// The unit's last reported usage, folded once per revision (SP-M1): the meter gate's input.
    #[must_use]
    pub fn usage_fold(&self, key: UnitKey) -> Option<Arc<UsageFold>> {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::MoneyShardLock);
        self.shard(key).get_mut(&key).map(|open| open.usage_fold())
    }

    /// The unit's serving lane with its usage fold, under one shard lock: the late accrual's
    /// report.
    #[must_use]
    pub fn usage(&self, key: UnitKey) -> Option<(String, Arc<UsageFold>)> {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::MoneyShardLock);
        self.shard(key)
            .get_mut(&key)
            .map(|open| (String::from(open.money.lane.as_str()), open.usage_fold()))
    }

    /// [`PlaneMoney::usage`] with the unit's sealed attribution (ADMIN-API-1.6 §3.2): its key's
    /// `group`, its member set and its serving `provider`, the fields the settlement meters
    /// with, joined into one text — one allocation per unit.
    #[must_use]
    pub fn attributed_usage(&self, key: UnitKey) -> Option<(String, String, Arc<UsageFold>)> {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::MoneyShardLock);
        self.shard(key).get_mut(&key).map(|open| {
            let m = &open.money;
            let (_, member_set) = busbar_kernel_ledger::cost::split_plane_lane(&m.member_set);
            let attribution = busbar_kernel_audit::attribution(
                m.key.group.as_deref().unwrap_or_default(),
                member_set,
                open.provider.as_deref().unwrap_or_default(),
            );
            (
                String::from(m.lane.as_str()),
                attribution,
                open.usage_fold(),
            )
        })
    }

    /// The lane the unit is being served under, read where it lies: `read` is lent the name and
    /// nothing is copied (the callers that only ask whether a unit is being served copy none).
    #[must_use]
    pub fn serving<R>(&self, key: UnitKey, read: impl FnOnce(&str) -> R) -> Option<R> {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::MoneyShardLock);
        self.shard(key)
            .get(&key)
            .map(|open| read(open.money.lane.as_str()))
    }

    #[must_use]
    pub fn open_units(&self) -> usize {
        self.open.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn checkpoint_decoded(&self, key: UnitKey, class: busbar_contract::caps::OpClassId) {
        self.post.checkpoint_decoded(key, class);
    }

    /// M10 B2b: whether `open` is a HELD SESSION (an opened or a live session, not yet ledgered)
    /// that publishes each accepted running report. On the switch's cold path every held session
    /// does (dev's dark track gated this on the seam building; the switch has no such gate). Never
    /// a native ordinary unit: its terminal transfer posts its whole usage fold
    /// (`drive_ordinary_terminal_cold`), so a published part would bill twice.
    fn publishes_running(open: &Open) -> bool {
        (open.session || open.live) && !open.ledgered && open.ordinary_terminal.is_none()
    }

    /// M10 B2b: PUBLISH a held session's accepted running report. Its delta since the session's
    /// last published total (`stated`: its cumulative usage counts by class name) is posted as a
    /// settlement posts (cells over the chain and the era its admission carried, at its arrival
    /// window, and the metering rows of its classes) inside a `seam::running` tail, a TAIL-ONLY
    /// outbox item. Called under the unit's shard guard, so the unit's end cannot run between the
    /// post and the cursor's move; the cursor moves only once the post applied, so a refused post
    /// is billed by the end. Nothing new: nothing posted, no item.
    fn publish_running(&self, key: UnitKey, open: &mut Open, stated: &BTreeMap<String, Count>) {
        let mut cursor = open.published.clone();
        let Ok(delta) = cursor.advance(stated) else {
            return;
        };
        if delta.is_empty() {
            return;
        }
        let tail = crate::governance::batch::seam::running(key.get());
        let m = &open.money;
        let posted = self.gov.record_counts_served_on(
            &m.cost,
            &m.key,
            m.charge.chain(),
            &m.member_set,
            m.lane.as_str(),
            open.provider.as_deref(),
            &delta,
            m.arrived,
            m.charge.raw_era(),
        );
        drop(tail);
        match posted {
            Ok(()) => open.published = cursor,
            Err(error) => tracing::error!(
                %error,
                unit = key.get(),
                "a held session's running usage was not published; its end bills it"
            ),
        }
    }

    /// Post the unit's counts. `settling`: the admission's grant when this unit is its last fee
    /// participant ([`Open::settling_grant`]); its hold on capped windows is then given back
    /// after the counts are published, under the same shard guards (design d). `published`: what
    /// a held session's running reports already published (M10 B2b): only the SIGNED remainder is
    /// posted (designer M10-SESSION-END-BELOW-PUBLISHED option 1): its positive classes as any
    /// settlement posts them, its negative classes returned to the cells and metering rows they
    /// were published to (`GovState::record_session_returned`), so the session's tails sum to
    /// exactly this bill. With nothing published the counts post unchanged.
    fn bill(
        &self,
        m: &UnitMoney,
        provider: Option<&str>,
        counts: &[(u32, Count)],
        published: &crate::governance::batch::SessionCursor,
        settling: Option<&AdmitGrant>,
        metered: impl FnOnce() -> bool,
    ) {
        let Some(units) = named(&m.classes, usage_only(m, counts.iter().copied())) else {
            tracing::error!("exact unit count overflow refused at settlement");
            return;
        };
        // The signed remainder: what the end adds (posted below) and what it returns (negative).
        let rest;
        let mut returned = BTreeMap::new();
        let posting = if published.tailed().is_empty() {
            &units
        } else {
            let Ok(mut signed) = published.remainder(&units) else {
                tracing::error!("a held session's remainder out of range refused at settlement");
                return;
            };
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per unit settlement: the sweep splits its own signed remainder, bounded by the route's declared money classes, into what posts and what returns"
                )
            )]
            signed.retain(|class, n| {
                if n.is_negative() {
                    returned.insert(class.clone(), *n);
                }
                !n.is_negative()
            });
            rest = signed;
            &rest
        };
        let posted = match settling {
            Some(grant) => self.gov.record_counts_settled(
                &m.cost,
                &m.key,
                grant,
                &m.member_set,
                m.lane.as_str(),
                provider,
                posting,
                m.arrived,
            ),
            None => self.gov.record_counts_served_on(
                &m.cost,
                &m.key,
                m.charge.chain(),
                &m.member_set,
                m.lane.as_str(),
                provider,
                posting,
                m.arrived,
                m.charge.raw_era(),
            ),
        };
        if let Err(error) = posted {
            tracing::error!(%error, "exact usage accrual refused");
            return;
        }
        if !returned.is_empty() {
            // What the end bills below the published goes back where it was published (the
            // admission's chain and era, the arrival window), never below zero.
            if let Err(error) = self.gov.record_session_returned(
                &m.cost,
                &m.key,
                m.charge.chain(),
                &m.member_set,
                m.lane.as_str(),
                provider,
                &returned,
                m.arrived,
                m.charge.raw_era(),
            ) {
                tracing::error!(%error, "a held session's negative remainder was refused");
            }
        }
        // The metered request is decided, and its counts checked, on the full bill.
        if metered() {
            if let Err(error) = self.gov.record_lane_counts_in_era(
                &m.key,
                m.lane.as_str(),
                provider,
                &units,
                m.arrived,
                m.charge.raw_era(),
            ) {
                tracing::error!(%error, "exact metering accrual refused");
            }
        }
    }

    /// `own`: what this held session's running reports already published to the cells (M10 B2b;
    /// `None` for any other unit): added back to what remains, so the session's cumulative usage
    /// is judged against the remaining before its own part, as before ([`before_published`]).
    fn dry(
        &self,
        unit: UnitKey,
        m: &UnitMoney,
        counts: &[(u32, Count)],
        own: Option<&OwnPublished>,
    ) -> bool {
        let (plane, member_set) = busbar_kernel_ledger::cost::split_plane_lane(&m.member_set);
        let mut remaining = self
            .gov
            .session_budget_remaining(&m.cost, &m.key, m.arrived, plane, member_set);
        if let Some(own) = own.filter(|own| !own.counts.is_empty()) {
            before_published(&mut remaining, m, own);
        }
        let money = remaining.hard.is_some() || remaining.finish.is_some();
        if !money && remaining.units.is_empty() {
            return false;
        }
        let units = named(&m.classes, usage_only(m, counts.iter().copied()));
        // Every hard budget is judged before any finish overshoot is recorded: a checkpoint that
        // cuts the session records none.
        if self.session_unit_hard_dry(&remaining, m.lane.as_str(), units.as_ref()) {
            return true;
        }
        if money {
            let micros = units
                .as_ref()
                .and_then(|units| m.cost.price_counts_nanos(&m.lane, units))
                .map(|nanos| nanos.div_ceil(NANOS_PER_MICRO));
            // The fee follows the session (reviewer 1 RULED 06:27 (2)): a session that has
            // incurred nothing yet, no priced usage and no fee unit its plane reported (it did not
            // open), is no cut, whatever its admission's fee left; ended so, the fee goes back.
            // Usage that cannot be priced has incurred what it cannot say (fail closed).
            let incurred = micros.is_none_or(|micros| micros != 0)
                || counts
                    .iter()
                    .any(|&(class, n)| m.fee.is_fee(class) && !n.is_zero());
            if incurred && self.session_dry(unit, &m.key.id, &remaining, micros) {
                return true;
            }
        }
        if let Some(units) = &units {
            self.session_unit_finish(unit, &m.key.id, &remaining, m.lane.as_str(), units);
        }
        false
    }

    /// Whether a live session's usage (`units`, its checkpoint's counts by class name; `None` =
    /// they could not be added up) dries a hard budget of a UNIT on its chain: the session has used
    /// some of the unit and at least the count that budget had left. A session that uses none of a
    /// unit cannot overspend it and runs on. Counts that cannot be added up, or a unit total that
    /// leaves the count range, cut when a hard budget of a unit is held (fail closed, as an
    /// unpriceable report cuts on a hard money budget).
    fn session_unit_hard_dry(
        &self,
        remaining: &crate::governance::SessionRemaining,
        lane: &str,
        units: Option<&BTreeMap<String, Count>>,
    ) -> bool {
        remaining
            .units
            .iter()
            .filter_map(|budget| budget.hard.map(|held| (budget.unit, held)))
            .any(|(unit, held)| match units {
                None => true,
                Some(units) => !matches!(
                    used_of(unit, lane, units),
                    Ok(used) if used.is_zero() || used < held
                ),
            })
    }

    /// Record a live session's usage past each `on_exhaustion: finish` budget of a unit on its
    /// chain: the session runs on, and the overshoot is recorded against the limit
    /// ([`Self::unit_overshot`]). Only a session that uses some of the unit overshoots it.
    fn session_unit_finish(
        &self,
        unit: UnitKey,
        principal: &str,
        remaining: &crate::governance::SessionRemaining,
        lane: &str,
        units: &BTreeMap<String, Count>,
    ) {
        for budget in &remaining.units {
            let Some((held, limit)) = budget.finish.zip(budget.finish_limit.as_ref()) else {
                continue;
            };
            let Ok(used) = used_of(budget.unit, lane, units) else {
                continue;
            };
            if used.is_zero() || used < held {
                continue;
            }
            if let Ok(over) = used.checked_sub(held) {
                self.unit_overshot(unit, principal, limit, budget.unit, over);
            }
        }
    }

    /// A live session's usage of `of` is `over` past the `on_exhaustion: finish` budget of that
    /// unit `limit`: the unit's first crossing of that (limit, unit) writes one audit row, and the
    /// largest overshoot is kept so a later checkpoint never audits the same crossing again. The
    /// money overshoot counter is money's only: it is not added to.
    fn unit_overshot(
        &self,
        unit: UnitKey,
        principal: &str,
        limit: &busbar_contract::kept::Text,
        of: &'static str,
        over: Count,
    ) {
        let crossed = {
            let mut all = self.shard(unit);
            let Some(open) = all.get_mut(&unit) else {
                return;
            };
            match open
                .unit_overshoot
                .iter_mut()
                .find(|(held, name, _)| held == limit && *name == of)
            {
                Some((_, _, counted)) => {
                    *counted = (*counted).max(over);
                    false
                }
                None => {
                    open.unit_overshoot.push((limit.clone(), of, over));
                    true
                }
            }
        };
        if crossed {
            let resource =
                crate::cold::money::unit_budget_overshoot_resource(unit.get(), limit, of, over);
            self.post.audit_unit(
                unit,
                crate::audit::auditlog::UnitAuditRow::new(
                    ACTION_BUDGET_OVERSHOOT,
                    &resource,
                    busbar_contract::vocab::OUTCOME_DEGRADED,
                    principal,
                ),
            );
        }
    }

    /// Whether a live session's priced usage (`micros`; `None` = it cannot be priced) dries a hard
    /// budget limit of its unit: the checkpoint then cuts it. A dry `on_exhaustion: finish` limit
    /// lets it run on and records the overshoot ([`Self::overshot`]).
    fn session_dry(
        &self,
        unit: UnitKey,
        principal: &str,
        remaining: &crate::governance::SessionRemaining,
        micros: Option<u128>,
    ) -> bool {
        let floor = |held: i64| u128::try_from(held.max(0)).unwrap_or(0);
        let Some(micros) = micros else {
            return remaining.hard.is_some();
        };
        if remaining.hard.is_some_and(|held| micros >= floor(held)) {
            return true;
        }
        if let Some((held, limit)) = remaining
            .finish
            .zip(remaining.finish_limit.as_ref())
            .filter(|(held, _)| micros >= floor(*held))
        {
            self.overshot(unit, principal, limit, micros - floor(held));
        }
        false
    }

    /// A live session's priced usage is `over` micros past the `on_exhaustion: finish` limit `limit`:
    /// the unit's first crossing of that limit writes one audit row, and each checkpoint adds what
    /// it overshoots beyond the last to `busbar_budget_overshoot_micros_total`, labelled by the limit.
    fn overshot(
        &self,
        unit: UnitKey,
        principal: &str,
        limit: &busbar_contract::kept::Text,
        over: u128,
    ) {
        let over = u64::try_from(over).unwrap_or(u64::MAX);
        let (crossed, added) = {
            let mut all = self.shard(unit);
            let Some(open) = all.get_mut(&unit) else {
                return;
            };
            let crossed = open
                .overshoot
                .as_ref()
                .is_none_or(|(held, _)| held != limit);
            let counted = match &open.overshoot {
                Some((_, counted)) if !crossed => *counted,
                _ => 0,
            };
            let added = over.saturating_sub(counted);
            if crossed || added != 0 {
                open.overshoot = Some((limit.clone(), counted.max(over)));
            }
            (crossed, added)
        };
        if crossed {
            let resource = crate::cold::money::budget_overshoot_resource(unit.get(), limit, over);
            self.post.audit_unit(
                unit,
                crate::audit::auditlog::UnitAuditRow::new(
                    ACTION_BUDGET_OVERSHOOT,
                    &resource,
                    busbar_contract::vocab::OUTCOME_DEGRADED,
                    principal,
                ),
            );
        }
        if added != 0 {
            let label = match limit {
                busbar_contract::kept::Text::Fixed(word) => metrics::SharedString::const_str(word),
                busbar_contract::kept::Text::Shared(shared) => {
                    metrics::SharedString::from(Arc::clone(shared))
                }
            };
            metrics::counter!(crate::snapshot::BUDGET_OVERSHOOT_MICROS_TOTAL, "limit" => label)
                .increment(added);
        }
    }
}

/// M10 B2b: what a held session's running reports already published, read under its shard guard
/// with the report being judged: its published counts, and the overshoots it already counted
/// against `on_exhaustion: finish` limits ([`Open::overshoot`], [`Open::unit_overshoot`]).
struct OwnPublished {
    counts: BTreeMap<String, Count>,
    overshoot: Option<(busbar_contract::kept::Text, u64)>,
    unit_overshoot: smallvec::SmallVec<[(busbar_contract::kept::Text, &'static str, Count); 1]>,
}

/// M10 B2b: a held session's own PUBLISHED usage added back to what its budgets have left, so its
/// cumulative report is judged against the remaining before its own part (its running reports
/// moved the cells at once, so the remaining the cut reads already holds them): the money budgets'
/// remaining grows by the published usage's price (floored to the micro), each unit's remaining by
/// the published count of that unit. A hard limit cuts at the same report as before: the session
/// never reports below what it published, so a remaining read as zero (the read floors it) cuts
/// it as the remaining before its own part did. A finish limit's crossing is audited at the same
/// report with the same overshoot; ONCE THE SESSION'S OWN PUBLISHED USAGE PASSED IT (the read
/// floors the remaining at zero, so where the limit stood is no longer in it), the limit stood at
/// the published usage less the overshoot the session already counted against it, so each later
/// report counts exactly what it adds beyond that.
fn before_published(
    remaining: &mut crate::governance::SessionRemaining,
    m: &UnitMoney,
    own: &OwnPublished,
) {
    let published = &own.counts;
    let nanos = m.cost.price_counts_nanos(m.lane.as_str(), published);
    let floored = nanos
        .map(|nanos| nanos / NANOS_PER_MICRO)
        .and_then(|micros| i64::try_from(micros).ok());
    // Priced as a report is priced when its overshoot is counted (`dry`: rounded up).
    let ceiled = nanos
        .map(|nanos| nanos.div_ceil(NANOS_PER_MICRO))
        .and_then(|micros| i64::try_from(micros).ok());
    let finish_limit = remaining.finish_limit.clone();
    let counted = own
        .overshoot
        .as_ref()
        .filter(|(limit, _)| finish_limit.as_ref() == Some(limit))
        .map(|(_, counted)| i64::try_from(*counted).unwrap_or(i64::MAX));
    if let Some(micros) = floored {
        remaining.hard = remaining.hard.map(|held| held.saturating_add(micros));
        remaining.finish = remaining.finish.map(|held| match (counted, ceiled) {
            (Some(counted), Some(spent)) if held <= 0 => spent.saturating_sub(counted),
            _ => held.saturating_add(micros),
        });
    }
    for budget in &mut remaining.units {
        let Ok(used) = used_of(budget.unit, m.lane.as_str(), published) else {
            continue;
        };
        budget.hard = budget
            .hard
            .map(|held| held.checked_add(used).unwrap_or(held));
        let counted = own
            .unit_overshoot
            .iter()
            .find(|(limit, unit, _)| {
                *unit == budget.unit && budget.finish_limit.as_ref() == Some(limit)
            })
            .map(|(_, _, counted)| *counted);
        budget.finish = budget.finish.map(|held| match counted {
            Some(counted) if held <= Count::ZERO => used.checked_sub(counted).unwrap_or(held),
            _ => held.checked_add(used).unwrap_or(held),
        });
    }
}

/// The count of `unit` in a checkpoint's `units` (class name to count) on `lane`: the counts of
/// the classes that count toward it there (`governance::units::total_of`).
fn used_of(
    unit: &str,
    lane: &str,
    units: &BTreeMap<String, Count>,
) -> Result<Count, busbar_contract::CountError> {
    crate::governance::units::total_of(
        unit,
        lane,
        units.iter().map(|(class, count)| (class.as_str(), *count)),
    )
}

fn adds_up(classes: &[String], units: &[UnitCount]) -> bool {
    let name = |u: &UnitCount| classes.get(u.class as usize);
    units.iter().enumerate().all(|(at, u)| {
        let Some(this) = name(u) else {
            return true;
        };
        let billed = units_bill(u.source);
        if units[..at]
            .iter()
            .any(|v| name(v) == Some(this) && units_bill(v.source) == billed)
        {
            return true;
        }
        units[at..]
            .iter()
            .filter(|&v| name(v) == Some(this) && units_bill(v.source) == billed)
            .try_fold(Count::ZERO, |sum, v| sum.checked_add(v.count()?))
            .is_ok_and(Count::fits_a_64_bit_column)
    })
}

/// Whether a piece's counts are exactly the counts last taken.
fn same_counts(last: &[UnitCount], units: &[UnitCount]) -> bool {
    last.len() == units.len()
        && last
            .iter()
            .zip(units)
            .all(|(a, b)| a.class == b.class && a.source == b.source && a.amount == b.amount)
}

/// The counts that are usage (not the unit's fee classes), in their order, read lazily.
fn usage_only<'a>(
    m: &'a UnitMoney,
    counts: impl IntoIterator<Item = (u32, Count)> + 'a,
) -> impl Iterator<Item = (u32, Count)> + 'a {
    counts
        .into_iter()
        .filter(move |(class, _)| !m.fee.is_fee(*class))
}

fn named(
    classes: &[String],
    counts: impl IntoIterator<Item = impl std::borrow::Borrow<(u32, Count)>>,
) -> Option<BTreeMap<String, Count>> {
    let mut units: BTreeMap<String, Count> = BTreeMap::new();
    for count in counts {
        let (class, amount) = *std::borrow::Borrow::<(u32, Count)>::borrow(&count);
        if let Some(name) = classes.get(class as usize) {
            let n = units.entry(name.clone()).or_insert(Count::ZERO);
            *n = n.checked_add(amount).ok()?;
        }
    }
    Some(units)
}

pub(super) fn reported(units: &[UnitCount]) -> Vec<(u32, Count)> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "once per plane usage report: at most one count per usage class the plane declared at describe (SessionUsage::declared, usage.rs: one kept row per declared class and source, sized at open, never grown; a declared list over MAX_CLASSES 64 is refused with FB_ATTEMPT_USAGE|FB_PREPARED_ESTIMATES, busbar-ports codec/fallback_wire.rs, otherwise bounded by the describe answer's bytes: SECURITY-OWED per-call row-count cap, PT2); the Vec is the billing counts a usage fold and a settlement own"
        )
    )]
    units
        .iter()
        .filter(|u| units_bill(u.source))
        .map(|u| (u.class, u.count().expect("validated unit source")))
        .collect()
}

impl MoneySeam for PlaneMoney {
    /// SHUTDOWN-HANG F4: every open unit of the 16 shards, read once at exit. Each entry shares
    /// the unit's money facts and, for a governed unit, a clone of its grant.
    fn open_units(&self, out: &mut Vec<super::OpenUnitEvidence>) {
        for shard in &self.units {
            let all = locked(shard);
            for (key, open) in all.iter() {
                out.push(super::OpenUnitEvidence {
                    unit: *key,
                    checkpoint: open.checkpoint_id,
                    money: Arc::clone(&open.money),
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "off-path: once at exit (SHUTDOWN-HANG F4), bounded by the open unit count; the evidence owns each unit's last report"
                        )
                    )]
                    reported: open.last.to_vec(),
                    ledgered: open.ledgered,
                    finished: open.finished,
                    grant: open.grant.clone(),
                });
            }
        }
    }

    fn checkpoint(&self, ctx: &UnitCtx, units: &[UnitCount]) -> Checkpoint {
        let mut all = self.shard(ctx.key);
        let Some(open) = all.get_mut(&ctx.key) else {
            return Checkpoint::Continue;
        };
        if !adds_up(&open.money.classes, units)
            || units.iter().any(|u| {
                units_bill(u.source) && u.amount != 0 && open.observation_classes.contains(&u.class)
            })
        {
            return Checkpoint::Unpriced;
        }
        // M10 B2b: a held session publishes each accepted report as it comes. A report that
        // lowers a class below what the session already published cannot be honoured (a tail
        // never unpublishes money): it is refused as invalid usage, counted, and the session runs
        // on its previous totals (the end bills them).
        let stated = if Self::publishes_running(open) {
            named(
                &open.money.classes,
                usage_only(&open.money, reported(units)),
            )
        } else {
            None
        };
        if stated
            .as_ref()
            .is_some_and(|stated| open.published.lowers(stated))
        {
            crate::governance::batch::build::count_lowered();
            tracing::warn!(
                unit = ctx.key.get(),
                reason = crate::governance::batch::build::LOWERED_REASON,
                "a held session's usage report lowered a class below its published total: refused"
            );
            return Checkpoint::Unpriced;
        }
        // The unit's spend ceiling prices the report BEFORE it replaces the last one: a report the
        // ceiling cannot price is `Unpriced` and the previous valid report is retained (it is what
        // bills, P087B); a priced report at or past the ceiling is taken and then `Cut` (the ceiling
        // never rewrites the provider's actual obligation).
        let past_ceiling = match open.spend_ceiling_micros {
            Some(ceiling) => {
                let counts = reported(units);
                let (plane, _) =
                    busbar_kernel_ledger::cost::split_plane_lane(open.money.lane.as_str());
                let fee = u128::try_from(
                    open.money
                        .cost
                        .request_fee_on(plane, open.money.charge.fee_units()),
                )
                .ok()
                .and_then(|n| n.checked_mul(busbar_kernel_ledger::cost::NANOS_PER_CENT));
                let total = named(
                    &open.money.classes,
                    usage_only(&open.money, counts.iter().copied()),
                )
                .and_then(|counts| {
                    open.money
                        .cost
                        .price_counts_nanos(open.money.lane.as_str(), &counts)
                })
                .zip(fee)
                .and_then(|(usage, fee)| usage.checked_add(fee));
                match total {
                    None => return Checkpoint::Unpriced,
                    Some(total) => total >= u128::from(ceiling) * 1_000,
                }
            }
            None => false,
        };
        // CHECKPOINT ONLY ON CHANGE (SP-M2): a piece whose counts and checkpoint facts equal the
        // last ones taken replaces nothing and stages nothing; the budget is still asked below.
        let facts = captured_facts(self.post.as_ref(), ctx.key);
        let unchanged = open.rev != 0
            && !open.snapshot_refused
            && same_counts(&open.last, units)
            && facts
                .as_ref()
                .is_none_or(|audit| open.checkpoint_audit.as_ref() == Some(audit));
        if !unchanged {
            open.last.clear();
            open.last.extend_from_slice(units);
            open.rev = open.rev.wrapping_add(1);
            if let Some(audit) = facts {
                open.checkpoint_audit = Some(audit);
            }
        }
        if past_ceiling {
            if let Some(stated) = &stated {
                self.publish_running(ctx.key, open, stated);
            }
            return Checkpoint::Cut;
        }
        // A request unit finishes (W2f: exact admission, a unit in flight finishes). A live session or
        // stream unit is cut at the checkpoint that dries a hard budget limit (SESSION-BUDGET-CUT).
        if !open.session && !open.live {
            return Checkpoint::Continue;
        }
        let money = Arc::clone(&open.money);
        // What this session already published is in the cells the cut reads: the cut judges the
        // session's usage against the remaining before its own published part, as before.
        let own = stated.as_ref().map(|_| OwnPublished {
            counts: open.published.tailed().clone(),
            overshoot: open.overshoot.clone(),
            unit_overshoot: open.unit_overshoot.clone(),
        });
        let identity = stated.as_ref().map(|_| Arc::clone(&open.identity));
        drop(all);
        let verdict = if self.dry(ctx.key, &money, &reported(units), own.as_ref()) {
            Checkpoint::Cut
        } else {
            Checkpoint::Continue
        };
        // The accepted report is published once judged (a cut report too: its usage was taken).
        if let Some((stated, identity)) = stated.as_ref().zip(identity) {
            let mut all = self.shard(ctx.key);
            if let Some(open) = all.get_mut(&ctx.key) {
                if Arc::ptr_eq(&open.identity, &identity) && Self::publishes_running(open) {
                    self.publish_running(ctx.key, open, stated);
                }
            }
        }
        verdict
    }

    fn cancelled(&self, ctx: &UnitCtx, bill: &CancelBill) {
        // M10 dark seam: what this end applies is the unit's tail (off until SW).
        let tail = crate::governance::batch::seam::unit_end(ctx.key.get());
        let (money, provider, settling, removed, published, holds, identity) = {
            let mut all = self.shard(ctx.key);
            let Some(open) = all.get_mut(&ctx.key) else {
                return;
            };
            if open.ledgered || open.session {
                return;
            }
            open.ledgered = true;
            let money = open.money.clone();
            let provider = open.provider.clone();
            // Ledgered: the unit takes no new participant, so whether it is the last is settled.
            let settling = open.settling_grant().cloned();
            // Ledgered: what its running reports published is billed by this end alone.
            let published = std::mem::take(&mut open.published);
            // M10 NET AT END (designer ruling, finding 1): an ORDINARY unit (not a held session)
            // still open after its cancel keeps this end's tail until its settlement, which carries
            // it in the unit's ONE tail. Read before the abandoned Open is removed.
            let holds = !open.abandoned && !open.live;
            let identity = Arc::clone(&open.identity);
            let removed = if open.abandoned {
                all.remove(&ctx.key)
            } else {
                None
            };
            (
                money, provider, settling, removed, published, holds, identity,
            )
        };
        self.bill(
            &money,
            provider.as_deref(),
            &bill.billed,
            &published,
            settling.as_deref(),
            || bills(usage_only(&money, bill.billed.iter().copied())),
        );
        drop(removed);
        if !holds {
            drop(tail);
            return;
        }
        let Some(built) = tail.hold() else {
            return;
        };
        let unkept = {
            let mut all = self.shard(ctx.key);
            match all.get_mut(&ctx.key) {
                Some(open) if Arc::ptr_eq(&open.identity, &identity) => {
                    open.held_tail.keep(built);
                    None
                }
                _ => Some(built),
            }
        };
        // The unit ended meanwhile: the cancel's tail is its own, at once, never lost.
        if let Some(built) = unkept {
            let _end = crate::governance::batch::seam::unit_end(ctx.key.get());
            crate::governance::batch::seam::add_held(built);
        }
    }

    fn abandoned(&self, ctx: &UnitCtx, ended: Ended) {
        // M10 dark seam: what this end applies is the unit's tail (off until SW).
        let tail = crate::governance::batch::seam::unit_end(ctx.key.get());
        let removed = {
            let mut all = self.shard(ctx.key);
            match all.get_mut(&ctx.key) {
                Some(open) if !open.ledgered && open.finished => {
                    all.remove(&ctx.key).map(|open| (open, true))
                }
                Some(open) if open.ledgered || open.last.is_empty() => {
                    all.remove(&ctx.key).map(|open| (open, false))
                }
                Some(open) => {
                    open.abandoned = true;
                    None
                }
                None => None,
            }
        };
        if let Some((open, owed)) = removed {
            if owed {
                let counts = reported(&open.last);
                let settling = open.settling_grant().map(Arc::as_ref);
                self.bill(
                    &open.money,
                    open.provider.as_deref(),
                    &counts,
                    &open.published,
                    settling,
                    || bills(usage_only(&open.money, counts.iter().copied())),
                );
                // THE SWITCH (designer SWA condition 1, UNW hole 1): no custody carries the
                // usage-unread mark any more; it rides the unit's money tail.
                if let Some(reason) = open.unread {
                    crate::governance::batch::seam::add(|tail| tail.mark_unread(reason.as_str()));
                }
            } else if !open.ledgered {
                // THE SWITCH (B2): an empty abandoned unit has no checkpoint to retire it, so it is
                // billed explicitly (zero counts: the fee stands, the settling grant goes back) and
                // that applied effect is its tail.
                let settling = open.settling_grant().map(Arc::as_ref);
                self.bill(
                    &open.money,
                    open.provider.as_deref(),
                    &[],
                    &open.published,
                    settling,
                    || false,
                );
            }

            drop(open);
        }
        drop(tail);
        self.post.post(ctx, ended);
    }

    fn finished(&self, ctx: &UnitCtx) {
        if let Some(open) = self.shard(ctx.key).get_mut(&ctx.key) {
            open.finished = true;
        }
    }

    fn session_opened(&self, ctx: &UnitCtx) -> Result<(), ReasonCode> {
        match self.shard(ctx.key).get_mut(&ctx.key) {
            Some(open) if !open.ledgered => {
                open.session = true;
                Ok(())
            }
            _ => Err(ReasonCode::Unpriced),
        }
    }

    fn session_live(&self, ctx: &UnitCtx) {
        if let Some(open) = self.shard(ctx.key).get_mut(&ctx.key) {
            if !open.ledgered {
                open.live = true;
            }
        }
    }

    fn session_ended(&self, ctx: &UnitCtx) {
        // M10 dark seam: what this end applies is the unit's tail (off until SW).
        let tail = crate::governance::batch::seam::unit_end(ctx.key.get());
        let (money, provider, counts, settling, removed, published) = {
            let mut all = self.shard(ctx.key);
            let Some(open) = all.get_mut(&ctx.key) else {
                return;
            };
            if open.ledgered || !open.session {
                return;
            }
            open.ledgered = true;
            let money = open.money.clone();
            let provider = open.provider.clone();
            let counts = reported(&open.last);
            // Ledgered: the unit takes no new participant, so whether it is the last is settled.
            let settling = open.settling_grant().cloned();
            // Ledgered: what its running reports published is billed by this end alone.
            let published = std::mem::take(&mut open.published);
            let removed = if open.abandoned {
                all.remove(&ctx.key)
            } else {
                None
            };
            (money, provider, counts, settling, removed, published)
        };
        self.bill(
            &money,
            provider.as_deref(),
            &counts,
            &published,
            settling.as_deref(),
            || bills(usage_only(&money, counts.iter().copied())),
        );
        drop(removed);
        drop(tail);
    }

    fn served(&self, ctx: &UnitCtx, member: &str, provider: &str) {
        if let Some(open) = self.shard(ctx.key).get_mut(&ctx.key) {
            if !open.laned {
                Arc::make_mut(&mut open.money).lane.write().push_str(member);
            }
            let kept = open.provider.get_or_insert_with(String::new);
            kept.clear();
            kept.push_str(provider);
        }
    }

    fn laned(&self, ctx: &UnitCtx, lane: &str) {
        if lane.is_empty() || lane.chars().any(char::is_control) {
            return;
        }
        if let Some(open) = self.shard(ctx.key).get_mut(&ctx.key) {
            let money = Arc::make_mut(&mut open.money);
            // `<plane><SEP><lane>`, keeping the plane prefix already there, in the lane's own buffer.
            let plane = busbar_kernel_ledger::cost::split_plane_lane(money.lane.as_str())
                .0
                .len();
            let own = if plane == 0 {
                money.lane.write()
            } else {
                let own = money.lane.edit();
                own.truncate(plane);
                own.push(crate::governance::PLANE_LANE_SEP);
                own
            };
            own.push_str(lane);
            open.laned = true;
        }
    }

    fn dialled(&self, ctx: &UnitCtx) {
        if let Some(open) = self.shard(ctx.key).get_mut(&ctx.key) {
            open.dialled = true;
        }
    }

    /// Decided once per unit, from one shard lock (reviewer 1 RULING X4 Q-A): a unit the seam
    /// holds is told the first time only (an open unit also keeps `reason` for its terminal
    /// record; an already ledgered one is marked on its own entry). A unit the seam no longer (or
    /// never) holds has nothing left to mark: no row, per statement, and no memory of it is kept.
    fn unread(&self, ctx: &UnitCtx, reason: ReasonCode) -> bool {
        let told = self.shard(ctx.key).get_mut(&ctx.key).map(|open| {
            if !open.ledgered {
                open.unread.get_or_insert(reason);
            }
            !std::mem::replace(&mut open.unread_told, true)
        });
        let Some(first) = told else {
            crate::diagnostics::diag_debug!(
                crate::diagnostics::PLANE_USAGE_UNREAD,
                unit = ctx.key.get(),
                "usage unread for a unit no longer held: nothing left to mark, no row"
            );
            return false;
        };
        first
    }

    fn lane(&self, ctx: &UnitCtx) -> Option<String> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "one copy of the unit's serving lane, sized by the configured instance and member names"
            )
        )]
        self.serving(ctx.key, str::to_owned)
    }
}

fn locked<T>(shard: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    shard
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn bills(usage: impl IntoIterator<Item = (u32, Count)>) -> bool {
    usage.into_iter().any(|(_, n)| n > Count::ZERO)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/money_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/qualified_pool_tests.rs"]
mod qualified_pool_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/checkpoint_change_tests.rs"]
mod checkpoint_change_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/unit_budget_cut_tests.rs"]
mod unit_budget_cut_tests;
