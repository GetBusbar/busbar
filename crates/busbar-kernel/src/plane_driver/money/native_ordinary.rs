// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The original funded ordinary terminal slot survives startup rollback and caller loss.

use super::{locked, FeeAccount, NativeAdmissionError, PlaneMoney, UnitEnd, UnitMoney, UsageFold};
use crate::governance::unit_checkpoint::{OrdinaryTerminalCompletion, OrdinaryTerminalReservation};
use crate::plane_driver::request_admission::{AdmittedRequest, CommittingRequest};
use busbar_contract::storage::StorageCredit;
use std::alloc::Layout;
use std::sync::atomic::AtomicU8;
use std::sync::{Arc, Mutex};

pub struct NativeOrdinaryTerminalSlot {
    context: crate::host_services::InvocationContext,
    // The original request source that funds this slot's dependent fee observer.
    source: busbar_contract::storage::StorageSource,
    pub(super) state: Mutex<OrdinaryState>,
    // The root's BUSBAR-8034 log coalescing for this unit: one bit per terminal site that logged a
    // refused transfer. Lives and dies with the slot, so it is freed when the unit retires.
    money_refusals_logged: AtomicU8,
    _credit: StorageCredit,
}

pub(super) struct OrdinaryState {
    pub(super) request: Option<AdmittedRequest>,
    // The original fee observer, installed with the admission so captures before the terminal
    // transfer still reach it.
    pub(super) fee: Option<Arc<crate::governance::fee_debt::FeeDebtObserver>>,
    pub(super) intent: Option<UnitEnd>,
    reservation: OrdinaryTerminalReservation,
    terminal: Option<OrdinaryTerminalOwner>,
}

/// What confirms the single transfer.
enum TerminalReceipt {
    /// Today's: the custody checkpoint's R acknowledgement (`finish_ordinary_checkpoint`).
    Custody(OrdinaryTerminalCompletion),
    /// M10 SW-A1 cold path (dark until SW): set once the batch that holds the unit's money tail is
    /// COMMITTED (M10-SW-Q1 option 1); the transfer alone confirms nothing.
    Cold { committed: bool },
}

struct OrdinaryTerminalOwner {
    receipt: TerminalReceipt,
    money: Arc<UnitMoney>,
    usage: Arc<UsageFold>,
    provider: Option<String>,
    fee: Arc<FeeAccount>,
    /// This unit owns the fee (its admission charged it); a child sharing it counts none.
    fee_owner: bool,
}

impl NativeOrdinaryTerminalSlot {
    pub fn reserve(
        context: &crate::host_services::InvocationContext,
        source: &busbar_contract::storage::StorageSource,
    ) -> Result<Arc<Self>, NativeAdmissionError> {
        let credit = source
            .try_reserve(Layout::new::<Self>().size())
            .map_err(|_| NativeAdmissionError::StorageCapacity)?;
        let reservation =
            OrdinaryTerminalReservation::reserve(source).map_err(NativeAdmissionError::Custody)?;
        Ok(Arc::new(Self {
            context: context.clone(),
            source: source.clone(),
            state: Mutex::new(OrdinaryState {
                request: None,
                intent: None,
                fee: None,
                reservation,
                terminal: None,
            }),
            money_refusals_logged: AtomicU8::new(0),
            _credit: credit,
        }))
    }

    /// M10 SW-A4: this unit's coalescing byte for the BUSBAR-8034 line (the root sets one bit per
    /// terminal site that logged a refused transfer; the count stays per attempt). Freed with the
    /// slot when the unit retires.
    pub fn money_refusals_logged(&self) -> &AtomicU8 {
        &self.money_refusals_logged
    }

    /// The exact admitted request this slot owns, for the Node's terminal callers.
    pub fn admitted(&self) -> Option<AdmittedRequest> {
        locked(&self.state).request.clone()
    }

    pub(super) fn accepts(&self, request: &CommittingRequest) -> bool {
        self.context.same_unit(request.context())
    }

    /// Drop records intent only. It cannot take Open, release a fee, or retire registration.
    pub(super) fn startup_cancelled(&self, request: &AdmittedRequest) {
        let mut state = locked(&self.state);
        if state
            .request
            .as_ref()
            .is_some_and(|held| held.same_admission(request))
            && state.intent.is_none()
            && state.terminal.is_none()
        {
            state.intent = Some(UnitEnd {
                caller_status: 500,
                cut: false,
                refused_unspent: true,
            });
        }
    }

    pub fn request_terminal(
        &self,
        request: &AdmittedRequest,
        end: UnitEnd,
    ) -> Result<(), NativeAdmissionError> {
        let mut state = locked(&self.state);
        if !state
            .request
            .as_ref()
            .is_some_and(|held| held.same_admission(request))
        {
            return Err(NativeAdmissionError::NotLive);
        }
        if state.intent.is_none() {
            state.intent = Some(end);
        }
        Ok(())
    }

    /// The same original checkpoint receipt; fee-debt Applied remains a separate requirement.
    pub fn checkpoint_confirmed(&self, money: &PlaneMoney) -> Result<bool, NativeAdmissionError> {
        let state = locked(&self.state);
        match &state.terminal {
            Some(owner) => match &owner.receipt {
                TerminalReceipt::Custody(completion) => completion
                    .is_confirmed(&money.gov)
                    .map_err(NativeAdmissionError::Custody),
                TerminalReceipt::Cold { committed } => Ok(*committed),
            },
            None => Ok(false),
        }
    }
}

impl PlaneMoney {
    /// Transfer only the elected original intent. The Node keeps its slot installed while
    /// lending this call; no Node lock is held across legacy EndPost checkpoint facts.
    pub fn drive_ordinary_terminal(
        &self,
        slot: &Arc<NativeOrdinaryTerminalSlot>,
    ) -> Result<bool, NativeAdmissionError> {
        let mut state = locked(&slot.state);
        if state.terminal.is_some() {
            return Ok(true);
        }
        let Some(end) = state.intent else {
            return Ok(false);
        };
        let request = state
            .request
            .as_ref()
            .ok_or(NativeAdmissionError::NotLive)?;
        let key = request.unit();
        // M10 dark seam: what this transfer applies is the unit's tail (off until SW).
        let tail = crate::governance::batch::seam::unit_end(key.get());
        let mut all = self.shard(key);
        let open = all.get_mut(&key).ok_or(NativeAdmissionError::NotLive)?;
        let grant = open.grant.as_ref().ok_or(NativeAdmissionError::NotLive)?;
        if !request.matches_money_identity(&self.book, &open.identity, grant)
            || !request.matches_governance(&self.gov)
            || open.native.is_some()
            || !open
                .ordinary_terminal
                .as_ref()
                .is_some_and(|original| Arc::ptr_eq(original, slot))
        {
            return Err(NativeAdmissionError::NotLive);
        }
        let usage = open.usage_fold();
        let mut snapshot = self
            .checkpoint_snapshot(
                key,
                open,
                usage.counts(),
                (200..=299).contains(&end.caller_status),
            )
            .ok_or(NativeAdmissionError::Declaration)?;
        snapshot.unread = open
            .unread
            .map(|reason| busbar_contract::kept::Text::fixed(reason.as_str()));
        // The original's last participant (no child left) gives the admission's hold on capped
        // windows back in the step that publishes its counts, under the same shard guards
        // (design d). The money shard stays locked, so no child can join meanwhile.
        let settling = open.settling_grant().cloned();
        let completion = self
            .gov
            .finish_ordinary_checkpoint(snapshot, &state.reservation, || {
                if let Some(grant) = &settling {
                    grant.give_back_units();
                }
            })
            .map_err(NativeAdmissionError::Custody)?;
        let refundable = open.money.fee.refunds(end.caller_status, &open.last);
        // Preserve original report and fee observer before removing Open. The observer is not
        // another participant and cannot hold children open or issue another refund.
        state.terminal = Some(OrdinaryTerminalOwner {
            receipt: TerminalReceipt::Custody(completion),
            money: open.money.clone(),
            usage,
            provider: open.provider.take(),
            fee: open.fee.account.clone(),
            fee_owner: open.fee.owner,
        });
        let mut removed = all
            .remove(&key)
            .expect("verified original Open under shard lock");
        removed.fee.refundable = refundable;
        drop(all);
        drop(state);
        if removed.releases_request(end) {
            self.gov.release_request_observed(
                &removed.money.charge,
                removed.fee.account.observer.as_deref(),
            );
        }
        drop(removed);
        drop(tail);
        Ok(true)
    }

    /// M10 SW-A1, THE COLD-PATH TERMINAL of a native ordinary unit. DARK: nothing calls it until
    /// the flip, which calls it in place of [`Self::drive_ordinary_terminal`]. It transfers the
    /// same elected intent under the same identity checks and locks (slot, then money shard), but
    /// puts nothing into custody: today's bill facts are applied inline (the usage fold posted to
    /// the admission's chain in its rate era, the settling grant's hold given back in the step
    /// that publishes the counts, the metered request on a delivered answer), then the released
    /// request and the fee refund, all inside the unit end's seam scope, so what it applied is
    /// exactly one tail, the unit end's. Its receipt is the commit of the batch that holds that
    /// tail ([`NativeOrdinaryTerminalSlot::mark_tail_committed`]; M10-SW-Q1 option 1).
    ///
    /// Refused exactly where today's checkpoint snapshot refuses (a usage class the unit does not
    /// declare, or a sum that leaves the count range: `Declaration`), and when the accrual is
    /// refused (`Declaration`): nothing is applied, the Open stays and the intent is kept. `Ok(false)`:
    /// no intent elected yet; `Ok(true)` once transferred (again on every later drive).
    pub fn drive_ordinary_terminal_cold(
        &self,
        slot: &Arc<NativeOrdinaryTerminalSlot>,
    ) -> Result<bool, NativeAdmissionError> {
        let mut state = locked(&slot.state);
        if state.terminal.is_some() {
            return Ok(true);
        }
        let Some(end) = state.intent else {
            return Ok(false);
        };
        let request = state
            .request
            .as_ref()
            .ok_or(NativeAdmissionError::NotLive)?;
        let key = request.unit();
        // What this transfer applies is the unit's one tail (the seam builds it once switched on).
        let tail = crate::governance::batch::seam::unit_end(key.get());
        let mut all = self.shard(key);
        let open = all.get_mut(&key).ok_or(NativeAdmissionError::NotLive)?;
        let grant = open.grant.as_ref().ok_or(NativeAdmissionError::NotLive)?;
        if !request.matches_money_identity(&self.book, &open.identity, grant)
            || !request.matches_governance(&self.gov)
            || open.native.is_some()
            || !open
                .ordinary_terminal
                .as_ref()
                .is_some_and(|original| Arc::ptr_eq(original, slot))
        {
            return Err(NativeAdmissionError::NotLive);
        }
        let usage = open.usage_fold();
        let money = Arc::clone(&open.money);
        // The checkpoint snapshot's own refusal: every usage class is a declared one.
        if usage.counts().iter().any(|(class, _)| {
            !money.fee.is_fee(*class) && money.classes.get(*class as usize).is_none()
        }) {
            return Err(NativeAdmissionError::Declaration);
        }
        let units = super::named(
            &money.classes,
            super::usage_only(&money, usage.counts().iter().copied()),
        )
        .ok_or(NativeAdmissionError::Declaration)?;
        let delivered = (200..=299).contains(&end.caller_status);
        // The original's last participant (no child left) gives the admission's hold on capped
        // windows back in the step that publishes its counts, under the same shard guards
        // (design d). The money shard stays locked, so no child can join meanwhile.
        let settling = open.settling_grant().cloned();
        let posted = match settling.as_deref() {
            Some(grant) => self.gov.record_counts_settled(
                &money.cost,
                &money.key,
                grant,
                &money.member_set,
                money.lane.as_str(),
                open.provider.as_deref(),
                &units,
                money.arrived,
            ),
            None => self.gov.record_counts_served_on(
                &money.cost,
                &money.key,
                money.charge.chain(),
                &money.member_set,
                money.lane.as_str(),
                open.provider.as_deref(),
                &units,
                money.arrived,
                money.charge.raw_era(),
            ),
        };
        if posted.is_err() {
            return Err(NativeAdmissionError::Declaration);
        }
        // M10 net at end: the admission's last unit reports its charge HERE, inside its end, so it
        // nets into this ONE tail even though the slot's request and the Node entry keep the grant
        // past it (`AdmitGrant::end_charge_in_tail`: once; the grant's drop then reports nothing).
        if let Some(grant) = &settling {
            grant.end_charge_in_tail();
        }
        if delivered {
            // The counts are published: a refused request meter cannot undo them (as `bill`).
            if let Err(error) = self.gov.record_lane_counts_in_era(
                &money.key,
                money.lane.as_str(),
                open.provider.as_deref(),
                &units,
                money.arrived,
                money.charge.raw_era(),
            ) {
                tracing::error!(%error, unit = key.get(), "exact metering accrual refused");
            }
        }
        let refundable = open.money.fee.refunds(end.caller_status, &open.last);
        state.terminal = Some(OrdinaryTerminalOwner {
            receipt: TerminalReceipt::Cold { committed: false },
            money,
            usage,
            provider: open.provider.take(),
            fee: open.fee.account.clone(),
            fee_owner: open.fee.owner,
        });
        let mut removed = all
            .remove(&key)
            .expect("verified original Open under shard lock");
        removed.fee.refundable = refundable;
        drop(all);
        drop(state);
        if removed.releases_request(end) {
            self.gov.release_request_observed(
                &removed.money.charge,
                removed.fee.account.observer.as_deref(),
            );
        }
        drop(removed);
        // The local grant clone goes inside the end, too.
        drop(settling);
        // The ONE tail is handed on even when it nets to nothing (a request released and its fee
        // refunded inside the end that reports the admission's charge): the cold receipt is the
        // commit of the batch holding this tail, so a transferred unit always has one. Only here,
        // on the transfer: a refused drive above applied nothing and hands nothing on.
        drop(tail.kept());
        Ok(true)
    }
}

impl NativeOrdinaryTerminalSlot {
    /// M10 SW-A3: whether the batch holding this unit's money tail is COMMITTED: the cold-path
    /// retirement join (M10-SW-Q1 option 1). False before the transfer and for today's custody
    /// transfer, whose receipt is the checkpoint's acknowledgement instead.
    pub fn tail_committed(&self) -> bool {
        let state = locked(&self.state);
        matches!(
            state.terminal.as_ref().map(|owner| &owner.receipt),
            Some(TerminalReceipt::Cold { committed: true })
        )
    }

    /// M10 SW-A1: the core flusher's mark, once the batch holding this unit's tail committed.
    /// `false`: there is no cold receipt to commit (no transfer yet, or today's custody transfer).
    /// DARK: nothing marks a receipt until the flip.
    pub fn mark_tail_committed(&self) -> bool {
        let mut state = locked(&self.state);
        match state.terminal.as_mut().map(|owner| &mut owner.receipt) {
            Some(TerminalReceipt::Cold { committed }) => {
                *committed = true;
                true
            }
            _ => false,
        }
    }
}

impl OrdinaryState {
    pub(super) fn has_terminal(&self) -> bool {
        self.terminal.is_some()
    }
}

impl NativeOrdinaryTerminalSlot {
    /// The original transferred money report: the serving lane, recipe attribution and the
    /// exact usage fold captured from the verified Open. None until the single transfer.
    /// Root borrows it for audit inputs; it is not a receipt and creates no bill.
    pub fn ordinary_usage(&self) -> Option<super::UsageView> {
        let state = locked(&self.state);
        let owner = state.terminal.as_ref()?;
        let (_, member_set) = busbar_kernel_ledger::cost::split_plane_lane(&owner.money.member_set);
        Some(super::UsageView::Legacy {
            lane: String::from(owner.money.lane.as_str()),
            attribution: busbar_kernel_audit::attribution(
                owner.money.key.group.as_deref().unwrap_or_default(),
                member_set,
                owner.provider.as_deref().unwrap_or_default(),
            ),
            usage: Arc::clone(&owner.usage),
        })
    }

    /// The original Open's meter classes, for naming the folded usage lines.
    pub fn ordinary_classes(&self) -> Option<Arc<[String]>> {
        let state = locked(&self.state);
        state
            .terminal
            .as_ref()
            .map(|owner| Arc::clone(&owner.money.classes))
    }

    /// The original fee, for the unit's one line: its rule (which classes are fee units, never
    /// usage lines) and the fees the line counts. The fee's owner counts the one result its
    /// account published once the owner and every child ended (Charged 1, Refunded 0; None
    /// while a participant still holds it); a child riding its parent's admission charged
    /// nothing and counts 0. None before the single transfer.
    pub fn ordinary_fee(&self) -> Option<(super::FeeRefund, Option<u32>)> {
        use crate::governance::unit_checkpoint::partitions::FeeResult;
        let state = locked(&self.state);
        let owner = state.terminal.as_ref()?;
        let count = if owner.fee_owner {
            owner.fee.completion.observe().map(|result| match result {
                FeeResult::Charged => 1,
                FeeResult::Refunded => 0,
            })
        } else {
            Some(0)
        };
        Some((owner.money.fee.clone(), count))
    }
}

impl NativeOrdinaryTerminalSlot {
    /// Whether the whole original fee target set has its FEE-DEBT r1 receipt: the original
    /// parent/child fee decision completed AND every target is Applied or honestly
    /// CancelledBeforeSend. Hot FeeAccount completion alone is never sufficient.
    pub fn fee_join_complete(&self) -> bool {
        matches!(
            self.fee_status(),
            Some(crate::governance::fee_debt::FeeDebtStatus::Complete(_))
        )
    }

    /// The typed original fee receipt; None before the single transfer or without an observer.
    pub fn fee_status(&self) -> Option<crate::governance::fee_debt::FeeDebtStatus> {
        let state = locked(&self.state);
        let owner = state.terminal.as_ref()?;
        let observer = state.fee.as_ref()?;
        if owner.fee.completion.observe().is_none() {
            return Some(crate::governance::fee_debt::FeeDebtStatus::Pending);
        }
        Some(observer.status())
    }

    /// Offer one original flush capture to this slot's observer (Node association callback).
    pub fn offer_fee_capture(&self, capture: &Arc<crate::governance::fee_debt::FeeCapture>) {
        let observer = locked(&self.state).fee.clone();
        if let Some(observer) = observer {
            observer.offer(capture);
        }
    }

    pub(crate) fn fee_observer(&self) -> Option<Arc<crate::governance::fee_debt::FeeDebtObserver>> {
        locked(&self.state).fee.clone()
    }

    pub(super) fn source(&self) -> &busbar_contract::storage::StorageSource {
        &self.source
    }
}
