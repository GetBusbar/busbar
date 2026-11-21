// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Original DATA ownership in the same funded terminal book as legacy callers.

use std::sync::{Arc, Weak};

use busbar_contract::caps::{Abort, CallId, Outcome, ReasonCode, StepName};
use busbar_contract::response_delivery::{DeliverySnapshot, DeliveryTerminal};
use busbar_contract::storage::StorageCredit;
use busbar_contract::UnitKey;
use busbar_kernel::auth::native_data::{NativeDataAllocation, NativeDataPending};
use busbar_kernel::inbound::native::StreamOwner;
use busbar_kernel::limits::process_admission::AdmissionClass;
use busbar_kernel::plane_driver::port::Unit;
use busbar_kernel::plane_driver::port_billing::{NativeOrdinaryTerminalSlot, PortBilling};
use busbar_kernel::teller::native_data_audit::{NativeAuditOwner, NativeAuditTerminal};

use super::{Node, NodeEndPost, RetainedState, RetainedUnit};
use crate::root::listener_native::{InputError, NativeCarrierRetired};

/// What [`Node::install_native`] hands back: the entry's handle, its unit and its terminal slot.
type NativeInstalled = (NativeNodeHandle, Unit, Arc<NativeOrdinaryTerminalSlot>);
/// Why [`Node::install_native`] refused, with the handle when the entry was already made.
type NativeInstallRefused = (InputError, Option<NativeNodeHandle>);

pub(super) struct NativeUnit {
    // Live until the work/delivery join freezes it; then `terminal` keeps the same owner.
    owner: Option<NativeAuditOwner>,
    terminal: Option<NativeAuditTerminal>,
    // Physical retirement proof: the delivered terminal snapshot, or W04's carrier receipt.
    delivered: bool,
    // The answer's final delivery verdict, sealed with the unit's line (OPEN-3 18). None when the
    // answer never registered (a carrier receipt is not a verdict).
    delivery: Option<busbar_kernel_audit::DeliveryFacts>,
    frozen: Option<crate::root::durability::FrozenNativeAudit>,
    journal_confirmed: bool,
    stream: Arc<StreamOwner>,
    post: Arc<NodeEndPost>,
    pending: Option<Arc<NativeDataPending>>,
    carrier: Option<NativeCarrierRetired>,
    staged: Option<crate::root::durability::NativeStagedAudit>,
    original_receipt: Option<OriginalLineReceipt>,
    // Dedicated original-notary retention credit; never substitutes for book backing.
    receipt_credit: Option<StorageCredit>,
    // The original funded ordinary slot; its Open transfers only through this Node owner.
    ordinary: Arc<NativeOrdinaryTerminalSlot>,
    billing: PortBilling,
}

/// A loan to one installed original. It neither owns Node nor creates a second entry.
#[derive(Clone)]
pub(crate) struct NativeNodeHandle {
    node: Weak<Node>,
    class: AdmissionClass,
    key: UnitKey,
    call: CallId,
}

impl NativeNodeHandle {
    fn with_native<T>(
        &self,
        action: impl FnOnce(&mut NativeUnit) -> Result<T, InputError>,
    ) -> Result<T, InputError> {
        let node = self.node.upgrade().ok_or(InputError::Invalid)?;
        let mut book = node
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = book
            .as_mut()
            .and_then(|book| book.get_mut(self.class, self.key))
            .ok_or(InputError::Invalid)?;
        if entry.call != self.call {
            return Err(InputError::Invalid);
        }
        let Some(native) = entry.state.native_mut() else {
            return Err(InputError::Invalid);
        };
        action(native)
    }

    pub(crate) fn carrier_retired(&self, receipt: NativeCarrierRetired) -> Result<(), InputError> {
        self.with_native(|native| {
            if !Arc::ptr_eq(&native.stream, receipt.owner()) {
                return Err(InputError::Invalid);
            }
            if native.carrier.is_none() {
                native.carrier = Some(receipt);
            }
            Ok(())
        })
    }

    pub(crate) fn bind_pending(&self, pending: Arc<NativeDataPending>) -> Result<(), InputError> {
        self.with_native(|native| {
            let owned = native
                .owner
                .as_ref()
                .is_some_and(|owner| pending.owned_by(owner));
            if native.pending.is_some() || !owned {
                return Err(InputError::Invalid);
            }
            native.pending = Some(pending);
            Ok(())
        })
    }
}

impl Node {
    /// Bind one native serving generation's money seam for the exit walk. Called where the
    /// generation is composed, before any of its units opens. Binding the same seam again is a
    /// no-op; seams already destroyed are dropped here, so the list is as long as the generations
    /// that still hold a unit.
    pub(crate) fn bind_native_money(&self, money: &Arc<busbar_kernel::plane_driver::PlaneMoney>) {
        let mut held = self
            .native_money
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.retain(|seen| seen.strong_count() != 0);
        if !held
            .iter()
            .any(|seen| std::ptr::eq(seen.as_ptr(), Arc::as_ptr(money)))
        {
            held.push(Arc::downgrade(money));
        }
    }

    /// The bound seams that are still alive, read outside every money lock.
    fn native_money_live(&self) -> Vec<Arc<busbar_kernel::plane_driver::PlaneMoney>> {
        self.native_money
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    /// SHUTDOWN-HANG F4 on the native path: every unit still open in a native serving
    /// generation's money seam, read once at exit, off the request path. Each seam is walked
    /// once; the evidence shares the unit's money facts and holds a clone of its grant.
    pub(crate) fn native_open_units(&self) -> Vec<busbar_kernel::plane_driver::OpenUnitEvidence> {
        let mut out = Vec::new();
        for money in self.native_money_live() {
            busbar_kernel::plane_driver::MoneySeam::open_units(money.as_ref(), &mut out);
        }
        out
    }

    /// How many native units are open, for the drain's progress line: a count, no evidence.
    pub(crate) fn native_open_unit_count(&self) -> usize {
        self.native_money_live()
            .iter()
            .map(|money| money.open_units())
            .sum()
    }
}

impl Node {
    pub(crate) fn native_pending(&self) -> usize {
        self.lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |book| {
                book.values()
                    .filter(|entry| matches!(entry.state, RetainedState::Native(_)))
                    .count()
            })
    }

    /// Test probe (RSS-PER-CALL): of every ordinary terminal slot a native unit was installed with,
    /// how many are still alive.
    #[cfg(test)]
    pub(crate) fn ordinary_slots_alive() -> usize {
        ordinary_watch()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|slot| slot.strong_count() > 0)
            .count()
    }

    /// Test probe (RSS-PER-CALL): of the installed native units, how many lack each of
    /// [`Node::advance_native`]'s retirement joins, in its order: `[no terminal, no staged line,
    /// journal unconfirmed, money checkpoint unconfirmed, fee join incomplete, no notary receipt,
    /// not physically retired]`.
    #[cfg(test)]
    pub(crate) fn native_join_census(&self) -> [usize; 7] {
        let mut census = [0; 7];
        let guard = self
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(book) = guard.as_ref() else {
            return census;
        };
        for entry in book.values() {
            let RetainedState::Native(native) = &entry.state else {
                continue;
            };
            let admitted = native
                .terminal
                .as_ref()
                .is_some_and(|terminal| terminal.admission().is_some());
            let lacks = [
                native.terminal.is_none(),
                native.staged.is_none(),
                !native.journal_confirmed,
                admitted
                    && !native
                        .billing
                        .ordinary_checkpoint_confirmed(&native.ordinary)
                        .unwrap_or(false),
                admitted && !native.ordinary.fee_join_complete(),
                !native
                    .staged
                    .as_ref()
                    .zip(native.original_receipt.as_ref())
                    .is_some_and(|(staged, receipt)| receipt.confirms(staged)),
                !native.physical_retired(),
            ];
            for (count, lacking) in census.iter_mut().zip(lacks) {
                *count += usize::from(lacking);
            }
        }
        census
    }

    /// Install original physical/audit ownership before opening the monetary callback gate.
    pub(crate) fn install_native(
        self: &Arc<Self>,
        allocation: &mut NativeDataAllocation,
        stream: Arc<StreamOwner>,
        post: Arc<NodeEndPost>,
        billing: &PortBilling,
        classes: Arc<[String]>,
    ) -> Result<NativeInstalled, NativeInstallRefused> {
        let failure = |error| (error, None);
        // The book that will own this entry's fee observer receives original captures: it is the
        // fee-debt owner every root-built GovState is given (`fee_debt_owner`).
        let ready = self
            .book
            .get()
            .ok_or_else(|| failure(InputError::Invalid))?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .head
            .original_ready()
            .ok_or_else(|| failure(InputError::Invalid))?;
        if !ready.is_ready() {
            return Err(failure(InputError::Invalid));
        }
        let owner = allocation
            .take_audit_registration()
            .map_err(|_| failure(InputError::Invalid))?
            .bind(self.kernel.clone())
            .map_err(|_| failure(InputError::Invalid))?;
        if !owner.binding().owns_stream(&stream) {
            return Err(failure(InputError::Invalid));
        }
        let receipt_credit = owner
            .binding()
            .request()
            .storage()
            .try_reserve(ready.retention_bytes())
            .map_err(|_| failure(InputError::Capacity))?;
        // Funded from the original request before the monetary gate; refusal precedes admission.
        let ordinary = NativeOrdinaryTerminalSlot::reserve(
            allocation.context(),
            &owner.binding().request().storage(),
        )
        .map_err(|_| failure(InputError::Capacity))?;
        #[cfg(test)]
        ordinary_watch()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::downgrade(&ordinary));
        let class = owner.binding().request().class();
        let key = owner.context().key;
        let call = owner.context().call;
        let arrived = self
            .checked_arrived()
            .map_err(|_| failure(InputError::Invalid))?;
        let handle = NativeNodeHandle {
            node: Arc::downgrade(self),
            class,
            key,
            call,
        };
        let mut book = self
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let book = book.as_mut().ok_or_else(|| failure(InputError::Invalid))?;
        book.insert(
            class,
            key,
            RetainedUnit {
                call,
                state: RetainedState::Native(NativeUnit {
                    owner: Some(owner),
                    terminal: None,
                    delivered: false,
                    delivery: None,
                    frozen: None,
                    journal_confirmed: false,
                    stream,
                    post,
                    pending: None,
                    carrier: None,
                    staged: None,
                    original_receipt: None,
                    receipt_credit: Some(receipt_credit),
                    ordinary: ordinary.clone(),
                    billing: billing.clone(),
                }),
            },
        )
        .map_err(|_| failure(InputError::Capacity))?;
        let native = book
            .get_mut(class, key)
            .and_then(|entry| entry.state.native_mut())
            .expect("just installed native entry");
        let held = |error| (error, Some(handle.clone()));
        let owner = native
            .owner
            .as_mut()
            .expect("the just-installed entry holds its live owner");
        owner
            .enter(&self.inflight, &self.door, arrived.ms())
            .map_err(|_| held(InputError::Invalid))?;
        let unit = billing
            .allocated_data_audited(allocation, owner, classes)
            .map_err(|_| held(InputError::Invalid))?;
        let principal = allocation
            .context()
            .principal()
            .ok_or_else(|| held(InputError::Invalid))?;
        self.open_native(
            &native.post,
            key,
            busbar_contract::caps::PrincipalId::new(&principal.id),
            arrived,
            owner.context().origin,
        );
        Ok((handle, unit, ordinary))
    }
}

use crate::root::durability::notary::original::{
    OriginalLineReceipt, OriginalPageCursor, OriginalPageReceipt, OriginalPageTarget, PageDelivery,
    PageFunding,
};

impl Node {
    pub(crate) fn bind_native_notary(self: &Arc<Self>) -> Result<(), &'static str> {
        self.book
            .get()
            .ok_or("native notary requires original book")?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .head
            .register_original_receiver(Arc::downgrade(&self.lost))
    }
}

/// What the original notary reads and writes of one retained entry.
struct OriginalFields<'a> {
    staged: &'a Option<crate::root::durability::NativeStagedAudit>,
    receipt: &'a mut Option<OriginalLineReceipt>,
    credit: &'a mut Option<StorageCredit>,
}

fn original_fields(state: &mut RetainedState) -> Option<OriginalFields<'_>> {
    match state {
        RetainedState::Native(native) => Some(OriginalFields {
            staged: &native.staged,
            receipt: &mut native.original_receipt,
            credit: &mut native.receipt_credit,
        }),
        #[cfg(test)]
        RetainedState::Original {
            staged,
            receipt,
            credit,
        } => Some(OriginalFields {
            staged: &*staged,
            receipt,
            credit,
        }),
    }
}

/// One funding slice of the charged table for the original notary. No subscriber or retry
/// queue is added.
pub(crate) fn fund_original_page(
    retained: &super::RetainedBook,
    target: &OriginalPageTarget,
    bytes: usize,
    cursor: Option<OriginalPageCursor>,
) -> PageFunding {
    let mut guard = retained
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(book) = guard.as_mut() else {
        return PageFunding::Refused(cursor);
    };
    let mut position = cursor.unwrap_or_else(|| OriginalPageCursor {
        last: None,
        upper: book.max_key(),
    });
    // This newly adopted bound counts every examined entry, including legacy/nonmembers.
    for _ in 0..64 {
        let Some((class, key)) = book.next(position.last, position.upper) else {
            return PageFunding::Empty(position.upper);
        };
        position.last = Some(key.get());
        let Some(entry) = book.get_mut(class, key) else {
            return PageFunding::Refused(Some(position));
        };
        let Some(fields) = original_fields(&mut entry.state) else {
            continue;
        };
        let Some(staged) = fields.staged else {
            continue;
        };
        if !target.covers(staged) {
            continue;
        }
        let Some(held) = fields.credit.as_ref() else {
            continue;
        };
        if held.len() < bytes {
            return PageFunding::Refused(Some(position));
        }
        return PageFunding::Reserved(
            fields.credit.take().expect("validated retained credit"),
            position.upper,
        );
    }
    PageFunding::Pending(position)
}

/// One delivery slice of the charged table for the original notary.
pub(crate) fn deliver_original_page(
    retained: &super::RetainedBook,
    page: &OriginalPageReceipt,
    cursor: Option<OriginalPageCursor>,
) -> PageDelivery {
    let mut guard = retained
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(book) = guard.as_mut() else {
        return PageDelivery::Refused;
    };
    // The producer supplies its original captured horizon, even on first delivery.
    let Some(mut position) = cursor else {
        return PageDelivery::Refused;
    };
    for _ in 0..64 {
        let Some((class, key)) = book.next(position.last, position.upper) else {
            return PageDelivery::Complete;
        };
        position.last = Some(key.get());
        let Some(entry) = book.get_mut(class, key) else {
            return PageDelivery::Refused;
        };
        let Some(fields) = original_fields(&mut entry.state) else {
            continue;
        };
        let Some(staged) = fields.staged else {
            continue;
        };
        if let Some(receipt) = page.bind(staged) {
            if fields
                .receipt
                .as_ref()
                .is_some_and(|held| !held.confirms(staged))
            {
                return PageDelivery::Refused;
            }
            *fields.receipt = Some(receipt);
        }
    }
    PageDelivery::Pending(position)
}

/// THE MONEY JOIN of one native entry's retirement, read under the entry lock: the facts an
/// admitted entry must hold before it may leave the Node book. An entry that was never admitted
/// holds no money and has nothing to join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MoneyJoin {
    /// The entry's terminal carries an admission: money was opened for it.
    pub(super) admitted: bool,
    /// The ordinary checkpoint's removal was acknowledged by the Store
    /// (`PortBilling::ordinary_checkpoint_confirmed`).
    pub(super) checkpoint_confirmed: bool,
    /// Every original fee target is Applied or honestly CancelledBeforeSend
    /// (`NativeOrdinaryTerminalSlot::fee_join_complete`, FEE-DEBT r1).
    pub(super) fee_join_complete: bool,
}

impl MoneyJoin {
    /// Whether the money side lets the entry retire.
    pub(super) fn complete(self) -> bool {
        if !self.admitted {
            return true;
        }
        // The fee receipt is FEE-DEBT r1's: the budget flusher freezes a capture per original cell,
        // this Node offers it to each installed entry's observer (`FeeDebtAssociate for Node`) and
        // the flusher finishes it Applied or CancelledBeforeSend. No checkpoint receipt, FeeAccount
        // completion or global zero stands in for it.
        self.checkpoint_confirmed && self.fee_join_complete
    }
}

/// The adopted bound on candidates one native pulse examines, irrelevant entries included.
pub(crate) const NATIVE_PULSE_CANDIDATES: usize = 64;

impl NativeNodeHandle {
    /// Registered output: its genuine terminal reader snapshot is the physical retirement proof.
    /// A successfully delivered stream retires at delivery and receives no carrier notice.
    /// `delivery` is the same final verdict's record, which the unit's line seals; `answered` is
    /// what the caller was answered (its status and timing) and `attempts` the dials its walk
    /// made, sealed on the same line.
    pub(crate) fn delivered(
        &self,
        snapshot: &DeliverySnapshot,
        delivery: Option<busbar_kernel_audit::DeliveryFacts>,
        answered: super::Measured,
        attempts: u32,
        work_ran: bool,
        work_failed: bool,
    ) -> Result<(), InputError> {
        let outcome = match snapshot.terminal.as_ref().ok_or(InputError::Invalid)? {
            DeliveryTerminal::Complete if work_ran && !work_failed => Outcome::Completed,
            DeliveryTerminal::Complete => {
                Outcome::Failed(StepName::Route, ReasonCode::DestinationUnreachable)
            }
            DeliveryTerminal::Failed(_) => Outcome::Aborted(Abort::Kernel {
                reason: ReasonCode::ClientGone,
            }),
        };
        self.retire_delivered(
            outcome,
            snapshot.first_payload_written,
            delivery,
            answered,
            attempts,
        )
    }

    /// A REFUSAL DECIDED BEFORE MONEY, ANSWERED (its walk named nothing served, the key holds no
    /// grant of it, a hook vetoed it, or money refused it): no unit was admitted, so nothing is
    /// billed, and the unit's one line seals `outcome`, the refusal the caller was answered. Its
    /// registered delivery (`unit`, the key it registered under, and its terminal snapshot) is
    /// the physical retirement proof, as a served answer's is. A delivery that failed still seals
    /// the refusal: the decision was made; the line's delivery verdict says how it went.
    pub(crate) fn refused(
        &self,
        unit: Option<UnitKey>,
        snapshot: &DeliverySnapshot,
        delivery: Option<busbar_kernel_audit::DeliveryFacts>,
        answered: super::Measured,
        outcome: Outcome,
    ) -> Result<(), InputError> {
        if unit != Some(self.key)
            || snapshot.terminal.is_none()
            || !matches!(outcome, Outcome::Refused(..) | Outcome::Failed(..))
        {
            return Err(InputError::Invalid);
        }
        // A refusal's body is the refusal, never a partial answer: the line finishes as an error.
        self.retire_delivered(outcome, false, delivery, answered, 0)
    }

    /// Freeze the elected terminal and record the one answer the caller was given.
    fn retire_delivered(
        &self,
        outcome: Outcome,
        first_payload: bool,
        delivery: Option<busbar_kernel_audit::DeliveryFacts>,
        answered: super::Measured,
        attempts: u32,
    ) -> Result<(), InputError> {
        self.with_native(|native| {
            native.freeze_terminal(outcome, first_payload)?;
            // One answer, measured once: the first delivery's readings stay. Lock order Node
            // entry -> post, as the seal takes them.
            if !native.delivered {
                native.post.answered(self.key, answered, attempts);
            }
            native.delivered = true;
            // The first verdict stays: one answer has one delivery.
            if native.delivery.is_none() {
                native.delivery = delivery;
            }
            Ok(())
        })
    }

    /// THE ELECTED END, SEALED NOW (MONEY-CKPT-SEAL): the step the Node's pulse would take on its
    /// next tick, taken by the unit's end itself. Its money transfers and its one audit line is
    /// staged under the entry lock, so the checkpoint the transfer makes terminal is never judged
    /// before its line exists. `false` when the entry is not reachable (the Node is gone, the
    /// entry is another's, or its terminal is not elected): the caller then transfers the money
    /// alone, as before.
    pub(crate) fn seal_ended(&self) -> bool {
        let Some(node) = self.node.upgrade() else {
            return false;
        };
        let Some(durability) = node.book.get().cloned() else {
            return false;
        };
        let mut guard = node
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(native) = native_mut(&mut guard, self.class, self.key, self.call)
            .filter(|native| native.terminal.is_some())
        else {
            return false;
        };
        node.stage_terminal(&durability, native, self.key);
        true
    }

    /// Output that never registered: W04's opaque carrier receipt (`carrier_retired`) plus the
    /// joined Task is the physical proof. No payload reached the client.
    pub(crate) fn unregistered(&self, work_ran: bool, work_failed: bool) -> Result<(), InputError> {
        let outcome = if work_failed || !work_ran {
            Outcome::Failed(StepName::Route, ReasonCode::DestinationUnreachable)
        } else {
            Outcome::Aborted(Abort::Kernel {
                reason: ReasonCode::ClientGone,
            })
        };
        self.with_native(|native| native.freeze_terminal(outcome, false))
    }
}

impl NativeUnit {
    /// The first terminal election freezes the original owner; later callers cannot replace it.
    fn freeze_terminal(&mut self, outcome: Outcome, first_payload: bool) -> Result<(), InputError> {
        if self.terminal.is_some() {
            return Ok(());
        }
        let owner = self.owner.take().ok_or(InputError::Invalid)?;
        match owner.into_terminal(outcome, first_payload) {
            Ok(terminal) => {
                self.terminal = Some(terminal);
                Ok(())
            }
            Err((owner, _)) => {
                self.owner = Some(owner);
                Err(InputError::Invalid)
            }
        }
    }

    fn physical_retired(&self) -> bool {
        self.delivered || self.carrier.is_some()
    }

    /// The original money owner's report, borrowed from the transferred ordinary terminal.
    /// Lines are named by the Open's own meter classes; nothing is repriced or re-admitted.
    fn ordinary_report(&self) -> Option<super::Report> {
        let busbar_kernel::plane_driver::UsageView::Legacy {
            lane,
            attribution,
            usage,
        } = self.ordinary.ordinary_usage()?
        else {
            return None;
        };
        let classes = self.ordinary.ordinary_classes()?;
        let mut usage_units = std::collections::BTreeMap::new();
        for (class, sum) in usage.by_class() {
            let Some(name) = classes.get(class as usize) else {
                continue;
            };
            let count = sum?;
            if count.is_zero() {
                continue;
            }
            let total = usage_units
                .entry(name.clone())
                .or_insert(busbar_contract::Count::ZERO);
            *total = total.checked_add(count).ok()?;
        }
        Some(super::Report {
            usage: busbar_contract::billing::ExactUsage { usage_units },
            // The native ordinary route admits with no plane fee units.
            fee_count: 0,
            lane,
            attribution,
        })
    }
}

fn native_mut(
    book: &mut Option<super::terminal_book::TerminalBook>,
    class: AdmissionClass,
    key: UnitKey,
    call: CallId,
) -> Option<&mut NativeUnit> {
    let entry = book.as_mut()?.get_mut(class, key)?;
    if entry.call != call {
        return None;
    }
    entry.state.native_mut()
}

impl Node {
    /// One bounded native pulse driven by the retained process upkeep. It examines at most the
    /// adopted 64 candidates, resuming from `cursor` across pulses; no retry queue or timer.
    pub(crate) async fn drive_native(&self, cursor: &mut Option<u64>) -> usize {
        let mut candidates = [None; NATIVE_PULSE_CANDIDATES];
        {
            let guard = self
                .lost
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(book) = guard.as_ref() else {
                return 0;
            };
            let upper = book.max_key();
            for candidate in &mut candidates {
                let Some((class, key)) = book.next(*cursor, upper) else {
                    *cursor = None;
                    break;
                };
                *cursor = Some(key.get());
                if let Some(entry) = book.get(class, key) {
                    if matches!(entry.state, RetainedState::Native(_)) {
                        *candidate = Some((class, key, entry.call));
                    }
                }
            }
        }
        if candidates.iter().all(Option::is_none) {
            return 0;
        }
        let Some(durability) = self.book.get().cloned() else {
            return 0;
        };
        let mut retired = 0;
        for (class, key, call) in candidates.into_iter().flatten() {
            if self.advance_native(&durability, class, key, call).await {
                retired += 1;
            }
        }
        retired
    }

    /// THE UNIT'S END, UNDER ITS ENTRY LOCK: the elected terminal's money transfer, then the
    /// unit's one audit line frozen and staged, and the line's evidence noted on the unit's
    /// checkpoint (SHUTDOWN-HANG F1a). The transfer makes the checkpoint terminal; the line is
    /// staged in the same synchronous step, so it exists before the checkpoint is judged. `true`
    /// once the line is staged. Every failure leaves the entry's exact custody for the next pulse.
    fn stage_terminal(
        &self,
        durability: &Arc<std::sync::Mutex<crate::root::durability::Durability>>,
        native: &mut NativeUnit,
        key: UnitKey,
    ) -> bool {
        let Some(terminal) = native.terminal.as_ref() else {
            return false;
        };
        let admitted = terminal.admission().is_some();
        if admitted {
            // Lock order Node entry -> slot -> money -> checkpoint. Failure retains intent.
            let _ = native.billing.drive_ordinary_terminal(&native.ordinary);
        }
        if native.frozen.is_none() && native.staged.is_none() {
            let report = if admitted {
                let Some(report) = native.ordinary_report() else {
                    return false;
                };
                Some(report)
            } else {
                None
            };
            let delivery = native.delivery;
            let facts = native.post.lock(key);
            let Some(open) = facts.get(&key) else {
                return false;
            };
            match crate::root::durability::FrozenNativeAudit::prepare(
                (),
                durability,
                terminal.pass(),
                |_| self.freeze_native_inputs(terminal, open, report.as_ref(), delivery),
            ) {
                Ok((frozen, ())) => native.frozen = Some(frozen),
                Err(refused) => {
                    tracing::error!(unit = key.get(), why = ?refused.why,
                        "native audit input refused; original custody retained");
                    return false;
                }
            }
        }
        if native.staged.is_none() {
            let Some(frozen) = native.frozen.as_ref() else {
                return false;
            };
            if crate::root::durability::Durability::stage_native(
                durability,
                frozen,
                terminal.pass(),
                &self.durability_token,
                &mut native.staged,
            )
            .is_err()
            {
                return false;
            }
            if let Some(staged) = native.staged.as_ref() {
                staged.note_on_checkpoint(durability, key);
            }
        }
        true
    }

    /// Advance one original entry. Every failure leaves it installed with its exact custody;
    /// it is rejoined by class, key and original call after each unlocked step.
    async fn advance_native(
        &self,
        durability: &Arc<std::sync::Mutex<crate::root::durability::Durability>>,
        class: AdmissionClass,
        key: UnitKey,
        call: CallId,
    ) -> bool {
        // Money transfer, frozen inputs and journal stage: synchronous, under the entry lock.
        let unconfirmed = {
            let mut guard = self
                .lost
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(native) = native_mut(&mut guard, class, key, call) else {
                return false;
            };
            if !self.stage_terminal(durability, native, key) {
                return false;
            }
            if native.journal_confirmed {
                None
            } else {
                native.staged.clone()
            }
        };
        // Drive only the retained original journal run, outside every lock.
        if let Some(staged) = unconfirmed {
            if staged.confirm_journal().await.is_err() {
                return false;
            }
            let mut guard = self
                .lost
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(native) = native_mut(&mut guard, class, key, call) else {
                return false;
            };
            if !native
                .staged
                .as_ref()
                .is_some_and(|held| held.line() == staged.line())
            {
                return false;
            }
            native.journal_confirmed = true;
        }
        // Transferred fee obligations resolve against their exact pinned owners, outside locks.
        let money_owner = {
            let mut guard = self
                .lost
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(native) = native_mut(&mut guard, class, key, call) else {
                return false;
            };
            (native.ordinary.clone(), native.billing.clone())
        };
        money_owner.1.resolve_fee_transfers(&money_owner.0).await;
        // Every original join, then the single retirement of this exact entry.
        let removed = {
            let mut guard = self
                .lost
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(native) = native_mut(&mut guard, class, key, call) else {
                return false;
            };
            let Some(terminal) = native.terminal.as_ref() else {
                return false;
            };
            let admitted = terminal.admission().is_some();
            let money = MoneyJoin {
                admitted,
                checkpoint_confirmed: admitted
                    && native
                        .billing
                        .ordinary_checkpoint_confirmed(&native.ordinary)
                        .unwrap_or(false),
                fee_join_complete: admitted && native.ordinary.fee_join_complete(),
            }
            .complete();
            let notary = native
                .staged
                .as_ref()
                .zip(native.original_receipt.as_ref())
                .is_some_and(|(staged, receipt)| receipt.confirms(staged));
            if !(money && notary && native.journal_confirmed && native.physical_retired()) {
                return false;
            }
            if native
                .terminal
                .as_mut()
                .is_none_or(|terminal| terminal.complete(&self.gauge).is_err())
            {
                return false;
            }
            guard.as_mut().and_then(|book| book.remove(class, key))
        };
        // Releases happen after the book lock; the original facts retire with the entry.
        if let Some(RetainedUnit {
            state: RetainedState::Native(native),
            ..
        }) = removed
        {
            native.post.close(key);
            drop(native);
        }
        true
    }
}

use busbar_kernel::governance::fee_debt::{
    FeeAssociation, FeeCapture, FeeCursor, FeeDebtAssociate, ASSOCIATION_CANDIDATES,
};

/// FEE-DEBT r1: the original observer owner. One slice examines at most the adopted 64
/// candidates within the capture's finite UnitKey horizon; it performs no Store I/O and is
/// entered by the flusher only after every budget, money and checkpoint lock is released.
impl FeeDebtAssociate for Node {
    fn associate(&self, capture: &Arc<FeeCapture>, cursor: FeeCursor) -> FeeAssociation {
        let guard = self
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(book) = guard.as_ref() else {
            return FeeAssociation::Complete;
        };
        let upper = cursor.upper.unwrap_or_else(|| book.max_key());
        let mut last = cursor.last;
        for _ in 0..ASSOCIATION_CANDIDATES {
            let Some((class, key)) = book.next(last, upper) else {
                return FeeAssociation::Complete;
            };
            last = Some(key.get());
            if let Some(RetainedUnit {
                state: RetainedState::Native(native),
                ..
            }) = book.get(class, key)
            {
                native.ordinary.offer_fee_capture(capture);
            }
        }
        FeeAssociation::Pending(FeeCursor {
            last,
            upper: Some(upper),
        })
    }
}

/// The process Node book as the original fee-debt observer owner, weakly: what every GovState the
/// composition root builds is given (`RootRules::fee_debt_owner`).
pub(crate) fn fee_debt_owner() -> std::sync::Weak<dyn FeeDebtAssociate> {
    let owner: Arc<dyn FeeDebtAssociate> = super::node();
    Arc::downgrade(&owner)
}

/// A real retained table for the original notary's tests: reserved entries and originals.
#[cfg(test)]
pub(crate) mod retained_fixture {
    use std::sync::{Arc, Mutex};

    use busbar_contract::storage::{StorageCredit, StorageSource};
    use busbar_contract::UnitKey;
    use busbar_kernel::limits::process_admission::AdmissionClass;

    use super::super::terminal_book::TerminalBook;
    use super::super::{RetainedBook, RetainedState, RetainedUnit};
    use crate::root::durability::notary::original::OriginalLineReceipt;
    use crate::root::durability::NativeStagedAudit;

    pub(crate) struct Retained {
        pub(crate) book: Arc<RetainedBook>,
        kernel: busbar_kernel::teller::Kernel,
    }

    impl Retained {
        /// An empty table whose backing is charged to `source`.
        pub(crate) fn new(source: StorageSource) -> Self {
            Self {
                book: Arc::new(RetainedBook(Mutex::new(Some(TerminalBook::new(
                    source.clone(),
                    source,
                ))))),
                kernel: crate::root::kernel::new_kernel(),
            }
        }

        fn insert(&self, key: u64, state: RetainedState) {
            let unit = RetainedUnit {
                call: self.kernel.next_call(),
                state,
            };
            let inserted = self.book.lock().unwrap().as_mut().unwrap().insert(
                AdmissionClass::Data,
                UnitKey::new(key),
                unit,
            );
            assert!(inserted.is_ok(), "the fixture table refused key {key}");
        }

        /// An original as `install_native` and staging leave it: staged, funded, no receipt.
        pub(crate) fn original(&self, key: u64, staged: NativeStagedAudit, credit: StorageCredit) {
            self.insert(
                key,
                RetainedState::Original {
                    staged: Some(staged),
                    receipt: None,
                    credit: Some(credit),
                },
            );
        }

        /// An entry not yet staged, as a live unit is before its audit stages: a candidate the
        /// scans count and skip.
        pub(crate) fn unstaged(&self, key: u64) {
            self.insert(
                key,
                RetainedState::Original {
                    staged: None,
                    receipt: None,
                    credit: None,
                },
            );
        }

        /// The receipt the notary delivered to the original at `key`.
        pub(crate) fn receipt(&self, key: u64) -> Option<OriginalLineReceipt> {
            let guard = self.book.lock().unwrap();
            match &guard
                .as_ref()?
                .get(AdmissionClass::Data, UnitKey::new(key))?
                .state
            {
                RetainedState::Original { receipt, .. } => receipt.clone(),
                _ => None,
            }
        }

        /// Whether the original at `key` still holds its retention credit.
        pub(crate) fn holds_credit(&self, key: u64) -> bool {
            let guard = self.book.lock().unwrap();
            guard
                .as_ref()
                .and_then(|book| book.get(AdmissionClass::Data, UnitKey::new(key)))
                .is_some_and(|unit| {
                    matches!(
                        &unit.state,
                        RetainedState::Original {
                            credit: Some(_),
                            ..
                        }
                    )
                })
        }
    }
}

#[cfg(test)]
#[path = "native_retire_tests.rs"]
mod retire_tests;

#[cfg(test)]
#[path = "native_open_units_tests.rs"]
mod open_units_tests;

/// Test probe (RSS-PER-CALL): a weak handle on every ordinary terminal slot installed.
#[cfg(test)]
fn ordinary_watch() -> &'static std::sync::Mutex<Vec<std::sync::Weak<NativeOrdinaryTerminalSlot>>> {
    static WATCH: std::sync::Mutex<Vec<std::sync::Weak<NativeOrdinaryTerminalSlot>>> =
        std::sync::Mutex::new(Vec::new());
    &WATCH
}
