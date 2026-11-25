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
use busbar_kernel::limits::process_admission::{AdmissionClass, RequestLease};
use busbar_kernel::plane_driver::port::Unit;
use busbar_kernel::plane_driver::port_billing::{NativeOrdinaryTerminalSlot, PortBilling};
use busbar_kernel::teller::native_data_audit::{NativeAuditOwner, NativeAuditTerminal};

use super::retire_queue::{Item, Queued, RetireQueue};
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
    // THE SWITCH (A3): the money generation (`batch::seam::generation`) the cold terminal read
    // when it handed this unit's money tail off; `None` before. The entry's money joins once the
    // money writer's committed generation passes it (designer M10-SW-Q1 option 1; condition 4:
    // the MONEY commit, never the audit flush).
    tail_handed: Option<u64>,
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
    // The request this unit answers: its flight ends (its place goes back) at physical
    // retirement with a terminal elected, while its bytes stay charged (PERF-1 B).
    request: RequestLease,
    // The unit's own audit rows (PERF-1-AUDIT C.2): held here until the retirement join hands
    // them to the admin audit queue (the fifth join); never dropped with the entry.
    audit_rows: busbar_kernel::audit::auditlog::UnitAuditRows,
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
        let (entry, queue) = book
            .as_mut()
            .and_then(|book| book.get_mut_queued(self.class, self.key))
            .ok_or(InputError::Invalid)?;
        if entry.call != self.call {
            return Err(InputError::Invalid);
        }
        let RetainedUnit { state, queued, .. } = entry;
        let Some(native) = state.native_mut() else {
            return Err(InputError::Invalid);
        };
        let done = action(&mut *native);
        // PERF-1 A: an elected terminal whose line is not staged is due for the pulse's stage
        // (its worker usually seals it first, which takes it out again).
        if native.terminal.is_some() && native.staged.is_none() {
            queue.end(queued, self.item());
        }
        // PERF-1 B: the answer was delivered, or its carrier retired, with a terminal elected:
        // the flight is over and its place goes back now. Its bytes stay charged, and the unit
        // stays retained for its other joins (shutdown still waits for the book).
        if native.terminal.is_some() && native.physical_retired() {
            native.request.end_flight();
        }
        done
    }

    /// This unit as the retirement pipeline names it (no line staged yet).
    fn item(&self) -> Item {
        Item {
            class: self.class,
            key: self.key,
            call: self.call,
            seq: 0,
        }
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
    pub(crate) fn native_pending(&self) -> usize {
        self.lost
            .probe()
            .as_ref()
            .map_or(0, super::terminal_book::TerminalBook::native_len)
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
        // A node whose terminal storage is not bound refuses before any effect: the allocation's
        // audit registration is not taken and nothing is reserved from the request.
        if self.dial_storage().is_none() {
            return Err(failure(InputError::Invalid));
        }
        // The book that will own this entry's fee observer receives original captures: it is the
        // fee-debt owner every root-built GovState is given (`fee_debt_owner`).
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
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
        let class = owner.binding().request().class();
        let request = owner.binding().request().clone();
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
        let mut lost = self
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let book = lost.as_mut().ok_or_else(|| failure(InputError::Invalid))?;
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
                    tail_handed: None,
                    stream,
                    post,
                    pending: None,
                    carrier: None,
                    staged: None,
                    original_receipt: None,
                    receipt_credit: Some(receipt_credit),
                    ordinary: ordinary.clone(),
                    billing: billing.clone(),
                    request,
                    audit_rows: busbar_kernel::audit::auditlog::UnitAuditRows::default(),
                }),
                queued: Queued::Out,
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
        if owner
            .enter(&self.inflight, &self.door, arrived.ms())
            .is_err()
        {
            // PLACE B2: INSTALL IS ALL OR NOTHING. An owner the in-flight table refused never
            // entered, so no terminal can ever be elected on its entry (`freeze` asks for an
            // entered owner) and the pulse would never retire it: the entry, and the request's
            // place its lease holds, would be held for ever. The just-made entry is taken out
            // again under this same lock and no handle is handed out; it is dropped after the
            // lock, as a retired entry is: its lease and reserved bytes go back. Nothing was
            // admitted (the money gate opens only after the install), so nothing bills.
            let removed = book.remove(class, key);
            drop(lost);
            drop(removed);
            return Err(failure(InputError::Invalid));
        }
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
        // Core issuer design, S14: the unit's record names the client core's issuer minted its credential
        // for, when it did.
        if let Some((issuer, client)) = allocation.minted_via() {
            native.post.minted_via(
                key,
                busbar_kernel_audit::MintedVia {
                    issuer: issuer.to_owned(),
                    client: client.to_owned(),
                },
            );
        }
        // A2 v2 section 9: the unit's record names the delegated token that admitted it.
        if let Some(delegate) = allocation.delegate_facts() {
            native.post.delegate(key, delegate);
        }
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

/// One funding slice of the charged table for the original notary, over the retirement
/// pipeline's chain order (PERF-1 A) instead of the book: it starts after the lines every earlier
/// page decided and after its own previous slice, so a page costs the lines it covers (and the
/// lines below its first, passed once), never the units held below them. The cursor's `last` is
/// the chain seq last examined and its `upper` the page's last seq. Still at most the adopted 64
/// lines a slice. No subscriber or retry queue is added.
pub(crate) fn fund_original_page(
    retained: &super::RetainedBook,
    target: &OriginalPageTarget,
    bytes: usize,
    cursor: Option<OriginalPageCursor>,
) -> PageFunding {
    let mut guard = retained
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // A node whose terminal storage is not bound holds no entry (`install_native` refuses before
    // any effect): its book is empty, not refusing, so the notary's chain stays continuous.
    let Some(book) = guard.as_mut() else {
        return PageFunding::Empty(cursor.map_or(0, |held| held.upper));
    };
    let mut position = cursor.unwrap_or_else(|| OriginalPageCursor {
        last: None,
        upper: target.to_seq(),
    });
    let mut at = book.queue().receipt_from(position.last);
    for _ in 0..64 {
        let Some(item) = book.queue().staged_at(at) else {
            return PageFunding::Empty(position.upper);
        };
        if item.seq > position.upper {
            return PageFunding::Empty(position.upper);
        }
        #[cfg(test)]
        {
            book.examined += 1;
        }
        position.last = Some(item.seq);
        // Below the page's first line: an earlier page passed it (its delivery is complete before
        // this page is funded), so no page covers it any more. Decided, its entry unread.
        if item.seq < target.from_seq() {
            book.queue_mut().receipt_decided(at);
            at += 1;
            continue;
        }
        let Some(entry) = book.get_mut(item.class, item.key) else {
            return PageFunding::Refused(Some(position));
        };
        if let Some(fields) = original_fields(&mut entry.state) {
            if let Some(staged) = fields.staged {
                if target.covers(staged) {
                    if let Some(held) = fields.credit.as_ref() {
                        if held.len() < bytes {
                            return PageFunding::Refused(Some(position));
                        }
                        return PageFunding::Reserved(
                            fields.credit.take().expect("validated retained credit"),
                            position.upper,
                        );
                    }
                }
            }
        }
        at += 1;
    }
    PageFunding::Pending(position)
}

/// One delivery slice of the charged table for the original notary, over the retirement
/// pipeline's chain order (PERF-1 A): from the lines every earlier page decided and after its own
/// previous slice, while the line is within the page; it binds the receipt of each line the page
/// covers and decides every line it passes (no later page covers it). A page costs its lines.
pub(crate) fn deliver_original_page(
    retained: &super::RetainedBook,
    page: &OriginalPageReceipt,
    cursor: Option<OriginalPageCursor>,
) -> PageDelivery {
    let mut guard = retained
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // No terminal book: no entry to deliver to, the page completes.
    let Some(book) = guard.as_mut() else {
        return PageDelivery::Complete;
    };
    // The producer supplies its original captured horizon, even on first delivery.
    let Some(mut position) = cursor else {
        return PageDelivery::Refused;
    };
    let mut at = book.queue().receipt_from(position.last);
    for _ in 0..64 {
        let Some(item) = book.queue().staged_at(at) else {
            return PageDelivery::Complete;
        };
        if item.seq > position.upper {
            return PageDelivery::Complete;
        }
        #[cfg(test)]
        {
            book.examined += 1;
        }
        position.last = Some(item.seq);
        let Some(entry) = book.get_mut(item.class, item.key) else {
            return PageDelivery::Refused;
        };
        if let Some(fields) = original_fields(&mut entry.state) {
            if let Some(staged) = fields.staged {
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
        }
        book.queue_mut().receipt_decided(at);
        at += 1;
    }
    PageDelivery::Pending(position)
}

/// THE MONEY JOIN of one native entry's retirement, read under the entry lock: the facts an
/// admitted entry must hold before it may leave the Node book. An entry that was never admitted
/// holds no money and has nothing to join.
// THE SWITCH: the custody join is test-only until D2 deletes it with its tests.
#[cfg(test)]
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

#[cfg(test)]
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

/// M10 SW-A3, THE COLD-PATH MONEY JOIN (designer M10-SW-Q1 option 1): once the switch carries a
/// native unit's money in the batch, an admitted entry retires when the batch that holds its
/// unit's money tail is COMMITTED. The outbox line is the only thing ever re-sent, so nothing
/// after the commit can need the entry; before it, the entry stays (a tail handed off but not yet
/// committed is not a receipt). The fee rides the same tail, so no separate fee receipt joins.
///
/// Wired at SW in place of [`MoneyJoin`] in `join_native`:
/// `ColdMoneyJoin { admitted, tail_committed: admitted && native.ordinary.tail_committed() }`
/// (`NativeOrdinaryTerminalSlot::tail_committed`, set by `mark_tail_committed`). Test-only until
/// THE SWITCH: wired, one-way (the custody [`MoneyJoin`] goes with D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ColdMoneyJoin {
    /// The entry's terminal carries an admission: money was opened for it.
    pub(super) admitted: bool,
    /// The batch holding the unit's money tail is committed.
    pub(super) tail_committed: bool,
}

impl ColdMoneyJoin {
    /// Whether the money side lets the entry retire.
    pub(super) fn complete(self) -> bool {
        !self.admitted || self.tail_committed
    }
}

/// The adopted bound on candidates one native pulse examines, irrelevant entries included.
pub(crate) const NATIVE_PULSE_CANDIDATES: usize = 64;

/// The bytes one finished unit keeps charged to the process byte account while it waits for its
/// last joins, at most (PERF-1 B): its notary receipt retention, its ordinary terminal slot, its
/// rooms in the terminal book and the retirement pipeline, and whatever request credits its
/// custody still holds. After PERF-1 B this is all a slow notary can exhaust: retained units are
/// bounded by the Data byte share over this figure, never by `max_inbound` places. A ceiling, not
/// the exact figure: PERF-2 M2 reserves the exact sum as one credit at install and sizes it from
/// its counting allocator.
#[cfg(test)]
pub(crate) const RETAINED_UNIT_BYTES: usize = 16 * 1024;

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
    /// before its line exists. `Ok(false)` when the entry is not reachable (the Node is gone, the
    /// entry is another's, or its terminal is not elected): the caller then transfers the money
    /// alone, as before. `Err(TerminalStage)` when the entry was reached and its terminal stage
    /// was refused (no line staged): the unit's finish fails, and the entry keeps its exact
    /// custody for the Node pulse, which retries the same step.
    pub(crate) fn seal_ended(&self) -> Result<bool, InputError> {
        self.seal_ended_reading(|_| ())
            .map(|sealed| sealed.is_some())
    }

    /// [`Self::seal_ended`], then `read` over the line just staged, under the same entry lock:
    /// what the unit's sealed line holds, read once at its seal (its request-log record carries
    /// it). `Ok(None)` where `seal_ended` answers `Ok(false)`.
    pub(crate) fn seal_ended_reading<R>(
        &self,
        read: impl FnOnce(&busbar_kernel_audit::AuditInputs) -> R,
    ) -> Result<Option<R>, InputError> {
        let Some(node) = self.node.upgrade() else {
            return Ok(None);
        };
        let Some(durability) = node.book.get().cloned() else {
            return Ok(None);
        };
        let mut guard = node
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((native, queued, queue)) =
            native_queued(&mut guard, self.class, self.key, self.call)
                .filter(|(native, ..)| native.terminal.is_some())
        else {
            return Ok(None);
        };
        if !node.stage_terminal(&durability, native, queued, queue, self.item()) {
            return Err(InputError::TerminalStage);
        }
        // A staged entry holds its frozen line (`stage_terminal` stages only a frozen one).
        native
            .frozen
            .as_ref()
            .map(|frozen| read(frozen.inputs()))
            .map(Some)
            .ok_or(InputError::TerminalStage)
    }

    /// THE HAND-OVER FAILED (§12.27 step 3): the plane committed its 101 and the transport it was
    /// handed to did not adopt the connection (another protocol, not the upgraded answer's stream,
    /// or the adopting transport refused `begin`), so the caller was given no session. The two
    /// legs did not agree on what they were doing: the unit's terminal is elected
    /// `Failed(Route, HandoffMismatch)` now, before its settlement reads the cut delivery, and the
    /// first election stays (a later `delivered`/`unregistered` replaces nothing). Failed, not
    /// Refused: the unit was admitted and its plane ran, so what it ledgered is final and its one
    /// line states it. Electing twice is the same one election.
    pub(crate) fn handoff_mismatched(&self) -> Result<(), InputError> {
        self.with_native(|native| {
            native.freeze_terminal(
                Outcome::Failed(StepName::Route, ReasonCode::HandoffMismatch),
                false,
            )
        })
    }

    /// Output that never registered: W04's opaque carrier receipt (`carrier_retired`) plus the
    /// joined Task is the physical proof. No payload reached the client. `answered`: the answer the
    /// request was given once its head came (its status and timing) and the dials its walk made,
    /// recorded onto the unit's record-to-be before its line seals (`None`: no head came, nothing
    /// was answered). One answer, measured once: a delivery's readings, and a line already frozen,
    /// stay as they are.
    pub(crate) fn unregistered(
        &self,
        work_ran: bool,
        work_failed: bool,
        answered: Option<(super::Measured, u32)>,
    ) -> Result<(), InputError> {
        let outcome = if work_failed || !work_ran {
            Outcome::Failed(StepName::Route, ReasonCode::DestinationUnreachable)
        } else {
            Outcome::Aborted(Abort::Kernel {
                reason: ReasonCode::ClientGone,
            })
        };
        self.with_native(|native| {
            native.freeze_terminal(outcome, false)?;
            // Lock order Node entry -> post, as the seal takes them.
            if let Some((measured, attempts)) = answered {
                if !native.delivered && native.frozen.is_none() {
                    native.post.answered(self.key, measured, attempts);
                }
            }
            Ok(())
        })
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

    /// The chain seq of this unit's staged line, once staged.
    pub(super) fn staged_seq(&self) -> Option<u64> {
        self.staged.as_ref().map(|staged| staged.line().chain_seq)
    }

    /// The original money owner's report, borrowed from the transferred ordinary terminal.
    /// Lines are named by the Open's own meter classes; nothing is repriced or re-admitted.
    fn ordinary_report(&self) -> Option<super::Report> {
        let busbar_kernel::plane_driver::UsageView::Legacy {
            lane,
            attribution,
            usage,
        } = self.ordinary.ordinary_usage()?;
        let classes = self.ordinary.ordinary_classes()?;
        // The fee's one result: until every participant ended it is not known, and the line
        // waits for the next pulse rather than freeze a fee it cannot state.
        let (fee, fee_count) = self.ordinary.ordinary_fee()?;
        let fee_count = fee_count?;
        let mut usage_units = std::collections::BTreeMap::new();
        for (class, sum) in usage.by_class() {
            // A fee unit is the fee charged at admission, counted below, never a usage line.
            if fee.is_fee(class) {
                continue;
            }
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
            fee_count,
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

/// [`native_mut`], with the entry's retirement mark and the pipeline beside it.
fn native_queued(
    book: &mut Option<super::terminal_book::TerminalBook>,
    class: AdmissionClass,
    key: UnitKey,
    call: CallId,
) -> Option<(&mut NativeUnit, &mut Queued, &mut RetireQueue)> {
    let (entry, queue) = book.as_mut()?.get_mut_queued(class, key)?;
    if entry.call != call {
        return None;
    }
    let RetainedUnit { state, queued, .. } = entry;
    Some((state.native_mut()?, queued, queue))
}

/// Why the join of one staged entry did not retire it. (When every join held, the join answers
/// the entry it took out of the book: None when the removal found nothing.)
enum Unjoined {
    /// The entry is gone, or is another call's.
    Gone,
    /// A join still holds it: money, its carrier, or its terminal's own completion.
    Held,
}

/// A unit taken for its join, with the money owners its fee transfers resolve against.
type JoinOwner = (Item, Arc<NativeOrdinaryTerminalSlot>, PortBilling);

/// Where the journal marking of the chain order's front stopped.
enum JournalFront {
    /// Every staged line is marked confirmed.
    Marked,
    /// The lock hold's bound was reached with more to mark.
    More,
    /// The front line's run is not confirmed: the one to drive.
    Unconfirmed(crate::root::durability::NativeStagedAudit),
}

/// Mark, under the book's lock, at most the adopted 64 front lines of the chain order the
/// journal has confirmed (a read of the journal's watermark, no await).
fn journal_marks(book: &mut super::terminal_book::TerminalBook) -> JournalFront {
    for _ in 0..NATIVE_PULSE_CANDIDATES {
        let Some(item) = book.queue().journal_next() else {
            return JournalFront::Marked;
        };
        let unconfirmed = match book.get_mut(item.class, item.key) {
            Some(entry) if entry.call == item.call => match &mut entry.state {
                RetainedState::Native(native) => {
                    if !native.journal_confirmed
                        && native.staged.as_ref().is_some_and(
                            crate::root::durability::NativeStagedAudit::journal_applied,
                        )
                    {
                        native.journal_confirmed = true;
                    }
                    if native.journal_confirmed {
                        None
                    } else {
                        native.staged.clone()
                    }
                }
                #[cfg(test)]
                RetainedState::Original { staged, .. } => staged
                    .as_ref()
                    .filter(|staged| !staged.journal_applied())
                    .cloned(),
            },
            // Gone, or another's: nothing of it waits for the journal.
            _ => None,
        };
        match unconfirmed {
            None => book.queue_mut().journal_confirmed(),
            Some(staged) => return JournalFront::Unconfirmed(staged),
        }
    }
    JournalFront::More
}

/// Move at most the adopted 64 front units of the chain order decided on both chain joins (the
/// journal confirmed the line; every page that could cover it was delivered) to `joinable`.
fn promote(book: &mut super::terminal_book::TerminalBook) {
    for _ in 0..NATIVE_PULSE_CANDIDATES {
        let Some(item) = book.queue_mut().promote() else {
            return;
        };
        if let Some(entry) = book.get_mut(item.class, item.key) {
            entry.queued = Queued::Joinable;
        }
    }
}

/// The popped unit `item`, re-joined, out of the pipeline while its join runs; its money owners
/// when it holds its receipt. A line the notary passed without a receipt can never get one (no
/// later page covers it): the entry keeps its exact custody and no pass works for it again.
fn join_owner(book: &mut super::terminal_book::TerminalBook, item: Item) -> Option<JoinOwner> {
    let entry = book.get_mut(item.class, item.key)?;
    if entry.call != item.call {
        return None;
    }
    entry.queued = Queued::Out;
    let native = entry.state.native_mut()?;
    let receipted = native
        .staged
        .as_ref()
        .zip(native.original_receipt.as_ref())
        .is_some_and(|(staged, receipt)| receipt.confirms(staged));
    if !receipted {
        tracing::warn!(
            unit = item.key.get(),
            "native line passed by the notary without its receipt; custody retained"
        );
        return None;
    }
    Some((item, native.ordinary.clone(), native.billing.clone()))
}

impl Node {
    /// KEEP ONE AUDIT ROW IN ITS UNIT'S CUSTODY (PERF-1-AUDIT C.2): appended to the native entry
    /// of `key`, handed to the queue by its retirement (the fifth join). `Err(row)` when no native
    /// entry holds `key` (the unit already left the book, or is no native unit): the caller hands
    /// it to the queue's own hold, so does a book lock already held (a row written under the
    /// entry lock, on this thread or another): the row is never waited for and never dropped,
    /// and no caller can deadlock on it. Never waits on the audit queue.
    pub(crate) fn hold_unit_row(
        &self,
        key: UnitKey,
        row: busbar_kernel::audit::auditlog::UnitAuditRow,
    ) -> Result<(), busbar_kernel::audit::auditlog::UnitAuditRow> {
        let mut guard = match self.lost.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Err(row),
        };
        let Some(book) = guard.as_mut() else {
            return Err(row);
        };
        for class in [AdmissionClass::Data, AdmissionClass::Operator] {
            if let Some(native) = book
                .get_mut(class, key)
                .and_then(|entry| entry.state.native_mut())
            {
                native.audit_rows.push(row);
                return Ok(());
            }
        }
        Err(row)
    }

    /// The terminal book's lock, as a retirement pass takes it (counted under test: T-A2).
    fn retire_lock(&self) -> std::sync::MutexGuard<'_, Option<super::terminal_book::TerminalBook>> {
        #[cfg(test)]
        self.retire_locks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// ONE RETIREMENT PASS of the control runtime's upkeep (`LeaseTick`, on a journal pulse), over
    /// the retirement pipeline (PERF-1 A) instead of the book: the units whose end the pulse
    /// stages, the journal confirmations of the chain order's front, then the units both of
    /// whose chain joins hold. It touches a unit only when one of its joins changed; a held unit
    /// waiting for any join costs it nothing. The whole-book sweep stays the shutdown drain's.
    pub(crate) async fn drive_retire(&self) -> usize {
        self.retire_ended();
        self.retire_journal().await;
        self.retire_joined(false).await
    }

    /// The upkeep tick's pass: [`Self::drive_retire`], then the units money (or their carrier)
    /// held at their join, each re-examined once. A journal pulse never re-examines them.
    pub(crate) async fn drive_retire_tick(&self) -> usize {
        let retired = self.drive_retire().await;
        retired + self.retire_joined(true).await
    }

    /// Stage the units whose terminal was elected and whose worker did not stage their line, at
    /// most the adopted 64 per lock hold, each one there when the pass began. A refused stage
    /// keeps its exact custody and goes to the back, for the next pass.
    fn retire_ended(&self) {
        let Some(durability) = self.book.get().cloned() else {
            return;
        };
        let mut remaining = None;
        loop {
            let mut guard = self.retire_lock();
            let Some(book) = guard.as_mut() else {
                return;
            };
            let left = remaining.get_or_insert(book.queue().ended_len());
            if *left == 0 {
                return;
            }
            for _ in 0..NATIVE_PULSE_CANDIDATES {
                if *left == 0 {
                    break;
                }
                *left -= 1;
                let Some(item) = book.queue_mut().pop_ended() else {
                    *left = 0;
                    break;
                };
                let Some((entry, queue)) = book.get_mut_queued(item.class, item.key) else {
                    continue;
                };
                if entry.call != item.call || entry.queued != Queued::Ended {
                    continue;
                }
                entry.queued = Queued::Out;
                let RetainedUnit { state, queued, .. } = entry;
                let Some(native) = state.native_mut() else {
                    continue;
                };
                if !self.stage_terminal(&durability, native, queued, queue, item) {
                    queue.end(queued, item);
                }
            }
        }
    }

    /// Mark the staged lines the journal confirmed, from the front of the chain order. Where the
    /// front is not confirmed its run is driven ONCE, outside every lock (the group commit that
    /// confirms it confirms the lines staged with it), and the marking goes on: one await per
    /// group commit, never one per unit. A refused drive, or one after which the same front is
    /// still unconfirmed, ends the pass; the next pulse retries it.
    async fn retire_journal(&self) {
        let mut driven = None;
        loop {
            let front = {
                let mut guard = self.retire_lock();
                let Some(book) = guard.as_mut() else {
                    return;
                };
                journal_marks(book)
            };
            match front {
                JournalFront::Marked => return,
                JournalFront::More => {}
                JournalFront::Unconfirmed(staged) => {
                    if driven == Some(staged.line()) {
                        return;
                    }
                    driven = Some(staged.line());
                    #[cfg(test)]
                    self.retire_awaits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if staged.confirm_journal().await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Join the units both of whose chain joins hold (`joinable`, after the decided front of the
    /// chain order is moved there) or, on the tick (`awaiting`), the units money or their carrier
    /// held at their join: at most the adopted 64 per lock hold. Each unit's fee transfers
    /// resolve ONCE, outside every lock (after its journal confirmation, before its retirement),
    /// then the join block of the sweep, unchanged; a unit a join still holds waits in
    /// `awaiting` for the next tick.
    async fn retire_joined(&self, awaiting: bool) -> usize {
        let mut retired = 0;
        // The tick re-examines each unit held when it began once: a unit held again goes back.
        let mut remaining = None;
        loop {
            let mut owners: [Option<JoinOwner>; NATIVE_PULSE_CANDIDATES] =
                std::array::from_fn(|_| None);
            {
                let mut guard = self.retire_lock();
                let Some(book) = guard.as_mut() else {
                    return retired;
                };
                if !awaiting {
                    promote(book);
                }
                let left = remaining.get_or_insert(if awaiting {
                    book.queue().awaiting_len()
                } else {
                    usize::MAX
                });
                let mut popped = false;
                for owner in &mut owners {
                    if *left == 0 {
                        break;
                    }
                    *left -= 1;
                    let item = if awaiting {
                        book.queue_mut().pop_awaiting()
                    } else {
                        book.queue_mut().pop_joinable()
                    };
                    let Some(item) = item else {
                        break;
                    };
                    popped = true;
                    *owner = join_owner(book, item);
                }
                if !popped {
                    return retired;
                }
            }
            for (_, ordinary, billing) in owners.iter().flatten() {
                #[cfg(test)]
                self.retire_awaits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                billing.resolve_fee_transfers(ordinary).await;
            }
            let mut released = Vec::new();
            {
                let mut guard = self.retire_lock();
                for (item, ..) in owners.into_iter().flatten() {
                    match self.join_native(&mut guard, item.class, item.key, item.call) {
                        Ok(unit) => {
                            retired += 1;
                            released.push((item.key, unit));
                        }
                        Err(Unjoined::Held) => {
                            if let Some((_, queued, queue)) =
                                native_queued(&mut guard, item.class, item.key, item.call)
                            {
                                queue.await_money(queued, item);
                            }
                        }
                        Err(Unjoined::Gone) => {}
                    }
                }
            }
            // Releases happen after the book lock; the original facts retire with the entry.
            for (key, unit) in released {
                Self::release_retired(key, unit);
            }
        }
    }

    /// EVERY ORIGINAL JOIN of one staged entry, then the single retirement of this exact entry,
    /// under the book's lock: the join block both the pipeline and the sweep run.
    fn join_native(
        &self,
        guard: &mut Option<super::terminal_book::TerminalBook>,
        class: AdmissionClass,
        key: UnitKey,
        call: CallId,
    ) -> Result<Option<RetainedUnit>, Unjoined> {
        let Some(native) = native_mut(guard, class, key, call) else {
            return Err(Unjoined::Gone);
        };
        let Some(terminal) = native.terminal.as_ref() else {
            return Err(Unjoined::Held);
        };
        let admitted = terminal.admission().is_some();
        // THE SWITCH (A3, one-way): retire on the MONEY commit that holds the unit's tail.
        if admitted
            && !native.ordinary.tail_committed()
            && native.tail_handed.is_some_and(|handed| {
                handed < busbar_kernel::governance::batch::seam::committed_before()
            })
        {
            native.ordinary.mark_tail_committed();
        }
        let money = ColdMoneyJoin {
            admitted,
            tail_committed: admitted && native.ordinary.tail_committed(),
        }
        .complete();
        let notary = native
            .staged
            .as_ref()
            .zip(native.original_receipt.as_ref())
            .is_some_and(|(staged, receipt)| receipt.confirms(staged));
        if !(money && notary && native.journal_confirmed && native.physical_retired()) {
            return Err(Unjoined::Held);
        }
        // THE FIFTH JOIN (PERF-1-AUDIT C.2): the unit's own audit rows reach the admin audit queue
        // before it may leave the book. A full queue keeps the unit (and its rows) retained for the
        // next tick; nothing waits and nothing is dropped.
        if !native.audit_rows.transfer() {
            return Err(Unjoined::Held);
        }
        if native
            .terminal
            .as_mut()
            .is_none_or(|terminal| terminal.complete(&self.inflight, &self.gauge).is_err())
        {
            return Err(Unjoined::Held);
        }
        Ok(guard.as_mut().and_then(|book| book.remove(class, key)))
    }

    /// A retired entry's releases, after the book's lock: its original facts retire with it.
    fn release_retired(key: UnitKey, removed: Option<RetainedUnit>) {
        if let Some(RetainedUnit {
            state: RetainedState::Native(native),
            ..
        }) = removed
        {
            native.post.close(key);
            drop(native);
        }
    }

    /// One bounded native pulse driven by the retained process upkeep. It examines at most the
    /// adopted 64 candidates, resuming from `cursor` across pulses; no retry queue or timer.
    pub(crate) async fn drive_native(&self, cursor: &mut Option<u64>) -> usize {
        self.drive_native_through(cursor, u64::MAX).await
    }

    pub(super) async fn drive_native_through(&self, cursor: &mut Option<u64>, upper: u64) -> usize {
        let mut candidates = [None; NATIVE_PULSE_CANDIDATES];
        {
            let guard = self.retire_lock();
            let Some(book) = guard.as_ref() else {
                return 0;
            };
            for candidate in &mut candidates {
                let Some((class, key)) = book.next(*cursor, upper) else {
                    *cursor = None;
                    break;
                };
                *cursor = Some(key.get());
                if let Some(entry) = book.get(class, key) {
                    if matches!(&entry.state, RetainedState::Native(native) if native.terminal.is_some())
                    {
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
        // Stage every candidate's terminal and audit line first (synchronous, under the entry
        // lock): the journal then holds the whole pulse as pending runs, and the first confirm
        // commits them as ONE group instead of one commit per entry.
        let mut staged = [None; NATIVE_PULSE_CANDIDATES];
        for (slot, candidate) in staged.iter_mut().zip(candidates) {
            if let Some((class, key, call)) = candidate {
                if self.stage_native(&durability, class, key, call) {
                    *slot = Some((class, key, call));
                }
            }
        }
        let mut retired = 0;
        for (class, key, call) in staged.into_iter().flatten() {
            if self.advance_native(class, key, call).await {
                retired += 1;
            }
        }
        retired
    }

    /// ONE SWEEP OF THE BOOK (SPEED-CHATCAP): bounded pulses from `cursor` until the cursor
    /// passes the book's end, at most enough of them to cover every entry the book held when the
    /// sweep began (plus one, for a resumed cursor). Each pulse still examines at most the adopted
    /// 64 candidates under its own lock; the sweep only chains them, so one tick or one wake
    /// retires every entry that is ready. A single pulse a tick retired at most 64 finished
    /// calls a second, each holding its request's admission until then: a faster caller filled
    /// the data listeners' places with finished calls and was answered 503 "at capacity".
    pub(crate) async fn drive_native_sweep(&self, cursor: &mut Option<u64>) -> usize {
        let (upper, count) = {
            let guard = self
                .lost
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(book) = guard.as_ref() else {
                *cursor = None;
                return 0;
            };
            (book.max_key(), book.len())
        };
        let pulses = count.div_ceil(NATIVE_PULSE_CANDIDATES).saturating_add(1);
        let mut retired = 0;
        for _ in 0..pulses {
            retired += self.drive_native_through(cursor, upper).await;
            if cursor.is_none() {
                break;
            }
        }
        retired
    }

    /// The process upkeep's native sweep, continued by the shutdown drain from its request phase
    /// until `stop`: one sweep of the installed native entries per pass, an idle interval after a
    /// pass that retired nothing. A sweep already begun runs to its end (no native write is
    /// dropped mid-way). The drain adopts the handle and joins it under its cut (R16).
    pub(crate) fn spawn_native_upkeep(
        self: &Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            let mut cursor = None;
            while !*stop.borrow_and_update() {
                let retired = node.drive_native_sweep(&mut cursor).await;
                if retired == 0 {
                    tokio::select! {
                        changed = stop.changed() => {
                            if changed.is_err() {
                                return;
                            }
                        }
                        () = tokio::time::sleep(busbar_kernel::governance::DRAIN_PASS_IDLE) => {}
                    }
                }
            }
        })
    }

    /// THE UNIT'S END, UNDER ITS ENTRY LOCK: the elected terminal's money transfer, then the
    /// unit's one audit line frozen and staged, and the line's evidence noted on the unit's
    /// checkpoint (SHUTDOWN-HANG F1a). The transfer makes the checkpoint terminal; the line is
    /// staged in the same synchronous step, so it exists before the checkpoint is judged. `true`
    /// once the line is staged. Every failure leaves the entry's exact custody for the next pulse.
    /// The line just staged joins the retirement pipeline's chain order (PERF-1 A).
    fn stage_terminal(
        &self,
        durability: &Arc<std::sync::Mutex<crate::root::durability::Durability>>,
        native: &mut NativeUnit,
        queued: &mut Queued,
        queue: &mut RetireQueue,
        item: Item,
    ) -> bool {
        let key = item.key;
        let was_staged = native.staged.is_some();
        let Some(terminal) = native.terminal.as_ref() else {
            return false;
        };
        let admitted = terminal.admission().is_some();
        if admitted {
            // Lock order Node entry -> slot -> money -> checkpoint. Failure retains intent.
            // THE SWITCH (A4): an Err means the unit's money was NOT carried. It is money/SWA-A4's
            // arm (BUSBAR-8034 MONEY_RESULT_REFUSED + busbar_money_results_refused_total{site});
            // RULING (designer 1, condition 3): a DETERMINISTIC accrual refusal retires the unit,
            // coded and counted, never installed for ever. NEEDS: that disposition at SWA-A4's arm.
            let result = native.billing.drive_ordinary_terminal(&native.ordinary);
            crate::root::money_result::money_result(
                &crate::root::money_result::SITE_NODE_STAGE,
                key,
                native.ordinary.money_refusals_logged(),
                &result,
            );
            if let Ok(true) = result {
                native
                    .tail_handed
                    .get_or_insert_with(busbar_kernel::governance::batch::seam::generation);
            }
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
        }
        if !was_staged {
            if let Some(seq) = native.staged_seq() {
                queue.stage(queued, Item { seq, ..item });
            }
        }
        true
    }

    /// Money transfer, frozen inputs and journal stage of one original entry: synchronous, under
    /// its entry lock. `true` once the entry's audit line is staged.
    fn stage_native(
        &self,
        durability: &Arc<std::sync::Mutex<crate::root::durability::Durability>>,
        class: AdmissionClass,
        key: UnitKey,
        call: CallId,
    ) -> bool {
        let mut guard = self.retire_lock();
        let Some((native, queued, queue)) = native_queued(&mut guard, class, key, call) else {
            return false;
        };
        let item = Item {
            class,
            key,
            call,
            seq: 0,
        };
        self.stage_terminal(durability, native, queued, queue, item)
    }

    /// Advance one STAGED original entry. Every failure leaves it installed with its exact
    /// custody; it is rejoined by class, key and original call after each unlocked step.
    async fn advance_native(&self, class: AdmissionClass, key: UnitKey, call: CallId) -> bool {
        let unconfirmed = {
            let mut guard = self.retire_lock();
            let Some(native) = native_mut(&mut guard, class, key, call) else {
                return false;
            };
            if native.journal_confirmed {
                None
            } else {
                native.staged.clone()
            }
        };
        // Drive only the retained original journal run, outside every lock.
        if let Some(staged) = unconfirmed {
            #[cfg(test)]
            self.retire_awaits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if staged.confirm_journal().await.is_err() {
                return false;
            }
            let mut guard = self.retire_lock();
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
        // Whether a receipt can still arrive: a stopped, exited or invalidated notary delivers none
        // (the shutdown drain's case), and then fees resolve as before, receipt or not.
        let receipts_live = self.book.get().is_some_and(|book| {
            book.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .head
                .original_ready()
                .is_some()
        });
        // Transferred fee obligations resolve against their exact pinned owners, outside locks.
        let money_owner = {
            let mut guard = self.retire_lock();
            let Some(native) = native_mut(&mut guard, class, key, call) else {
                return false;
            };
            // PERF-1b: the notary's original receipt is a join this entry cannot retire without,
            // and nothing this sweep does produces it. Until it arrives the entry is left exactly
            // as it is, before any awaited money work: a sweep then costs a lock per waiting entry,
            // not a fee resolution per held entry. Its fee transfers resolve on the first sweep
            // after the receipt, still after its journal confirmation and before its retirement.
            let receipted = native
                .staged
                .as_ref()
                .zip(native.original_receipt.as_ref())
                .is_some_and(|(staged, receipt)| receipt.confirms(staged));
            if receipts_live && !receipted {
                return false;
            }
            #[cfg(test)]
            if native.original_receipt.is_none() {
                self.fees_resolved_unreceipted
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            (native.ordinary.clone(), native.billing.clone())
        };
        #[cfg(test)]
        self.retire_awaits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        money_owner.1.resolve_fee_transfers(&money_owner.0).await;
        // Every original join, then the single retirement of this exact entry.
        let removed = {
            let mut guard = self.retire_lock();
            match self.join_native(&mut guard, class, key, call) {
                Ok(removed) => removed,
                Err(Unjoined::Gone | Unjoined::Held) => return false,
            }
        };
        // Releases happen after the book lock; the original facts retire with the entry.
        Self::release_retired(key, removed);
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
                queued: super::super::retire_queue::Queued::Out,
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

        /// Retained entries the notary's funding and delivery slices examined so far.
        pub(crate) fn examined(&self) -> u64 {
            self.book
                .lock()
                .unwrap()
                .as_ref()
                .map_or(0, |book| book.examined)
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
