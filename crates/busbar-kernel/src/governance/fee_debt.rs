// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Original native fee debt receipt (FEE-DEBT r1, d0c0f410). The existing budget flusher is the
//! only executor; this module holds its private capture evidence and the nonparticipating
//! observer a native ordinary admission funds before its first charge.
//!
//! Applied proves inclusion of an original mutation in the original aggregate flush lineage; it
//! never asserts a separate ledger row per request. CancelledBeforeSend is only the no-write
//! result of an immutable capture whose exact plain and dated debt was neutral. Neither is ever
//! inferred from a current cell read, a finished flag, or an equal bucket/window elsewhere.

use std::alloc::Layout;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use busbar_contract::kept::Text;
use busbar_contract::storage::{StorageCredit, StorageSource};

/// The adopted bound on candidate entries one association slice examines.
pub const ASSOCIATION_CANDIDATES: usize = 64;

/// The bounded number of distinct captures one target can wait on at once. A target that would
/// need more reports Unresolved; no dependency is ever erased to fit.
const CAPTURES_PER_TARGET: usize = 4;

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Per-GovState producer identity. Cell incarnations are minted here, never accepted from callers.
#[derive(Default)]
pub(crate) struct FeeDebtProducer {
    identity: Arc<()>,
    incarnations: AtomicU64,
    /// The trusted observer owner, given when the GovState is built
    /// ([`super::GovState::with_fee_debt_owner`]) and never replaced. Held weakly: no strong
    /// Node reference.
    pub(super) association: Option<Weak<dyn FeeDebtAssociate>>,
}

impl FeeDebtProducer {
    /// A distinct nonzero incarnation for one installed cell; exhaustion refuses.
    pub(crate) fn next_incarnation(&self) -> Option<u64> {
        self.incarnations
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?
            .checked_add(1)
    }

    fn owner(&self) -> Option<Arc<dyn FeeDebtAssociate>> {
        self.association.as_ref()?.upgrade()
    }

    /// Offer one capture to every retained observer, slice by slice. Called by the flusher after
    /// releasing all budget, money and checkpoint locks. The flight retains the capture and its
    /// cursor, so an interrupted association resumes rather than restarting or losing evidence.
    /// Without a bound owner (or after it is destroyed) no live observer can exist.
    pub(crate) fn associate(&self, capture: &Arc<FeeCapture>) {
        let Some(owner) = self.owner() else {
            locked(&capture.association).complete = true;
            return;
        };
        loop {
            let cursor = {
                let association = locked(&capture.association);
                if association.complete {
                    return;
                }
                association.cursor
            };
            let next = owner.associate(capture, cursor);
            let mut association = locked(&capture.association);
            match next {
                FeeAssociation::Complete => {
                    association.complete = true;
                    return;
                }
                FeeAssociation::Pending(cursor) => {
                    let valid = cursor.upper == association.cursor.upper.or(cursor.upper)
                        && cursor.last > association.cursor.last;
                    if !valid {
                        // A non-progressing or horizon-changing owner cannot be trusted to
                        // finish; the capture stays unassociated and its targets unresolved.
                        return;
                    }
                    association.cursor = cursor;
                }
            }
        }
    }
}

/// The finite horizon cursor of one capture's association, retained by its flight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeeCursor {
    pub last: Option<u64>,
    pub upper: Option<u64>,
}

pub enum FeeAssociation {
    Pending(FeeCursor),
    Complete,
}

/// The trusted original observer owner (the Node terminal book), given when the GovState is built. One
/// call examines at most [`ASSOCIATION_CANDIDATES`] entries, never performs Store I/O, and is
/// never entered while a budget, money or checkpoint lock is held.
pub trait FeeDebtAssociate: Send + Sync {
    fn associate(&self, capture: &Arc<FeeCapture>, cursor: FeeCursor) -> FeeAssociation;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptureOutcome {
    Pending,
    Applied,
    CancelledBeforeSend,
    /// The flight moved part of this debt back to the original cell: a later capture of the
    /// same original target must consume this witness once.
    Deferred,
    /// An absorbed negative moved into its exact retained recovery owner. Applied only once that
    /// owner's own raw operation and handoff graph reach their settled proof.
    Transferred,
    Unresolved,
}

/// Opaque move-only identity of the exact owner an absorbed fee obligation transferred to. While
/// held it pins that recovery-book entry so its settled proof cannot be forgotten.
struct FeeDebtTransfer {
    operation_id: [u8; 16],
    revision: u64,
    body: [u8; 32],
    // The same capture also reparked a residual: after the owner settles, this capture still
    // waits for the next original capture to consume its deferred witness.
    deferred: bool,
}

#[derive(Default)]
struct Association {
    cursor: FeeCursor,
    complete: bool,
}

/// Immutable original capture evidence frozen under the source cell lock and retained by the
/// existing flight until it is associated and resolved.
pub struct FeeCapture {
    identity: Arc<()>,
    /// The bucket, by the budget map's own key: shared, not copied.
    bucket: busbar_contract::kept::Text,
    incarnation: u64,
    window: u64,
    cut: u64,
    no_write: bool,
    outcome: Mutex<CaptureOutcome>,
    association: Mutex<Association>,
    transfer: Mutex<Option<FeeDebtTransfer>>,
    /// The next original capture of the same cell and window, frozen over the residual this
    /// capture reparked: it consumes this capture's deferred witness once. Set by the flusher under
    /// the cell lock when it freezes that capture, so it exists before or after this one finishes.
    successor: std::sync::OnceLock<Arc<FeeCapture>>,
}

impl FeeCapture {
    pub(crate) fn frozen(
        producer: &FeeDebtProducer,
        bucket: &busbar_contract::kept::Text,
        incarnation: u64,
        window: u64,
        cut: u64,
        no_write: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity: producer.identity.clone(),
            bucket: bucket.clone(),
            incarnation,
            window,
            cut,
            no_write,
            outcome: Mutex::new(CaptureOutcome::Pending),
            association: Mutex::new(Association::default()),
            transfer: Mutex::new(None),
            successor: std::sync::OnceLock::new(),
        })
    }

    /// The flusher froze `next` over the residual this capture reparked into its cell: `next`
    /// consumes this capture's deferred witness. Set once; a second link is never made.
    pub(crate) fn defer_to(&self, next: &Arc<FeeCapture>) {
        self.successor.get_or_init(|| next.clone());
    }

    pub(crate) fn associated(&self) -> bool {
        locked(&self.association).complete
    }

    /// The existing flusher's terminal result for this capture. Only called once the original
    /// flight has finished its own custody; an unassociated capture can never publish.
    pub(crate) fn finish(&self, applied: bool, deferred: bool) {
        let mut outcome = locked(&self.outcome);
        if *outcome != CaptureOutcome::Pending {
            return;
        }
        *outcome = if !self.associated() || !applied {
            CaptureOutcome::Unresolved
        } else if self.no_write {
            CaptureOutcome::CancelledBeforeSend
        } else if deferred {
            CaptureOutcome::Deferred
        } else {
            CaptureOutcome::Applied
        };
    }

    /// Finish an associated capture whose absorbed part moved into an existing recovery owner.
    /// The caller has already pinned that exact owner (operation, revision, body); a capture
    /// that cannot be associated or whose own child is unproven stays Unresolved.
    pub(crate) fn finish_transferred(
        &self,
        child_applied: bool,
        deferred: bool,
        operation_id: [u8; 16],
        revision: u64,
        body: [u8; 32],
    ) -> bool {
        let mut outcome = locked(&self.outcome);
        if *outcome != CaptureOutcome::Pending
            || !self.associated()
            || !child_applied
            || self.no_write
        {
            if *outcome == CaptureOutcome::Pending {
                *outcome = CaptureOutcome::Unresolved;
            }
            return false;
        }
        *locked(&self.transfer) = Some(FeeDebtTransfer {
            operation_id,
            revision,
            body,
            deferred,
        });
        *outcome = CaptureOutcome::Transferred;
        true
    }

    /// The exact owner a transferred capture waits on.
    pub(crate) fn transfer_owner(&self) -> Option<([u8; 16], u64, [u8; 32])> {
        if self.outcome() != CaptureOutcome::Transferred {
            return None;
        }
        locked(&self.transfer)
            .as_ref()
            .map(|transfer| (transfer.operation_id, transfer.revision, transfer.body))
    }

    /// The last holder of an unresolved transfer is going away: retire its pin once. The
    /// capture becomes Unresolved; it never becomes Applied by abandonment.
    fn abandon_transfer(&self) -> Option<[u8; 16]> {
        let mut outcome = locked(&self.outcome);
        let transfer = locked(&self.transfer).take()?;
        *outcome = CaptureOutcome::Unresolved;
        Some(transfer.operation_id)
    }

    /// The owner reached its settled proof: consume the transfer once. Returns the pinned
    /// operation for its single release.
    pub(crate) fn settle_transfer(&self) -> Option<[u8; 16]> {
        let mut outcome = locked(&self.outcome);
        if *outcome != CaptureOutcome::Transferred {
            return None;
        }
        let transfer = locked(&self.transfer).take()?;
        *outcome = if transfer.deferred {
            CaptureOutcome::Deferred
        } else {
            CaptureOutcome::Applied
        };
        Some(transfer.operation_id)
    }

    fn outcome(&self) -> CaptureOutcome {
        *locked(&self.outcome)
    }

    /// This capture's outcome, a deferred witness followed to the capture that consumed it. A
    /// witness not yet consumed stays Deferred.
    fn resolved(self: &Arc<Self>) -> CaptureOutcome {
        let mut capture = self;
        loop {
            let outcome = capture.outcome();
            match (outcome, capture.successor.get()) {
                (CaptureOutcome::Deferred, Some(next)) => capture = next,
                _ => return outcome,
            }
        }
    }
}

/// One original bucket leg actually charged by the observed admission.
struct Target {
    // The chain's shared name for the leg: refund hooks name the charged leg by sharing it.
    bucket: Text,
    incarnation: u64,
    window: Option<u64>,
    first: u64,
    last: u64,
    covered: u64,
    captures: [Option<Arc<FeeCapture>>; CAPTURES_PER_TARGET],
    /// How many leading `captures` slots are filled: slots fill in order and are never emptied, so
    /// the next free slot is this index.
    filled: usize,
    unresolved: bool,
}

impl Target {
    fn matches(&self, identity: &Arc<()>, capture: &FeeCapture) -> bool {
        Arc::ptr_eq(identity, &capture.identity)
            && self.incarnation != 0
            && self.incarnation == capture.incarnation
            && self.window == Some(capture.window)
            && *self.bucket == *capture.bucket
    }

    fn offer(&mut self, capture: &Arc<FeeCapture>) {
        // Membership: an uncovered original marker existed in the source before this cut. Every
        // marker at or below a cut is published under the cell lock before that cut is frozen, so
        // `covered` is the greatest held cut: a capture already held is refused here, and the
        // capture that consumes a held deferred witness is reached through that witness's link.
        if capture.cut < self.first || self.last <= self.covered || self.covered >= capture.cut {
            return;
        }
        match self.captures.get_mut(self.filled) {
            Some(slot) => {
                *slot = Some(capture.clone());
                self.filled += 1;
                self.covered = capture.cut;
            }
            None => self.unresolved = true,
        }
    }

    fn status(&self) -> TargetStatus {
        if self.unresolved {
            return TargetStatus::Unresolved;
        }
        if self.incarnation == 0 || self.last == 0 || self.last > self.covered {
            return TargetStatus::Pending;
        }
        let mut applied = false;
        for capture in self.captures.iter().flatten() {
            match capture.resolved() {
                CaptureOutcome::Applied => applied = true,
                CaptureOutcome::CancelledBeforeSend => {}
                CaptureOutcome::Pending
                | CaptureOutcome::Deferred
                | CaptureOutcome::Transferred => return TargetStatus::Pending,
                CaptureOutcome::Unresolved => return TargetStatus::Unresolved,
            }
        }
        if applied {
            TargetStatus::Applied
        } else {
            TargetStatus::CancelledBeforeSend
        }
    }
}

enum TargetStatus {
    Pending,
    Applied,
    CancelledBeforeSend,
    Unresolved,
}

/// The whole original target set's typed receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeDebtReceipt {
    pub applied: u16,
    pub cancelled_before_send: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeDebtStatus {
    Pending,
    Complete(FeeDebtReceipt),
    /// Original custody remains; this observer can never publish a receipt.
    Unresolved,
}

/// Why an observed admission refused before any effect.
#[derive(Debug)]
pub enum FeeDebtRefusal {
    Capacity,
    Identity,
}

struct ObserverState {
    prepared: bool,
    targets: Vec<Target>,
    unresolved: bool,
    // Charged target backing; dropped after the targets themselves.
    credit: Option<StorageCredit>,
}

/// Private nonparticipating observer funded before the original native money admission. It
/// holds no FeeParticipation child, grant, or strong Node/GovState reference.
pub struct FeeDebtObserver {
    identity: Arc<()>,
    gov: Weak<super::GovState>,
    source: StorageSource,
    state: Mutex<ObserverState>,
    _credit: StorageCredit,
}

impl FeeDebtObserver {
    /// Fund the observer payload from the original request source before admission.
    pub(crate) fn reserve(
        gov: &Arc<super::GovState>,
        source: &StorageSource,
    ) -> Result<Arc<Self>, FeeDebtRefusal> {
        let credit = source
            .try_reserve(Layout::new::<Self>().size())
            .map_err(|_| FeeDebtRefusal::Capacity)?;
        Ok(Arc::new(Self {
            identity: gov.fee_debt.identity.clone(),
            gov: Arc::downgrade(gov),
            source: source.clone(),
            state: Mutex::new(ObserverState {
                prepared: false,
                targets: Vec::new(),
                unresolved: false,
                credit: None,
            }),
            _credit: credit,
        }))
    }

    /// Reserve one fixed target slot per original bucket leg, plus its identifier bytes, before
    /// the first mutation. Refusal leaves the admission gate closed.
    pub(crate) fn prepare(
        &self,
        gov: &super::GovState,
        buckets: impl Iterator<Item = Text> + Clone,
    ) -> Result<(), FeeDebtRefusal> {
        if !Arc::ptr_eq(&self.identity, &gov.fee_debt.identity) {
            return Err(FeeDebtRefusal::Identity);
        }
        let mut state = locked(&self.state);
        if state.prepared {
            return Err(FeeDebtRefusal::Identity);
        }
        let count = buckets.clone().count();
        let names = buckets
            .clone()
            .try_fold(0usize, |sum, bucket| {
                // Each shared identifier carries its strong and weak counts.
                sum.checked_add(bucket.len())?
                    .checked_add(Layout::new::<[usize; 2]>().size())
            })
            .ok_or(FeeDebtRefusal::Capacity)?;
        let bytes = Layout::array::<Target>(count)
            .map_err(|_| FeeDebtRefusal::Capacity)?
            .size()
            .checked_add(names)
            .ok_or(FeeDebtRefusal::Capacity)?;
        let credit = self
            .source
            .try_reserve(bytes)
            .map_err(|_| FeeDebtRefusal::Capacity)?;
        if state.targets.try_reserve_exact(count).is_err() {
            return Err(FeeDebtRefusal::Capacity);
        }
        for bucket in buckets {
            state.targets.push(Target {
                bucket,
                incarnation: 0,
                window: None,
                first: 0,
                last: 0,
                covered: 0,
                captures: Default::default(),
                filled: 0,
                unresolved: false,
            });
        }
        state.credit = Some(credit);
        state.prepared = true;
        Ok(())
    }

    /// Publish one original mutation marker. Called under the SAME budget shard lock as the
    /// mutation it records; performs only local field updates and allocates nothing.
    pub(crate) fn mark(&self, leg: usize, bucket: &str, incarnation: u64, window: u64, seq: u64) {
        let mut state = locked(&self.state);
        let Some(target) = state.targets.get_mut(leg) else {
            state.unresolved = true;
            return;
        };
        if *target.bucket != *bucket
            || (target.incarnation != 0 && target.incarnation != incarnation)
            || target.window.is_some_and(|held| held != window)
            || seq <= target.last
        {
            target.unresolved = true;
            return;
        }
        target.incarnation = incarnation;
        target.window = Some(window);
        if target.first == 0 {
            target.first = seq;
        }
        target.last = seq;
    }

    /// A refund hook found no original cell or a different target than the one charged.
    pub(crate) fn unresolved(&self) {
        locked(&self.state).unresolved = true;
    }

    /// The leg index of an original (bucket, window) target, for refund markers.
    pub(crate) fn leg(&self, bucket: &str, window: u64) -> Option<usize> {
        locked(&self.state)
            .targets
            .iter()
            .position(|target| *target.bucket == *bucket && target.window == Some(window))
    }

    /// Associate one original capture with every matching target of this observer.
    pub fn offer(&self, capture: &Arc<FeeCapture>) {
        let mut state = locked(&self.state);
        for target in &mut state.targets {
            if target.matches(&self.identity, capture) {
                target.offer(capture);
            }
        }
    }

    /// The n-th original charged leg: (bucket, window, cell incarnation). No allocation.
    pub(crate) fn charged_leg(&self, leg: usize) -> Option<(Text, Option<u64>, u64)> {
        let state = locked(&self.state);
        let target = state.targets.get(leg)?;
        Some((target.bucket.clone(), target.window, target.incarnation))
    }

    /// The n-th retained capture waiting on a transferred owner; no allocation.
    pub(crate) fn transferred(&self, mut index: usize) -> Option<Arc<FeeCapture>> {
        let state = locked(&self.state);
        for held in state
            .targets
            .iter()
            .flat_map(|target| target.captures.iter().flatten())
        {
            // A witness's successor is part of this target's evidence: its transfer too.
            let mut link = Some(held);
            while let Some(capture) = link {
                if capture.transfer_owner().is_some() {
                    if index == 0 {
                        return Some(capture.clone());
                    }
                    index -= 1;
                }
                link = capture.successor.get();
            }
        }
        None
    }

    /// The whole original target set: Complete only when every target is Applied or honestly
    /// CancelledBeforeSend.
    pub fn status(&self) -> FeeDebtStatus {
        let state = locked(&self.state);
        if state.unresolved {
            return FeeDebtStatus::Unresolved;
        }
        if !state.prepared {
            return FeeDebtStatus::Pending;
        }
        // THE SWITCH (C2): no flush capture ever arrives (the shared cells are not written); every
        // charged target's fee left in a money tail when it was applied (the admission's own tail,
        // or its release tail), so the original target set is complete. Whether that tail is
        // COMMITTED is the native entry's retire rule (designer M10-SW-Q1), not this receipt's.
        if crate::governance::batch::seam::building() {
            let applied = u16::try_from(state.targets.len()).unwrap_or(u16::MAX);
            return FeeDebtStatus::Complete(FeeDebtReceipt {
                applied,
                cancelled_before_send: 0,
            });
        }
        let mut receipt = FeeDebtReceipt {
            applied: 0,
            cancelled_before_send: 0,
        };
        for target in &state.targets {
            match target.status() {
                TargetStatus::Pending => return FeeDebtStatus::Pending,
                TargetStatus::Unresolved => return FeeDebtStatus::Unresolved,
                TargetStatus::Applied => receipt.applied = receipt.applied.saturating_add(1),
                TargetStatus::CancelledBeforeSend => {
                    receipt.cancelled_before_send = receipt.cancelled_before_send.saturating_add(1);
                }
            }
        }
        FeeDebtStatus::Complete(receipt)
    }
}

impl Drop for FeeDebtObserver {
    /// Release this observer's eviction obligations on the exact original cells.
    fn drop(&mut self) {
        let Some(gov) = self.gov.upgrade() else {
            return;
        };
        // The observer is going away: its targets are moved out and retired one by one (their
        // backing credit, a later field, still drops after them).
        let targets = std::mem::take(
            &mut self
                .state
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .targets,
        );
        for target in targets {
            if target.incarnation != 0 {
                gov.release_fee_obligation(&target.bucket, target.incarnation);
            }
            for capture in target.captures.iter().flatten() {
                // Only the last holder retires a pin; a shared capture keeps it for its peers. A
                // successor held only by the link of a witness retired here is retired with it.
                let mut link = Some(capture);
                while let Some(held) = link.filter(|held| Arc::strong_count(*held) == 1) {
                    if let Some(operation) = held.abandon_transfer() {
                        gov.fee_release(operation);
                    }
                    link = held.successor.get();
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/fee_debt_tests.rs"]
mod tests;

/// Why an observed native admission refused before effects.
#[derive(Debug)]
pub enum ObservedAdmission {
    Blocked(super::LimitBlocked),
    Observer(FeeDebtRefusal),
}
