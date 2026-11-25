// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryKind {
    Usage,
    Metering,
    Correction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    Intent,
    Applied,
    ConditionConflict,
    LandedUnknown,
    VerdictLanded,
    VerdictNotLanded,
    Settled,
}

/// An immutable, versioned custody transition. The payload contains raw operation
/// and dependency facts, never a derived price or credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryEvent {
    pub operation_id: [u8; 16],
    pub revision: u64,
    pub previous_event: Option<[u8; 32]>,
    pub kind: RecoveryKind,
    pub body_fingerprint: [u8; 32],
    pub state: RecoveryState,
    pub first_sent_at_ms: Option<u64>,
    pub payload: Vec<u8>,
}

pub use crate::off_path::governance::recovery::RecoverySink;

/// One flush batch's keyed receipt answers, by operation (R0b).
type KeyedBatch =
    std::collections::HashMap<[u8; 16], crate::off_path::governance::recovery::KeyedSelection>;

/// R0 (SETTLE-THROUGHPUT, designer ruling 2026-11-24): one flush batch's receipt-restore
/// snapshot. R0b (loop 40085): it reads the stored selection of the batch's own live terminal
/// operations only, by key ([`RecoverySink::replay_selections_of`]), lazily, on the first
/// operation that needs it, and every later operation of the batch is looked up in it. Its cost
/// is O(batch), whatever the number of heads in the Store; R0's one full replay per batch scanned
/// and verified every head, so a batch slowed as the backlog grew.
///
/// Binding conditions, and where each is held:
/// 1. Built by `flush_unit_batch` alone (which runs only under the `flushing` lock), before the
///    batch's first keep, and dropped before that keep: it never outlives the batch and is never
///    shared across passes or flushers. A crash between the read and the apply loses only RAM.
/// 2. Only a root Intent (revision 0, no predecessor) is looked up, once per batch; no keep runs
///    while it lives, so no lookup depends on a keep made earlier in the same batch. An operation
///    the batch's read did not cover is read alone, by key, before any keep.
/// 3. It is only a hint. The keep that follows still carries its own head predicate (Absent for a
///    new Intent, Exact otherwise); an operation whose keep then fails takes the full
///    per-operation read. A failed batch read falls back to the full read per operation.
/// 4. Per operation the keyed read answers exactly as `replay_selections` does: an absent head is
///    no selection, this node's head is walked and verified by the same calls. An operation
///    another node owns, or one this node retains an adoption of, is answered `Replay`: the
///    replay's adoption may move it, so it takes the full per-operation restore (with the
///    replay's adoption side effects) exactly as before. The keyed read adopts nothing. An
///    operation it publishes is restored as selected, never staged as a new Intent, so it is
///    never marked sent here.
/// 5. A recovered (or not sealed here) unit never uses it: its operations take the full restore.
#[derive(Default)]
pub(crate) struct UnitReceiptSnapshot {
    /// The batch's live terminal initials, read together on the first lookup.
    wanted: Vec<RecoveryEvent>,
    /// `None`: not taken yet. `Some(None)`: the batch read failed.
    taken: Option<Option<KeyedBatch>>,
    /// Operations already looked up in this snapshot.
    seen: std::collections::HashSet<[u8; 16]>,
}

impl UnitReceiptSnapshot {
    /// The snapshot of one flush batch whose live terminal operations (this process sealed them)
    /// are `initials`: their heads are read together, by key, on the first lookup.
    pub(crate) fn of_batch(initials: impl IntoIterator<Item = RecoveryEvent>) -> Self {
        Self {
            wanted: initials.into_iter().collect(),
            ..Self::default()
        }
    }
}

/// A summary issued only after the sink has verified the full CURRENT selected
/// predecessor chain. Keeping its endpoints does not replace that Store proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySelection {
    pub initial: RecoveryEvent,
    pub selected: RecoveryEvent,
}

impl RecoverySelection {
    fn validate_identity(&self) -> Result<(), RecoveryError> {
        self.initial.follows(None)?;
        if self.initial.operation_id != self.selected.operation_id
            || self.initial.kind != self.selected.kind
            || self.initial.body_fingerprint != self.selected.body_fingerprint
            || self.initial.first_sent_at_ms != self.selected.first_sent_at_ms
            || (self.selected.revision == 0 && self.selected != self.initial)
            || (self.selected.revision > 0 && self.selected.previous_event.is_none())
        {
            return Err(RecoveryError::Invalid(
                "verified recovery selection has inconsistent endpoint identity".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryInspection {
    pub owner_node: u64,
    pub event: RecoveryEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryVerdict {
    Landed,
    NotLanded,
}

/// RESOLVE-EVIDENCE: the one refusal a not-landed verdict meets when the ledger cannot prove the
/// operation never applied. It rides [`RecoveryError::Conflict`] unchanged, so a caller can name it.
pub const NOT_LANDED_LEDGER_REFUSAL: &str = "not_landed refused: the ledger cells this operation \
     writes already hold rows, or its ledger receipt shows it applied, so it may have landed. A \
     removal deletes the receipt and leaves no tombstone: after a removal the ledger cells, never \
     the receipt, are the evidence, and an absent receipt does not mean not landed. A not_landed \
     verdict is accepted only when a ledger cell the operation writes holds no row; resolve landed \
     when the cells hold its effect";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryResolution {
    pub operation_id: [u8; 16],
    pub body_fingerprint: [u8; 32],
    pub expected_revision: u64,
    pub verdict: RecoveryVerdict,
    /// The operator attests that every sender of this operation is retired or disarmed.
    pub sender_quiesced: bool,
    /// The operator attests that every outstanding backend mutation for this operation settled.
    pub backend_quiesced: bool,
    pub actor: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryItem {
    /// Present for a readonly foreign inspection; local ownership remains in the Store adapter.
    pub owner_node: Option<u64>,
    pub operation_id: [u8; 16],
    pub body_fingerprint: [u8; 32],
    pub revision: u64,
    pub kind: RecoveryKind,
    pub state: RecoveryState,
    pub first_sent_at_ms: Option<u64>,
    pub can_resolve: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryError {
    Unavailable(String),
    Conflict(String),
    Invalid(String),
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(reason) | Self::Conflict(reason) | Self::Invalid(reason) => {
                reason.fmt(f)
            }
        }
    }
}

impl std::error::Error for RecoveryError {}

impl RecoveryResolution {
    pub(crate) fn validate_quiescence(&self) -> Result<(), RecoveryError> {
        if !self.sender_quiesced || !self.backend_quiesced {
            return Err(RecoveryError::Invalid(
                "recovery verdict requires explicit sender and backend quiescence attestations"
                    .into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    static FINGERPRINTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Recovery event fingerprints computed on this thread (SPEED-USAGECUST count tests).
#[cfg(test)]
pub(crate) fn fingerprints_on_this_thread() -> u64 {
    FINGERPRINTS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    static BOOK_EVENT_CLONES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// XRAY2-8: selected recovery events deep-cloned (payload included) out of the recovery book on
/// this thread, by a whole-book snapshot or a by-key read.
#[cfg(test)]
pub(crate) fn book_event_clones_on_this_thread() -> u64 {
    BOOK_EVENT_CLONES.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn note_book_event_clones(count: usize) {
    BOOK_EVENT_CLONES.with(|clones| clones.set(clones.get().wrapping_add(count as u64)));
}

impl RecoveryEvent {
    pub fn fingerprint(&self) -> Result<[u8; 32], RecoveryError> {
        #[cfg(test)]
        FINGERPRINTS.with(|count| count.set(count.get().wrapping_add(1)));
        super::json_digest(b"busbar.usage-recovery.event.v1\0", self).map_err(|error| {
            super::rendered_error(
                RecoveryError::Invalid,
                format_args!("invalid recovery event: {error}"),
            )
        })
    }

    pub(crate) fn checkpoint(
        &self,
        state: RecoveryState,
        payload: Vec<u8>,
    ) -> Result<Self, RecoveryError> {
        let digest = self.fingerprint()?;
        let next = Self {
            revision: self
                .revision
                .checked_add(1)
                .ok_or_else(|| RecoveryError::Invalid("recovery revision exhausted".into()))?,
            previous_event: Some(digest),
            state,
            payload,
            ..self.clone()
        };
        RecoveryLink::from_event(&next).follows_digested(self, digest)?;
        Ok(next)
    }

    pub fn follows(&self, previous: Option<&Self>) -> Result<(), RecoveryError> {
        RecoveryLink::from_event(self).follows(previous)
    }
}

/// Metadata from an actually decoded and verified event, retained while a cold
/// ancestry scan releases historical payloads. It is never an application event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryLink {
    pub operation_id: [u8; 16],
    pub revision: u64,
    pub previous_event: Option<[u8; 32]>,
    pub kind: RecoveryKind,
    pub body_fingerprint: [u8; 32],
    pub state: RecoveryState,
    pub first_sent_at_ms: Option<u64>,
}

impl RecoveryLink {
    pub fn from_event(event: &RecoveryEvent) -> Self {
        Self {
            operation_id: event.operation_id,
            revision: event.revision,
            previous_event: event.previous_event,
            kind: event.kind,
            body_fingerprint: event.body_fingerprint,
            state: event.state,
            first_sent_at_ms: event.first_sent_at_ms,
        }
    }

    pub fn follows(&self, previous: Option<&RecoveryEvent>) -> Result<(), RecoveryError> {
        let Some(previous) = previous else {
            return if self.revision == 0
                && self.previous_event.is_none()
                && self.state == RecoveryState::Intent
            {
                Ok(())
            } else {
                Err(RecoveryError::Invalid(
                    "invalid recovery transition chain".into(),
                ))
            };
        };
        self.follows_digested(previous, previous.fingerprint()?)
    }

    /// [`Self::follows`] a previous event whose fingerprint the caller already holds (`digest`
    /// is `previous.fingerprint()`, proved where the caller took it).
    pub fn follows_digested(
        &self,
        previous: &RecoveryEvent,
        digest: [u8; 32],
    ) -> Result<(), RecoveryError> {
        let invalid = || RecoveryError::Invalid("invalid recovery transition chain".into());
        if self.operation_id != previous.operation_id
            || self.kind != previous.kind
            || self.body_fingerprint != previous.body_fingerprint
            || self.first_sent_at_ms != previous.first_sent_at_ms
            || previous.revision.checked_add(1) != Some(self.revision)
            || self.previous_event != Some(digest)
        {
            return Err(invalid());
        }
        use RecoveryState::*;
        match (previous.state, self.state) {
            (Intent, Intent | Applied | ConditionConflict | LandedUnknown)
            | (
                LandedUnknown,
                LandedUnknown | Applied | ConditionConflict | VerdictLanded | VerdictNotLanded,
            )
            | (Applied, Applied | Settled)
            | (ConditionConflict, ConditionConflict | Settled)
            | (VerdictLanded, VerdictLanded | Settled)
            | (VerdictNotLanded, VerdictNotLanded | Settled) => Ok(()),
            _ => Err(invalid()),
        }
    }
}

/// In-memory selection mirrors the Store's selected predecessor chains. A pending
/// candidate is retained even when persistence returns an ambiguous error.
#[derive(Default)]
pub(crate) struct RecoveryBook {
    pub(crate) sink: std::sync::OnceLock<std::sync::Arc<dyn RecoverySink>>,
    pub(crate) entries: std::sync::Mutex<std::collections::BTreeMap<[u8; 16], RecoveryEntry>>,
    attaching: super::BudgetFlushRunner,
    selection_epoch: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
pub(crate) struct RecoveryEntry {
    initial: Option<RecoveryEvent>,
    pub(crate) selected: Option<std::sync::Arc<RecoveryEvent>>,
    ever_quarantined: bool,
    pending: Option<RecoveryEvent>,
    runner: std::sync::Arc<super::BudgetFlushRunner>,
    resolution_runner: std::sync::Arc<super::BudgetFlushRunner>,
    driver: std::sync::Arc<super::BudgetFlushRunner>,
    /// This process sent the operation (revision 0 with a first-send time). Only the fact is
    /// kept: how long ago never matters (see `recovery_sent_here`).
    sent_here: bool,
    adoption: Option<RecoveryAdoption>,
    /// FEE-DEBT r1: live transferred fee obligations pinning this exact owner until their
    /// settled proof is read; changed only under the entries lock.
    pub(crate) fee_holds: usize,
}

#[derive(Clone)]
struct RecoveryAdoption {
    inspection: RecoveryInspection,
    resolution: RecoveryResolution,
    transitions: Vec<RecoveryEvent>,
    /// RESOLVE-EVIDENCE: the receipt and empty ledger cells a not_landed verdict relied on, each
    /// expected Absent in the handover's selection CAS; empty for any other verdict.
    guards: std::sync::Arc<[busbar_contract::persistence::Predicate]>,
    imported: bool,
}

impl RecoveryEntry {
    /// Whether this operation still holds custody work: a pending candidate, an unimported
    /// adoption, an unsettled selection or a running driver.
    pub(crate) fn unsettled(&self) -> bool {
        self.pending.is_some()
            || self
                .adoption
                .as_ref()
                .is_some_and(|adoption| !adoption.imported)
            || self
                .selected
                .as_ref()
                .is_some_and(|event| event.state != RecoveryState::Settled)
            || self.runner.is_running()
            || self.resolution_runner.is_running()
            || self.driver.is_running()
    }

    /// SHUTDOWN-HANG §5: a staged original not yet confirmed is `in_doubt`; a selected operation
    /// not yet Settled is durable custody the adopter settles.
    pub(crate) fn custody(&self) -> (bool, bool) {
        let staged = self.pending.is_some() || self.runner.is_running() || self.driver.is_running();
        let selected = self
            .selected
            .as_ref()
            .is_some_and(|event| event.state != RecoveryState::Settled);
        (staged, selected)
    }
}

impl RecoveryBook {
    pub(crate) fn attached(&self) -> bool {
        self.sink.get().is_some()
    }

    fn selected(&self, operation_id: [u8; 16]) -> Option<RecoveryEvent> {
        let selected = self
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&operation_id)
            .and_then(|entry| entry.selected.as_deref().cloned());
        #[cfg(test)]
        note_book_event_clones(usize::from(selected.is_some()));
        selected
    }

    pub(crate) async fn replay(
        &self,
        sink: std::sync::Arc<dyn RecoverySink>,
    ) -> Result<(), RecoveryError> {
        let _attaching = self
            .attaching
            .enter(false)
            .await
            .map_err(|reason| RecoveryError::Conflict(reason.into()))?;
        if self.attached() {
            return Err(RecoveryError::Conflict(
                "recovery sink already attached".into(),
            ));
        }

        let selections = sink.replay_selections().await?;
        let mut replayed = std::collections::BTreeMap::<[u8; 16], RecoveryEntry>::new();
        for selection in selections {
            selection.validate_identity()?;
            let operation_id = selection.selected.operation_id;
            let ever_quarantined = selection.selected.revision > 2
                || matches!(
                    selection.selected.state,
                    RecoveryState::LandedUnknown
                        | RecoveryState::VerdictLanded
                        | RecoveryState::VerdictNotLanded
                );
            if replayed
                .insert(
                    operation_id,
                    RecoveryEntry {
                        initial: Some(selection.initial),
                        selected: Some(std::sync::Arc::new(selection.selected)),
                        ever_quarantined,
                        ..Default::default()
                    },
                )
                .is_some()
            {
                return Err(RecoveryError::Invalid(
                    "recovery summaries repeat an operation".into(),
                ));
            }
        }
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if !entries.is_empty() {
            return Err(RecoveryError::Conflict(
                "recovery sink must attach before operations are admitted".into(),
            ));
        }
        self.sink
            .set(sink)
            .map_err(|_| RecoveryError::Conflict("recovery sink already attached".into()))?;
        *entries = replayed;
        self.selection_epoch
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn stage(
        &self,
        operation_id: [u8; 16],
        kind: RecoveryKind,
        body_fingerprint: [u8; 32],
        state: RecoveryState,
        first_sent_at_ms: Option<u64>,
        payload: Vec<u8>,
    ) -> Result<RecoveryEvent, RecoveryError> {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let entry = entries.entry(operation_id).or_default();
        // The selected event is fingerprinted once: its digest names it in the new event and
        // proves the new event follows it.
        let previous = entry
            .selected
            .as_ref()
            .map(|selected| selected.fingerprint().map(|digest| (selected, digest)))
            .transpose()?;
        let event = RecoveryEvent {
            operation_id,
            revision: match previous {
                Some((previous, _)) => previous
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| RecoveryError::Invalid("recovery revision exhausted".into()))?,
                None => 0,
            },
            previous_event: previous.map(|(_, digest)| digest),
            kind,
            body_fingerprint,
            state,
            first_sent_at_ms,
            payload,
        };
        match previous {
            Some((previous, digest)) => {
                RecoveryLink::from_event(&event).follows_digested(previous, digest)?
            }
            None => event.follows(None)?,
        }
        if event.revision == 0 && event.first_sent_at_ms.is_some() {
            entry.sent_here = true;
        }
        if let Some(pending) = &entry.pending {
            if pending != &event {
                return Err(RecoveryError::Conflict(
                    "an immutable recovery candidate still awaits selection".into(),
                ));
            }
        } else {
            entry.pending = Some(event.clone());
        }
        Ok(event)
    }

    /// K4A: the custody fact `stage` records for a revision-0 Intent it builds, for one built
    /// outside the book by a live terminal seal. Only an unselected, unadopted operation is
    /// marked: a selection replayed or adopted from the Store keeps its unknown landing.
    fn mark_sent_here(&self, event: &RecoveryEvent) {
        if event.revision != 0
            || event.state != RecoveryState::Intent
            || event.first_sent_at_ms.is_none()
        {
            return;
        }
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let entry = entries.entry(event.operation_id).or_default();
        if entry.selected.is_none() && entry.adoption.is_none() {
            entry.sent_here = true;
        }
    }

    pub(crate) async fn keep(&self, event: &RecoveryEvent) -> Result<(), RecoveryError> {
        let sink = self
            .sink
            .get()
            .ok_or_else(|| RecoveryError::Unavailable("recovery Store is not attached".into()))?;
        let Some(runner) = self.admit(event)? else {
            return Ok(());
        };
        let _running = runner
            .enter(false)
            .await
            .map_err(|reason| RecoveryError::Conflict(reason.into()))?;
        sink.persist(event).await?;
        self.kept(&**sink, event)
    }

    /// `keep`'s bookkeeping before the sink call: `None` when the event is already selected with
    /// nothing pending, else the runner that serialises this operation's keeps.
    pub(crate) fn admit(
        &self,
        event: &RecoveryEvent,
    ) -> Result<Option<std::sync::Arc<super::BudgetFlushRunner>>, RecoveryError> {
        let runner = {
            let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            let entry = entries.entry(event.operation_id).or_default();
            // Already selected with nothing pending: re-persisting would only
            // re-read the head and replay history to prove a selection this
            // book already holds. Every later write (a child selection, a
            // successor) still runs its own guarded `persist`, so a takeover
            // fails closed there.
            if entry.selected.as_deref() == Some(event) && entry.pending.is_none() {
                return Ok(None);
            }
            if entry.selected.as_deref() != Some(event) {
                event.follows(entry.selected.as_deref())?;
                if let Some(pending) = &entry.pending {
                    if pending != event {
                        return Err(RecoveryError::Conflict(
                            "a different immutable recovery candidate awaits selection".into(),
                        ));
                    }
                } else {
                    entry.pending = Some(event.clone());
                }
            }
            entry.runner.clone()
        };
        Ok(Some(runner))
    }

    /// `keep`'s bookkeeping after the sink selected `event`. A Settled selection releases the
    /// evidence the sink carried for the operation's own originals (SHUTDOWN-HANG F1): no later
    /// write of this operation needs it, and a cold verification still proves its chain.
    pub(crate) fn kept(
        &self,
        sink: &dyn RecoverySink,
        event: &RecoveryEvent,
    ) -> Result<(), RecoveryError> {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let entry = entries.get_mut(&event.operation_id).ok_or_else(|| {
            RecoveryError::Conflict("recovery candidate changed during persistence".into())
        })?;
        if entry.selected.as_deref() == Some(event) {
            return Ok(());
        }
        if entry.pending.as_ref() != Some(event) {
            return Err(RecoveryError::Conflict(
                "recovery candidate changed during persistence".into(),
            ));
        }
        event.follows(entry.selected.as_deref())?;
        if entry.initial.is_none() {
            entry.initial = Some(event.clone());
        }
        entry.ever_quarantined |= matches!(
            event.state,
            RecoveryState::LandedUnknown
                | RecoveryState::VerdictLanded
                | RecoveryState::VerdictNotLanded
        );
        entry.selected = entry.pending.take().map(std::sync::Arc::new);
        let settled = event.state == RecoveryState::Settled;
        drop(entries);
        self.selection_epoch
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        if settled {
            sink.release(event.operation_id);
        }
        Ok(())
    }
}

impl RecoveryItem {
    pub(crate) fn from_event(event: &RecoveryEvent) -> Self {
        Self {
            owner_node: None,
            operation_id: event.operation_id,
            body_fingerprint: event.body_fingerprint,
            revision: event.revision,
            kind: event.kind,
            state: event.state,
            first_sent_at_ms: event.first_sent_at_ms,
            can_resolve: event.state == RecoveryState::LandedUnknown,
        }
    }
}

/// RESOLVE-EVIDENCE (audit): hand a verdict's possibly-unbilled counts to the admin request in
/// flight; its applied audit row (`recovery_resolve`) carries them. Outside a request, nothing.
fn note_possibly_unbilled(data: Option<crate::audit_ring::AuditData>) {
    if let Some(data) = data {
        crate::audit::auditlog::note_request_data(data);
    }
}

/// A borrowed administrative view; every mutation is driven by the owning GovState.
pub struct RecoveryAdmin<'a> {
    pub(crate) governance: &'a super::GovState,
}

impl RecoveryAdmin<'_> {
    pub async fn resolve(
        &self,
        cost: &crate::cost::CostBasis,
        resolution: RecoveryResolution,
    ) -> Result<RecoveryItem, RecoveryError> {
        resolution.validate_quiescence()?;
        if resolution.actor.trim().is_empty()
            || resolution.actor.len() > 256
            || resolution.reason.trim().is_empty()
            || resolution.reason.len() > 4096
        {
            return Err(RecoveryError::Invalid(
                "recovery verdict requires an actor and reason".into(),
            ));
        }
        let governance = self.governance;
        if !governance.recovery_book.attached() {
            return Err(RecoveryError::Unavailable(
                "recovery Store is not attached".into(),
            ));
        }
        let runner = governance
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(resolution.operation_id)
            .or_default()
            .resolution_runner
            .clone();
        let _running = runner
            .enter(false)
            .await
            .map_err(|reason| RecoveryError::Conflict(reason.into()))?;
        let cached = governance
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&resolution.operation_id)
            .and_then(|entry| entry.adoption.clone());
        if let Some(cached) = cached
            .as_ref()
            .filter(|cached| cached.resolution == resolution)
        {
            if cached.imported {
                let current = governance
                    .recovery_event(resolution.operation_id)
                    .ok_or_else(|| {
                        RecoveryError::Unavailable("adopted recovery selection disappeared".into())
                    })?;
                governance
                    .keep_recovery_event(&current)
                    .await
                    .map_err(|error| {
                        crate::governance::rendered_error(RecoveryError::Unavailable, error)
                    })?;
                return self.resume_adopted(cost, resolution.operation_id).await;
            }
            let unbilled = governance
                .possibly_unbilled_audit(&cached.inspection.event, &resolution)
                .await?;
            let item = self.adopt_foreign(cost, resolution, cached.clone()).await?;
            note_possibly_unbilled(unbilled);
            return Ok(item);
        }
        if cached.as_ref().is_some_and(|cached| !cached.imported) {
            return Err(RecoveryError::Conflict(
                "an immutable foreign adoption still awaits confirmation".into(),
            ));
        }
        let inspections = governance.inspect_foreign_recovery().await?;
        if let Some(inspection) = inspections
            .into_iter()
            .find(|inspection| inspection.event.operation_id == resolution.operation_id)
        {
            let event = &inspection.event;
            if event.body_fingerprint != resolution.body_fingerprint
                || event.revision != resolution.expected_revision
            {
                return Err(RecoveryError::Conflict(
                    "foreign recovery identity or revision differs".into(),
                ));
            }
            if event.state == RecoveryState::Settled {
                let mut item = RecoveryItem::from_event(event);
                item.owner_node = Some(inspection.owner_node);
                item.can_resolve = false;
                return Ok(item);
            }
            // A cross-node adoption meets the same ledger evidence as a local verdict: a
            // foreign quarantine's receipt is just as gone after a removal. Admitted, the handover
            // commits under the absences the verdict relied on, never read-then-write.
            // RESOLVE-EVIDENCE (audit): a landed verdict over cells that cannot prove the operation
            // never applied may leave it unbilled; its audit row says so.
            let unbilled = governance
                .possibly_unbilled_audit(event, &resolution)
                .await?;
            let guards = if resolution.verdict == RecoveryVerdict::NotLanded
                && matches!(
                    event.state,
                    RecoveryState::Intent | RecoveryState::LandedUnknown
                ) {
                governance.refuse_not_landed_over_ledger(event).await?
            } else {
                Vec::new()
            };
            let transitions = match event.kind {
                RecoveryKind::Correction => {
                    super::GovState::stage_foreign_correction_verdict(event, &resolution)?
                }
                RecoveryKind::Usage | RecoveryKind::Metering => {
                    super::GovState::stage_foreign_raw_verdict(event, &resolution)?
                }
            };
            if transitions.is_empty() || transitions.len() > 2 {
                return Err(RecoveryError::Invalid(
                    "adoption must contain one or two immutable transitions".into(),
                ));
            }
            let adoption = RecoveryAdoption {
                inspection,
                resolution: resolution.clone(),
                transitions,
                guards: guards.into(),
                imported: false,
            };
            governance
                .recovery_book
                .entries
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .entry(resolution.operation_id)
                .or_default()
                .adoption = Some(adoption.clone());
            let item = self.adopt_foreign(cost, resolution, adoption).await?;
            note_possibly_unbilled(unbilled);
            return Ok(item);
        }
        let selected = governance
            .recovery_event(resolution.operation_id)
            .ok_or_else(|| RecoveryError::Invalid("recovery operation is not selected".into()))?;
        if selected.body_fingerprint != resolution.body_fingerprint {
            return Err(RecoveryError::Conflict(
                "recovery operation fingerprint differs".into(),
            ));
        }
        if selected.state == RecoveryState::LandedUnknown
            && selected.revision != resolution.expected_revision
        {
            return Err(RecoveryError::Conflict(
                "recovery operation revision differs".into(),
            ));
        }
        let unbilled = governance
            .possibly_unbilled_audit(&selected, &resolution)
            .await?;
        match selected.kind {
            RecoveryKind::Correction => {
                governance
                    .resolve_correction_recovery(cost, &resolution)
                    .await?
            }
            RecoveryKind::Usage | RecoveryKind::Metering => {
                governance.resolve_raw_recovery(&resolution).await?
            }
        }
        note_possibly_unbilled(unbilled);
        let event = governance
            .recovery_event(resolution.operation_id)
            .ok_or_else(|| RecoveryError::Unavailable("recovery selection disappeared".into()))?;
        Ok(RecoveryItem::from_event(&event))
    }

    async fn adopt_foreign(
        &self,
        cost: &crate::cost::CostBasis,
        resolution: RecoveryResolution,
        adoption: RecoveryAdoption,
    ) -> Result<RecoveryItem, RecoveryError> {
        let governance = self.governance;
        let driver = governance
            .recovery_driver(resolution.operation_id)
            .map_err(|error| {
                crate::governance::rendered_error(RecoveryError::Unavailable, error)
            })?;
        let running = driver
            .enter(false)
            .await
            .map_err(|reason| RecoveryError::Conflict(reason.into()))?;
        let correction_guard = if adoption.inspection.event.kind == RecoveryKind::Correction {
            governance.hold_foreign_correction_recovery(resolution.operation_id)?
        } else {
            None
        };
        let known = governance
            .validate_foreign_known_outcome(&resolution, adoption.inspection.event.kind)
            .and_then(|_| {
                if adoption.inspection.event.kind == RecoveryKind::Correction {
                    governance.validate_foreign_correction_verdict(&resolution)
                } else {
                    Ok(())
                }
            });
        if let Err(error) = known {
            governance.clear_unselected_adoption(&resolution);
            return Err(error);
        }
        let sink =
            governance.recovery_book.sink.get().ok_or_else(|| {
                RecoveryError::Unavailable("recovery Store is not attached".into())
            })?;
        let selection = match sink
            .adopt_verdict_selection_guarded(&resolution, &adoption.transitions, &adoption.guards)
            .await
        {
            Ok(selection) => selection,
            Err(error) => {
                if matches!(error, RecoveryError::Conflict(_)) {
                    governance.clear_unselected_adoption(&resolution);
                }
                return Err(error);
            }
        };
        governance
            .import_adopted_recovery(&adoption, selection)
            .await?;
        let selected = governance
            .recovery_event(resolution.operation_id)
            .ok_or_else(|| {
                RecoveryError::Unavailable("adopted recovery selection disappeared".into())
            })?;
        governance
            .validate_recovery_origin(&selected)
            .await
            .map_err(|error| crate::governance::rendered_error(RecoveryError::Invalid, error))?;
        match selected.kind {
            RecoveryKind::Correction => governance.restore_correction_recovery(&selected),
            RecoveryKind::Usage | RecoveryKind::Metering => {
                governance.restore_raw_recovery(&selected)
            }
        }
        .map_err(|error| crate::governance::rendered_error(RecoveryError::Invalid, error))?;
        drop(correction_guard);
        drop(running);
        self.resume_adopted(cost, resolution.operation_id).await
    }

    async fn resume_adopted(
        &self,
        cost: &crate::cost::CostBasis,
        operation_id: [u8; 16],
    ) -> Result<RecoveryItem, RecoveryError> {
        let governance = self.governance;
        let event = governance.recovery_event(operation_id).ok_or_else(|| {
            RecoveryError::Unavailable("adopted recovery selection disappeared".into())
        })?;
        match event.kind {
            RecoveryKind::Correction => {
                Box::pin(governance.resume_adopted_correction(cost, operation_id)).await?
            }
            RecoveryKind::Usage | RecoveryKind::Metering => {
                governance
                    .drive_raw_recovery(operation_id)
                    .await
                    .map_err(|error| {
                        crate::governance::rendered_error(RecoveryError::Unavailable, error)
                    })?;
                let current = governance.recovery_event(operation_id).ok_or_else(|| {
                    RecoveryError::Unavailable("adopted recovery selection disappeared".into())
                })?;
                governance
                    .resume_recovery_children(&current)
                    .await
                    .map_err(|error| {
                        crate::governance::rendered_error(RecoveryError::Unavailable, error)
                    })?;
            }
        }
        governance
            .recovery_event(operation_id)
            .as_ref()
            .map(RecoveryItem::from_event)
            .ok_or_else(|| {
                RecoveryError::Unavailable("adopted recovery selection disappeared".into())
            })
    }
}

impl super::GovState {
    /// Attach this process's recovery Store: replay and verify its selections, then restore
    /// each selected operation's custody. Off the request path: called once at boot attach.
    pub async fn attach_recovery_sink(
        &self,
        sink: std::sync::Arc<dyn RecoverySink>,
    ) -> super::RecordStoreResult<()> {
        self.recovery_book
            .replay(sink)
            .await
            .map_err(super::store_error)?;
        self.restore_selected_recoveries().await
    }

    /// `(staged, selected)` counts of recovery custody at a non-retired exit (SHUTDOWN-HANG §5).
    pub(crate) fn recovery_custody_counts(&self) -> (usize, usize) {
        let entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        crate::off_path::governance::runtime::recovery_custody_counts(entries.values())
    }

    pub(crate) fn has_unsettled_recovery(&self) -> bool {
        self.recovery_book.attaching.is_running()
            || crate::off_path::governance::runtime::recovery_any_unsettled(
                self.recovery_book
                    .entries
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .values(),
            )
    }
    /// A terminal unit can outlive an ACK when its named checkpoint deletion was interrupted.
    /// Reload that exact receipt even when ordinary settled-root pruning dropped its RAM cache.
    pub(crate) async fn restore_unit_terminal_receipt(
        &self,
        initial: &RecoveryEvent,
    ) -> super::RecordStoreResult<()> {
        if self.unit_terminal_receipt_in_custody(initial) {
            return Ok(());
        }
        let selected = self
            .replay_unit_terminal_selections()
            .await?
            .into_iter()
            .find(|selection| selection.initial.operation_id == initial.operation_id);
        self.restore_unit_terminal_selection(initial, selected)
    }

    /// R0 condition 3: the full per-operation read of a terminal operation whose keep was just
    /// refused (or could not decide). The refused keep leaves its own Intent pending in the book
    /// (`RecoveryBook::admit` staged it), which `unit_terminal_receipt_in_custody` counts as
    /// custody, so `restore_unit_terminal_receipt` would skip the read. Only a selection the book
    /// already holds skips it here; otherwise the full replay decides, exactly as
    /// `restore_unit_terminal_receipt` would without the staged candidate.
    pub(crate) async fn reread_refused_unit_terminal_receipt(
        &self,
        initial: &RecoveryEvent,
    ) -> super::RecordStoreResult<()> {
        if self.recovery_event(initial.operation_id).is_some() {
            return Ok(());
        }
        let selected = self
            .replay_unit_terminal_selections()
            .await?
            .into_iter()
            .find(|selection| selection.initial.operation_id == initial.operation_id);
        self.restore_unit_terminal_selection(initial, selected)
    }

    /// R0 (SETTLE-THROUGHPUT): `restore_unit_terminal_receipt` for a live terminal operation this
    /// process sealed, read from the flush batch's snapshot instead of a replay of its own. R0b:
    /// the snapshot is a keyed read of the batch's own operations' heads, taken once, on the
    /// first lookup (O(batch), whatever the backlog). Falls back to the full per-operation read
    /// ([`Self::restore_unit_terminal_receipt`]) when the operation is not a fresh root Intent,
    /// when it was already looked up in this snapshot (a repeat inside the batch), when the keyed
    /// read failed, or when only the full replay can answer for it (`KeyedSelection::Replay`: a
    /// head another node owns, or an adoption this node retains).
    pub(crate) async fn restore_unit_terminal_receipt_from(
        &self,
        initial: &RecoveryEvent,
        receipts: &mut UnitReceiptSnapshot,
    ) -> super::RecordStoreResult<()> {
        use crate::off_path::governance::recovery::KeyedSelection;
        if self.unit_terminal_receipt_in_custody(initial) {
            return Ok(());
        }
        // (2) No dependency inside the batch: a terminal initial is a root (revision 0, no
        // predecessor) and no keep runs before the snapshot is dropped; an operation seen twice
        // in one batch is re-read alone.
        let root = initial.revision == 0 && initial.previous_event.is_none();
        if !root || !receipts.seen.insert(initial.operation_id) {
            return self.restore_unit_terminal_receipt(initial).await;
        }
        if receipts.taken.is_none() {
            // This operation and every other root initial of the batch not already in custody,
            // read together, once.
            let mut operations = vec![initial.operation_id];
            let mut listed = std::collections::HashSet::from([initial.operation_id]);
            for wanted in std::mem::take(&mut receipts.wanted) {
                if wanted.revision == 0
                    && wanted.previous_event.is_none()
                    && !self.unit_terminal_receipt_in_custody(&wanted)
                    && listed.insert(wanted.operation_id)
                {
                    operations.push(wanted.operation_id);
                }
            }
            let taken = match self.keyed_unit_terminal_selections(&operations).await {
                Ok(answers) => Some(operations.into_iter().zip(answers).collect()),
                Err(why) => {
                    tracing::debug!(error = %why,
                        "the flush batch's keyed receipt read failed; each operation reads alone");
                    None
                }
            };
            receipts.taken = Some(taken);
        }
        let covered = match &receipts.taken {
            Some(Some(by_operation)) => by_operation.get(&initial.operation_id).cloned(),
            // (3) A failed batch read fails closed to the full per-operation read.
            _ => return self.restore_unit_terminal_receipt(initial).await,
        };
        let answer = match covered {
            Some(answer) => answer,
            // Not in the batch's read: this operation's own keyed read, still before any keep.
            None => match self
                .keyed_unit_terminal_selections(&[initial.operation_id])
                .await
                .map(|mut answers| answers.pop())
            {
                Ok(Some(answer)) => answer,
                Ok(None) | Err(_) => return self.restore_unit_terminal_receipt(initial).await,
            },
        };
        match answer {
            KeyedSelection::NoSelection => self.restore_unit_terminal_selection(initial, None),
            KeyedSelection::Selected(selection) => {
                self.restore_unit_terminal_selection(initial, Some(selection))
            }
            // (4) Only the full replay, with its adoption, can answer for this operation.
            KeyedSelection::Replay => self.restore_unit_terminal_receipt(initial).await,
        }
    }

    /// R0b: the recovery Store's selections for `operations` alone, one answer per operation, in
    /// order, read by key (`RecoverySink::replay_selections_of`), never a scan of every head.
    async fn keyed_unit_terminal_selections(
        &self,
        operations: &[[u8; 16]],
    ) -> super::RecordStoreResult<Vec<crate::off_path::governance::recovery::KeyedSelection>> {
        let sink = self.recovery_book.sink.get().ok_or_else(|| {
            super::RecordStoreError("unit terminal receipt has no recovery Store".into())
        })?;
        #[cfg(any(test, feature = "test-support"))]
        let diag_keyed = crate::test_hooks::diag_settle::Span::start("T.keyed");
        let answered = sink
            .replay_selections_of(operations)
            .await
            .and_then(|answers| {
                if answers.len() == operations.len() {
                    Ok(answers)
                } else {
                    Err(RecoveryError::Invalid(
                        "keyed recovery read answered another number of operations".into(),
                    ))
                }
            });
        #[cfg(any(test, feature = "test-support"))]
        diag_keyed.phase(operations.len(), usize::from(answered.is_err()));
        answered.map_err(crate::governance::store_error)
    }

    /// The operation is already in this process's custody: selected, or freshly staged as this
    /// exact initial (an ambiguous initial ACK selects its retained candidate directly).
    fn unit_terminal_receipt_in_custody(&self, initial: &RecoveryEvent) -> bool {
        self.recovery_event(initial.operation_id).is_some()
            || self
                .recovery_book
                .entries
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&initial.operation_id)
                .is_some_and(|entry| entry.pending.as_ref() == Some(initial))
    }

    /// One full selection replay of the recovery Store: every head of this node walked and
    /// verified (`RecoverySink::replay_selections`, with its adoption side effects).
    async fn replay_unit_terminal_selections(
        &self,
    ) -> super::RecordStoreResult<Vec<RecoverySelection>> {
        let sink = self.recovery_book.sink.get().ok_or_else(|| {
            super::RecordStoreError("unit terminal receipt has no recovery Store".into())
        })?;
        #[cfg(any(test, feature = "test-support"))]
        let diag_replay = crate::test_hooks::diag_settle::Span::start("T.replay");
        let replayed = sink.replay_selections().await;
        #[cfg(any(test, feature = "test-support"))]
        diag_replay.phase(1, usize::from(replayed.is_err()));
        replayed.map_err(crate::governance::store_error)
    }

    /// Publish a terminal operation's durable selection (if the Store holds one) into custody,
    /// after checking it is exactly this initial.
    fn restore_unit_terminal_selection(
        &self,
        initial: &RecoveryEvent,
        selected: Option<RecoverySelection>,
    ) -> super::RecordStoreResult<()> {
        let Some(selection) = selected else {
            return Ok(());
        };
        selection
            .validate_identity()
            .map_err(crate::governance::store_error)?;
        if selection.initial != *initial {
            return Err(super::RecordStoreError(
                "unit terminal receipt differs from its persisted intent".into(),
            ));
        }
        let mut entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let entry = entries.entry(initial.operation_id).or_default();
        if entry.selected.is_none() {
            if entry
                .pending
                .as_ref()
                .is_some_and(|pending| pending != initial)
            {
                return Err(super::RecordStoreError(
                    "another unit terminal candidate is pending".into(),
                ));
            }
            entry.pending = None;
            entry.ever_quarantined = selection.selected.revision > 2
                || matches!(
                    selection.selected.state,
                    RecoveryState::LandedUnknown
                        | RecoveryState::VerdictLanded
                        | RecoveryState::VerdictNotLanded
                );
            entry.initial = Some(selection.initial);
            entry.selected = Some(std::sync::Arc::new(selection.selected));
            self.recovery_book
                .selection_epoch
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    pub fn recovery(&self) -> RecoveryAdmin<'_> {
        RecoveryAdmin { governance: self }
    }

    pub(crate) fn recovery_enabled(&self) -> bool {
        self.recovery_book.attached()
    }

    pub(crate) fn recovery_selection_epoch(&self) -> u64 {
        self.recovery_book
            .selection_epoch
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// State that an operation was sent from this process (its age is not kept: no rule reads it).
    #[cfg(test)]
    pub(super) fn backdate_recovery_send(&self, operation_id: [u8; 16]) {
        let mut entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let entry = entries
            .get_mut(&operation_id)
            .expect("a selected operation");
        assert!(entry.sent_here, "sent from this process");
    }

    /// Whether this process sent the operation, so it may resend it: its slot is held until it
    /// settles, however long ago it was sent. After a restart the send is unknown here and the
    /// operation lands unknown (a fact about custody, not a time rule).
    pub(crate) fn recovery_sent_here(&self, operation_id: [u8; 16]) -> bool {
        self.recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&operation_id)
            .is_some_and(|entry| entry.sent_here)
    }

    pub(crate) async fn confirm_pending_recovery(
        &self,
        operation_id: [u8; 16],
    ) -> super::RecordStoreResult<()> {
        if let Some(event) = self.pending_recovery_event(operation_id) {
            self.keep_recovery_event(&event).await?;
        }
        Ok(())
    }

    /// The immutable candidate this operation still awaits selection for, if any.
    pub(crate) fn pending_recovery_event(&self, operation_id: [u8; 16]) -> Option<RecoveryEvent> {
        self.recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&operation_id)
            .and_then(|entry| entry.pending.clone())
    }

    /// Local successful roots need no live administrative custody after their
    /// FEE-DEBT r1: pin the exact selected owner (operation, at least `revision`, same body)
    /// for one transferred fee obligation. Refuses when that exact owner is not retained.
    pub(super) fn fee_hold(&self, operation_id: [u8; 16], revision: u64, body: [u8; 32]) -> bool {
        let mut entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(entry) = entries.get_mut(&operation_id) else {
            return false;
        };
        let exact = entry
            .selected
            .as_ref()
            .is_some_and(|event| event.revision >= revision && event.body_fingerprint == body);
        let Some(holds) = entry.fee_holds.checked_add(1).filter(|_| exact) else {
            return false;
        };
        entry.fee_holds = holds;
        true
    }

    /// Release one transferred fee obligation's pin on its exact owner.
    pub(super) fn fee_release(&self, operation_id: [u8; 16]) {
        let mut entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = entries.get_mut(&operation_id) {
            entry.fee_holds = entry.fee_holds.saturating_sub(1);
        }
    }

    pub(crate) fn forget_confirmed_recovery(&self, operation_id: [u8; 16]) {
        let mut entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(entry) = entries.get(&operation_id) else {
            return;
        };
        let Some(event) = entry.selected.as_deref() else {
            return;
        };
        if event.kind == RecoveryKind::Correction
            || event.state != RecoveryState::Settled
            || entry.pending.is_some()
            || entry.ever_quarantined
            || entry.fee_holds != 0
            || event.revision > 2
            || entry.adoption.is_some()
        {
            return;
        }
        let Ok(payload) = busbar_contract::json::parse::<RootCustody>(&event.payload) else {
            return;
        };
        if payload.origin.is_some() || !payload.handoffs.is_empty_list() {
            return;
        }
        entries.remove(&operation_id);
        self.recovery_book
            .selection_epoch
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    pub(crate) async fn verify_external_recovery_origin(
        &self,
        event: &RecoveryEvent,
    ) -> super::RecordStoreResult<()> {
        self.recovery_book
            .sink
            .get()
            .ok_or_else(|| super::RecordStoreError("recovery Store is not attached".into()))?
            .verify_origin(event)
            .await
            .map_err(crate::governance::store_error)
    }

    fn clear_unselected_adoption(&self, resolution: &RecoveryResolution) {
        let mut entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = entries.get_mut(&resolution.operation_id) {
            if entry
                .adoption
                .as_ref()
                .is_some_and(|pending| !pending.imported && pending.resolution == *resolution)
            {
                entry.adoption = None;
            }
        }
    }

    fn validate_foreign_known_outcome(
        &self,
        resolution: &RecoveryResolution,
        kind: RecoveryKind,
    ) -> Result<(), RecoveryError> {
        let entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(entry) = entries.get(&resolution.operation_id) else {
            return Ok(());
        };
        for event in entry
            .selected
            .as_deref()
            .into_iter()
            .chain(entry.pending.iter())
        {
            if event.kind != kind || event.body_fingerprint != resolution.body_fingerprint {
                return Err(RecoveryError::Conflict(
                    "foreign adoption would replace an immutable local operation identity".into(),
                ));
            }
            let known = match event.state {
                RecoveryState::Applied => Some(RecoveryVerdict::Landed),
                RecoveryState::ConditionConflict => Some(RecoveryVerdict::NotLanded),
                _ => None,
            };
            if known.is_some_and(|known| known != resolution.verdict) {
                return Err(RecoveryError::Conflict(
                    "foreign verdict contradicts a retained definitive backend result".into(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) async fn inspect_foreign_recovery(
        &self,
    ) -> Result<Vec<RecoveryInspection>, RecoveryError> {
        self.recovery_book
            .sink
            .get()
            .ok_or_else(|| RecoveryError::Unavailable("recovery Store is not attached".into()))?
            .inspect_foreign()
            .await
    }

    async fn import_adopted_recovery(
        &self,
        adoption: &RecoveryAdoption,
        selection: RecoverySelection,
    ) -> Result<(), RecoveryError> {
        selection.validate_identity()?;
        let operation_id = adoption.resolution.operation_id;
        if selection.selected.operation_id != operation_id
            || Some(&selection.selected) != adoption.transitions.last()
        {
            return Err(RecoveryError::Invalid(
                "adoption returned a different selected transition".into(),
            ));
        }
        loop {
            let previous = self.recovery_event(operation_id);
            if let Some(previous) = previous.as_ref() {
                self.recovery_book
                    .sink
                    .get()
                    .ok_or_else(|| {
                        RecoveryError::Unavailable("recovery Store is not attached".into())
                    })?
                    .verify_checkpoint(previous)
                    .await?;
            }
            let mut entries = self
                .recovery_book
                .entries
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = entries.entry(operation_id).or_default();
            if entry.selected.as_deref() != previous.as_ref() {
                continue;
            }
            if entry
                .initial
                .as_ref()
                .is_some_and(|initial| *initial != selection.initial)
            {
                return Err(RecoveryError::Invalid(
                    "adopted selection replaces immutable initial custody".into(),
                ));
            }
            entry.initial = Some(selection.initial);
            entry.selected = Some(std::sync::Arc::new(selection.selected));
            entry.pending = None;
            entry.sent_here = false;
            entry.ever_quarantined = true;
            let mut confirmed = adoption.clone();
            confirmed.imported = true;
            entry.adoption = Some(confirmed);
            self.recovery_book
                .selection_epoch
                .fetch_add(1, std::sync::atomic::Ordering::Release);
            return Ok(());
        }
    }

    pub(crate) async fn foreign_recovery_receipt(
        &self,
        operation_id: [u8; 16],
    ) -> Result<Option<RecoveryEvent>, RecoveryError> {
        let Some(receipt) = self
            .inspect_foreign_recovery()
            .await?
            .into_iter()
            .find(|receipt| {
                receipt.event.operation_id == operation_id
                    && receipt.event.state == RecoveryState::Settled
            })
        else {
            return Ok(None);
        };
        self.recovery_book
            .sink
            .get()
            .expect("inspection requires sink")
            .verify_origin(&receipt.event)
            .await?;
        Ok(Some(receipt.event))
    }

    pub(crate) async fn confirm_owned_recovery_checkpoint(
        &self,
        event: &RecoveryEvent,
    ) -> super::RecordStoreResult<()> {
        self.recovery_book
            .sink
            .get()
            .ok_or_else(|| super::RecordStoreError("recovery Store is not attached".into()))?
            .confirm_owned_checkpoint(event)
            .await
            .map_err(crate::governance::store_error)
    }

    pub(crate) async fn verify_current_recovery_checkpoint(
        &self,
        event: &RecoveryEvent,
    ) -> super::RecordStoreResult<()> {
        self.recovery_book
            .sink
            .get()
            .ok_or_else(|| super::RecordStoreError("recovery Store is not attached".into()))?
            .verify_checkpoint(event)
            .await
            .map_err(crate::governance::store_error)
    }

    pub(crate) async fn verify_recovery_checkpoint(
        &self,
        event: &RecoveryEvent,
    ) -> super::RecordStoreResult<()> {
        let cached = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&event.operation_id)
            .is_some_and(|entry| {
                entry.initial.as_ref() == Some(event) || entry.selected.as_deref() == Some(event)
            });
        if cached {
            return Ok(());
        }
        self.recovery_book
            .sink
            .get()
            .ok_or_else(|| super::RecordStoreError("recovery Store is not attached".into()))?
            .verify_checkpoint(event)
            .await
            .map_err(crate::governance::store_error)
    }

    pub(crate) fn recovery_driver(
        &self,
        operation_id: [u8; 16],
    ) -> super::RecordStoreResult<std::sync::Arc<super::BudgetFlushRunner>> {
        self.recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&operation_id)
            .map(|entry| entry.driver.clone())
            .ok_or_else(|| super::RecordStoreError("recovery operation does not exist".into()))
    }

    pub(crate) fn recovery_initial_event(&self, operation_id: [u8; 16]) -> Option<RecoveryEvent> {
        self.recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&operation_id)
            .and_then(|entry| entry.initial.clone())
    }

    pub(crate) fn recovery_ancestor(
        &self,
        operation_id: [u8; 16],
        fingerprint: [u8; 32],
    ) -> Option<RecoveryEvent> {
        self.recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&operation_id)
            .and_then(|entry| {
                entry
                    .initial
                    .iter()
                    .chain(entry.selected.as_deref())
                    .find(|event| event.fingerprint().ok() == Some(fingerprint))
                    .cloned()
            })
    }

    pub(crate) fn recovery_event(&self, operation_id: [u8; 16]) -> Option<RecoveryEvent> {
        self.recovery_book.selected(operation_id)
    }

    pub(crate) fn new_recovery_event(
        &self,
        operation_id: [u8; 16],
        kind: RecoveryKind,
        body_fingerprint: [u8; 32],
        state: RecoveryState,
        first_sent_at_ms: Option<u64>,
        payload: Vec<u8>,
    ) -> Result<RecoveryEvent, RecoveryError> {
        self.recovery_book.stage(
            operation_id,
            kind,
            body_fingerprint,
            state,
            first_sent_at_ms,
            payload,
        )
    }

    pub(crate) async fn keep_recovery_event(
        &self,
        event: &RecoveryEvent,
    ) -> super::RecordStoreResult<()> {
        self.recovery_book
            .keep(event)
            .await
            .map_err(crate::governance::store_error)
    }

    /// One keep phase of a flush pass (SHUTDOWN-HANG F3.1, F3.3): every event in one sink call, a
    /// result per event in order. A batch of one is `keep_recovery_event`.
    ///
    /// K4A: `sent_here[i]` states that `events[i]` comes from a terminal vector this process
    /// sealed (a live terminal snapshot). Such an unselected revision-0 Intent with a first-send
    /// time is marked sent here, as `RecoveryBook::stage` marks one it builds. Every other event,
    /// a terminal replayed from the Store or an adopted selection, keeps its unknown landing.
    pub(crate) async fn keep_recovery_events(
        &self,
        events: &[RecoveryEvent],
        sent_here: &[bool],
    ) -> Vec<super::RecordStoreResult<()>> {
        debug_assert_eq!(events.len(), sent_here.len());
        for (event, _) in events
            .iter()
            .zip(sent_here)
            .filter(|(_, sent_here)| **sent_here)
        {
            self.recovery_book.mark_sent_here(event);
        }
        self.recovery_book.keep_batch(events).await
    }
}

/// A sealed child template authorized by one selected parent checkpoint. The
/// Identity and actual native-clock birth fixed by the core migration adopter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MigratedChildContext {
    pub(crate) seed: [u8; 32],
    pub(crate) created_at_ms: u64,
}
impl MigratedChildContext {
    pub(crate) fn identify(
        &self,
        parent: [u8; 16],
        child: &mut RecoveryChild,
        ordinal: usize,
    ) -> Result<(), RecoveryError> {
        use crate::hashing::Sha256;
        let mut hash = Sha256::new();
        hash.update(b"busbar.recovery.imported-unsent-child/1\0");
        hash.update(self.seed);
        hash.update(parent);
        hash.update((ordinal as u64).to_be_bytes());
        hash.update(child.body_fingerprint);
        hash.update([match child.kind {
            RecoveryKind::Usage => 1,
            RecoveryKind::Metering => 2,
            RecoveryKind::Correction => 3,
        }]);
        let digest: [u8; 32] = hash.finalize();
        let operation: [u8; 16] = digest[..16].try_into().expect("fixed digest");
        if operation == [0; 16] || operation == parent {
            return Err(RecoveryError::Invalid(
                "migrated child identity collision".into(),
            ));
        }
        child.operation_id = operation;
        child.first_sent_at_ms = Some(self.created_at_ms);
        Ok(())
    }
}

/// child origin is derived AFTER selection, avoiding a circular event hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryChild {
    pub(crate) operation_id: [u8; 16],
    pub(crate) kind: RecoveryKind,
    pub(crate) body_fingerprint: [u8; 32],
    pub(crate) first_sent_at_ms: Option<u64>,
    pub(crate) payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryOrigin {
    pub operation_id: [u8; 16],
    pub event_fingerprint: [u8; 32],
}

/// The two facts a settled root's payload is read for, decoded without building a JSON tree:
/// whether it names a non-null `origin`, and whether `handoffs` is an empty list. Every other
/// field is skipped.
#[derive(Deserialize)]
struct RootCustody {
    #[serde(default)]
    origin: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    handoffs: Handoffs,
}

/// An ordinary terminal owns these operations exclusively. Linked or malformed custody
/// cannot be retired with one unit: another owner may still need its selected proof.
pub(crate) fn unlinked_root(event: &RecoveryEvent) -> bool {
    busbar_contract::json::parse::<RootCustody>(&event.payload)
        .is_ok_and(|payload| payload.origin.is_none() && payload.handoffs.is_empty_list())
}

/// The shape of a payload's `handoffs` value: an empty list, or anything else (absent, null, a
/// non-empty list or another type).
#[derive(Default)]
enum Handoffs {
    EmptyList,
    #[default]
    Other,
}

impl Handoffs {
    fn is_empty_list(&self) -> bool {
        matches!(self, Self::EmptyList)
    }
}

impl<'de> Deserialize<'de> for Handoffs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
        struct Shape;
        impl<'de> Visitor<'de> for Shape {
            type Value = Handoffs;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Handoffs, A::Error> {
                let empty = seq.next_element::<IgnoredAny>()?.is_none();
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(if empty {
                    Handoffs::EmptyList
                } else {
                    Handoffs::Other
                })
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Handoffs, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Handoffs::Other)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Handoffs, E> {
                Ok(Handoffs::Other)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Handoffs, E> {
                Ok(Handoffs::Other)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Handoffs, E> {
                Ok(Handoffs::Other)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Handoffs, E> {
                Ok(Handoffs::Other)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Handoffs, E> {
                Ok(Handoffs::Other)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Handoffs, E> {
                Ok(Handoffs::Other)
            }
        }
        deserializer.deserialize_any(Shape)
    }
}

#[cfg(test)]
#[path = "tests/recovery_tests.rs"]
pub(in crate::governance) mod tests;
