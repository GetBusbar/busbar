// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Running unit custody. Reports replace a hot snapshot; only the existing usage flush tick
//! writes it. A terminal snapshot owns exact raw operation identities until their durable ACKs.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use busbar_contract::Count;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};
use serde::{Deserialize, Serialize};

use super::recovery::RecoveryEvent;
use super::unit_checkpoint_store::StoreUnitCheckpoints;
use super::{GovState, RecordStoreError, RecordStoreResult};
use crate::persistence::journal::runtime::Carried;

/// Units per flush batch (SHUTDOWN-HANG F3.3): the halt is read and the runtime yielded to between
/// batches, so a drain stops within one batch and the control thread waits at most one batch.
const UNIT_FLUSH_BATCH: usize = 128;

/// The last revision a running report may take. Two revisions stay free above it for the unit's
/// end: the terminal revision [`GovState::finish_unit_checkpoint`] gives it and the sealed
/// revision the flusher gives its terminal operations. A unit whose reports reach it keeps its
/// last report until it ends, so its end can still be counted and billed.
const LAST_RUNNING_REVISION: u64 = u64::MAX - 2;

mod ordinary_completion;
pub mod partitions;
pub use ordinary_completion::OrdinaryTerminalCompletion;
pub(crate) use ordinary_completion::OrdinaryTerminalReservation;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitTarget {
    pub bucket: String,
    pub window: u64,
    pub group: Option<String>,
}

/// A unit's captured audit facts (up to [`partitions::MAX_AUDIT_BYTES`]), shared. They are captured
/// at admission and again when a preparation or a terminal captures them, and never change in
/// between: every copy of the checkpoint (each accepted update starts from one) shares the one
/// capture instead of copying its bytes. Written and read exactly as the byte array (`Vec<u8>`)
/// they always were, so the stored bytes do not change. The last checkpoint holding them
/// releases them.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditFacts(Arc<Vec<u8>>);

impl From<Vec<u8>> for AuditFacts {
    /// Moves the capture into the one shared allocation (its bytes are not copied); every later
    /// copy of a checkpoint shares it.
    fn from(bytes: Vec<u8>) -> Self {
        Self(Arc::new(bytes))
    }
}

impl std::ops::Deref for AuditFacts {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for AuditFacts {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for AuditFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for AuditFacts {
    /// The byte array encoding (a sequence of bytes), as `Vec<u8>` writes it.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        <[u8]>::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for AuditFacts {
    /// Read as `Vec<u8>` reads it; the decoded bytes move into the shared allocation.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<u8>::deserialize(deserializer).map(Self::from)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnitCheckpoint {
    pub id: [u8; 16],
    pub revision: u64,
    pub unit: u64,
    pub principal: String,
    pub group: String,
    pub arrived: u64,
    /// New snapshots settle into the arrival day's budget rows. Older signed snapshots omit
    /// this field and must reproduce their original rate-only terminal operation bodies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub budget_by_arrival_day: bool,
    pub lane: String,
    pub provider: Option<String>,
    pub era_at: u64,
    pub era_entry: Option<[u8; 12]>,
    pub units: BTreeMap<String, Count>,
    pub targets: Vec<UnitTarget>,
    pub metered: bool,
    pub ended: bool,
    pub terminal: Option<Vec<RecoveryEvent>>,
    pub audit: Option<AuditFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<crate::host_measurement::MeasurementEvidence>,
    /// The provider answered but its final stated usage was not billed: the `ReasonCode` name that
    /// ended the unit first (`BUSBAR-5046`), the code's own fixed word (a restored checkpoint's is
    /// read in). Absent when nothing went unread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread: Option<busbar_contract::kept::Text>,
}

/// A stored checkpoint as it is read: [`UnitCheckpoint`]'s fields, with its serde names and
/// defaults, plus the retired selected `partitions`. Unknown fields are refused, as before.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitCheckpointRecord {
    id: [u8; 16],
    revision: u64,
    unit: u64,
    principal: String,
    group: String,
    arrived: u64,
    #[serde(default)]
    budget_by_arrival_day: bool,
    lane: String,
    provider: Option<String>,
    era_at: u64,
    era_entry: Option<[u8; 12]>,
    units: BTreeMap<String, Count>,
    targets: Vec<UnitTarget>,
    metered: bool,
    ended: bool,
    terminal: Option<Vec<RecoveryEvent>>,
    audit: Option<AuditFacts>,
    #[serde(default)]
    measurement: Option<crate::host_measurement::MeasurementEvidence>,
    #[serde(default)]
    unread: Option<busbar_contract::kept::Text>,
    /// Never present on a record a released build wrote: reading one is refused by name.
    #[serde(default)]
    #[allow(dead_code)]
    partitions: Option<partitions::RetiredSelectedPartitions>,
}

impl<'de> Deserialize<'de> for UnitCheckpoint {
    /// Read as it was always written. A record carrying the retired selected `partitions`
    /// (a pre-release record) is refused by name: never misread, never silently dropped.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let UnitCheckpointRecord {
            id,
            revision,
            unit,
            principal,
            group,
            arrived,
            budget_by_arrival_day,
            lane,
            provider,
            era_at,
            era_entry,
            units,
            targets,
            metered,
            ended,
            terminal,
            audit,
            measurement,
            unread,
            partitions: _,
        } = UnitCheckpointRecord::deserialize(deserializer)?;
        Ok(Self {
            id,
            revision,
            unit,
            principal,
            group,
            arrived,
            budget_by_arrival_day,
            lane,
            provider,
            era_at,
            era_entry,
            units,
            targets,
            metered,
            ended,
            terminal,
            audit,
            measurement,
            unread,
        })
    }
}

impl UnitCheckpoint {
    pub fn validate(&self) -> RecordStoreResult<()> {
        crate::off_path::governance::runtime::unit_checkpoint_validate(self)
    }

    pub(super) fn budget_era(&self) -> super::BudgetEra {
        if self.budget_by_arrival_day {
            super::BudgetEra::at(self.era(), self.arrived)
        } else {
            self.era().into()
        }
    }

    /// Ordinary reports replace quantities. The original admission owns their billing facts.
    fn continue_ordinary(&mut self, previous: &Self) -> Option<u64> {
        self.arrived = previous.arrived;
        self.budget_by_arrival_day = previous.budget_by_arrival_day;
        self.era_at = previous.era_at;
        self.era_entry = previous.era_entry;
        previous.revision.checked_add(1)
    }

    pub fn era(&self) -> RawRateEra {
        RawRateEra {
            effective_from: self.era_at,
            entry_id: self.era_entry.map(EntryId),
        }
    }
}

/// One terminal unit's removal in a flush batch (SHUTDOWN-HANG F3.1). Not serialised: the hint is
/// RAM-only evidence from the root's seal, and `UnitCheckpoint` is unchanged.
pub struct UnitRemoval<'a> {
    pub snapshot: &'a UnitCheckpoint,
    /// The unit's live audit line as this process sealed it (F1a), when the root noted it.
    pub audit: Option<Carried>,
}

pub(crate) mod book;

pub use book::UnitAuditMiss;
#[cfg(test)]
pub(crate) use book::UnitCustody;
use book::{Pending, PendingBook};

#[derive(Default)]
pub(crate) struct UnitCheckpointBook {
    identity: Arc<()>,
    pub(crate) sink: OnceLock<Arc<StoreUnitCheckpoints>>,
    pub(crate) pending: PendingBook,
    flushing: tokio::sync::Mutex<()>,
}

/// A checkpoint refusal: its message is a fixed word of the program, so nothing is allocated.
pub(crate) fn error(message: &'static str) -> RecordStoreError {
    RecordStoreError::fixed(message)
}

impl GovState {
    /// Bind after usage recovery is attached and before admitting any units. A recovered running
    /// unit ends at its last confirmed report, without reconstructing an admission or a fee. Off the
    /// request path: called once at boot (the root's `boot`), before any unit is admitted.
    pub async fn attach_unit_checkpoint_sink(
        &self,
        sink: Arc<StoreUnitCheckpoints>,
    ) -> RecordStoreResult<()> {
        if !self.recovery_enabled() {
            return Err(error("running unit custody requires usage recovery"));
        }
        let (recovered, persisted_versions) = self.replay_unit_checkpoints(&sink).await?;
        self.unit_checkpoints
            .sink
            .set(sink)
            .map_err(|_| error("unit checkpoint sink already attached"))?;
        {
            let mut pending = self.unit_checkpoints.pending.lock();
            for mut snapshot in recovered {
                let persisted = persisted_versions.get(&snapshot.id).copied();
                if !snapshot.ended {
                    snapshot.ended = true;
                    snapshot.revision = snapshot
                        .revision
                        .checked_add(1)
                        .ok_or_else(|| error("unit checkpoint revision exhausted"))?;
                }
                if pending
                    .insert(snapshot.id, Pending::recovered(snapshot, persisted))
                    .is_some()
                {
                    return Err(error("duplicate running unit checkpoint"));
                }
            }
        }
        if let Err(failed) = self.flush_unit_checkpoints().await {
            let owned = self.unit_checkpoints.pending.lock().all(|entry| {
                entry.persisted() == Some(entry.snapshot().revision)
                    && entry.snapshot().terminal.as_ref().is_some_and(|events| {
                        events
                            .iter()
                            .all(|event| self.recovery_event(event.operation_id).is_some())
                    })
            });
            if !owned {
                return Err(failed);
            }
            tracing::warn!(error = %failed, "recovered unit targets remain admission-blocked while durable usage custody awaits resolution");
        }
        Ok(())
    }

    /// Admission's question, answered from the book's recovered-target index without its lock.
    #[cfg(test)]
    pub(super) fn unresolved_unit_target(&self, bucket: &str, window: u64) -> bool {
        self.unit_checkpoints.pending.blocks(bucket, window)
    }

    /// Every unit entry's custody facts, for a non-retired exit's classification.
    #[cfg(test)]
    pub(crate) fn unit_checkpoint_states(&self) -> Vec<UnitCustody> {
        self.unit_checkpoints.pending.lock().custody_states()
    }

    #[cfg(test)]
    pub(crate) fn unit_checkpoint_pending(&self, id: &[u8; 16]) -> bool {
        self.unit_checkpoints.pending.lock().get(id).is_some()
    }

    /// Records `unit`'s live audit line (its sequence and the chain hash the root sealed) on its
    /// pending checkpoint, so the removal reads that one line (SHUTDOWN-HANG F1a). Zero or several
    /// live checkpoints for the unit is a counted miss; the removal then uses its cold lookup.
    pub fn note_unit_audit(
        &self,
        unit: u64,
        seq: u64,
        hash: [u8; 32],
    ) -> Result<(), UnitAuditMiss> {
        self.unit_checkpoints
            .pending
            .lock()
            .note_unit_audit(unit, Carried { seq, hash })
    }

    /// The audit line hint noted for checkpoint `id`, if any.
    pub(crate) fn unit_checkpoint_audit_hint(&self, id: &[u8; 16]) -> Option<Carried> {
        self.unit_checkpoints
            .pending
            .lock()
            .get(id)
            .and_then(Pending::audit_hint)
    }

    /// The audit line sequence noted for checkpoint `id`, if any.
    pub fn unit_checkpoint_audit_seq(&self, id: &[u8; 16]) -> Option<u64> {
        self.unit_checkpoints
            .pending
            .lock()
            .get(id)
            .and_then(Pending::audit_seq)
    }

    /// The WAL `node_seq` of the oldest audit line a checkpoint in custody still names: the
    /// Ephemeral journal cut never passes the row before it (SEALING-FIX §3.9 floor (b)). One
    /// pass over the book, off the request path (the notary, once per cut trigger).
    pub fn oldest_unit_audit_seq(&self) -> Option<u64> {
        self.unit_checkpoints.pending.lock().oldest_audit_seq()
    }

    /// `note_unit_audit` misses since boot.
    pub fn unit_audit_misses(&self) -> u64 {
        self.unit_checkpoints.pending.audit_misses()
    }

    pub fn unit_checkpoints_enabled(&self) -> bool {
        self.unit_checkpoints.sink.get().is_some()
    }

    /// No Store call occurs on a report, including a streamed piece.
    pub fn stage_unit_checkpoint(&self, mut snapshot: UnitCheckpoint) {
        if !self.unit_checkpoints_enabled() {
            return;
        }
        let mut pending = self.unit_checkpoints.pending.lock();
        match pending.edit(&snapshot.id) {
            Some(mut previous) if !previous.snapshot().ended => {
                // Exhaustion fails closed by keeping the last checkpoint; never wrap its identity,
                // and never take the two revisions the unit's end needs.
                let Some(next) = snapshot
                    .continue_ordinary(previous.snapshot())
                    .filter(|next| *next <= LAST_RUNNING_REVISION)
                else {
                    return;
                };
                snapshot.revision = next;
                previous.replace_snapshot(snapshot);
            }
            Some(_) => {}
            // A first report already past the bound would leave its end no revision: it is not
            // staged, and the end is counted and billed from revision 0.
            None if snapshot.revision > LAST_RUNNING_REVISION => {}
            None => {
                pending.insert(snapshot.id, Pending::live(snapshot));
            }
        }
    }

    /// Returns true when durable unit custody owns this bill. The caller must then bypass the
    /// ordinary write-behind bill, whose independently generated operation IDs would duplicate it.
    pub fn finish_unit_checkpoint(&self, snapshot: UnitCheckpoint) -> bool {
        self.finish_unit_checkpoint_then(snapshot, || {})
    }

    /// [`Self::finish_unit_checkpoint`], with `after_publish` run once the terminal counts are
    /// published to their budget cells, under the shard guards that published them: the
    /// admission's last unit gives its hold on capped windows back there (design d). Not run when
    /// nothing is applied here (custody off, an earlier terminal already applied, or a refused
    /// accrual): the hold then waits for the admission's last participant to end.
    pub(crate) fn finish_unit_checkpoint_then(
        &self,
        mut snapshot: UnitCheckpoint,
        after_publish: impl FnOnce(),
    ) -> bool {
        if !self.unit_checkpoints_enabled() {
            return false;
        }
        snapshot.ended = true;
        let mut pending = self.unit_checkpoints.pending.lock();
        let previous = pending.get(&snapshot.id);
        if previous.is_some_and(|p| p.snapshot().ended) {
            return true;
        }
        // The end takes the next revision and leaves one for the flusher's seal. A running entry
        // from `stage_unit_checkpoint` always has both (LAST_RUNNING_REVISION). One without them
        // cannot be ended in custody: it fails closed. Its last report stays in custody, nothing is
        // posted that could never be billed, the hold is not given back here (`after_publish` is
        // not run), and its targets refuse admission while it is unresolved.
        snapshot.revision = match previous {
            Some(entry) => match snapshot
                .continue_ordinary(entry.snapshot())
                .filter(|next| *next < u64::MAX)
            {
                Some(next) => next,
                None => {
                    tracing::error!(
                        unit = snapshot.unit,
                        "unit checkpoint revision exhausted at its end; its targets refuse admission while its last report stays in custody"
                    );
                    let held = Pending::recovered(entry.snapshot().clone(), entry.persisted());
                    pending.insert(snapshot.id, held);
                    return true;
                }
            },
            None => 0,
        };
        if snapshot.audit.is_none() {
            snapshot.audit = previous.and_then(|p| p.snapshot().audit.clone());
        }
        let persisted = previous.and_then(Pending::persisted);
        // Admission does not take the book's lock, so it may run between a failed apply and the
        // recovered insert. A failed apply changes no count, and the entry is still the
        // pre-finish live one, so such an admission sees exactly the pre-finish state.
        let entry = match self.apply_unit_checkpoint_live_then(&snapshot, after_publish) {
            Ok(()) => Pending::terminal(snapshot, persisted),
            Err(failed) => {
                tracing::error!(unit = snapshot.unit, error = %failed,
                    "terminal unit hot accounting failed; local terminal snapshot retained pending persistence");
                Pending::recovered(snapshot, persisted)
            }
        };
        pending.insert(entry.snapshot().id, entry);
        true
    }

    /// Called by the flusher's tick, boot restore and the upgrade candidate: never halted.
    pub async fn flush_unit_checkpoints(&self) -> RecordStoreResult<()> {
        self.flush_unit_checkpoints_until(&|| false).await
    }

    /// One pass in batches of `UNIT_FLUSH_BATCH` (SHUTDOWN-HANG F3.3/F4 [M]). `halt` is read before
    /// each batch and the pass returns at the first boundary where it is true; a batch already
    /// started runs to its end, so no write is dropped, and the items not reached stay in custody.
    /// Terminal entries go first, then running entries whose revision moved; the pass yields to
    /// the runtime after every batch.
    pub async fn flush_unit_checkpoints_until(
        &self,
        halt: &(impl Fn() -> bool + Sync),
    ) -> RecordStoreResult<()> {
        #[cfg(any(test, feature = "test-support"))]
        let diag_lock = crate::test_hooks::diag_settle::Span::start("lock");
        let _flush = self.unit_checkpoints.flushing.lock().await;
        #[cfg(any(test, feature = "test-support"))]
        let diag_pass = {
            diag_lock.phase(0, 0);
            crate::test_hooks::diag_settle::Span::start("pass")
        };
        let mut first_error = None;
        let Some(sink) = self.unit_checkpoints.sink.get() else {
            #[cfg(any(test, feature = "test-support"))]
            {
                diag_pass.pass();
                crate::test_hooks::diag_settle::maybe_print(
                    self.unit_checkpoints.pending.terminal_counter().count(),
                );
            }
            return first_error.map_or(Ok(()), Err);
        };
        let ids = self.unit_checkpoints.pending.lock().flush_order();
        for batch in ids.chunks(UNIT_FLUSH_BATCH) {
            if halt() {
                break;
            }
            for (id, failed) in self.flush_unit_batch(sink.as_ref(), batch).await {
                tracing::warn!(checkpoint = %hex::encode(id), error = %failed,
                    "running money checkpoint remains unresolved and will retry");
                first_error.get_or_insert(failed);
            }
            #[cfg(any(test, feature = "test-support"))]
            crate::test_hooks::diag_settle::maybe_print(
                self.unit_checkpoints.pending.terminal_counter().count(),
            );
            tokio::task::yield_now().await;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            diag_pass.pass();
            crate::test_hooks::diag_settle::maybe_print(
                self.unit_checkpoints.pending.terminal_counter().count(),
            );
        }
        first_error.map_or(Ok(()), Err)
    }

    /// An entry's flush snapshot, with its terminal events sealed when it has just ended.
    pub(crate) fn unit_flush_item(&self, id: [u8; 16]) -> RecordStoreResult<Option<UnitFlushItem>> {
        let mut pending = self.unit_checkpoints.pending.lock();
        let Some(mut entry) = pending.edit(&id) else {
            return Ok(None);
        };
        entry.snapshot().validate()?;
        if entry.snapshot().ended && entry.snapshot().terminal.is_none() {
            let events = self.unit_terminal_events(entry.snapshot())?;
            let revision = entry
                .snapshot()
                .revision
                .checked_add(1)
                .ok_or_else(|| error("unit checkpoint revision exhausted"))?;
            let mut sealed = entry.snapshot().clone();
            sealed.terminal = Some(events.clone());
            sealed.revision = revision;
            sealed.validate()?;
            if let Some(signal) = entry.ordinary_signal() {
                signal.fund_events(&events)?;
            }
            entry.set_terminal(events, revision);
        }
        Ok(Some(UnitFlushItem {
            id,
            snapshot: entry.snapshot().clone(),
            persisted: entry.persisted(),
            recovered: entry.is_recovered(),
            sealed_here: entry.sealed_here(),
            ordinary_signal: entry.ordinary_signal().cloned(),
            failed: None,
        }))
    }
}

/// One entry in a flush batch.
pub(crate) struct UnitFlushItem {
    pub(crate) id: [u8; 16],
    pub(crate) snapshot: UnitCheckpoint,
    pub(crate) persisted: Option<u64>,
    pub(crate) recovered: bool,
    /// K4A: this process sealed the snapshot's terminal vector, so its revision-0 Intents were
    /// first sent here (see `Pending::sealed_here`). False for a terminal replayed from the Store.
    pub(crate) sealed_here: bool,
    pub(crate) ordinary_signal: Option<Arc<ordinary_completion::OrdinarySignal>>,
    pub(crate) failed: Option<RecordStoreError>,
}

#[cfg(test)]
impl GovState {
    /// Holds the book's lock, as the flusher's id snapshot and the request-path writers do.
    pub(crate) fn hold_unit_checkpoint_book(&self) -> impl Drop + '_ {
        self.unit_checkpoints.pending.hold()
    }

    /// The reference answer: a full walk of the book.
    pub(crate) fn reference_unresolved_unit_target(&self, bucket: &str, window: u64) -> bool {
        !self.unit_checkpoints.pending.lock().all(|entry| {
            !(entry.is_recovered()
                && entry
                    .snapshot()
                    .targets
                    .iter()
                    .any(|target| target.bucket == bucket && target.window == window))
        })
    }

    /// Entries the book has visited so far, across all its counted structures.
    pub(crate) fn unit_checkpoint_visits(&self) -> u64 {
        self.unit_checkpoints.pending.visits()
    }

    /// The book itself, for tests that drive its mutation surface directly.
    fn unit_checkpoint_book(&self) -> &PendingBook {
        &self.unit_checkpoints.pending
    }

    /// Rebuilds the derived indexes from the map and asserts them; returns the recovered count.
    pub(crate) fn check_unit_checkpoint_book(&self) -> usize {
        self.unit_checkpoints.pending.check();
        self.unit_checkpoints.pending.recovered_live()
    }
}

#[cfg(test)]
#[path = "tests/unit_checkpoint_book_tests.rs"]
mod book_tests;
