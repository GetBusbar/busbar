// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::recovery` off-path code (see `crate::off_path::governance`): the recovery Store
//! trait and its verified-replay defaults, the recovery book's batched keep and the operator
//! recovery list. None of it runs per request: a recovery Store is replayed and verified at boot
//! attach and by recovery checks, a keep batch is one phase of the raw recovery driver or the
//! unit-checkpoint flusher, and the list is the admin control plane. The Store's boot attach stays
//! beside the sink slot it fills (`governance::recovery`), where the frozen late-binding seam
//! (W3.11) is counted.

use crate::governance::recovery::{
    RecoveryAdmin, RecoveryBook, RecoveryError, RecoveryEvent, RecoveryInspection, RecoveryItem,
    RecoveryKind, RecoveryResolution, RecoverySelection, RecoveryState,
};
use crate::governance::{GovState, RecordStoreResult};

/// R0b (SETTLE-THROUGHPUT): what [`RecoverySink::replay_selections`] would answer for one
/// operation, read from that operation's own head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyedSelection {
    /// The full replay returns no selection for it: its head is absent (never kept, or removed).
    NoSelection,
    /// The full replay's selection for it: its head is this node's, walked and verified by the
    /// same calls the full replay makes per head.
    Selected(RecoverySelection),
    /// Only the full replay can answer, because its adoption may change this operation's head: it
    /// is owned by another node, or this node retains an adoption of it. The caller takes the full
    /// replay for it.
    Replay,
}

/// Per-opened-Store persistence. A repeated operation/revision must name exactly
#[async_trait::async_trait]
pub trait RecoverySink: Send + Sync {
    async fn persist(&self, event: &RecoveryEvent) -> Result<(), RecoveryError>;
    async fn replay(&self) -> Result<Vec<RecoveryEvent>, RecoveryError>;

    /// One keep phase of a flush pass (SHUTDOWN-HANG F3.1): a result per event, in order, so one
    /// failure never fails its siblings. The default persists each event alone.
    async fn persist_batch(&self, events: &[RecoveryEvent]) -> Vec<Result<(), RecoveryError>> {
        let mut out = Vec::with_capacity(events.len());
        for event in events {
            out.push(self.persist(event).await);
        }
        out
    }

    /// The operation is settled in this process: drop the evidence carried for its own originals
    /// (SHUTDOWN-HANG F1). Nothing is written.
    fn release(&self, _operation_id: [u8; 16]) {}

    /// Return one bounded summary per operation only AFTER verifying its complete
    async fn replay_selections(&self) -> Result<Vec<RecoverySelection>, RecoveryError> {
        crate::off_path::governance::runtime::recovery_summarize_chains(self.replay().await?)
    }

    /// R0b (SETTLE-THROUGHPUT): [`Self::replay_selections`]' answer for `operations` only, one
    /// [`KeyedSelection`] per operation, in order. A Store answers it from those operations' own
    /// heads (keyed reads), never by scanning every head; an operation only the full replay can
    /// answer (its adoption may move it) is [`KeyedSelection::Replay`]. The default takes the full
    /// replay and keeps the first selection of each operation, so a sink without keyed reads
    /// (the in-memory test sinks) answers exactly as before.
    async fn replay_selections_of(
        &self,
        operations: &[[u8; 16]],
    ) -> Result<Vec<KeyedSelection>, RecoveryError> {
        let mut by_operation = std::collections::HashMap::new();
        for selection in self.replay_selections().await? {
            by_operation
                .entry(selection.initial.operation_id)
                .or_insert(selection);
        }
        Ok(operations
            .iter()
            .map(|operation| {
                by_operation
                    .get(operation)
                    .cloned()
                    .map_or(KeyedSelection::NoSelection, KeyedSelection::Selected)
            })
            .collect())
    }

    /// Confirm exact membership in the CURRENT selected predecessor chain. An
    async fn verify_checkpoint(&self, event: &RecoveryEvent) -> Result<(), RecoveryError> {
        let events = self.replay().await?;
        let present = events.iter().any(|selected| selected == event);
        crate::off_path::governance::runtime::recovery_summarize_chains(events)?;
        if present {
            Ok(())
        } else {
            Err(RecoveryError::Conflict(
                "recovery checkpoint is not in current selected ancestry".into(),
            ))
        }
    }

    /// Confirm exact selected ancestry AND current ownership by this sink. The
    async fn confirm_owned_checkpoint(&self, event: &RecoveryEvent) -> Result<(), RecoveryError> {
        let events = self.replay().await?;
        let present = events.iter().any(|selected| selected == event);
        crate::off_path::governance::runtime::recovery_summarize_chains(events)?;
        if present {
            Ok(())
        } else {
            Err(RecoveryError::Conflict(
                "recovery checkpoint is not in currently owned selected ancestry".into(),
            ))
        }
    }

    /// Adopt through the same full ancestry proof, retaining only its verified
    async fn adopt_verdict_selection(
        &self,
        resolution: &RecoveryResolution,
        transitions: &[RecoveryEvent],
    ) -> Result<RecoverySelection, RecoveryError> {
        let mut selections = crate::off_path::governance::runtime::recovery_summarize_chains(
            self.adopt_verdict(resolution, transitions).await?,
        )?;
        if selections.len() != 1 {
            return Err(RecoveryError::Invalid(
                "adoption must select exactly one operation".into(),
            ));
        }
        let selection = selections.pop().expect("one verified operation");
        if selection.selected.operation_id != resolution.operation_id {
            return Err(RecoveryError::Invalid(
                "adoption selected another operation".into(),
            ));
        }
        Ok(selection)
    }

    /// [`Self::adopt_verdict_selection`] whose selection CAS also carries `guards` (RESOLVE-EVIDENCE:
    /// the receipt and empty ledger cells a not_landed verdict relied on, each expected Absent), so a
    /// write landing after the verdict's read fails the handover instead of being posted over.
    /// StoreRecovery, the production sink, commits them. A sink with no Store CAS to carry them (an
    /// in-memory test sink) adopts as [`Self::adopt_verdict_selection`] does.
    async fn adopt_verdict_selection_guarded(
        &self,
        resolution: &RecoveryResolution,
        transitions: &[RecoveryEvent],
        guards: &[busbar_contract::persistence::Predicate],
    ) -> Result<RecoverySelection, RecoveryError> {
        let _ = guards;
        self.adopt_verdict_selection(resolution, transitions).await
    }

    /// Foreign custody is visible without granting this process any write or send authority.
    async fn inspect_foreign(&self) -> Result<Vec<RecoveryInspection>, RecoveryError> {
        Ok(Vec::new())
    }

    /// Verify a child's immutable origin against the parent's currently selected
    async fn verify_origin(&self, _event: &RecoveryEvent) -> Result<(), RecoveryError> {
        Err(RecoveryError::Unavailable(
            "recovery Store cannot verify external child origin".into(),
        ))
    }

    /// Select a fully journaled, audited ownership handover in one exact head CAS.
    async fn adopt_verdict(
        &self,
        _resolution: &RecoveryResolution,
        _transitions: &[RecoveryEvent],
    ) -> Result<Vec<RecoveryEvent>, RecoveryError> {
        Err(RecoveryError::Unavailable(
            "recovery Store does not support audited foreign custody adoption".into(),
        ))
    }
}

impl RecoveryBook {
    /// Several operations' keeps in one sink call (SHUTDOWN-HANG F3.1 `keep_batch`): per event the
    /// same bookkeeping as `keep`, and a busy runner fails only its own event. A batch of one is
    /// `keep`. The answers are the store's error type, rendered once where each failure arises.
    /// Off the request path: its one caller, `GovState::keep_recovery_events`, is a keep phase of
    /// the raw recovery driver (`drive_raw_recoveries`) or of the unit-checkpoint flusher.
    pub(crate) async fn keep_batch(&self, events: &[RecoveryEvent]) -> Vec<RecordStoreResult<()>> {
        use crate::governance::store_error;
        if let [event] = events {
            return vec![self.keep(event).await.map_err(store_error)];
        }
        let missing = || store_error("recovery keep batch result missing");
        let Some(sink) = self.sink.get() else {
            return events
                .iter()
                .map(|_| Err(store_error("recovery Store is not attached")))
                .collect();
        };
        let mut out: Vec<Option<RecordStoreResult<()>>> = Vec::with_capacity(events.len());
        out.resize_with(events.len(), || None);
        let mut runners = Vec::with_capacity(events.len());
        let mut admitted_at = Vec::with_capacity(events.len());
        for (at, event) in events.iter().enumerate() {
            if events[..at]
                .iter()
                .any(|earlier| earlier.operation_id == event.operation_id)
            {
                out[at] = Some(Err(store_error(
                    "a recovery operation repeats in one keep batch",
                )));
                continue;
            }
            match self.admit(event) {
                Ok(Some(runner)) => {
                    runners.push(runner);
                    admitted_at.push(at);
                }
                Ok(None) => out[at] = Some(Ok(())),
                Err(why) => out[at] = Some(Err(store_error(why))),
            }
        }
        // The guards borrow `runners`, declared before them, so they drop first.
        let mut running = Vec::with_capacity(runners.len());
        let mut admitted = Vec::with_capacity(runners.len());
        let mut members = Vec::with_capacity(runners.len());
        for (runner, at) in runners.iter().zip(admitted_at) {
            match runner.try_enter() {
                Ok(guard) => {
                    running.push(guard);
                    admitted.push(events[at].clone());
                    members.push(at);
                }
                Err(reason) => out[at] = Some(Err(store_error(reason))),
            }
        }
        if !admitted.is_empty() {
            let mut results = sink.persist_batch(&admitted).await.into_iter();
            for at in members {
                out[at] = Some(match results.next() {
                    Some(Ok(())) => self.kept(&**sink, &events[at]).map_err(store_error),
                    Some(Err(why)) => Err(store_error(why)),
                    None => Err(missing()),
                });
            }
        }
        drop(running);
        out.into_iter()
            .map(|answer| answer.unwrap_or_else(|| Err(missing())))
            .collect()
    }
}

impl RecoveryAdmin<'_> {
    /// The operator's recovery list page: unsettled local selections, overlaid by unsettled
    /// foreign inspections, from `after`, at most `limit`. Off the request path: the admin
    /// control plane's recovery list.
    pub async fn list(
        &self,
        after: Option<[u8; 16]>,
        limit: usize,
    ) -> Result<Vec<RecoveryItem>, RecoveryError> {
        if limit == 0 || limit > 1001 {
            return Err(RecoveryError::Invalid(
                "recovery list limit must be 1..=1001".into(),
            ));
        }
        if !self.governance.recovery_book.attached() {
            return Err(RecoveryError::Unavailable(
                "recovery Store is not attached".into(),
            ));
        }
        let local = self.governance.selected_recovery_events();
        let foreign = self.governance.inspect_foreign_recovery().await?;
        let mut items: std::collections::BTreeMap<_, _> = local
            .into_iter()
            .filter(|event| event.state != RecoveryState::Settled)
            .map(|event| (event.operation_id, RecoveryItem::from_event(&event)))
            .collect();
        for inspection in foreign {
            if inspection.event.state == RecoveryState::Settled {
                continue;
            }
            let mut item = RecoveryItem::from_event(&inspection.event);
            item.owner_node = Some(inspection.owner_node);
            item.can_resolve = false;
            items.insert(item.operation_id, item);
        }
        Ok(items
            .into_iter()
            .filter(|(id, _)| after.is_none_or(|after| *id > after))
            .take(limit)
            .map(|(_, item)| item)
            .collect())
    }
}

impl GovState {
    /// Every selected recovery event, shared, a snapshot taken under the book's lock (XRAY2-8).
    /// The book holds each selected event behind an `Arc` and replaces it, never mutates it, so
    /// the snapshot is one allocation and a reference count per operation: no event (payload
    /// included) is copied, whatever the size of the book. A selection that moves after the
    /// snapshot is a new `Arc` in the book; the snapshot keeps the event it saw, exactly as a
    /// copy taken at the same instant would. Off the request path: read by boot attach, raw and
    /// correction recovery resume, and the background flushers' custody capture.
    pub(crate) fn selected_recovery_snapshot(&self) -> Vec<std::sync::Arc<RecoveryEvent>> {
        let entries = self
            .recovery_book
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut events = Vec::with_capacity(entries.len());
        events.extend(entries.values().filter_map(|entry| entry.selected.clone()));
        events
    }

    /// Every selected recovery event, copied out of [`Self::selected_recovery_snapshot`]. Off the
    /// request path: the operator recovery list and tests; no flusher tick reads it.
    pub(crate) fn selected_recovery_events(&self) -> Vec<RecoveryEvent> {
        let events: Vec<RecoveryEvent> = self
            .selected_recovery_snapshot()
            .iter()
            .map(|event| (**event).clone())
            .collect();
        #[cfg(test)]
        crate::governance::recovery::note_book_event_clones(events.len());
        events
    }

    /// The recovery Store's boot restore, for `attach_recovery_sink` once the book holds its
    /// replayed selections: verify each selected operation's origin and restore its custody,
    /// then forget every confirmed one. Off the request path: called once, at boot attach.
    pub(crate) async fn restore_selected_recoveries(&self) -> RecordStoreResult<()> {
        for event in self.selected_recovery_snapshot() {
            self.validate_recovery_origin(&event).await?;
            match event.kind {
                RecoveryKind::Correction => self.restore_correction_recovery(&event)?,
                RecoveryKind::Usage | RecoveryKind::Metering => {
                    self.restore_raw_recovery(&event)?
                }
            }
        }

        for event in self.selected_recovery_snapshot() {
            self.forget_confirmed_recovery(event.operation_id);
        }
        Ok(())
    }
}
