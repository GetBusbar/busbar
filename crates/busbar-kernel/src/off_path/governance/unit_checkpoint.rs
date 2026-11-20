// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::unit_checkpoint` off-path code (see `crate::off_path::governance`): the unit
//! checkpoint sink's boot attach, the background flusher's batch (persist, terminal selection,
//! raw recovery drive, recovered-target reload, removal) and the book's flush-order and exit
//! walks. None of it runs per request: its callers are boot (`attach_unit_checkpoint_sink`, from
//! the root's boot), `flush_unit_checkpoints_until` (the budget flusher's tick, drain, shutdown
//! and the upgrade candidate) and the non-retired exit's custody classification.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::governance::recovery::{RecoveryEvent, RecoveryState};
use crate::governance::unit_checkpoint::book::{Pending, PendingGuard};
use crate::governance::unit_checkpoint::{
    error, UnitCheckpoint, UnitCheckpointSink, UnitCustody, UnitRemoval,
};
use crate::governance::{
    era_bucket, rendered_error, BudgetCell, GovState, RecordStoreError, RecordStoreResult,
};

impl GovState {
    /// Bind after usage recovery is attached and before admitting any units. A recovered running
    /// unit ends at its last confirmed report, without reconstructing an admission or a fee. Off the
    /// request path: called once at boot (the root's `boot`), before any unit is admitted.
    pub async fn attach_unit_checkpoint_sink(
        &self,
        sink: Arc<dyn UnitCheckpointSink>,
    ) -> RecordStoreResult<()> {
        if !self.recovery_enabled() {
            return Err(error("running unit custody requires usage recovery"));
        }
        let mut recovered = sink.replay().await?;
        let persisted_versions: BTreeMap<_, _> = recovered
            .iter()
            .map(|snapshot| (snapshot.id, snapshot.revision))
            .collect();
        for snapshot in &mut recovered {
            snapshot.validate()?;
            if let Some(partitions) = &mut snapshot.partitions {
                if !snapshot.ended || partitions.fee.pending() {
                    partitions.recover_running();
                    snapshot.ended = true;
                    snapshot.revision = snapshot
                        .revision
                        .checked_add(1)
                        .ok_or_else(|| error("unit checkpoint revision exhausted"))?;
                }
            }
            if snapshot.partitions.is_some() && snapshot.terminal.is_none() {
                snapshot.terminal = Some(self.unit_terminal_events(snapshot)?);
                snapshot.revision = snapshot
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| error("unit checkpoint revision exhausted"))?;
                snapshot.validate()?;
            }
            self.validate_selected_terminal(snapshot)?;
            sink.recover_audit(snapshot).await?;
        }
        self.unit_checkpoints
            .sink
            .set(sink)
            .map_err(|_| error("unit checkpoint sink already attached"))?;
        {
            let mut pending = self.unit_checkpoints.pending.lock();
            for mut snapshot in recovered {
                // A selected running recovery was advanced before audit reconstruction above;
                // its recovered disposition must still be published, not treated as an ACK.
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

    /// One batch through the phases (SHUTDOWN-HANG F3.3): P for every item that moved, then T
    /// (every terminal operation selected before any is driven), then V-K2 (each operation driven
    /// to Settled), then R (one removal per settled unit, carrying its audit hint). Per-item order
    /// is unchanged, and every phase isolates its items: one that fails leaves the batch with its
    /// error and is retried next pass, while its siblings continue. Returns the failures. Off the
    /// request path: called only by `flush_unit_checkpoints_until` (the flusher's tick, drain,
    /// shutdown, boot attach and the upgrade candidate).
    pub(crate) async fn flush_unit_batch(
        &self,
        sink: &dyn UnitCheckpointSink,
        ids: &[[u8; 16]],
    ) -> Vec<([u8; 16], RecordStoreError)> {
        let mut failed = Vec::new();
        let mut items = Vec::with_capacity(ids.len());
        for id in ids {
            match self.unit_flush_item(*id) {
                Ok(Some(item)) => items.push(item),
                Ok(None) => {}
                Err(why) => failed.push((*id, why)),
            }
        }

        // P: persist every item whose revision is not yet persisted.
        let moved: Vec<usize> = (0..items.len())
            .filter(|&at| items[at].persisted != Some(items[at].snapshot.revision))
            .collect();
        if !moved.is_empty() {
            let snapshots: Vec<UnitCheckpoint> =
                moved.iter().map(|&at| items[at].snapshot.clone()).collect();
            let mut results = sink.persist_batch(&snapshots).await.into_iter();
            for &at in &moved {
                let item = &mut items[at];
                match results.next() {
                    Some(Ok(())) => {
                        if let Some(mut entry) = self.unit_checkpoints.pending.lock().edit(&item.id)
                        {
                            entry.set_persisted(item.snapshot.revision);
                        }
                    }
                    Some(Err(why)) => item.failed = Some(why),
                    None => item.failed = Some(error("unit checkpoint batch result missing")),
                }
            }
        }
        // A running item is done once persisted; a failed one leaves the batch.
        items.retain_mut(|item| match item.failed.take() {
            Some(why) => {
                failed.push((item.id, why));
                false
            }
            None => item.snapshot.terminal.is_some() && !item.awaiting_terminal_reader,
        });

        // T: select every terminal operation of the batch before driving any, in one keep.
        let mut intents: Vec<(usize, RecoveryEvent)> = Vec::new();
        for (at, item) in items.iter_mut().enumerate() {
            let start = intents.len();
            match self
                .unselected_unit_terminal(&item.snapshot, at, &mut intents)
                .await
            {
                Ok(()) => {}
                Err(why) => {
                    intents.truncate(start);
                    item.failed = Some(why);
                }
            }
        }
        intents.retain(|(at, _)| items[*at].failed.is_none());
        if !intents.is_empty() {
            let events: Vec<RecoveryEvent> =
                intents.iter().map(|(_, event)| event.clone()).collect();
            let results = self.keep_recovery_events(&events).await;
            for ((at, _), result) in intents.iter().zip(results) {
                if let Err(why) = result {
                    items[*at].failed.get_or_insert(why);
                }
            }
        }
        // V-K2: drive every selected operation of the batch to Settled, in lockstep.
        let mut operations: Vec<(usize, [u8; 16])> = Vec::new();
        for (at, item) in items.iter().enumerate() {
            if item.failed.is_none() {
                operations.extend(
                    item.snapshot
                        .terminal
                        .iter()
                        .flatten()
                        .map(|initial| (at, initial.operation_id)),
                );
            }
        }
        if !operations.is_empty() {
            let ids: Vec<[u8; 16]> = operations.iter().map(|(_, id)| *id).collect();
            let results = self.drive_raw_recoveries(&ids).await;
            // One ambiguous operation does not strand its siblings; a unit is settled only when
            // all of its operations are.
            for ((at, id), result) in operations.iter().zip(results) {
                let item = &mut items[*at];
                if let Err(failed) = result {
                    item.failed.get_or_insert(failed);
                } else if !self
                    .recovery_event(*id)
                    .is_some_and(|e| e.state == RecoveryState::Settled)
                {
                    item.failed.get_or_insert_with(|| {
                        error("terminal unit awaits durable recovery acknowledgement")
                    });
                }
            }
        }
        // R: recovered targets refreshed, then one removal per settled unit.
        for item in &mut items {
            if item.failed.is_none() && item.recovered {
                if let Err(why) = self.refresh_recovered_unit_targets(&item.snapshot).await {
                    item.failed = Some(why);
                }
            }
        }
        items.retain_mut(|item| match item.failed.take() {
            Some(why) => {
                failed.push((item.id, why));
                false
            }
            None => true,
        });
        if items.is_empty() {
            return failed;
        }
        let results = {
            let removals: Vec<UnitRemoval<'_>> = items
                .iter()
                .map(|item| UnitRemoval {
                    snapshot: &item.snapshot,
                    audit: self.unit_checkpoint_audit_hint(&item.id),
                })
                .collect();
            sink.remove_batch(&removals).await
        };
        let mut results = results.into_iter();
        for item in &items {
            match results.next() {
                Some(Ok(())) => {
                    let mut pending = self.unit_checkpoints.pending.lock();
                    let Some(mut entry) = pending.edit(&item.id) else {
                        failed.push((
                            item.id,
                            error("original checkpoint disappeared before R acknowledgement"),
                        ));
                        continue;
                    };
                    if let Err(why) =
                        entry.confirm_ordinary(&item.snapshot, item.ordinary_signal.as_ref())
                    {
                        failed.push((item.id, why));
                        continue;
                    }
                    pending.remove(&item.id);
                    drop(pending);
                    for event in item.snapshot.terminal.iter().flatten() {
                        self.forget_confirmed_recovery(event.operation_id);
                    }
                }
                Some(Err(why)) => failed.push((item.id, why)),
                None => failed.push((item.id, error("unit checkpoint batch result missing"))),
            }
        }
        failed
    }

    /// Phase T for one unit: restore its terminal receipts, check each selected terminal
    /// operation is this exact identity, and push the Intents not yet selected onto `intents`,
    /// tagged with `at` (the pass keeps them in one batch). Called only by `flush_unit_batch`.
    async fn unselected_unit_terminal(
        &self,
        snapshot: &UnitCheckpoint,
        at: usize,
        intents: &mut Vec<(usize, RecoveryEvent)>,
    ) -> RecordStoreResult<()> {
        self.validate_selected_terminal(snapshot)?;
        for initial in snapshot.terminal.iter().flatten() {
            self.restore_unit_terminal_receipt(initial).await?;
            if self.recovery_event(initial.operation_id).is_none() {
                intents.push((at, initial.clone()));
            } else if self.recovery_initial_event(initial.operation_id).as_ref() != Some(initial) {
                return Err(error(
                    "terminal unit operation identity differs from recovery custody",
                ));
            }
        }
        Ok(())
    }

    /// Once a recovered unit's durable receipts settle, reload its exact targets before allowing
    /// further admission. Active ordinary flushes retain ownership and postpone this refresh.
    /// Called only by `flush_unit_batch` (phase R), off the request path.
    async fn refresh_recovered_unit_targets(
        &self,
        snapshot: &UnitCheckpoint,
    ) -> RecordStoreResult<()> {
        // Capture the entire hot value, then release every shard/flush guard
        // before crossing Store. Publish only if that same value still owns it.
        let shards = crate::off_path::governance::runtime::unit_checkpoint_counts_shards(
            snapshot
                .targets
                .iter()
                .map(|t| self.budget.shard_index(&t.bucket)),
        );
        // Each target's captured hot cell, beside the durable cell its reload publishes.
        let capture = || -> RecordStoreResult<Vec<(Option<BudgetCell>, Option<BudgetCell>)>> {
            let guards: smallvec::SmallVec<[_; 4]> = shards
                .iter()
                .map(|&index| self.budget.shard_at(index).read())
                .collect();
            let flights = self
                .budget_flushes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            snapshot
                .targets
                .iter()
                .map(|target| {
                    let index = shards
                        .binary_search(&self.budget.shard_index(&target.bucket))
                        .expect("target shard held");
                    let cell = guards[index].get(target.bucket.as_str());
                    if cell.is_some_and(|cell| {
                        cell.dirty || cell.flushing != 0 || cell.correction.is_some()
                    }) || crate::off_path::governance::runtime::unit_checkpoint_counts_in_flight(
                        &flights,
                        &target.bucket,
                    ) {
                        return Err(RecordStoreError(
                            "recovered unit target still has ordinary raw custody".into(),
                        ));
                    }
                    Ok((cell.cloned(), None))
                })
                .collect()
        };
        let mut before = capture()?;
        let epoch = self.recovery_selection_epoch();
        let store = self.core_store()?;
        let check_pending = || -> RecordStoreResult<()> {
            for target in &snapshot.targets {
                let namespace = crate::persistence::partition::namespace(
                    crate::governance::persistence::ledger::USAGE,
                    &[&target.window.to_be_bytes()],
                );
                if store.has_pending_namespace(namespace).map_err(|e| {
                    rendered_error(
                        RecordStoreError::from,
                        format_args!("checkpoint ledger custody: {e:?}"),
                    )
                })? {
                    return Err(RecordStoreError(
                        "recovered unit target has an unresolved native candidate".into(),
                    ));
                }
            }
            Ok(())
        };
        check_pending()?;
        let touched = crate::store::now();
        for (target, (previous, refreshed)) in snapshot.targets.iter().zip(before.iter_mut()) {
            if previous
                .as_ref()
                .is_some_and(|cell| cell.window_start > target.window)
            {
                continue;
            }
            let (plain, dated) = store
                .ledger()
                .get_usage_pair(&target.bucket, &era_bucket(&target.bucket), target.window)
                .await?;
            let mut cell = crate::off_path::governance::state::state_durable_cell(
                &target.bucket,
                plain,
                dated,
                target.window,
            )?;
            cell.last_touch = touched;
            if let Some(previous) = previous {
                cell.group_owners.clone_from(&previous.group_owners);
            }
            if let Some(group) = &target.group {
                cell.group_owners.insert(group.clone());
            }
            *refreshed = Some(cell);
        }
        check_pending()?;
        if self.recovery_selection_epoch() != epoch {
            return Err(RecordStoreError(
                "recovery selection changed during unit reload".into(),
            ));
        }
        let mut guards: smallvec::SmallVec<[_; 4]> = shards
            .iter()
            .map(|&index| self.budget.shard_at(index).write())
            .collect();
        let flights = self
            .budget_flushes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for (target, (previous, _)) in snapshot.targets.iter().zip(&before) {
            let index = shards
                .binary_search(&self.budget.shard_index(&target.bucket))
                .expect("target shard held");
            if !same_checkpoint_cell(previous.as_ref(), guards[index].get(target.bucket.as_str()))
                || crate::off_path::governance::runtime::unit_checkpoint_counts_in_flight(
                    &flights,
                    &target.bucket,
                )
            {
                return Err(RecordStoreError(
                    "running money target changed during durable reload".into(),
                ));
            }
        }
        check_pending()?;
        if self.recovery_selection_epoch() != epoch {
            return Err(RecordStoreError(
                "recovery selection changed before unit reload publication".into(),
            ));
        }
        for (target, (_, cell)) in snapshot.targets.iter().zip(before) {
            if let Some(cell) = cell {
                let index = shards
                    .binary_search(&self.budget.shard_index(&target.bucket))
                    .expect("target shard held");
                crate::governance::sharded::put(&mut guards[index], &target.bucket, cell);
            }
        }
        Ok(())
    }
}

impl PendingGuard<'_> {
    /// The ended, memory-selected entries' ids, in book order. Off the request path: read once
    /// per pass by `flush_unit_checkpoints_until` (the flusher's tick, drain and shutdown).
    pub(crate) fn memory_order(&self) -> Vec<[u8; 16]> {
        self.inner
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_memory_selected() && entry.snapshot().ended)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Every entry's custody facts at exit: id, ended, persisted revision, staged revision,
    /// principal and group. A cold walk: only `unit_checkpoint_states`, for a non-retired exit's
    /// classification and the drain report.
    pub(crate) fn custody_states(&self) -> Vec<UnitCustody> {
        self.inner
            .entries
            .iter()
            .map(|(id, e): (&[u8; 16], &Pending)| UnitCustody {
                id: *id,
                ended: e.snapshot().ended,
                persisted: e.persisted(),
                revision: e.snapshot().revision,
                principal: e.snapshot().principal.clone(),
                group: e.snapshot().group.clone(),
            })
            .collect()
    }
}

// Exact hot-snapshot comparison is the publication revision check. No partial
// comparison of only totals can hide a concurrent fee, era, watermark or owner. Read only by
// `refresh_recovered_unit_targets` (the flusher's recovered-target reload).
fn same_checkpoint_cell(a: Option<&BudgetCell>, b: Option<&BudgetCell>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.correction.is_none()
                && b.correction.is_none()
                && a.group_owners == b.group_owners
                && a.flushing == b.flushing
                && a.flushing_windows == b.flushing_windows
                && a.window_start == b.window_start
                && a.requests == b.requests
                && a.billable_requests == b.billable_requests
                && a.flushed_requests == b.flushed_requests
                && a.flushed_billable_requests == b.flushed_billable_requests
                && a.fee_eras == b.fee_eras
                && a.flushed_fee_eras == b.flushed_fee_eras
                && a.rolled == b.rolled
                && a.rolled_eras == b.rolled_eras
                && a.dirty == b.dirty
                && a.last_touch == b.last_touch
                && a.models.len() == b.models.len()
                && a.models.iter().zip(&b.models).all(|(a, b)| {
                    a.model == b.model
                        && a.era == b.era
                        && a.cur == b.cur
                        && a.flushed == b.flushed
                        && a.flushed_era == b.flushed_era
                })
        }
        _ => false,
    }
}
