// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::unit_checkpoint` off-path code (see `crate::off_path::governance`): the background
//! flusher's batch (persist, terminal selection, raw recovery drive, recovered-target reload,
//! removal) and the book's flush-order and exit walks. None of it runs per request: its callers
//! are `flush_unit_checkpoints_until` (the budget flusher's tick, drain, shutdown, boot attach and
//! the upgrade candidate) and the non-retired exit's custody classification. The sink's boot
//! attach stays beside the sink slot it fills (`governance::unit_checkpoint`), where the frozen
//! late-binding seam (W3.11) is counted.

use std::collections::BTreeMap;

use crate::governance::recovery::{RecoveryEvent, RecoveryState};
use crate::governance::unit_checkpoint::book::{Pending, PendingGuard};
#[cfg(test)]
use crate::governance::unit_checkpoint::UnitCustody;
use crate::governance::unit_checkpoint::{error, UnitCheckpoint, UnitRemoval};
use crate::governance::{
    era_bucket, rendered_error, BudgetCell, GovState, RecordStoreError, RecordStoreResult,
};

impl GovState {
    /// The sink's boot replay, for `attach_unit_checkpoint_sink`: every unit the Store holds,
    /// validated, a selected running unit advanced to its recovered terminal, and its audit
    /// rebuilt, with the revision each unit had on the Store. Off the request path: called once,
    /// at the sink's boot attach.
    pub(crate) async fn replay_unit_checkpoints(
        &self,
        sink: &super::unit_checkpoint_store::StoreUnitCheckpoints,
    ) -> RecordStoreResult<(Vec<UnitCheckpoint>, BTreeMap<[u8; 16], u64>)> {
        let mut recovered = sink.replay().await?;
        let persisted_versions: BTreeMap<_, _> = recovered
            .iter()
            .map(|snapshot| (snapshot.id, snapshot.revision))
            .collect();
        let mut lookup = sink.audit_lookup(&recovered);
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
            sink.recover_with_lookup(snapshot, &mut lookup).await?;
        }
        Ok((recovered, persisted_versions))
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
        sink: &super::unit_checkpoint_store::StoreUnitCheckpoints,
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
        #[cfg(any(test, feature = "test-support"))]
        if let Some((_, why)) = failed.first() {
            crate::test_hooks::diag_settle::error("item", why);
        }

        // P: persist every item whose revision is not yet persisted.
        let moved: Vec<usize> = (0..items.len())
            .filter(|&at| items[at].persisted != Some(items[at].snapshot.revision))
            .collect();
        #[cfg(any(test, feature = "test-support"))]
        let diag_p = crate::test_hooks::diag_settle::Span::start("P");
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
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut p_failed = 0;
            for item in &items {
                if let Some(why) = &item.failed {
                    if p_failed == 0 {
                        crate::test_hooks::diag_settle::error("P", why);
                    }
                    p_failed += 1;
                }
            }
            diag_p.phase(moved.len(), p_failed);
            crate::test_hooks::diag_settle::batch(
                items.len(),
                items
                    .iter()
                    .filter(|item| {
                        item.failed.is_none()
                            && item.snapshot.terminal.is_some()
                            && !item.awaiting_terminal_reader
                    })
                    .count(),
                items
                    .iter()
                    .filter(|item| item.awaiting_terminal_reader)
                    .count(),
            );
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
        #[cfg(any(test, feature = "test-support"))]
        let diag_t = crate::test_hooks::diag_settle::Span::start("T");
        let mut intents: Vec<(usize, RecoveryEvent)> = Vec::new();
        {
            // R0: one receipt-restore snapshot for the batch, under the flushing lock (this
            // function's only caller holds it), dropped at the end of this block, before the
            // batch's first keep (see `UnitReceiptSnapshot`). R0b: it reads only the heads of the
            // terminal operations of the batch's live units sealed here, by key, together.
            let mut receipts = crate::governance::recovery::UnitReceiptSnapshot::of_batch(
                items
                    .iter()
                    .filter(|item| !item.recovered && item.sealed_here)
                    .flat_map(|item| item.snapshot.terminal.iter().flatten().cloned()),
            );
            for (at, item) in items.iter_mut().enumerate() {
                let start = intents.len();
                // A recovered unit, or one whose terminal this process did not seal, takes the
                // full per-operation restore (R0 condition 5).
                let batch_receipts = (!item.recovered && item.sealed_here).then_some(&mut receipts);
                match self
                    .unselected_unit_terminal(&item.snapshot, at, &mut intents, batch_receipts)
                    .await
                {
                    Ok(()) => {}
                    Err(why) => {
                        intents.truncate(start);
                        item.failed = Some(why);
                    }
                }
            }
        }
        intents.retain(|(at, _)| items[*at].failed.is_none());
        if !intents.is_empty() {
            let events: Vec<RecoveryEvent> =
                intents.iter().map(|(_, event)| event.clone()).collect();
            // K4A: only a terminal this process sealed was first sent here; one replayed from the
            // Store keeps its unknown landing.
            let sent_here: Vec<bool> = intents
                .iter()
                .map(|(at, _)| items[*at].sealed_here)
                .collect();
            let results = self.keep_recovery_events(&events, &sent_here).await;
            for ((at, event), result) in intents.iter().zip(results) {
                if let Err(why) = result {
                    items[*at].failed.get_or_insert(why);
                    // R0 condition 3: the keep's own predicate refused (or could not decide) what
                    // the batch snapshot suggested, so the snapshot is not trusted for this
                    // operation again: it takes the full per-operation read now. The unit stays
                    // failed for this pass either way; a read that fails changes nothing.
                    if let Err(reread) = self.restore_unit_terminal_receipt(event).await {
                        tracing::debug!(error = %reread,
                            "terminal operation re-read after a refused keep did not restore");
                    }
                }
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        let t_failed: Vec<bool> = {
            let t_failed: Vec<bool> = items.iter().map(|item| item.failed.is_some()).collect();
            if let Some(why) = items.iter().find_map(|item| item.failed.as_ref()) {
                crate::test_hooks::diag_settle::error("T", why);
            }
            diag_t.phase(items.len(), t_failed.iter().filter(|f| **f).count());
            t_failed
        };
        // V-K2: drive every selected operation of the batch to Settled, in lockstep.
        #[cfg(any(test, feature = "test-support"))]
        let diag_vk2 = crate::test_hooks::diag_settle::Span::start("VK2");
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
        #[cfg(any(test, feature = "test-support"))]
        {
            for (_, id) in &operations {
                let state = match self.recovery_event(*id) {
                    None => "none".to_owned(),
                    Some(event) if event.state == RecoveryState::Intent => {
                        if self.recovery_sent_here(*id) {
                            "Intent/sent_here".to_owned()
                        } else {
                            "Intent/not_sent_here".to_owned()
                        }
                    }
                    Some(RecoveryEvent { state, .. }) => format!("{state:?}"),
                };
                crate::test_hooks::diag_settle::op_state(state);
            }
            let mut vk2_failed = 0;
            for (item, before) in items.iter().zip(&t_failed) {
                if let (Some(why), false) = (&item.failed, *before) {
                    if vk2_failed == 0 {
                        crate::test_hooks::diag_settle::error("VK2", why);
                    }
                    vk2_failed += 1;
                }
            }
            diag_vk2.phase(operations.len(), vk2_failed);
        }
        // R: recovered targets refreshed, then one removal per settled unit.
        #[cfg(any(test, feature = "test-support"))]
        let diag_refresh = crate::test_hooks::diag_settle::Span::start("Rrefresh");
        #[cfg(any(test, feature = "test-support"))]
        let mut refreshed = 0;
        for item in &mut items {
            if item.failed.is_none() && item.recovered {
                #[cfg(any(test, feature = "test-support"))]
                {
                    refreshed += 1;
                }
                if let Err(why) = self.refresh_recovered_unit_targets(&item.snapshot).await {
                    #[cfg(any(test, feature = "test-support"))]
                    crate::test_hooks::diag_settle::error("Rrefresh", &why);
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
        #[cfg(any(test, feature = "test-support"))]
        diag_refresh.phase(refreshed, 0);
        if items.is_empty() {
            return failed;
        }
        #[cfg(any(test, feature = "test-support"))]
        let (diag_r, before_r, r_items) = (
            crate::test_hooks::diag_settle::Span::start("R"),
            failed.len(),
            items.len(),
        );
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
                    let removed = pending.remove(&item.id);
                    drop(pending);
                    // A selected entry's hold leaves with it, its counts reloaded first.
                    if let Some(mut removed) = removed {
                        self.give_back_entry_hold(&item.snapshot.targets, removed.take_unit_hold());
                    }
                    for event in item.snapshot.terminal.iter().flatten() {
                        self.forget_confirmed_recovery(event.operation_id);
                    }
                }
                Some(Err(why)) => failed.push((item.id, why)),
                None => failed.push((item.id, error("unit checkpoint batch result missing"))),
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            let r_failed = failed.len() - before_r;
            if let Some((_, why)) = failed.get(before_r) {
                crate::test_hooks::diag_settle::error("R", why);
            }
            diag_r.phase(r_items, r_failed);
            crate::test_hooks::diag_settle::settled(r_items - r_failed);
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
        mut receipts: Option<&mut crate::governance::recovery::UnitReceiptSnapshot>,
    ) -> RecordStoreResult<()> {
        self.validate_selected_terminal(snapshot)?;
        for initial in snapshot.terminal.iter().flatten() {
            match receipts.as_deref_mut() {
                Some(receipts) => {
                    self.restore_unit_terminal_receipt_from(initial, receipts)
                        .await?;
                }
                None => self.restore_unit_terminal_receipt(initial).await?,
            }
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
    #[cfg(test)]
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
                && a.lanes.len() == b.lanes.len()
                && a.lanes.iter().zip(&b.lanes).all(|(a, b)| {
                    a.lane == b.lane
                        && a.cohort() == b.cohort()
                        && a.cur == b.cur
                        && a.flushed == b.flushed
                        && a.flushed_era == b.flushed_era
                })
        }
        _ => false,
    }
}
