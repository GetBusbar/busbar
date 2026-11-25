// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transfer a terminal unit into exact raw recovery custody, without an ordinary second bill.

use super::recovery::{RecoveryEvent, RecoveryState};
use super::unit_checkpoint::UnitCheckpoint;
use super::*;

fn initial(child: super::recovery::RecoveryChild) -> RecoveryEvent {
    RecoveryEvent {
        operation_id: child.operation_id,
        revision: 0,
        previous_event: None,
        kind: child.kind,
        body_fingerprint: child.body_fingerprint,
        state: RecoveryState::Intent,
        first_sent_at_ms: child.first_sent_at_ms,
        payload: child.payload,
    }
}

impl GovState {
    pub(crate) fn unit_terminal_events(
        &self,
        snapshot: &UnitCheckpoint,
    ) -> RecordStoreResult<Vec<RecoveryEvent>> {
        // The unit's terminal is one transfer: every child it makes, usage and metering alike,
        // is first sent at this one reading.
        let sent_at_ms = crate::store::now_ms();
        if snapshot.partitions.is_some() {
            return Self::selected_terminal_events(snapshot, sent_at_ms);
        }
        let mut cell = BudgetCell::default();
        // No counts, no row (#42): accrue_raw creates a lane row only from a non-zero count.
        cell.accrue_cohort(&snapshot.lane, snapshot.budget_era(), &snapshot.units)
            .map_err(crate::governance::store_error)?;
        let plain = ExactUsageDelta::of(&cell, false);
        let dated = ExactUsageDelta::of(&cell, true);
        let mut events = crate::off_path::governance::runtime::unit_checkpoint_counts_events(
            snapshot
                .targets
                .iter()
                .map(|target| -> RecordStoreResult<Option<RecoveryEvent>> {
                    let Some(child) = Self::usage_recovery_child(
                        &target.bucket,
                        target.window,
                        plain.clone(),
                        dated.clone(),
                        sent_at_ms,
                    )?
                    else {
                        return Ok(None);
                    };
                    Ok(Some(initial(child)))
                }),
        )?;
        let (plane, subject) = busbar_kernel_ledger::cost::split_plane_lane(&snapshot.lane);
        let (member, provider) = if snapshot.measurement.is_some() {
            // Keep the dedicated encoded measurement lane. It is not a member or
            // plane lane and must not merge with either in the metering rows.
            (snapshot.lane.as_str(), "")
        } else {
            // The same columns the live accrual files (`metering_columns`): a plane lane a
            // provider served keeps the whole lane and that provider.
            super::state::metering_columns(
                snapshot.lane.as_str(),
                plane,
                subject,
                snapshot.provider.as_deref(),
            )
        };
        // As the live accrual meters it: the metered request's count, and every class the unit
        // ledgered, each under its class, on every plane (no class is filed apart).
        let mut counts = if snapshot.measurement.is_none()
            && snapshot.metered
            && (!plane.is_empty() || snapshot.provider.is_some())
        {
            MeterCounts::request()
        } else {
            MeterCounts::default()
        };
        counts.usage_units =
            crate::off_path::governance::runtime::unit_checkpoint_counts_usage_units(
                &snapshot.units,
                |_, count| !count.is_zero(),
            );
        let key: MeterIdentity = (
            snapshot.principal.clone(),
            metering_bucket(snapshot.arrived),
            member.into(),
            provider.into(),
            snapshot.era_at,
            snapshot.group.clone(),
            snapshot
                .era()
                .entry_id
                .map(|id| id.metering_version())
                .unwrap_or_default(),
        )
            .into();
        while !counts.is_zero() {
            let (delta, remaining) = metering_flush::metering_chunk(&key, &counts);
            events.push(initial(Self::metering_recovery_child(
                crate::door::op_id().0,
                sent_at_ms,
                &delta,
            )?));
            counts = remaining;
        }
        Ok(events)
    }

    /// The selected terminal vector, collected off the request path for sealing or measuring.
    /// Every child is first sent at `sent_at_ms`.
    fn selected_terminal_events(
        snapshot: &UnitCheckpoint,
        sent_at_ms: u64,
    ) -> RecordStoreResult<Vec<RecoveryEvent>> {
        crate::off_path::governance::runtime::unit_checkpoint_selected_events::<RecoveryEvent>(
            |emit| Self::selected_terminal_children(snapshot, sent_at_ms, emit),
        )
    }

    /// Build all selected children without touching the recovery book, feeding each to `emit` in
    /// order. One usage child per admitted target includes every original lane, and each meter
    /// retains its exact provider. Every child is first sent at `sent_at_ms`: the selected terminal
    /// is one transfer, and this builder reads no clock.
    fn selected_terminal_children(
        snapshot: &UnitCheckpoint,
        sent_at_ms: u64,
        emit: &mut dyn FnMut(RecoveryEvent) -> RecordStoreResult<()>,
    ) -> RecordStoreResult<()> {
        use super::unit_checkpoint::partitions::{
            ValidatedSelectedCheckpoint, MAX_TERMINAL_EVENTS,
        };
        let projection = ValidatedSelectedCheckpoint::try_from(snapshot)?.project()?;
        let mut cell = BudgetCell::default();
        for (lane, counts) in projection.billed_by_lane()? {
            cell.accrue_cohort(&lane, snapshot.budget_era(), &counts)
                .map_err(crate::governance::store_error)?;
        }
        let plain = ExactUsageDelta::of(&cell, false);
        let dated = ExactUsageDelta::of(&cell, true);
        let mut emitted = 0usize;
        for target in &snapshot.targets {
            if let Some(child) = Self::usage_recovery_child(
                &target.bucket,
                target.window,
                plain.clone(),
                dated.clone(),
                sent_at_ms,
            )? {
                emit(initial(child))?;
                emitted += 1;
            }
        }
        for (key, mut counts) in selected_meter_counts(&projection) {
            while !counts.is_zero() {
                if emitted == MAX_TERMINAL_EVENTS {
                    return Err(RecordStoreError(
                        "selected terminal vector exceeds bound".into(),
                    ));
                }
                let (delta, remaining) = metering_flush::metering_chunk(&key, &counts);
                emit(initial(Self::metering_recovery_child(
                    crate::door::op_id().0,
                    sent_at_ms,
                    &delta,
                )?))?;
                emitted += 1;
                counts = remaining;
            }
        }
        Ok(())
    }

    pub(crate) fn validate_selected_terminal(
        &self,
        snapshot: &UnitCheckpoint,
    ) -> RecordStoreResult<()> {
        if snapshot.partitions.is_none() {
            return Ok(());
        }
        let Some(actual) = &snapshot.terminal else {
            return Ok(());
        };
        // The expected vector, dated as the sealed one is: the comparison below reads kind,
        // fingerprint and payload, never a first-sent time, so validating reads no clock. Each
        // expected child is compared with its sealed counterpart as it is built.
        let dated = actual
            .first()
            .and_then(|event| event.first_sent_at_ms)
            .unwrap_or_default();
        let differs = || {
            RecordStoreError("selected terminal vector differs from immutable projection".into())
        };
        let mut sealed = actual.iter();
        Self::selected_terminal_children(snapshot, dated, &mut |e: RecoveryEvent| match sealed
            .next()
        {
            Some(a)
                if a.revision == 0
                    && a.previous_event.is_none()
                    && a.state == RecoveryState::Intent
                    && a.kind == e.kind
                    && a.body_fingerprint == e.body_fingerprint
                    && a.payload == e.payload =>
            {
                Ok(())
            }
            _ => Err(differs()),
        })?;
        if sealed.next().is_some() {
            return Err(differs());
        }
        Ok(())
    }

    pub(super) fn validate_selected_terminal_capacity(
        &self,
        snapshot: &UnitCheckpoint,
    ) -> RecordStoreResult<()> {
        if snapshot.partitions.is_none() {
            return Ok(());
        }
        // Measured as it would be sealed now: the first-sent time is part of the encoded size, and
        // each child's payload is its own encoding, so the children are built to be measured. The
        // sealed record itself is not built: its size is the snapshot's with the children in place.
        let events = Self::selected_terminal_events(snapshot, crate::store::now_ms())?;
        super::unit_checkpoint::partitions::check_sealed_size(snapshot, &events)
    }

    /// The durable checkpoint owns the new counts; move hot counts and both flush watermarks
    /// together so an ordinary flush cannot write the same unit under a second operation id.
    /// Every runtime caller gives an `after_publish` (`apply_unit_checkpoint_live_then`).
    #[cfg(test)]
    pub(super) fn apply_unit_checkpoint_live(
        &self,
        snapshot: &UnitCheckpoint,
    ) -> Result<(), CountError> {
        self.apply_unit_checkpoint_live_then(snapshot, || {})
    }

    /// The durable apply of `apply_unit_checkpoint_live`, then `after_publish` once its counts
    /// are published, under every target's shard guard: the admission's last unit (an ordinary
    /// unit, or a selected unit's terminal transfer) gives its hold on capped windows back there
    /// (design d). Not run when the accrual is refused.
    pub(super) fn apply_unit_checkpoint_live_then(
        &self,
        snapshot: &UnitCheckpoint,
        after_publish: impl FnOnce(),
    ) -> Result<(), CountError> {
        if snapshot.partitions.is_some() {
            return self.apply_selected_checkpoint_counts(snapshot, true, after_publish);
        }
        self.accrue_lanes_targets(
            &snapshot.targets,
            &[(snapshot.lane.as_str(), &snapshot.units)],
            snapshot.budget_era(),
            snapshot.arrived,
            true,
            || Ok(()),
            after_publish,
        )
    }

    /// Accrues the targets like [`Self::accrue_lanes_targets`] for one lane, then `after_publish` once every cell is published, while
    /// every target's shard guard is still held: a settled unit of work gives back its hold there
    /// (`unit_window`'s lock rule). Not run when the accrual is refused: nothing was posted.
    pub(super) fn accrue_count_targets_then<T: CountTarget>(
        &self,
        targets: &[T],
        lane: &str,
        era: BudgetEra,
        units: &std::collections::BTreeMap<String, Count>,
        now: u64,
        before_commit: impl FnOnce() -> Result<(), CountError>,
        after_publish: impl FnOnce(),
    ) -> Result<(), CountError> {
        self.accrue_lanes_targets(
            targets,
            &[(lane, units)],
            era,
            now,
            false,
            before_commit,
            after_publish,
        )
    }

    /// A host-measured unit's terminal counts, accrued in memory to its targets (UNWIRE of the
    /// host measurement terminal, SW-B3): the accrual reports what it applied to the dark seam,
    /// so the tail rides the batch. Its metering row ([`measured_meter`]) is accrued with the
    /// cells, as an ordinary unit's is (SW-HOST, SW2I-1): after every cell is staged and before
    /// any is published, so a refused meter posts no cell and a refused cell meters nothing. A
    /// user measurement's cells and meter are ONE tail (its unit's end); a system measurement has
    /// no target and no unit, so its meter is a tail of its own. Refused whole on overflow;
    /// nothing is posted then.
    pub(crate) fn accrue_measured_terminal(
        &self,
        snapshot: &UnitCheckpoint,
    ) -> Result<(), CountError> {
        let _tail = (snapshot.unit != 0).then(|| super::batch::seam::unit_end(snapshot.unit));
        let (key, counts) = measured_meter(snapshot);
        self.accrue_lanes_targets(
            &snapshot.targets,
            &[(snapshot.lane.as_str(), &snapshot.units)],
            snapshot.budget_era(),
            snapshot.arrived,
            false,
            || {
                if counts.is_zero() {
                    Ok(())
                } else {
                    self.pending_metering.try_accrue(key, counts)
                }
            },
            || {},
        )
    }

    /// A selected unit's counts, posted to its targets; `after_publish` runs once every cell is
    /// published, under every target's shard guard (its hold is given back there). Not run when
    /// the accrual is refused.
    fn apply_selected_checkpoint_counts(
        &self,
        snapshot: &UnitCheckpoint,
        durable: bool,
        after_publish: impl FnOnce(),
    ) -> Result<(), CountError> {
        let projection =
            super::unit_checkpoint::partitions::ValidatedSelectedCheckpoint::try_from(snapshot)
                .and_then(|view| view.project())
                .map_err(|_| CountError::Malformed)?;
        let grouped = projection
            .billed_by_lane()
            .map_err(|_| CountError::Overflow)?;
        let mut lanes: smallvec::SmallVec<[_; 4]> = smallvec::SmallVec::new();
        lanes.extend(grouped.iter().map(|(lane, counts)| (lane.as_str(), counts)));
        if durable {
            self.accrue_lanes_targets(
                &snapshot.targets,
                &lanes,
                snapshot.budget_era(),
                snapshot.arrived,
                true,
                || Ok(()),
                after_publish,
            )
        } else {
            let meters = selected_meter_counts(&projection);
            let accrued = self.accrue_lanes_targets(
                &snapshot.targets,
                &lanes,
                snapshot.budget_era(),
                snapshot.arrived,
                false,
                || {
                    self.pending_metering
                        .try_accrue_selected(&snapshot.principal, meters)
                },
                after_publish,
            );
            // M10 dark seam: the selected meters as accrued (off until SW).
            if accrued.is_ok() {
                super::batch::seam::add(|tail| {
                    for (identity, counts) in selected_meter_counts(&projection) {
                        super::batch::build::metered(tail, identity, &counts)?;
                    }
                    Ok(())
                });
            }
            accrued
        }
    }

    /// A selected unit's counts posted to its targets with no durable custody (its metering is
    /// accrued with them), then `after_publish` once the counts are published, under every
    /// target's shard guard: the unit's hold is given back there (design d). Not run when the
    /// accrual is refused.
    pub(super) fn apply_selected_checkpoint_memory_then(
        &self,
        snapshot: &UnitCheckpoint,
        after_publish: impl FnOnce(),
    ) -> Result<(), CountError> {
        self.apply_selected_checkpoint_counts(snapshot, false, after_publish)
    }

    fn accrue_lanes_targets<T: CountTarget, G>(
        &self,
        targets: &[T],
        lanes: &[(&str, &std::collections::BTreeMap<String, Count>)],
        era: BudgetEra,
        now: u64,
        durable: bool,
        before_commit: impl FnOnce() -> Result<G, CountError>,
        after_publish: impl FnOnce(),
    ) -> Result<(), CountError> {
        // A count-free unit (e.g. a member set 503 before any member bound its lane) adds no row and no
        // count, matching `record_counts_served_in_era`, so the served and checkpoint bills agree
        // (UPG-H2). It still touches a cell it already charged in this window: its terminal
        // checkpoint is custody of that cell (UPG-A04c).
        let count_free = lanes
            .iter()
            .all(|(_, units)| units.values().all(|n| n.is_zero()));
        // A request charges a handful of buckets: the shard list, its guards and the staged cells
        // stay inline on the stack.
        // Kept ascending and distinct as it is built, so the guards are taken in shard order.
        let mut shards: smallvec::SmallVec<[usize; 4]> = smallvec::SmallVec::new();
        for target in targets {
            let index = self.budget.shard_index(target.bucket());
            if let Err(at) = shards.binary_search(&index) {
                shards.insert(at, index);
            }
        }
        let mut guards: smallvec::SmallVec<[_; 4]> = smallvec::SmallVec::new();
        guards.extend(
            shards
                .iter()
                .map(|index| self.budget.shard_at(*index).write()),
        );
        let mut changes: smallvec::SmallVec<[(usize, &str, BudgetCell); 4]> =
            smallvec::SmallVec::new();
        // M10 seam: the targets this accrual posts counts to.
        let mut posted: smallvec::SmallVec<[(&str, u64); 4]> = smallvec::SmallVec::new();
        for target in targets {
            let (bucket, window) = (target.bucket(), target.window());
            let index = shards
                .binary_search(&self.budget.shard_index(bucket))
                .expect("target shard held");
            if count_free {
                let Some(mut cell) = guards[index].get(bucket).cloned() else {
                    continue;
                };
                if cell.window_start != window {
                    continue;
                }
                cell.mutate(|cell| cell.last_touch = now);
                changes.push((index, bucket, cell));
                continue;
            }
            let mut cell = guards[index]
                .get(bucket)
                .cloned()
                .unwrap_or_else(|| BudgetCell::fresh(window));
            if cell.window_start > window {
                if !durable {
                    fn accrue_rolled(
                        cell: &mut BudgetCell,
                        window: u64,
                        lanes: &[(&str, &std::collections::BTreeMap<String, Count>)],
                        era: BudgetEra,
                    ) -> Result<(), CountError> {
                        fn delta(
                            rows: &mut Vec<(u64, ExactUsageDelta)>,
                            window: u64,
                        ) -> &mut ExactUsageDelta {
                            let i = rows
                                .iter()
                                .position(|(at, _)| *at == window)
                                .unwrap_or_else(|| {
                                    rows.push((window, ExactUsageDelta::default()));
                                    rows.len() - 1
                                });
                            &mut rows[i].1
                        }
                        let plain = delta(&mut cell.rolled, window);
                        let mut dated = (era != BudgetEra::from(0))
                            .then(|| delta(&mut cell.rolled_eras, window));
                        for &(lane, units) in lanes {
                            let dated_lane = dated.is_some().then(|| cohort_lane(era, lane));
                            for (unit, n) in units {
                                if n.is_negative() {
                                    return Err(CountError::Negative);
                                }
                                plain.checked_unit(lane, unit, n.micros())?;
                                if let (Some(dated), Some(name)) =
                                    (dated.as_deref_mut(), dated_lane.as_deref())
                                {
                                    dated.checked_unit(name, unit, n.micros())?;
                                }
                            }
                        }
                        cell.mark_dirty();
                        Ok(())
                    }
                    accrue_rolled(&mut cell, window, lanes, era)?;
                    if let Some(branch) = cell.correction.as_mut() {
                        accrue_rolled(&mut branch.accepted, window, lanes, era)?;
                    }
                    cell.mutate(|cell| {
                        if let Some(group) = target.group() {
                            if !cell.group_owners.contains(group) {
                                cell.group_owners.insert(group.into());
                            }
                        }
                        cell.last_touch = cell.last_touch.max(now);
                    });
                    changes.push((index, bucket, cell));
                    posted.push((bucket, window));
                }
                continue;
            }
            if cell.window_start < window {
                cell.roll(window);
            }
            // An exhausted member set unit reports the empty lane with no counts; accrue_raw adds no
            // row for it (#42, LINT-RULES R35).
            fn finish(
                cell: &mut BudgetCell,
                lane: &str,
                era: BudgetEra,
                units: &std::collections::BTreeMap<String, Count>,
                durable: bool,
            ) -> Result<(), CountError> {
                // Totals used for caps must also remain representable; refuse before any bucket changes.
                // Name-free: the total of every class of every row must fit a Count, which bounds any
                // total a cap or sum can read over a subset of them.
                Count::total(
                    cell.lanes
                        .iter()
                        .flat_map(|m| m.cur.iter())
                        .map(|(_, n)| *n),
                )?;
                // Validate changed raw classes and their derived caps before publishing,
                // including ancestors shared by several classes and lanes. A class named twice
                // is only checked twice: the check is pure, so the outcome is the same.
                let classes = units.keys().map(String::as_str).chain(
                    class_owner(lane)
                        .into_iter()
                        .flat_map(|owner| owner.class_parents.iter().map(|edge| edge.parent)),
                );
                for class in classes {
                    cell.lanes.iter().try_fold(Count::ZERO, |total, row| {
                        total.checked_add(class_total(&row.lane, &row.cur, class)?)
                    })?;
                }
                if durable {
                    match cell
                        .lanes
                        .iter_mut()
                        .find(|m| m.lane.as_ref() == lane && m.cohort() == era)
                    {
                        Some(row) => {
                            for (unit, n) in units {
                                for flushed in [&mut row.flushed, &mut row.flushed_era] {
                                    match flushed.get_mut(unit) {
                                        Some(raw) => *raw = raw.checked_add(*n)?,
                                        None => {
                                            // First sight of this unit in the baseline: its one key.
                                            let first = Count::default().checked_add(*n)?;
                                            flushed.insert(unit.as_str().into(), first);
                                        }
                                    }
                                }
                            }
                        }
                        // A zero-only report creates no row, so there is no baseline to move.
                        None => assert!(!has_units(units), "just accrued lane"),
                    }
                } else {
                    cell.mark_dirty();
                }
                Ok(())
            }
            for (lane, units) in lanes {
                cell.accrue_cohort(lane, era, units)?;
                finish(&mut cell, lane, era, units, durable)?;
                if let Some(branch) = cell.correction.as_mut() {
                    finish(&mut branch.accepted, lane, era, units, durable)?;
                }
            }
            cell.mutate(|cell| {
                if let Some(group) = target.group() {
                    // A bucket learns each owning group once; later charges find it held.
                    if !cell.group_owners.contains(group) {
                        cell.group_owners.insert(group.into());
                    }
                }
                cell.last_touch = now;
            });
            changes.push((index, bucket, cell));
            posted.push((bucket, window));
        }
        // Selected metering returns its shard guard here, retaining the existing budget-before-
        // meter lock order through the final infallible publication of every budget cell.
        let publication = before_commit()?;
        for (index, bucket, cell) in changes {
            crate::governance::sharded::put(&mut guards[index], bucket, cell);
        }
        drop(publication);
        // Every cell is published and every guard still held: what must follow the counts under
        // the same locks (a settled unit giving back its hold) runs here.
        after_publish();
        super::batch::seam::add(|tail| super::batch::build::accrued(tail, &posted, lanes, era));
        Ok(())
    }
}

/// A HOST MEASUREMENT'S METERING ROW, filed as the old path's terminal transfer filed it
/// (`GovState::unit_terminal_events`, the `measurement` arm): the measured principal (the user's
/// key, or the system identity of a system measurement, never a user's), the arrival's metering
/// day, the dedicated measurement lane kept whole with no provider (it never merges with a member
/// or plane lane), the era's start and its pricing version, the admission's group; no request
/// count (the admission meters the request), every non-zero class of the snapshot.
fn measured_meter(snapshot: &UnitCheckpoint) -> (MeterKey, MeterCounts) {
    let counts = MeterCounts {
        usage_units: crate::off_path::governance::runtime::unit_checkpoint_counts_usage_units(
            &snapshot.units,
            |_, count| !count.is_zero(),
        ),
        ..MeterCounts::default()
    };
    let key: MeterKey = (
        snapshot.principal.clone(),
        metering_bucket(snapshot.arrived),
        snapshot.lane.clone(),
        String::new(),
        snapshot.era_at,
        snapshot.group.clone(),
        snapshot
            .era()
            .entry_id
            .map(|id| id.metering_version())
            .unwrap_or_default(),
    );
    (key, counts)
}

/// The selected unit's meters, fed to the caller one at a time: one usage meter per partition
/// that billed, the logical request, then the resolved fee. Nothing is collected here.
fn selected_meter_counts(
    projection: &super::unit_checkpoint::partitions::UsageProjection,
) -> impl Iterator<Item = (MeterIdentity, MeterCounts)> + '_ {
    use super::unit_checkpoint::partitions::{CapturedFee, FeeResult};
    use busbar_contract::records::MeteringPricingV1;
    let common = &projection.common;
    let key =
        move |lane: &str, provider: Option<&str>, pricing: &MeteringPricingV1| MeterIdentity {
            common: (
                common.principal.clone(),
                metering_bucket(common.arrived),
                lane.to_owned(),
                provider.unwrap_or_default().to_owned(),
                common.era.effective_from,
                common.group.clone(),
                common
                    .era
                    .entry_id
                    .map(|id| id.metering_version())
                    .unwrap_or_default(),
            ),
            role: Some(pricing.identity()),
        };
    let usage = projection.partitions.iter().filter_map(move |partition| {
        let pricing = MeteringPricingV1::SelectedUsage;
        let usage_units = partition.billed_counts();
        (!usage_units.is_empty()).then(|| {
            (
                key(
                    &partition.identity.lane,
                    partition.identity.provider.as_deref(),
                    &pricing,
                ),
                MeterCounts {
                    pricing: Some(pricing),
                    usage_units,
                    ..MeterCounts::default()
                },
            )
        })
    });
    let request = projection.logical_request.as_ref().map(move |request| {
        let pricing = MeteringPricingV1::SelectedRequest;
        (
            key(&request.lane, request.provider.as_deref(), &pricing),
            MeterCounts {
                pricing: Some(pricing),
                requests: 1,
                ..MeterCounts::default()
            },
        )
    });
    let fee_pricing = match &projection.fee {
        CapturedFee::NotOwner { .. } | CapturedFee::PendingOwner { .. } => None,
        CapturedFee::ResolvedOwner { basis, result } => Some(MeteringPricingV1::SelectedFee {
            lane: basis.lane.clone(),
            charged: u64::from(*result == FeeResult::Charged),
            refunded: u64::from(*result == FeeResult::Refunded),
            unknown: 0,
        }),
        CapturedFee::RecoveredUnknown { basis } => Some(MeteringPricingV1::SelectedFee {
            lane: basis.lane.clone(),
            charged: 0,
            refunded: 0,
            unknown: 1,
        }),
    };
    let fee = fee_pricing.map(move |pricing| {
        let mut identity = key(&projection.session_origin.lane, None, &pricing);
        let era = projection.fee.basis().era;
        identity.common.4 = era.effective_from;
        identity.common.6 = era
            .entry_id
            .map(|id| id.metering_version())
            .unwrap_or_default();
        (
            identity,
            MeterCounts {
                pricing: Some(pricing),
                ..Default::default()
            },
        )
    });
    usage.chain(request).chain(fee)
}

/// One bucket an accrual charges: its id, its window and the group that owns it.
pub(super) trait CountTarget {
    fn bucket(&self) -> &str;
    fn window(&self) -> u64;
    fn group(&self) -> Option<&str>;
}

impl CountTarget for (String, u64, Option<String>) {
    fn bucket(&self) -> &str {
        &self.0
    }
    fn window(&self) -> u64 {
        self.1
    }
    fn group(&self) -> Option<&str> {
        self.2.as_deref()
    }
}

impl CountTarget for super::unit_checkpoint::UnitTarget {
    fn bucket(&self) -> &str {
        &self.bucket
    }
    fn window(&self) -> u64 {
        self.window
    }
    fn group(&self) -> Option<&str> {
        self.group.as_deref()
    }
}

#[cfg(test)]
mod historical_count_tests {
    use super::*;
    #[tokio::test]
    async fn a_late_memory_accrual_keeps_the_arrival_window_and_day() {
        let gov = GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap();
        super::super::sharded::put(
            &mut gov.budget.write("bucket"),
            "bucket",
            BudgetCell::fresh(120),
        );
        let counts = std::collections::BTreeMap::from([("calls".to_owned(), Count::ONE)]);
        let era = BudgetEra::at(RawRateEra::legacy(1), 70);
        gov.accrue_lanes_targets(
            &[("bucket".to_owned(), 60, None)],
            &[("lane", &counts)],
            era,
            70,
            false,
            || Ok(()),
            || {},
        )
        .unwrap();
        let map = gov.budget.read("bucket");
        let cell = &map["bucket"];
        assert!(cell.lanes.is_empty());
        assert_eq!(cell.rolled[0].0, 60);
        assert_eq!(
            cell.rolled[0].1.lanes()[0].usage_units["calls"],
            Count::ONE.micros()
        );
        assert_eq!(cell.rolled_eras[0].0, 60);
        assert_eq!(
            cell.rolled_eras[0].1.lanes()[0].lane(),
            cohort_lane(era, "lane")
        );
    }
}
