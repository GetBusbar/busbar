// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Raw branch custody for a conditional correction. This contains no priced projection.

use super::*;
use crate::off_path::governance::ledger::{RawCell, RawDebt, RawEra, RawLane, RawTarget};

type RawFeeEras = busbar_kernel_ledger::usage::FeeEras<RawRateEra>;

fn change_unit(debt: &mut ExactUsageDelta, lane: &str, unit: &str, change: i128) {
    if change == 0 {
        return;
    }
    if let Some(row) = debt.lanes.iter_mut().find(|row| row.lane == lane) {
        let slot = row.usage_units.entry(unit.into()).or_default();
        *slot = slot
            .checked_add(change)
            .expect("raw correction debt overflow");
    } else {
        debt.lanes
            .push(crate::governance::exact_debt::ExactLaneDelta {
                lane: lane.into(),
                scale: COUNT_SCALE,
                usage_units: ledger_off_path::ledger_correction_unit_map(unit, change),
            });
    }
}

fn absorb_with_capacity(
    plain: &mut ExactUsageDelta,
    dated: &mut ExactUsageDelta,
    plain_capacity: &ExactUsageDelta,
    dated_capacity: &ExactUsageDelta,
) -> RecordStoreResult<(ExactUsageDelta, ExactUsageDelta)> {
    use crate::governance::exact_debt::SegmentedUsage;
    let capacity = SegmentedUsage::of(plain_capacity, dated_capacity)?.positive();
    let mut remaining = SegmentedUsage::of(plain, dated)?;
    let taken = remaining.take_negatives(Some(&capacity));
    (*plain, *dated) = remaining.deltas();
    Ok(taken.deltas())
}

fn negate(mut debt: ExactUsageDelta) -> ExactUsageDelta {
    debt.requests = -debt.requests;
    debt.billable_requests = -debt.billable_requests;
    for row in &mut debt.lanes {
        for count in row.usage_units.values_mut() {
            *count = -*count;
        }
    }
    debt
}

fn window_debt(cell: &BudgetCell, window: u64, dated: bool) -> ExactUsageDelta {
    let mut debt = ExactUsageDelta::default();
    for (_, part) in if dated {
        &cell.rolled_eras
    } else {
        &cell.rolled
    }
    .iter()
    .filter(|(at, _)| *at == window)
    {
        debt.merge(part);
    }
    debt
}

/// Resolve the signed dated segments before taking their positive parts. Taking positive parts
fn positive_rolled(
    plain: &ExactUsageDelta,
    dated: &ExactUsageDelta,
) -> RecordStoreResult<(ExactUsageDelta, ExactUsageDelta)> {
    Ok(
        crate::governance::exact_debt::SegmentedUsage::of(plain, dated)?
            .positive()
            .deltas(),
    )
}

pub(super) fn take_positives(
    cell: &mut BudgetCell,
    window: u64,
) -> RecordStoreResult<Option<(ExactUsageDelta, ExactUsageDelta)>> {
    take_positives_mode(cell, window, false)
}

fn take_positives_mode(
    cell: &mut BudgetCell,
    window: u64,
    common_only: bool,
) -> RecordStoreResult<Option<(ExactUsageDelta, ExactUsageDelta)>> {
    let Some(branch) = cell
        .correction
        .as_ref()
        .filter(|branch| branch.window == window)
    else {
        return Ok(None);
    };
    let mut before = cell.clone();
    before.correction = None;
    let mut accepted = branch.accepted.clone();
    let (plain, dated) = if accepted.window_start == window {
        if accepted.rolled.iter().any(|(at, _)| *at == window)
            || accepted.rolled_eras.iter().any(|(at, _)| *at == window)
            || before.rolled.iter().any(|(at, _)| *at == window)
            || before.rolled_eras.iter().any(|(at, _)| *at == window)
        {
            return Err(unresolved("current common debt overlaps a rolled window"));
        }
        positive_current(&mut before, &mut accepted, common_only)?
    } else {
        let (mut plain, mut dated) = positive_rolled(
            &window_debt(&accepted, window, false),
            &window_debt(&accepted, window, true),
        )?;
        if common_only {
            use crate::governance::exact_debt::SegmentedUsage;
            let (before_plain, before_dated) = positive_rolled(
                &window_debt(&before, window, false),
                &window_debt(&before, window, true),
            )?;
            let mut negative_before =
                SegmentedUsage::of(&negate(before_plain), &negate(before_dated))?;
            let common = negative_before.take_negatives(Some(&SegmentedUsage::of(&plain, &dated)?));
            let (common_plain, common_dated) = common.deltas();
            plain = negate(common_plain);
            dated = negate(common_dated);
        }
        for branch in [&mut before, &mut accepted] {
            for (dated_kind, sent) in [(false, &plain), (true, &dated)] {
                let mut remaining = window_debt(branch, window, dated_kind);
                remaining.merge(&negate(sent.clone()));
                let windows = if dated_kind {
                    &mut branch.rolled_eras
                } else {
                    &mut branch.rolled
                };
                ledger_off_path::ledger_correction_release_window(&mut *windows, window);
                if !remaining.is_zero() {
                    windows.push((window, remaining));
                }
            }
        }
        (plain, dated)
    };
    if plain.is_zero() && dated.is_zero() {
        return Ok(Some((plain, dated)));
    }
    let op_id = branch.op_id;
    before.dirty = true;
    accepted.dirty = true;
    before.correction = Some(Box::new(CorrectionBranch {
        op_id,
        window,
        accepted,
    }));
    *cell = before;
    Ok(Some((plain, dated)))
}

fn positive_current(
    before: &mut BudgetCell,
    accepted: &mut BudgetCell,
    common_only: bool,
) -> RecordStoreResult<(ExactUsageDelta, ExactUsageDelta)> {
    let mut plain = ExactUsageDelta::default();
    let mut dated = ExactUsageDelta::default();
    // At most one transfer per (lane, unit) of the accepted branch.
    let mut transfers = ledger_off_path::ledger_correction_staging(
        accepted.models.iter().map(|lane| lane.cur.len()).sum(),
    );
    for lane in &accepted.models {
        if lane.era != RawRateEra::legacy(0) && lane.flushed != lane.flushed_era {
            return Err(unresolved("common raw lane baselines diverged"));
        }
        for (unit, current) in &lane.cur {
            let flushed = lane.flushed.get(unit).copied().unwrap_or_default();
            let mut amount = current
                .checked_sub(flushed)
                .map_err(unresolved)?
                .max(Count::ZERO);
            if common_only {
                amount = amount.min(
                    before
                        .models
                        .iter()
                        .find(|raw| raw.model == lane.model && raw.era == lane.era)
                        .map_or(Ok(Count::ZERO), |raw| {
                            raw.cur
                                .get(unit)
                                .copied()
                                .unwrap_or_default()
                                .checked_sub(raw.flushed.get(unit).copied().unwrap_or_default())
                                .map(|n| n.max(Count::ZERO))
                        })
                        .map_err(unresolved)?,
                );
            }
            if amount.is_zero() {
                continue;
            }
            change_unit(&mut plain, &lane.model, unit, amount.micros());
            if lane.era != RawRateEra::legacy(0) {
                change_unit(
                    &mut dated,
                    &era_lane(lane.era, &lane.model),
                    unit,
                    amount.micros(),
                );
            }
            transfers.push((lane.model.clone(), lane.era, unit.clone(), amount));
        }
    }
    plain.requests = i128::from(accepted.requests.saturating_sub(accepted.flushed_requests));
    if common_only {
        plain.requests = plain.requests.min(i128::from(
            before.requests.saturating_sub(before.flushed_requests),
        ));
    }
    // The fee splits are read where they lie (a few eras each): no map of them is built.
    let (fees, flushed) = (accepted.fee_eras.dated(), accepted.flushed_fee_eras.dated());
    let mut legacy_fee =
        i128::from(accepted.billable_requests) - i128::from(accepted.flushed_billable_requests);
    let mut fee_transfers = BTreeMap::new();
    let (before_fees, before_flushed) = (before.fee_eras.dated(), before.flushed_fee_eras.dated());
    let before_legacy_fee = i128::from(before.billable_requests)
        - i128::from(before.flushed_billable_requests)
        - fee_total(before_fees)
        + fee_total(before_flushed);
    for era in eras_ascending(eras_of(fees), eras_of(flushed)) {
        let count = i128::from(fee_count(fees, era)) - i128::from(fee_count(flushed, era));
        legacy_fee -= count;
        let common_count = if common_only {
            count.min(
                i128::from(fee_count(before_fees, era))
                    - i128::from(fee_count(before_flushed, era)),
            )
        } else {
            count
        };
        if common_count > 0 {
            plain.billable_requests += common_count;
            change_unit(
                &mut dated,
                &era_tag(era),
                ERA_FEE_UNIT,
                common_count * 1_000_000,
            );
            fee_transfers.insert(era, common_count);
        }
    }
    plain.billable_requests += if common_only {
        legacy_fee.min(before_legacy_fee).max(0)
    } else {
        legacy_fee.max(0)
    };
    for branch in [before, accepted] {
        branch.flushed_requests = exact(checked_move(branch.flushed_requests, plain.requests))?;
        branch.flushed_billable_requests = exact(checked_move(
            branch.flushed_billable_requests,
            plain.billable_requests,
        ))?;
        for (lane, era, unit, amount) in &transfers {
            let raw = branch
                .models
                .iter_mut()
                .find(|raw| raw.model == *lane && raw.era == *era)
                .ok_or_else(|| unresolved("common raw lane missing from one branch"))?;
            let baseline = raw.flushed.entry(unit.clone()).or_default();
            *baseline = baseline.checked_add(*amount).map_err(unresolved)?;
            if *era != RawRateEra::legacy(0) {
                let baseline = raw.flushed_era.entry(unit.clone()).or_default();
                *baseline = baseline.checked_add(*amount).map_err(unresolved)?;
            }
        }
        // The branch's fee baseline, moved by the transfers and rebuilt once in ascending era
        // order: every era the baseline or a transfer names, each once.
        let baseline = branch.flushed_fee_eras.dated();
        branch.flushed_fee_eras = RawFeeEras::try_of(
            eras_ascending(eras_of(baseline), fee_transfers.keys().copied()).map(|era| {
                let count = fee_count(baseline, era);
                match fee_transfers.get(&era) {
                    Some(amount) => exact(checked_move(count, *amount)).map(|moved| (era, moved)),
                    None => Ok((era, count)),
                }
            }),
        )?;
    }
    Ok((plain, dated))
}

impl RawDebt {
    fn capture(debt: &ExactUsageDelta) -> RecordStoreResult<Self> {
        RawDebt::of_lanes(
            debt.requests,
            debt.billable_requests,
            debt.lanes
                .iter()
                .map(|lane| (lane.lane.as_str(), &lane.usage_units)),
        )
        .ok_or_else(|| unresolved("duplicate raw debt lane in custody"))
    }

    fn restore(self) -> RecordStoreResult<ExactUsageDelta> {
        let (requests, billable_requests, lanes) = self.restore_with(
            |reason| unresolved(reason),
            |lane, usage_units| crate::governance::exact_debt::ExactLaneDelta {
                lane,
                scale: COUNT_SCALE,
                usage_units,
            },
        )?;
        Ok(ExactUsageDelta {
            requests,
            billable_requests,
            lanes,
        })
    }
}

/// A custody fee split read back as the cell's own. An era that repeats, is legacy zero or holds
/// no count is refused. The rows are checked where they lie and the split is built from them
/// once.
fn fee_split(rows: Vec<(RawEra, u64)>) -> RecordStoreResult<RawFeeEras> {
    for (at, (era, count)) in rows.iter().enumerate() {
        let era = RawRateEra::from(*era);
        if rows[..at]
            .iter()
            .any(|(seen, _)| RawRateEra::from(*seen) == era)
            || era == RawRateEra::legacy(0)
            || *count == 0
        {
            return Err(unresolved("invalid raw fee era in custody"));
        }
    }
    Ok(RawFeeEras::of(
        rows.into_iter().map(|(era, count)| (era.into(), count)),
    ))
}

impl RawCell {
    fn capture(cell: &BudgetCell) -> RecordStoreResult<Self> {
        Ok(Self {
            group_owners: ledger_off_path::ledger_correction_recovery_owners(&cell.group_owners),
            window_start: cell.window_start,
            requests: cell.requests,
            billable_requests: cell.billable_requests,
            flushed_requests: cell.flushed_requests,
            flushed_billable_requests: cell.flushed_billable_requests,
            lanes: cell
                .models
                .iter()
                .map(|lane| RawLane {
                    lane: lane.model.to_string(),
                    era: lane.era.into(),
                    current: lane.cur.clone(),
                    flushed: lane.flushed.clone(),
                    flushed_era: lane.flushed_era.clone(),
                })
                .collect(),
            fee_eras: cell
                .fee_eras
                .dated()
                .iter()
                .filter(|(_, count)| *count != 0)
                .map(|(era, count)| ((*era).into(), *count))
                .collect(),
            flushed_fee_eras: cell
                .flushed_fee_eras
                .dated()
                .iter()
                .filter(|(_, count)| *count != 0)
                .map(|(era, count)| ((*era).into(), *count))
                .collect(),
            rolled: cell
                .rolled
                .iter()
                .map(|(window, debt)| Ok((*window, RawDebt::capture(debt)?)))
                .collect::<RecordStoreResult<_>>()?,
            rolled_eras: cell
                .rolled_eras
                .iter()
                .map(|(window, debt)| Ok((*window, RawDebt::capture(debt)?)))
                .collect::<RecordStoreResult<_>>()?,
            last_touch: cell.last_touch,
        })
    }

    fn restore(self, bucket: &str) -> RecordStoreResult<BudgetCell> {
        {
            // Each (lane, era) is stored once. The stored names are read where they lie: no
            // name is copied to tell two rows apart.
            let mut identities = std::collections::BTreeSet::new();
            for lane in &self.lanes {
                if !identities.insert((lane.lane.as_str(), RawRateEra::from(lane.era))) {
                    return Err(unresolved("duplicate raw lane era in custody"));
                }
            }
        }
        let mut lanes = Vec::new();
        let mut dropped = 0usize;
        for lane in self.lanes {
            match LaneCell::new(
                lane.lane.into(),
                lane.era.into(),
                lane.current,
                lane.flushed,
                lane.flushed_era,
            ) {
                Some(lane) => lanes.push(lane),
                None => dropped += 1,
            }
        }
        if dropped != 0 {
            tracing::warn!(
                bucket,
                dropped,
                "correction custody: dropped {dropped} unnamed-lane rows with no counts (UPG-H2)"
            );
        }
        let fee_eras = fee_split(self.fee_eras)?;
        let flushed_fee_eras = fee_split(self.flushed_fee_eras)?;
        let mut cell = BudgetCell {
            group_owners: self.group_owners,
            window_start: self.window_start,
            requests: self.requests,
            billable_requests: self.billable_requests,
            flushed_requests: self.flushed_requests,
            flushed_billable_requests: self.flushed_billable_requests,
            models: lanes,
            fee_eras,
            flushed_fee_eras,
            rolled: self
                .rolled
                .into_iter()
                .map(|(window, debt)| Ok((window, debt.restore()?)))
                .collect::<RecordStoreResult<_>>()?,
            rolled_eras: self
                .rolled_eras
                .into_iter()
                .map(|(window, debt)| Ok((window, debt.restore()?)))
                .collect::<RecordStoreResult<_>>()?,
            last_touch: self.last_touch,
            ..Default::default()
        };

        cell.dirty = has_debt(&cell);
        Ok(cell)
    }
}

/// The raw correction custody layout this build writes and reads. Version 2 (1.6.0) names its
/// intent `set` and `lane` and its lane rows `lanes` and `lane`; a version 1 record is refused
/// here: converting it is the migrator's stored-record step.
const CUSTODY_VERSION: u32 = 2;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Custody {
    version: u32,
    request: Request,
    intent: Intent,
    sent_at: u64,
    decision: Option<RawDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<RecoveryOrigin>,
    #[serde(default)]
    handoffs: Vec<RecoveryChild>,
    #[serde(default)]
    terminal: bool,
    #[serde(default)]
    age_unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repost_operation_id: Option<[u8; 16]>,
    #[serde(default)]
    intent_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit: Option<OperatorAudit>,
    targets: Vec<RawTarget>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OperatorAudit {
    pub(super) actor: String,
    pub(super) reason: String,
    pub(super) expected_revision: u64,
    pub(super) landed: bool,
    pub(super) sender_quiesced: bool,
    pub(super) backend_quiesced: bool,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawDecision {
    Applied,
    ConditionConflict,
}

impl From<Decision> for RawDecision {
    fn from(decision: Decision) -> Self {
        match decision {
            Decision::Applied => Self::Applied,
            Decision::ConditionConflict => Self::ConditionConflict,
        }
    }
}

impl From<RawDecision> for Decision {
    fn from(decision: RawDecision) -> Self {
        match decision {
            RawDecision::Applied => Self::Applied,
            RawDecision::ConditionConflict => Self::ConditionConflict,
        }
    }
}

impl Custody {
    pub(super) fn receipt_digest(&self) -> [u8; 32] {
        *busbar_contract::records::dedupe::Dedupe::usage_correction(&self.request).body()
    }
    pub(super) fn release_common_positives(&mut self) -> RecordStoreResult<bool> {
        if self.terminal || self.decision.is_some() {
            return Ok(false);
        }
        let mut changed = false;
        // One release: every child it hands off is first sent at this one reading.
        let sent_at_ms = crate::store::now_ms();
        for target in &mut self.targets {
            let mut before = target.before.clone_raw(&target.bucket)?;
            before.correction = Some(Box::new(CorrectionBranch {
                op_id: self.request.op_id,
                window: target.window,
                accepted: target.accepted.clone_raw(&target.bucket)?,
            }));
            let Some((plain, dated)) = take_positives_mode(&mut before, target.window, true)?
            else {
                return Err(unresolved(
                    "stored common positive has no exact branch custody",
                ));
            };
            let Some(child) = GovState::usage_recovery_child(
                &target.bucket,
                target.window,
                plain,
                dated,
                sent_at_ms,
            )?
            else {
                continue;
            };
            target.accepted = RawCell::capture(
                &before
                    .correction
                    .as_ref()
                    .expect("temporary branch retained")
                    .accepted,
            )?;
            target.before = RawCell::capture(&before)?;
            self.handoffs.push(child);
            changed = true;
        }
        Ok(changed)
    }

    pub(super) fn mark_age_unknown(&mut self) {
        self.age_unknown = true;
    }

    pub(super) fn stage_settlement(
        gov: &GovState,
        pending: &PendingCorrection,
        decision: Decision,
    ) -> RecordStoreResult<Self> {
        let mut custody = Self::capture(gov, pending)?;
        custody.transfer_selected(decision, true)?;
        Ok(custody)
    }

    pub(super) fn transfer_selected(
        &mut self,
        decision: Decision,
        include_absorbed: bool,
    ) -> RecordStoreResult<()> {
        if self.terminal {
            return Ok(());
        }
        // One transfer: every child it hands off is first sent at this one reading.
        let sent_at_ms = crate::store::now_ms();
        for target in &mut self.targets {
            let selected = if decision == Decision::Applied {
                &target.accepted
            } else {
                &target.before
            };
            let selected = selected.clone_raw(&target.bucket)?;
            let window = target.window;
            let mut plain = window_debt(&selected, window, false);
            let mut dated = window_debt(&selected, window, true);
            if selected.window_start == window {
                plain.merge(&ExactUsageDelta::of(&selected, false));
                dated.merge(&ExactUsageDelta::of(&selected, true));
            }
            if include_absorbed {
                if let Some(held) = target.absorbed_plain.take() {
                    plain.merge(&held.restore()?);
                }
                if let Some(held) = target.absorbed_dated.take() {
                    dated.merge(&held.restore()?);
                }
            }
            if let Some(child) =
                GovState::usage_recovery_child(&target.bucket, window, plain, dated, sent_at_ms)?
            {
                self.handoffs.push(child);
            }
        }
        self.decision = Some(decision.into());
        self.intent_applied = decision == Decision::Applied;
        self.terminal = true;
        Ok(())
    }

    pub(super) fn attach_repost(&mut self, child: RecoveryChild) -> RecordStoreResult<()> {
        if !self.terminal || child.kind != RecoveryKind::Correction || self.intent_applied {
            return Err(unresolved(
                "conditional successor does not follow an unlanded raw cut",
            ));
        }
        self.repost_operation_id = Some(child.operation_id);
        self.handoffs.push(child);
        Ok(())
    }

    pub(super) fn repost_operation_id(&self) -> Option<[u8; 16]> {
        self.repost_operation_id
    }

    pub(super) fn repost_descriptor(&self) -> Option<&RecoveryChild> {
        self.repost_operation_id.and_then(|operation_id| {
            ledger_off_path::ledger_correction_recovery_handoff(&self.handoffs, |child| {
                child.operation_id == operation_id && child.kind == RecoveryKind::Correction
            })
        })
    }

    /// The index of the custody target at (bucket, window). Targets are kept in strictly
    /// ascending (bucket, window) order: capture takes them from the correction's ordered target
    /// list and decode refuses any other order.
    fn target_at(&self, bucket: &str, window: u64) -> Option<usize> {
        self.targets
            .binary_search_by(|target| {
                (target.bucket.as_str(), target.window).cmp(&(bucket, window))
            })
            .ok()
    }

    pub(super) fn intent_applied(&self) -> bool {
        self.intent_applied
    }

    pub(super) fn finish_repost(&mut self) -> RecordStoreResult<()> {
        if !self.terminal || self.repost_operation_id.is_none() {
            return Err(unresolved(
                "no conditional successor owns the revalidated correction",
            ));
        }
        // One repost: every child it hands off is first sent at this one reading.
        let sent_at_ms = crate::store::now_ms();
        for target in &mut self.targets {
            let plain = target
                .absorbed_plain
                .take()
                .map(RawDebt::restore)
                .transpose()?
                .unwrap_or_default();
            let dated = target
                .absorbed_dated
                .take()
                .map(RawDebt::restore)
                .transpose()?
                .unwrap_or_default();
            if let Some(child) = GovState::usage_recovery_child(
                &target.bucket,
                target.window,
                plain,
                dated,
                sent_at_ms,
            )? {
                self.handoffs.push(child);
            }
        }
        self.intent_applied = true;
        Ok(())
    }

    pub(super) fn verdict_matches(&self, resolution: &RecoveryResolution) -> bool {
        self.audit.as_ref().is_some_and(|audit| {
            audit.actor == resolution.actor
                && audit.reason == resolution.reason
                && audit.landed == (resolution.verdict == RecoveryVerdict::Landed)
                && audit.sender_quiesced == resolution.sender_quiesced
                && audit.backend_quiesced == resolution.backend_quiesced
        })
    }

    /// The operator's verdict this custody retains, as the resolution that replays it. The
    /// custody is spent here: its operator provenance moves into the resolution, uncopied.
    pub(super) fn retained_resolution(
        self,
        event: &RecoveryEvent,
    ) -> RecordStoreResult<RecoveryResolution> {
        let audit = self
            .audit
            .ok_or_else(|| unresolved("audited correction has no operator provenance"))?;
        if !audit.sender_quiesced || !audit.backend_quiesced {
            return Err(unresolved(
                "audited correction has no explicit quiescence attestations",
            ));
        }
        Ok(RecoveryResolution {
            operation_id: event.operation_id,
            body_fingerprint: event.body_fingerprint,
            expected_revision: audit.expected_revision,
            verdict: if audit.landed {
                RecoveryVerdict::Landed
            } else {
                RecoveryVerdict::NotLanded
            },
            actor: audit.actor,
            reason: audit.reason,
            sender_quiesced: audit.sender_quiesced,
            backend_quiesced: audit.backend_quiesced,
        })
    }

    pub(super) fn validate_event(&self, event: &RecoveryEvent) -> RecordStoreResult<()> {
        if self.request.op_id.0 != event.operation_id
            || self.request.fingerprint() != event.body_fingerprint
            || self.sent_at.checked_mul(1_000) != event.first_sent_at_ms
            || event.kind != RecoveryKind::Correction
        {
            return Err(unresolved("raw correction custody event identity mismatch"));
        }
        let decision: Option<Decision> = self.decision.map(Into::into);
        let valid = match event.state {
            RecoveryState::Intent | RecoveryState::LandedUnknown => {
                decision.is_none() && !self.terminal
            }
            RecoveryState::Applied => decision == Some(Decision::Applied) && !self.terminal,
            RecoveryState::ConditionConflict => {
                decision == Some(Decision::ConditionConflict) && !self.terminal
            }
            RecoveryState::VerdictLanded | RecoveryState::VerdictNotLanded => {
                let landed = event.state == RecoveryState::VerdictLanded;
                self.audit.as_ref().is_some_and(|audit| {
                    audit.landed == landed && audit.sender_quiesced && audit.backend_quiesced
                }) && decision
                    == Some(if landed {
                        Decision::Applied
                    } else {
                        Decision::ConditionConflict
                    })
            }
            RecoveryState::Settled => self.terminal && decision.is_some(),
        };
        if !valid {
            return Err(unresolved(
                "raw correction custody contradicts its selected state",
            ));
        }
        Ok(())
    }

    pub(super) fn owns_quarantined_target(&self, bucket: &str, window: u64) -> bool {
        !self.intent_applied && self.target_at(bucket, window).is_some()
    }

    pub(super) fn record_verdict(&mut self, resolution: &RecoveryResolution) {
        self.decision = Some(match resolution.verdict {
            RecoveryVerdict::Landed => RawDecision::Applied,
            RecoveryVerdict::NotLanded => RawDecision::ConditionConflict,
        });
        self.audit = Some(OperatorAudit {
            actor: resolution.actor.clone(),
            reason: resolution.reason.clone(),
            expected_revision: resolution.expected_revision,
            landed: resolution.verdict == RecoveryVerdict::Landed,
            sender_quiesced: resolution.sender_quiesced,
            backend_quiesced: resolution.backend_quiesced,
        });
    }

    pub(super) fn is_terminal(&self) -> bool {
        self.terminal
    }

    pub(super) fn selected_cuts(self) -> RecordStoreResult<Vec<(String, u64, BudgetCell)>> {
        let decision = self
            .decision
            .ok_or_else(|| unresolved("selected correction has no decision"))?;
        let applied = matches!(decision, RawDecision::Applied);
        self.targets
            .into_iter()
            .map(|target| {
                let cut = if applied {
                    target.accepted
                } else {
                    target.before
                };
                let cell = cut.restore(&target.bucket)?;
                Ok((target.bucket, target.window, cell))
            })
            .collect()
    }

    pub(super) fn capture(gov: &GovState, pending: &PendingCorrection) -> RecordStoreResult<Self> {
        let previous = pending
            .recovery_event
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|event| Self::decode(&event.payload))
            .transpose()?;
        let order = ledger_off_path::ledger_correction_shard_order(
            pending
                .targets
                .iter()
                .map(|(bucket, _)| gov.budget.shard_index(bucket)),
        );
        let guards: Vec<(usize, _)> = order
            .iter()
            .map(|shard| (*shard, gov.budget.shard_at(*shard).read()))
            .collect();
        let targets = pending
            .targets
            .iter()
            .map(|(bucket, window)| {
                let window = *window;
                let index = order
                    .binary_search(&gov.budget.shard_index(bucket))
                    .expect("target shard held");
                let cell = guards[index]
                    .1
                    .get(bucket.as_str())
                    .ok_or_else(|| unresolved("raw custody cell missing"))?;
                let branch = cell
                    .correction
                    .as_ref()
                    .filter(|branch| {
                        branch.op_id == pending.request.op_id && branch.window == window
                    })
                    .ok_or_else(|| unresolved("raw custody branch missing"))?;
                if branch.accepted.correction.is_some() {
                    return Err(unresolved("nested raw custody branch"));
                }
                Ok(RawTarget {
                    bucket: bucket.clone(),
                    window,
                    before: RawCell::capture(cell)?,
                    accepted: RawCell::capture(&branch.accepted)?,
                    absorbed_plain: None,
                    absorbed_dated: None,
                })
            })
            .collect::<RecordStoreResult<Vec<RawTarget>>>()?;
        Ok(Self {
            version: CUSTODY_VERSION,
            request: pending.request.clone(),
            intent: pending.intent.clone(),
            sent_at: pending.sent_at,
            decision: pending
                .receipt
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .map(Into::into),
            origin: previous.as_ref().and_then(|custody| custody.origin.clone()),
            handoffs: previous
                .as_ref()
                .map(|custody| custody.handoffs.clone())
                .unwrap_or_default(),
            terminal: false,
            age_unknown: false,
            repost_operation_id: previous
                .as_ref()
                .and_then(|custody| custody.repost_operation_id),
            intent_applied: false,
            audit: previous.and_then(|custody| custody.audit),
            targets,
        })
    }

    pub(super) fn encode(&self) -> RecordStoreResult<Vec<u8>> {
        busbar_contract::json::to_vec(self)
            .ok()
            .ok_or_else(|| unresolved("cannot encode raw correction custody"))
    }

    pub(super) fn decode(bytes: &[u8]) -> RecordStoreResult<Self> {
        let custody: Self = busbar_contract::json::parse(bytes)
            .map_err(|_| unresolved("invalid raw correction custody encoding"))?;
        if custody.version != CUSTODY_VERSION || custody.targets.is_empty() {
            return Err(unresolved("unsupported or empty raw correction custody"));
        }
        exact(custody.request.validate())?;
        let mut previous = None;
        for target in &custody.targets {
            let identity = (&target.bucket, target.window);
            if previous.is_some_and(|old| old >= identity)
                || target.before.window_start != target.accepted.window_start
            {
                return Err(unresolved("invalid raw correction custody targets"));
            }
            previous = Some(identity);
            let dated = era_bucket(&target.bucket);
            for bucket in [target.bucket.as_str(), dated.as_str()] {
                if !custody.request.usage.iter().any(|row| {
                    row.address.bucket_id == bucket && row.address.window_start == target.window
                }) {
                    return Err(unresolved("raw correction custody target outside request"));
                }
            }
        }
        Ok(custody)
    }

    pub(super) fn replace_target(
        &mut self,
        bucket: &str,
        cell: &BudgetCell,
        window: u64,
        child: RecoveryChild,
    ) -> RecordStoreResult<()> {
        let branch = cell
            .correction
            .as_ref()
            .filter(|branch| branch.op_id == self.request.op_id && branch.window == window)
            .ok_or_else(|| unresolved("correction handoff target does not match its parent"))?;
        let index = self
            .target_at(bucket, window)
            .ok_or_else(|| unresolved("correction handoff target is outside raw custody"))?;
        let target = &mut self.targets[index];
        target.before = RawCell::capture(cell)?;
        target.accepted = RawCell::capture(&branch.accepted)?;
        if let Some(existing) =
            ledger_off_path::ledger_correction_recovery_handoff(&self.handoffs, |existing| {
                existing.operation_id == child.operation_id
            })
        {
            if existing != &child {
                return Err(unresolved(
                    "correction child identity has another immutable body",
                ));
            }
        } else {
            self.handoffs.push(child);
        }
        Ok(())
    }

    pub(super) fn negative_capacity(
        &self,
        bucket: &str,
        window: u64,
    ) -> RecordStoreResult<(ExactUsageDelta, ExactUsageDelta)> {
        use crate::governance::exact_debt::SegmentedUsage;
        if self.terminal || !self.owns_quarantined_target(bucket, window) {
            return Ok((ExactUsageDelta::default(), ExactUsageDelta::default()));
        }
        // The request's usage rows are strictly ascending by address (validated at decode).
        let capacity = |bucket: &str| -> RecordStoreResult<ExactUsageDelta> {
            let row = self
                .request
                .usage
                .binary_search_by(|row| {
                    (row.address.bucket_id.as_str(), row.address.window_start)
                        .cmp(&(bucket, window))
                })
                .ok()
                .map(|index| &self.request.usage[index])
                .ok_or_else(|| unresolved("quarantined target has no original raw row"))?;
            let mut capacity = ExactUsageDelta {
                requests: i128::from(row.replacement.requests) - i128::from(row.expected.requests),
                billable_requests: i128::from(row.replacement.billable_requests)
                    - i128::from(row.expected.billable_requests),
                ..Default::default()
            };
            for lane in &row.replacement.models {
                let before = row
                    .expected
                    .models
                    .iter()
                    .find(|before| before.model == lane.model);
                for (unit, count) in &lane.usage_units {
                    let previous = before
                        .and_then(|before| before.usage_units.get(unit))
                        .copied()
                        .unwrap_or(0);
                    change_unit(
                        &mut capacity,
                        &lane.model,
                        unit,
                        Count::from_stored(*count, lane.scale)
                            .map_err(unresolved)?
                            .checked_sub(
                                Count::from_stored(
                                    previous,
                                    before.map_or(COUNT_SCALE, |m| m.scale),
                                )
                                .map_err(unresolved)?,
                            )
                            .map_err(unresolved)?
                            .micros(),
                    );
                }
            }
            for lane in &row.expected.models {
                let after = row
                    .replacement
                    .models
                    .iter()
                    .find(|after| after.model == lane.model);
                for (unit, count) in &lane.usage_units {
                    if after.is_none_or(|after| !after.usage_units.contains_key(unit)) {
                        change_unit(
                            &mut capacity,
                            &lane.model,
                            unit,
                            -Count::from_stored(*count, lane.scale)
                                .map_err(unresolved)?
                                .micros(),
                        );
                    }
                }
            }
            Ok(capacity)
        };
        let plain_capacity = capacity(bucket)?;
        let dated_capacity = capacity(&era_bucket(bucket))?;
        let target = self
            .target_at(bucket, window)
            .map(|index| &self.targets[index])
            .ok_or_else(|| unresolved("negative capacity is outside correction targets"))?;
        let mut remaining = SegmentedUsage::of(&plain_capacity, &dated_capacity)?.positive();
        let held_plain = target
            .absorbed_plain
            .clone()
            .map(RawDebt::restore)
            .transpose()?
            .unwrap_or_default();
        let held_dated = target
            .absorbed_dated
            .clone()
            .map(RawDebt::restore)
            .transpose()?
            .unwrap_or_default();
        remaining.merge(&SegmentedUsage::of(&held_plain, &held_dated)?);

        let accepted = target.accepted.clone_raw(&target.bucket)?;
        let mut dependent_plain = window_debt(&accepted, window, false);
        let mut dependent_dated = window_debt(&accepted, window, true);
        if accepted.window_start == window {
            dependent_plain.merge(&ExactUsageDelta::of(&accepted, false));
            dependent_dated.merge(&ExactUsageDelta::of(&accepted, true));
        }
        let mut dependent = SegmentedUsage::of(&dependent_plain, &dependent_dated)?;
        remaining.merge(&dependent.take_negatives(None));
        Ok(remaining.positive().deltas())
    }

    pub(super) fn absorb_negatives(
        &mut self,
        bucket: &str,
        window: u64,
        plain: &ExactUsageDelta,
        dated: &ExactUsageDelta,
    ) -> RecordStoreResult<Option<(ExactUsageDelta, ExactUsageDelta)>> {
        let (plain_capacity, dated_capacity) = self.negative_capacity(bucket, window)?;
        let index = self
            .target_at(bucket, window)
            .ok_or_else(|| unresolved("quarantined negative is outside correction targets"))?;
        let target = &mut self.targets[index];
        let mut held_plain = target
            .absorbed_plain
            .clone()
            .map(RawDebt::restore)
            .transpose()?
            .unwrap_or_default();
        let mut held_dated = target
            .absorbed_dated
            .clone()
            .map(RawDebt::restore)
            .transpose()?
            .unwrap_or_default();
        let mut remaining_plain = plain.clone();
        let mut remaining_dated = dated.clone();
        let (absorbed_plain, absorbed_dated) = absorb_with_capacity(
            &mut remaining_plain,
            &mut remaining_dated,
            &plain_capacity,
            &dated_capacity,
        )?;
        if absorbed_plain.is_zero() && absorbed_dated.is_zero() {
            return Ok(None);
        }
        held_plain.merge(&absorbed_plain);
        held_dated.merge(&absorbed_dated);
        target.absorbed_plain = Some(RawDebt::capture(&held_plain)?);
        target.absorbed_dated = Some(RawDebt::capture(&held_dated)?);
        Ok(Some((remaining_plain, remaining_dated)))
    }

    /// Validate immutable raw evidence and register quarantine, without installing old aggregate
    pub(super) fn restore(
        self,
        _gov: &GovState,
        event: &RecoveryEvent,
    ) -> RecordStoreResult<PendingCorrection> {
        if self.request.op_id.0 != event.operation_id
            || self.request.fingerprint() != event.body_fingerprint
            || self.sent_at.checked_mul(1_000) != event.first_sent_at_ms
            || event.kind != RecoveryKind::Correction
        {
            return Err(unresolved("raw correction custody event identity mismatch"));
        }
        let targets = self
            .targets
            .into_iter()
            .map(|target| {
                target.before.restore(&target.bucket)?;
                target.accepted.restore(&target.bucket)?;
                Ok((target.bucket, target.window))
            })
            .collect::<RecordStoreResult<Vec<(String, u64)>>>()?;
        Ok(PendingCorrection {
            request: self.request,
            intent: self.intent,
            targets,
            sent_at: self.sent_at,
            running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            receipt: Arc::new(std::sync::Mutex::new(self.decision.map(Into::into))),
            settled: Arc::new(std::sync::Mutex::new(None)),
            recovery_event: Arc::new(std::sync::Mutex::new(Some(event.clone()))),
            quarantined: true,
            parent_operation_id: None,
            authorization: Arc::new(std::sync::Mutex::new(None)),
            verdict_pending: Arc::new(std::sync::atomic::AtomicBool::new(matches!(
                event.state,
                RecoveryState::VerdictLanded | RecoveryState::VerdictNotLanded
            ))),
        })
    }
}

impl RawCell {
    fn clone_raw(&self, bucket: &str) -> RecordStoreResult<BudgetCell> {
        self.clone().restore(bucket)
    }
}

/// A cut's exact raw debt has moved into parent-authorized child operations. Advance only that
pub(super) fn apply_selected_cut(
    live: &mut BudgetCell,
    cut: &BudgetCell,
    window: u64,
) -> RecordStoreResult<()> {
    for dated in [false, true] {
        let mut transferred = window_debt(cut, window, dated);
        if window == cut.window_start && live.window_start != window {
            transferred.merge(&ExactUsageDelta::of(cut, dated));
        }
        let mut remaining = window_debt(live, window, dated);
        remaining.merge(&negate(transferred));
        let rolled = if dated {
            &mut live.rolled_eras
        } else {
            &mut live.rolled
        };
        ledger_off_path::ledger_correction_release_window(&mut *rolled, window);
        if !remaining.is_zero() {
            rolled.push((window, remaining));
        }
    }
    if live.window_start == window && cut.window_start == window {
        live.flushed_requests = cut.requests;
        live.flushed_billable_requests = cut.billable_requests;
        live.flushed_fee_eras = cut.fee_eras.clone();
        for lane in &mut live.models {
            if let Some(base) = cut
                .models
                .iter()
                .find(|base| base.model == lane.model && base.era == lane.era)
            {
                lane.flushed.clone_from(&base.cur);
                lane.flushed_era.clone_from(&base.cur);
            }
        }

        for base in &cut.models {
            if !live
                .models
                .iter()
                .any(|lane| lane.model == base.model && lane.era == base.era)
            {
                let (flushed, flushed_era) =
                    ledger_off_path::ledger_correction_baselines(&base.cur);
                live.models.extend(LaneCell::new(
                    base.model.clone(),
                    base.era,
                    BTreeMap::new(),
                    flushed,
                    flushed_era,
                ));
            }
        }
    } else if live.window_start < window {
        return Err(unresolved("correction cut moved backwards across windows"));
    }
    live.dirty = has_debt(live);
    Ok(())
}

#[cfg(test)]
#[path = "../../governance/tests/ledger_correction_custody_bytes.rs"]
mod custody_bytes;

#[cfg(test)]
#[path = "../../governance/tests/ledger_correction_fee_split_tests.rs"]
mod fee_split_tests;
