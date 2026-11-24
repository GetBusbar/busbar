// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::ledger` off-path code (see `crate::off_path::governance`): operator-issued usage
//! adjustments and their correction custody (`ledger_adjust`, `ledger_correction`,
//! `ledger_correction_recovery`), the admin usage-adjustment and priced-bucket views, and the
//! retained-correction replay at boot or recovery. None of it runs per request.

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::count::{Count, COUNT_SCALE};
use busbar_contract::records::correction::{UsageAddress, UsageChange, SLOT_SEP};
use busbar_contract::records::{RecordStoreError, RecordStoreResult, UsageLedger};
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

use crate::governance::recovery::RecoveryChild;
use crate::governance::{BudgetEra, UsageAdjustment};

/// `ledger_adjust`: an adjustment's raw slot name, `key SEP lane SEP era`. Off the request path:
/// rendered once per operator usage correction (`correct_usage_with_parent`, `check_metered`).
pub(crate) fn adjustment_slot(key_id: &str, lane: &str, era: impl Into<RawRateEra>) -> String {
    let era_tag = crate::governance::era_tag(era.into());
    format!("{key_id}{SLOT_SEP}{lane}{SLOT_SEP}{era_tag}")
}

/// `ledger_adjust`: the metering lane a row of `model` served by `provider` is recorded under: a
/// named plane's lane is `plane SEP model`; any other row is its model name, borrowed. Off the
/// request path: read by the operator usage adjustments and the admin usage view.
///
/// The exact inverse of the writer (`GovState::meter_classes`): a unit on a plane-qualified lane
/// `plane SEP subject` is metered as `(subject, plane)`, so a row whose provider is a plane key is
/// that plane's lane. The fallback plane is no exception: its units are laned and its rate card is
/// priced under its own key like any plane's, so reading its rows as unqualified lanes priced them
/// against no rate card (a silent 0, #42). A row on an unqualified lane carries its upstream provider.
#[must_use]
pub fn metering_lane<'a>(model: &'a str, provider: &str) -> std::borrow::Cow<'a, str> {
    if model.contains(crate::governance::PLANE_LANE_SEP) {
        return std::borrow::Cow::Borrowed(model);
    }
    match crate::plane_driver::registry::plane_decl_for(provider) {
        Some(decl) => std::borrow::Cow::Owned(format!(
            "{}{}{model}",
            decl.key,
            crate::governance::PLANE_LANE_SEP
        )),
        _ => std::borrow::Cow::Borrowed(model),
    }
}

impl crate::governance::GovState {
    /// `ledger_adjust`: an operator's whole-unit usage adjustment, as exact counts. Off the
    /// request path: an operator-issued control-plane correction.
    pub async fn adjust_usage_async(
        &self,
        cost: &crate::cost::CostModel,
        adj: &crate::governance::Adjustment<'_>,
    ) -> RecordStoreResult<Result<(), crate::governance::AdjustRefused>> {
        let delta: BTreeMap<String, Count> = adj
            .delta
            .iter()
            .map(|(class, value)| {
                (
                    class.clone(),
                    Count::from_integer(i128::from(*value)).expect("i64 whole count fits"),
                )
            })
            .collect();
        self.adjust_usage_exact_async(
            cost,
            &crate::governance::Adjustment {
                key_id: adj.key_id,
                pool: adj.pool,
                model: adj.model,
                entry_era: adj.entry_era,
                entry_id: adj.entry_id,
                rate_card_epoch_ms: adj.rate_card_epoch_ms,
                delta: &delta,
                now: adj.now,
            },
        )
        .await
    }

    /// `ledger_adjust`: the admin usage-adjustment view of `day` in whole units; a fractional net
    /// is refused. Off the request path: the admin control plane.
    pub async fn usage_adjustments_async(
        &self,
        day: u64,
    ) -> RecordStoreResult<Vec<UsageAdjustment>> {
        let rows = self.usage_adjustments_exact_async(day).await?;
        rows.into_iter()
            .map(|row| {
                let delta = row
                    .delta
                    .into_iter()
                    .map(|(class, count)| {
                        if count.micros() % 1_000_000 != 0 {
                            return Err(RecordStoreError(
                                "fractional whole-unit adjustment".into(),
                            ));
                        }
                        Ok((class, count.micros() / 1_000_000))
                    })
                    .collect::<RecordStoreResult<_>>()?;
                Ok(UsageAdjustment {
                    key_id: row.key_id,
                    lane: row.lane,
                    era: row.era,
                    entry_id: row.entry_id,
                    delta,
                })
            })
            .collect()
    }
}

/// `ledger_adjust`: one day's net adjustment per (key, lane, era) from its up and down rows (the
/// admin usage-adjustment view). `parse_era` reads a slot's era tag.
pub(crate) fn ledger_adjust_net_adjustments(
    up: UsageLedger,
    down: UsageLedger,
    parse_era: impl Fn(&str) -> RecordStoreResult<Option<RawRateEra>>,
) -> RecordStoreResult<Vec<UsageAdjustment<Count>>> {
    let mut net: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
    for (row, sign) in [(up, 1i128), (down, -1i128)] {
        for model in row.models {
            for (class, count) in model.usage_units {
                let count = Count::from_stored(count, model.scale)
                    .map_err(crate::governance::store_error)?;
                if count.is_negative() {
                    return Err(RecordStoreError("negative adjustment magnitude".into()));
                }
                let slot = net
                    .entry(model.model.clone())
                    .or_default()
                    .entry(class)
                    .or_default();
                *slot = slot
                    .checked_add(count.micros() * sign)
                    .ok_or_else(|| RecordStoreError("adjustment total overflow".into()))?;
            }
        }
    }
    let mut result = Vec::new();
    for (slot, counts) in net {
        let mut parts = slot.splitn(3, SLOT_SEP);
        let (Some(key), Some(lane), Some(era)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let Some(era) = parse_era(era)? else {
            continue;
        };
        let delta: BTreeMap<_, _> = counts
            .into_iter()
            .filter(|(_, count)| *count != 0)
            .map(|(class, count)| (class, Count::from_micros(count)))
            .collect();
        if !delta.is_empty() {
            result.push(UsageAdjustment {
                key_id: key.into(),
                lane: lane.into(),
                era: era.effective_from,
                entry_id: era.entry_id,
                delta,
            });
        }
    }
    Ok(result)
}

/// `ledger_correction`: the retained correction `owns` picks, scanned out of the few unresolved
/// corrections (recovery, operator verdicts and correction custody only).
pub(crate) fn ledger_corrections_find<T: Clone>(
    corrections: &foldhash::HashMap<String, T>,
    owns: impl Fn(&T) -> bool,
) -> Option<T> {
    corrections.values().find(|pending| owns(pending)).cloned()
}

/// `ledger_correction`: whether any retained correction matches (the admin usage-adjustment view).
pub(crate) fn ledger_corrections_any<T>(
    corrections: &foldhash::HashMap<String, T>,
    matches: impl Fn(&T) -> bool,
) -> bool {
    corrections.values().any(matches)
}

/// `ledger_correction`: the budget shards a correction's targets live on, in lock order (ascending,
/// each once).
pub(crate) fn ledger_correction_shard_order(shards: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut order: Vec<usize> = shards.collect();
    order.sort();
    order.dedup();
    order
}

/// `ledger_correction`: a correction step's staging buffer, sized once to what the step can stage
/// (one entry per target, per pending correction or per moved unit) so filling it never
/// reallocates.
pub(crate) fn ledger_correction_staging<T>(len: usize) -> Vec<T> {
    Vec::with_capacity(len)
}

/// `ledger_correction`: the (bucket, window) targets a correction lands on, ordered and each once,
/// recording each group bucket's owning groups in `owners`.
pub(crate) fn ledger_correction_targets<'a>(
    chain: impl Iterator<Item = (&'a str, u64, Option<&'a str>)>,
    owners: &mut BTreeMap<String, BTreeSet<String>>,
) -> Vec<(String, u64)> {
    let mut targets: Vec<(String, u64)> = chain
        .map(|(bucket, window, group)| {
            if let Some(group) = group {
                owners
                    .entry(bucket.into())
                    .or_default()
                    .insert(group.into());
            }
            (bucket.into(), window)
        })
        .collect();
    targets.sort();
    targets.dedup();
    targets
}

/// `ledger_correction`: the candidate replacement rows, starting as copies of the expected rows.
pub(crate) fn ledger_correction_replacements(
    snapshots: &BTreeMap<UsageAddress, UsageLedger>,
) -> BTreeMap<UsageAddress, UsageLedger> {
    snapshots.clone()
}

/// `ledger_correction`: the conditional request's usage changes, in address order: each expected
/// row with its canonical replacement.
pub(crate) fn ledger_correction_usage_changes(
    snapshots: BTreeMap<UsageAddress, UsageLedger>,
    replacements: &mut BTreeMap<UsageAddress, UsageLedger>,
) -> Result<Vec<UsageChange>, &'static str> {
    snapshots
        .into_iter()
        .map(|(address, expected)| {
            let mut replacement = replacements.remove(&address).expect("same raw row set");

            busbar_contract::records::correction::canonical_ledger(&mut replacement)?;
            Ok::<_, &'static str>(UsageChange {
                address,
                expected,
                replacement,
            })
        })
        .collect::<Result<Vec<_>, _>>()
}

/// `ledger_correction`: drop a window's rolled debt from a correction branch (it is re-staged or
/// has moved into the correction).
pub(crate) fn ledger_correction_release_window<T>(windows: &mut Vec<(u64, T)>, window: u64) {
    windows.retain(|(at, _)| *at != window);
}

/// `ledger_correction`: the flush baselines (plain and dated) of a model a correction cut adds to a
/// cell: both start at the cut's counts.
pub(crate) fn ledger_correction_baselines(
    cur: &BTreeMap<String, Count>,
) -> (BTreeMap<String, Count>, BTreeMap<String, Count>) {
    (cur.clone(), cur.clone())
}

/// `ledger_correction`: a new raw model's unit counts, holding one unit.
pub(crate) fn ledger_correction_unit_map(unit: &str, count: i128) -> BTreeMap<String, i128> {
    let mut units = BTreeMap::new();
    units.insert(unit.into(), count);
    units
}

/// `ledger_correction_recovery`: the child operation `owns` picks among a custody's handoffs.
pub(crate) fn ledger_correction_recovery_handoff(
    handoffs: &[RecoveryChild],
    owns: impl Fn(&RecoveryChild) -> bool,
) -> Option<&RecoveryChild> {
    handoffs.iter().find(|child| owns(child))
}

/// `ledger_correction_recovery`: the custody's copy of a cell's group owners.
pub(crate) fn ledger_correction_recovery_owners(owners: &BTreeSet<String>) -> BTreeSet<String> {
    owners.clone()
}

/// A count era as correction custody stores it.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawEra {
    effective_from: u64,
    entry_id: Option<[u8; 12]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    day: Option<u64>,
}

impl From<BudgetEra> for RawEra {
    fn from(cohort: BudgetEra) -> Self {
        Self {
            effective_from: cohort.raw.effective_from,
            entry_id: cohort.raw.entry_id.map(|id| id.0),
            day: cohort.day,
        }
    }
}

impl RawEra {
    pub(crate) fn cohort(self) -> RecordStoreResult<BudgetEra> {
        if self
            .day
            .is_some_and(|day| crate::governance::metering_bucket(day) != day)
        {
            return Err(RecordStoreError::fixed(
                "invalid budget day in correction custody",
            ));
        }
        Ok(BudgetEra {
            raw: RawRateEra {
                effective_from: self.effective_from,
                entry_id: self.entry_id.map(EntryId),
            },
            day: self.day,
        })
    }
}

/// One model of a custody cell.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawModel {
    pub(crate) model: String,
    pub(crate) era: RawEra,
    pub(crate) current: BTreeMap<String, Count>,
    pub(crate) flushed: BTreeMap<String, Count>,
    pub(crate) flushed_era: BTreeMap<String, Count>,
}

/// A signed raw debt as custody stores it: decimal counts at `scale`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawDebt {
    #[serde(default)]
    scale: u32,
    requests: String,
    billable_requests: String,
    models: BTreeMap<String, BTreeMap<String, String>>,
}

impl RawDebt {
    /// A debt's custody record from its signed totals and per-model unit counts (exact micros),
    /// or `None` when a model repeats.
    pub(crate) fn of_models<'a>(
        requests: i128,
        billable_requests: i128,
        models: impl Iterator<Item = (&'a str, &'a BTreeMap<String, i128>)>,
    ) -> Option<Self> {
        let mut rows = BTreeMap::new();
        for (model, usage_units) in models {
            let units = usage_units
                .iter()
                .map(|(unit, count)| (unit.clone(), count.to_string()))
                .collect();
            if rows.insert(model.to_owned(), units).is_some() {
                return None;
            }
        }
        Some(Self {
            scale: COUNT_SCALE,
            requests: requests.to_string(),
            billable_requests: billable_requests.to_string(),
            models: rows,
        })
    }

    /// The debt read back: its signed totals and one `model(name, units)` per model (exact
    /// micros), or `invalid`'s error for the first count that does not parse or scale.
    pub(crate) fn restore_with<M, E>(
        self,
        invalid: impl Fn(&dyn std::fmt::Display) -> E,
        model: impl Fn(String, BTreeMap<String, i128>) -> M,
    ) -> Result<(i128, i128, Vec<M>), E> {
        let signed = |count: &str| {
            count
                .parse::<i128>()
                .map_err(|_| invalid(&"invalid signed raw debt in custody"))
        };
        let requests = signed(&self.requests)?;
        let billable_requests = signed(&self.billable_requests)?;
        let scale = self.scale;
        let models = self
            .models
            .into_iter()
            .map(|(name, units)| {
                let usage_units = units
                    .into_iter()
                    .map(|(unit, count)| {
                        Ok((
                            unit,
                            Count::from_stored(signed(&count)?, scale)
                                .map_err(|e| invalid(&e))?
                                .micros(),
                        ))
                    })
                    .collect::<Result<_, E>>()?;
                Ok(model(name, usage_units))
            })
            .collect::<Result<_, E>>()?;
        Ok((requests, billable_requests, models))
    }
}

/// A budget cell as correction custody stores it.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCell {
    pub(crate) group_owners: BTreeSet<String>,
    pub(crate) window_start: u64,
    pub(crate) requests: u64,
    pub(crate) billable_requests: u64,
    pub(crate) flushed_requests: u64,
    pub(crate) flushed_billable_requests: u64,
    pub(crate) models: Vec<RawModel>,
    pub(crate) fee_eras: Vec<(RawEra, u64)>,
    pub(crate) flushed_fee_eras: Vec<(RawEra, u64)>,
    pub(crate) rolled: Vec<(u64, RawDebt)>,
    pub(crate) rolled_eras: Vec<(u64, RawDebt)>,
    pub(crate) last_touch: u64,
}

/// One correction target as custody stores it: both raw branches of the cell, and any negative
/// debt the quarantined correction absorbed.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTarget {
    pub(crate) bucket: String,
    pub(crate) window: u64,
    pub(crate) before: RawCell,
    pub(crate) accepted: RawCell,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) absorbed_plain: Option<RawDebt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) absorbed_dated: Option<RawDebt>,
}
