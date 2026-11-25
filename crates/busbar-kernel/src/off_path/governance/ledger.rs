// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::ledger` off-path code (see `crate::off_path::governance`): operator-issued usage
//! adjustments (`ledger_adjust`), the admin usage-adjustment and priced-bucket views. The
//! correction custody and its replay are deleted (D4): a correction is one deduped candidate (C1).
//! None of it runs per request.

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::count::Count;
use busbar_contract::records::correction::SLOT_SEP;
use busbar_contract::records::{RecordStoreError, RecordStoreResult, UsageLedger};
use busbar_kernel_ledger::cost::RawRateEra;

use crate::governance::UsageAdjustment;

/// `ledger_adjust`: an adjustment's raw slot name, `key SEP lane SEP era`. Off the request path:
/// rendered once per operator usage correction (`correct_usage_with_parent`, `check_metered`).
pub(crate) fn adjustment_slot(key_id: &str, lane: &str, era: impl Into<RawRateEra>) -> String {
    let era_tag = crate::governance::era_tag(era.into());
    format!("{key_id}{SLOT_SEP}{lane}{SLOT_SEP}{era_tag}")
}

/// `ledger_adjust`: the metering lane a row of `member` served by `provider` is recorded under: a
/// named plane's lane is `plane SEP member`; any other row is its member name, borrowed. Off the
/// request path: read by the operator usage adjustments and the admin usage view.
///
/// The exact inverse of the writer (`GovState::meter_classes`): a unit on a plane-qualified lane
/// `plane SEP subject` is metered as `(subject, plane)`, so a row whose provider is a plane key is
/// that plane's lane. The fallback plane is no exception: its units are laned and its rate card is
/// priced under its own key like any plane's, so reading its rows as unqualified lanes priced them
/// against no rate card (a silent 0, #42). A row on an unqualified lane carries its upstream provider.
#[must_use]
pub fn metering_lane<'a>(member: &'a str, provider: &str) -> std::borrow::Cow<'a, str> {
    if member.contains(crate::governance::PLANE_LANE_SEP) {
        return std::borrow::Cow::Borrowed(member);
    }
    match crate::plane_driver::registry::plane_decl_for(provider) {
        Some(decl) => std::borrow::Cow::Owned(format!(
            "{}{}{member}",
            decl.key,
            crate::governance::PLANE_LANE_SEP
        )),
        _ => std::borrow::Cow::Borrowed(member),
    }
}

impl crate::governance::GovState {
    /// `ledger_adjust`: an operator's whole-unit usage adjustment, as exact counts. Off the
    /// request path: an operator-issued control-plane correction.
    pub async fn adjust_usage_async(
        &self,
        cost: &crate::cost::CostBasis,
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
                set: adj.set,
                lane: adj.lane,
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
        for lane in row.lanes {
            for (class, count) in lane.usage_units {
                let count = Count::from_stored(count, lane.scale)
                    .map_err(crate::governance::store_error)?;
                if count.is_negative() {
                    return Err(RecordStoreError("negative adjustment magnitude".into()));
                }
                let slot = net
                    .entry(lane.lane.clone())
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
