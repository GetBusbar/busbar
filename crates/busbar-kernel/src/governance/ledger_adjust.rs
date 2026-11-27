// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

pub use busbar_contract::records::correction::ADJUST_UP_BUCKET;

pub use busbar_contract::records::correction::ADJUST_DOWN_BUCKET;

use crate::off_path::governance::ledger as ledger_off_path;

pub(crate) use crate::off_path::governance::ledger::adjustment_slot;

// Read only off the request path (operator adjustments, the admin usage view).
pub use crate::off_path::governance::ledger::metering_lane;

/// Whether a metering row of `member` served by `provider` is on `lane`, as [`metering_lane`]
/// names a row's lane. Compared where the parts lie: a named plane's lane (`plane SEP member`) is
/// not built for each row a correction checks.
pub(crate) fn on_lane(member: &str, provider: &str, lane: &str) -> bool {
    if member.contains(PLANE_LANE_SEP) {
        return member == lane;
    }
    match crate::plane_driver::registry::plane_decl_for(provider) {
        Some(decl) => {
            let plane: &str = decl.key;
            lane.strip_prefix(plane)
                .and_then(|rest| rest.strip_prefix(PLANE_LANE_SEP))
                == Some(member)
        }
        _ => member == lane,
    }
}

/// One day's net adjustment of one (key, lane, era): what the usage read folds into the day's
/// metering rows of that key, lane and era.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageAdjustment<T = i128> {
    /// The key whose counts were adjusted.
    pub key_id: String,
    /// The lane, as [`metering_lane`] names a metering row's.
    pub lane: String,
    /// The era (`priced_from_ms`) of the metering rows it lands on.
    pub era: u64,
    /// The exact entry identity where it was captured, absent for historical timestamp rows.
    pub entry_id: Option<EntryId>,
    /// The exact signed difference of two nonnegative `i128` quantity counters per class. Zero nets are left off.
    pub delta: BTreeMap<String, T>,
}

/// The stored count of `class` on `row`: the row's `usage_units` entry, zero when absent. Every
/// class is read the same way, never refused.
pub(crate) fn metered_count(row: &MeteringRow, class: &str) -> RecordStoreResult<Count> {
    let raw = row.usage_units.get(class).copied().unwrap_or(0);
    Count::from_stored(raw, row.scale).map_err(crate::governance::store_error)
}

/// One bucket's current window, priced by the one function: what the admin ledger views serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricedBucket {
    /// The window the cell holds, as the unix second it opens at (`0` = the all-time window).
    pub window_start: u64,
    /// Admitted requests in the window.
    pub requests: u64,
    /// Billable requests in the window: legacy flat requests plus named-plane request fees.
    pub billable_requests: u64,
    /// The cell's counts priced at the rate card each era was earned under, fee included, or the one
    /// function's refusal (a rate card silent about a lane or class, no rate card in force, out of range).
    pub spend: Result<busbar_kernel_ledger::cost::Money, MoneyError>,
}

/// One operator correction to a unit's counts, as signed deltas.
#[derive(Debug, Clone)]
pub struct Adjustment<'a, T = i64> {
    /// The key whose counts are corrected.
    pub key_id: &'a str,
    /// The member set the unit was dispatched through (Q64/Q67): a group bucket takes the correction only
    /// if its member set participates, as the accrual did.
    pub set: &'a str,
    /// The lane (member) the counts were earned on.
    pub lane: &'a str,
    /// THE ENTRY: the `effective_from` of the rate card entry the counts were priced with. It must be the
    /// entry they were dated with at [`Self::rate_card_epoch_ms`] (the latest era the epoch day's
    /// metering of the key and lane carries at or before it); any other is refused.
    pub entry_era: u64,
    /// Exact raw rate entry, when known. A missing identity retains legacy dating semantics.
    pub entry_id: Option<crate::cost::EntryId>,
    /// THE RATE-CARD EPOCH: the corrected unit's arrival instant in milliseconds, whose rate card its counts
    /// price at. It picks each bucket's window (the one holding it), the segment in that window,
    /// and the metering day — never the instant the correction is made.
    pub rate_card_epoch_ms: u64,
    /// The signed delta per class. Zero deltas are ignored.
    pub delta: &'a BTreeMap<String, T>,
    /// The instant the correction is made, wall seconds: the touched cells' last touch, and nothing
    /// else.
    pub now: u64,
}

/// Why an adjustment was refused. Nothing was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdjustRefused {
    /// The engine could not prepare a complete correction before claiming any raw cells or
    /// submitting a conditional store mutation. The effect is definitively not applied.
    Preparation { reason: String },
    /// The corrected unit has not arrived.
    FutureEpoch { at: u64, now: u64 },
    /// No key by that id.
    UnknownKey,
    /// The correction carries no non-zero delta.
    Empty,
    /// The day's metering rows hold no count of that key, lane and era to adjust.
    NotMetered {
        /// The metering day (its UTC-day start, unix seconds).
        day: u64,
    },
    /// The delta would take a count of its segment below zero (or past the signed-i128 Count range).
    Exceeds {
        /// The bucket it would have landed on.
        bucket: String,
        /// The class.
        class: String,
        /// What the segment holds now.
        count: Count,
        /// The delta asked for.
        delta: Count,
    },
    /// No rate-card entry covers the corrected unit's epoch: its rate card cannot be resolved.
    NoRateCardInForce {
        /// The epoch, unix milliseconds.
        at: u64,
    },
    /// The entry the correction names is not the one its unit's counts were dated with: it begins
    /// after the epoch, or the epoch day's metering of the key and lane is dated with a later
    /// entry at or before the epoch.
    NotInForce {
        /// The `effective_from` of the entry named.
        named: u64,
        /// The `effective_from` of the entry the counts were dated with at the epoch.
        in_force: u64,
    },
    /// The window holding the unit's epoch holds no count of its lane and rate card entry for a
    /// downward delta to move: the segment is gone, and the correction is never moved onto another
    /// window's counts.
    Unplaced {
        /// The bucket.
        bucket: String,
        /// The window holding the epoch (its start, unix seconds).
        window: u64,
        /// The class.
        class: String,
    },
}

impl std::fmt::Display for AdjustRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdjustRefused::Preparation { reason } => {
                write!(
                    f,
                    "correction preparation failed before any effect: {reason}"
                )
            }
            AdjustRefused::FutureEpoch { at, now } => write!(
                f,
                "the corrected unit epoch {at} is later than the current instant {now}"
            ),
            AdjustRefused::UnknownKey => f.write_str("no key by that id"),
            AdjustRefused::Empty => f.write_str("the adjustment moves no count"),
            AdjustRefused::NotMetered { day } => write!(
                f,
                "no usage of that key, lane and rate-card entry is metered on day {day}"
            ),
            AdjustRefused::Exceeds {
                bucket,
                class,
                count,
                delta,
            } => write!(
                f,
                "bucket `{bucket}` holds {count} `{class}` in that segment, and {delta} would take \
                 it out of range"
            ),
            AdjustRefused::NoRateCardInForce { at } => write!(
                f,
                "the corrected unit's rate card cannot be resolved: {}",
                MoneyError::NoRateCardInForce { at: *at }
            ),
            AdjustRefused::NotInForce { named, in_force } => write!(
                f,
                "the rate-card entry named (effective from {named}) is not the one the corrected unit's \
                 counts were dated with at its epoch (effective from {in_force})"
            ),
            AdjustRefused::Unplaced {
                bucket,
                window,
                class,
            } => write!(
                f,
                "bucket `{bucket}` holds none of that lane and rate-card entry in window {window}, the \
                 window holding the corrected unit's epoch, so the correction has nowhere to land: \
                 a correction may not take the {class:?} count below zero"
            ),
        }
    }
}

impl std::error::Error for AdjustRefused {}

// Named-plane admission records request fees on the plane's synthetic fee lane instead of
// the legacy flat counter. Only that lane's per-request class belongs in this projection;
// provider usage and session fees are separate facts, even when their class names overlap.
fn billable_request_count(cell: &BudgetCell) -> Result<u64, busbar_contract::count::CountError> {
    use busbar_kernel_ledger::cost::{split_plane_lane, PER_REQUEST};
    cell.lanes
        .iter()
        .filter(|lane_cell| {
            let (plane, lane) = split_plane_lane(&lane_cell.lane);
            !plane.is_empty() && lane.is_empty()
        })
        .try_fold(cell.billable_requests, |total, lane_cell| {
            let requests = lane_cell.cur.get(PER_REQUEST).copied().unwrap_or_default();
            total
                .checked_add(requests.whole_u64()?)
                .ok_or(busbar_contract::count::CountError::OutOfRange)
        })
}

impl GovState {
    pub async fn priced_bucket_async(
        &self,
        cost: &crate::cost::CostBasis,
        bucket_id: &str,
        budget_period: &str,
        now: u64,
    ) -> RecordStoreResult<PricedBucket> {
        let window = budget_window(budget_period, now);
        let cell = self.bucket_cell_async(bucket_id, window).await?;
        Ok(PricedBucket {
            window_start: cell.window_start,
            requests: cell.requests,
            billable_requests: billable_request_count(&cell)
                .map_err(crate::cold::governance::ledger::ledger_adjust_billable_count_refusal)?,
            spend: cell.spend(cost, true),
        })
    }

    pub async fn adjust_usage_exact_async(
        &self,
        cost: &crate::cost::CostBasis,
        adj: &Adjustment<'_, Count>,
    ) -> RecordStoreResult<Result<(), AdjustRefused>> {
        self.adjust_usage_exact_action_async(cost, adj, None).await
    }

    /// The action id also travels in retained correction custody, linking HTTP reconciliation
    /// to the raw conditional operation without changing the Store request ABI.
    pub async fn adjust_usage_exact_action_async(
        &self,
        cost: &crate::cost::CostBasis,
        adj: &Adjustment<'_, Count>,
        action_id: Option<&str>,
    ) -> RecordStoreResult<Result<(), AdjustRefused>> {
        // THE SWITCH (D4, one-way): no correction custody to resume; the correction is one
        // candidate of its own, below.
        let _claim = self.correction_claims.claim_async(adj.key_id.into()).await;
        if let Err(refused) = check_epoch(adj.rate_card_epoch_ms, crate::store::now_ms()) {
            return Ok(Err(refused));
        }
        if nonzero(adj.delta).next().is_none() {
            return Ok(Err(AdjustRefused::Empty));
        }
        match self.core_store()?.identity().get_key(adj.key_id).await {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(Err(AdjustRefused::UnknownKey)),
            Err(error) => {
                return Ok(Err(AdjustRefused::Preparation {
                    reason: crate::governance::rendered_error(std::convert::identity, error),
                }));
            }
        }

        let at = adj.rate_card_epoch_ms;
        if let Some(history) = crate::rate_apply::dated_history() {
            if history.current().entry_at(at).is_none() {
                return Ok(Err(AdjustRefused::NoRateCardInForce { at }));
            }
        }

        if adj.entry_era > at {
            return Ok(Err(AdjustRefused::NotInForce {
                named: adj.entry_era,
                in_force: crate::rate_apply::effective_from_at(at),
            }));
        }

        self.correct_usage_cold(cost, adj, action_id).await
    }

    /// THE SWITCH (D4): a correction is ONE candidate of its own (C1/C2X: its own signed
    /// correction rows, exact predicates and its receipt in one commit), under the key's
    /// correction claim the caller holds. Its operation id is the STABLE one derived from the
    /// caller's action id (`correction_op_id`), so a retry of an outcome left unknown re-runs the
    /// effect under the SAME id and the receipt answers AlreadyApplied (R1). Acknowledged only on
    /// Applied or AlreadyApplied; nothing goes to custody.
    async fn correct_usage_cold(
        &self,
        cost: &crate::cost::CostBasis,
        adj: &Adjustment<'_, Count>,
        action_id: Option<&str>,
    ) -> RecordStoreResult<Result<(), AdjustRefused>> {
        use crate::off_path::governance::correction_candidate::{
            apply_correction_candidate, correction_op_id, correction_targets_owned,
            CorrectionOutcome,
        };
        use crate::off_path::governance::correction_cells::NodeCorrectionCells;
        // The correction writes THIS node's correction rows (C2): the node boot took and
        // published. Before boot has published one, nothing can be written: refused, unapplied.
        let live = crate::persistence::boot_identity::live().map(|live| live.node());
        // The kernel's own tests boot no node (boot publishes it in the root crate): there a
        // GovState corrects as journal node [`KERNEL_TEST_NODE`]. Every other build: boot's node.
        #[cfg(test)]
        let live = live.or(Some(KERNEL_TEST_NODE));
        let Some(node) = live else {
            return Ok(Err(AdjustRefused::Preparation {
                reason: "usage correction refused: this process has no node yet (boot takes one)"
                    .into(),
            }));
        };
        // The caller checked the epoch, the delta, the key's existence and the rate-card entry;
        // the key is read again for its chain (the correction's targets).
        let key = match self.core_store()?.identity().get_key(adj.key_id).await {
            Ok(Some(key)) => key,
            Ok(None) => return Ok(Err(AdjustRefused::UnknownKey)),
            Err(error) => {
                return Ok(Err(AdjustRefused::Preparation {
                    reason: crate::governance::rendered_error(std::convert::identity, error),
                }));
            }
        };
        let epoch = adj.rate_card_epoch_ms / 1_000;
        let (targets, owners) = correction_targets_owned(cost, &key, adj.set, epoch);
        let history = crate::rate_apply::dated_history();
        // THE SWITCH (SW-CORR): judged on the committed rows plus this node's counts still in
        // memory (its budget cells), never on the Store alone.
        let cells = NodeCorrectionCells::with_memory(self.core_store_handle()?, node, self);
        match apply_correction_candidate(
            &cells,
            correction_op_id(action_id),
            adj,
            &targets,
            history.as_deref(),
            crate::store::now_ms(),
        )
        .await?
        {
            Ok(CorrectionOutcome::Applied(deltas)) => {
                tracing::debug!(node, deltas = deltas.len(), "usage correction applied");
                // SW-CORR round 2: this node's cells take the correction at once (admission is
                // judged on the corrected count). It is committed whatever happens here; a cell
                // holding another window, or none, takes it at the next cold read
                // (hydrate::shift_own_corrections).
                if let Err(error) = cells.apply_to_memory(&deltas) {
                    tracing::warn!(node, %error, "usage correction applied; this node's in-memory cells were not moved");
                }
                self.own_corrected_cells(&owners);
                Ok(Ok(()))
            }
            Ok(CorrectionOutcome::AlreadyApplied) => Ok(Ok(())),
            Err(refused) => Ok(Err(refused)),
        }
    }

    /// SW-CORR: every group whose limits read a bucket an applied correction landed on owns the
    /// bucket's cell in this node's memory, as the group an admission charges through does
    /// (`state_owner_first`): a group delete of ANOTHER owner of a shared bucket must not
    /// reclaim the cell this group's limit reads (a cell made again holds none of the window's
    /// counts until the next cold read). Only a cell this node already holds is marked; a cell
    /// made later is registered by the admission or the cold read that makes it. Admin path only,
    /// one shard write lock at a time; nothing is written.
    fn own_corrected_cells(
        &self,
        owners: &crate::off_path::governance::correction_candidate::CorrectionOwners,
    ) {
        for (bucket, groups) in owners {
            let mut cells = self.budget.write(bucket);
            let Some(cell) = cells.get_mut(bucket.as_str()) else {
                continue;
            };
            for group in groups {
                if !cell.group_owners.contains(group) {
                    crate::cold::governance::state::state_owner_first(
                        &mut cell.group_owners,
                        group,
                    );
                }
            }
        }
    }

    pub async fn usage_adjustments_exact_async(
        &self,
        day: u64,
    ) -> RecordStoreResult<Vec<UsageAdjustment<Count>>> {
        // THE SWITCH (SW-ADMIN NEEDS-1): the frozen shared audit rows plus every node's
        // adjustment rows (a cold correction writes its audit rows as NODE_ADJUSTMENT).
        let (up, down) =
            crate::off_path::governance::correction_cells::adjustment_pair(self.core_store()?, day)
                .await?;
        ledger_off_path::ledger_adjust_net_adjustments(up, down, parse_era_tag)
    }
}

/// The classes a correction actually moves: its non-zero deltas, in class order. Read off the
/// correction's own map each time it is walked; nothing is collected.
pub(crate) fn nonzero(
    delta: &BTreeMap<String, Count>,
) -> impl Iterator<Item = (&str, Count)> + Clone + '_ {
    delta
        .iter()
        .filter(|(_, count)| **count != Count::ZERO)
        .map(|(class, count)| (class.as_str(), *count))
}

/// The journal node a kernel test's GovState corrects as (no boot publishes one there; never 0).
#[cfg(test)]
pub(crate) const KERNEL_TEST_NODE: u64 = 1;

pub(crate) fn check_epoch(at: u64, now: u64) -> Result<(), AdjustRefused> {
    if at > now {
        Err(AdjustRefused::FutureEpoch { at, now })
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/ledger_adjust_epoch_tests.rs"]
mod epoch_tests;

/// The exact day/entry that was served. Timestamp-only historical balances retain the
/// old latest-entry-at-or-before-the-epoch lookup among their undated segments.
pub(crate) fn correction_segments<'a>(
    cells: &'a [LaneCell],
    lane: &str,
    raw: RawRateEra,
    at_ms: u64,
    day: u64,
) -> (Option<&'a LaneCell>, Option<&'a LaneCell>) {
    let lane_cells = cells.iter().filter(|m| &*m.lane == lane);
    let dated = lane_cells
        .clone()
        .find(|m| m.era == raw && m.day == Some(day));
    let undated = lane_cells
        .filter(|m| m.day.is_none())
        .filter(|m| {
            if raw.entry_id.is_some() {
                m.era == raw
            } else {
                m.era.entry_id.is_none() && m.era.effective_from <= at_ms
            }
        })
        .max_by_key(|m| m.era.effective_from);
    (dated, undated)
}

pub(crate) fn moved(count: Count, delta: Count) -> Option<Count> {
    count.checked_add(delta).ok().filter(|n| !n.is_negative())
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "ledger_adjust_view_tests.rs"]
mod view_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/ledger_adjust_billable_request_count_tests.rs"]
mod billable_request_count_tests;
