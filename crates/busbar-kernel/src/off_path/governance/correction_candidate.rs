// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 cold path, plan step C1 (dark: test-only until the SWITCH wires the admin verb to it).
//!
//! An operator usage correction (`POST /admin/adjust`) as ONE deduped store candidate: its signed
//! cell changes and its receipt commit atomically, the caller is acknowledged only after that
//! commit, and a retry under the same operation id finds the receipt and applies nothing more.
//! It keeps no recovery-book custody: no recovery event, no `sent_here`, no in-memory branch.
//!
//! Every refusal and placement rule of today's path (`ledger_correction.rs`) is kept, judged
//! against the rows a fresh reader sees (the sum across nodes): FutureEpoch, Empty, UnknownKey,
//! NoRateCardInForce, NotInForce, NotMetered, the day's metering Exceeds, Unplaced, the bucket's
//! Exceeds, the dated-day-first debit with its remainder on the historical cohort, and
//! Preparation for any change that would take a stored count below zero or out of range.
//!
//! **A correction of usage another node accrued.** With per-node cells (key `(bucket, window,
//! lane, unit, era, node)`) a node writes only its own rows. A correction is a signed delta on
//! the CORRECTING node's own rows, a debit of counts another node accrued included: that node's
//! row is left alone and the correcting node's row takes the negative delta, so the sum across
//! nodes stays exact and the correction can make no other node's candidate false. A node's own
//! row may therefore hold a negative count. Only the SUM is a count: every reader (boot hydrate,
//! admin views, the cold read of other nodes' spend) sums across nodes before it validates,
//! prices or splits by era, and the sum is never negative because every debit is checked against
//! the summed rows its candidate guards.
//!
//! **Concurrency and retries.** The candidate guards every row it read: the key, the day's
//! metering selection, each target's plain and dated rows and the day's adjustment rows. A row
//! changed since fails the commit with nothing applied; the receipt is then read, and only while
//! it is absent is the candidate rebuilt from a fresh read, under the same operation id, so at
//! most one attempt can ever land. An uncertain outcome re-drives the IDENTICAL candidate; once
//! one was uncertain, no refusal is answered (the caller gets an unresolved error and retries
//! with the same operation id, which the receipt makes safe).
//!
//! **Counts still in memory (THE SWITCH, SW-CORR).** Capacity is judged on the committed rows
//! PLUS the writing node's counts of each target still in memory, accrued and not yet committed
//! (the layout's `usage` reads them once under the cell's lock: `correction_cells`), as today's
//! path counted its unflushed counts. A delta commits nothing of them, so a candidate whose debit
//! the committed rows alone cannot hold (it would take a stored total below zero, which the
//! below-zero repair would then undo) is not sent: [`CorrectionCells::settle`] waits for this
//! node's money writer to commit ONE money generation past what the plan read of memory (bounded
//! by the money stall limit; past it the correction is refused, nothing applied) and the
//! candidate is rebuilt from a fresh read. A refusal judged on counts (NotMetered, Exceeds,
//! Unplaced) while counts were still in memory, or on a window whose cell rolled past it still
//! holding them, is re-judged ONCE the same way and the fresh read's answer is given.
//! Exactly-once is unchanged: the receipt (`Absent`) in the one candidate.

use crate::cold::governance::ledger as ledger_cold;
use crate::governance::state::durable_cell;
use crate::governance::state::ledger_adjust::{
    adjustment_slot, check_epoch, correction_segments, metered_count, moved, nonzero, on_lane,
    AdjustRefused, Adjustment, ADJUST_DOWN_BUCKET, ADJUST_UP_BUCKET,
};
use crate::governance::{
    budget_window, cohort_lane, era_bucket, metering_bucket, BudgetEra, LaneCell, MeteringRow,
    RecordStoreError, RecordStoreResult,
};
use crate::off_path::governance::ledger as ledger_off_path;
use busbar_contract::count::{Count, COUNT_SCALE};
use busbar_contract::records::correction::{self, UsageAddress};
use busbar_contract::records::{LaneTokens, OpId, UsageLedger, VirtualKey};
use busbar_kernel_ledger::cost::{EntryId, History, RawRateEra};
use std::collections::BTreeMap;
use std::future::Future;

// Candidates built per call: the first plus rebuilds after a row changed under it (one bound,
// held in the parent module: ledger_correction's re-judge is bounded by it too).
pub(crate) use super::PLAN_ATTEMPTS;
/// Re-drives of the identical candidate after an uncertain outcome.
pub(crate) const REDRIVES: usize = 3;

const INTENT_DOMAIN: &[u8] = b"busbar.correction-intent/1";
const OP_DOMAIN: &[u8] = b"busbar.correction-op/1";
/// The refusal of an operation id that already names another correction (its receipt's digest differs).
pub(crate) const OTHER_INTENT: &str =
    "usage correction refused: its operation id already names another correction";
const UNKNOWN: &str = "usage correction unresolved: an earlier send's outcome is unknown; \
     retry with the same operation id";
const EXHAUSTED: &str = "usage correction unresolved: its rows kept changing and nothing was \
     applied; retry with the same operation id";

/// A candidate's signed changes while it is built, one per (row, lane, unit).
type Deltas = BTreeMap<(UsageAddress, String, String), i128>;

/// One signed change of one unit on one lane of one usage row, in exact micro-units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CellDelta {
    /// The row: its bucket and window.
    pub(crate) address: UsageAddress,
    /// The lane (a plain lane, a dated cohort lane or an adjustment slot).
    pub(crate) lane: String,
    /// The unit.
    pub(crate) unit: String,
    /// The signed change, micro-units.
    pub(crate) micros: i128,
}

/// The one store candidate a correction is: predicates = the receipt of `op` absent and every
/// guard still holding; mutations = the deltas on the writing node's rows and the receipt.
#[derive(Debug, Clone)]
pub(crate) struct CorrectionCandidate<G> {
    /// The operation id: the receipt's address.
    pub(crate) op: OpId,
    /// The receipt's body: the digest of the operator's intent.
    pub(crate) receipt: [u8; 32],
    /// One guard per row read: a changed row fails the commit and nothing is applied.
    pub(crate) guards: Vec<G>,
    /// The signed changes, in (address, lane, unit) order, each once, none zero.
    pub(crate) deltas: Vec<CellDelta>,
}

/// A definitive store answer to one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Commit {
    /// Every delta and the receipt committed.
    Applied,
    /// A predicate failed (a guard, or the receipt is present): nothing was written.
    Conflict,
}

/// What the caller may acknowledge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CorrectionOutcome {
    /// This call's candidate committed, with these deltas.
    Applied(Vec<CellDelta>),
    /// The operation's receipt was already present: applied before, nothing applied now.
    AlreadyApplied,
}

/// The rows a correction reads and the one atomic write it makes. Two layouts implement it:
/// today's shared cell (one row per bucket and window) and the M10 per-node rows (one row per
/// bucket, window and node; readers sum across nodes; a writer writes only its own node's row).
pub(crate) trait CorrectionCells: Sync {
    /// What a candidate predicate holds about one read.
    type Guard: Clone + Send + Sync;
    /// The receipt body stored under `op`, if any.
    fn receipt(&self, op: OpId)
        -> impl Future<Output = RecordStoreResult<Option<[u8; 32]>>> + Send;
    /// Whether the key exists and is not deleted.
    fn key_live(
        &self,
        key_id: &str,
    ) -> impl Future<Output = RecordStoreResult<(bool, Self::Guard)>> + Send;
    /// The key's metering rows of the day (summed across nodes).
    fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> impl Future<Output = RecordStoreResult<(Vec<MeteringRow>, Self::Guard)>> + Send;
    /// The row a fresh reader sees at `at` (summed across nodes; never negative).
    fn usage(
        &self,
        at: &UsageAddress,
    ) -> impl Future<Output = RecordStoreResult<(UsageLedger, Self::Guard)>> + Send;
    /// Commit `candidate` atomically. An `Err` is an uncertain outcome.
    fn commit(
        &self,
        candidate: &CorrectionCandidate<Self::Guard>,
    ) -> impl Future<Output = RecordStoreResult<Commit>> + Send;
    /// THE SWITCH (SW-CORR): before `candidate` is sent (or, with `None`, before a refusal judged
    /// on counts is answered), whether it leans on counts the writing node still holds in
    /// memory, not yet committed. Then the layout waits for them to commit (bounded) and answers
    /// `true`: the caller rebuilds from a fresh read. `false`: send it (or answer the
    /// refusal) as built. An `Err` is a refusal: nothing was sent. A layout that reads no memory
    /// leans on none.
    fn settle(
        &self,
        _candidate: Option<&CorrectionCandidate<Self::Guard>>,
    ) -> impl Future<Output = RecordStoreResult<bool>> + Send {
        std::future::ready(Ok(false))
    }
}

/// The operation id of a correction: derived from the admin action id when there is one, so an
/// HTTP retry of the same action names the same receipt; a fresh id otherwise.
pub(crate) fn correction_op_id(action_id: Option<&str>) -> OpId {
    let Some(action) = action_id else {
        return crate::door::op_id();
    };
    let digest = busbar_contract::crypto::sha256_parts(&[OP_DOMAIN, action.as_bytes()]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    OpId(id)
}

/// The groups whose limits read each bucket a correction lands on (bucket -> group names), as
/// [`correction_targets_owned`] answers them beside the targets.
pub(crate) type CorrectionOwners = BTreeMap<String, std::collections::BTreeSet<String>>;

/// The targets of [`correction_targets_owned`] alone (test-only: every build corrects through it,
/// owners included).
#[cfg(test)]
pub(crate) fn correction_targets(
    cost: &crate::cost::CostBasis,
    key: &VirtualKey,
    set: &str,
    epoch_secs: u64,
) -> Vec<(String, u64)> {
    correction_targets_owned(cost, key, set, epoch_secs).0
}

/// The buckets a correction lands on (the key's chain filtered by the qualified set's plane and
/// name, each at the window holding the epoch; a key whose chain does not resolve lands on its own
/// bucket's all-time window) and, from the same walk, the groups owning each target bucket (a
/// group bucket's group; a key's own bucket has none).
pub(crate) fn correction_targets_owned(
    cost: &crate::cost::CostBasis,
    key: &VirtualKey,
    set: &str,
    epoch_secs: u64,
) -> (Vec<(String, u64)>, CorrectionOwners) {
    let mut owners = BTreeMap::new();
    let (plane, member_set) = busbar_kernel_ledger::cost::split_plane_lane(set);
    let targets = match cost.chain_for(key) {
        Ok(chain) => ledger_off_path::ledger_correction_targets(
            chain
                .iter()
                .filter(|bucket| bucket.applies_to(plane, member_set))
                .map(|bucket| {
                    (
                        bucket.bucket_id,
                        budget_window(bucket.window, epoch_secs),
                        bucket.group_name,
                    )
                }),
            &mut owners,
        ),
        Err(_) => ledger_off_path::ledger_correction_targets(
            std::iter::once((
                key.id.as_str(),
                budget_window(crate::governance::WINDOW_TOTAL, epoch_secs),
                None,
            )),
            &mut owners,
        ),
    };
    (targets, owners)
}

/// Apply one operator correction as one deduped candidate (see the module doc). `Ok(Ok(_))` is
/// the only answer that may be acknowledged, and it is given only after the commit (or the
/// receipt) proves the correction applied; `Ok(Err(_))` is a definitive refusal, nothing applied;
/// `Err(_)` is unresolved and safe to retry with the same `op`.
pub(crate) async fn apply_correction_candidate<C: CorrectionCells>(
    cells: &C,
    op: OpId,
    adj: &Adjustment<'_, Count>,
    targets: &[(String, u64)],
    history: Option<&History>,
    now_ms: u64,
) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
    let receipt = intent_digest(adj);
    match cells.receipt(op).await? {
        Some(found) if found == receipt => return Ok(Ok(CorrectionOutcome::AlreadyApplied)),
        Some(_) => return Err(RecordStoreError::fixed(OTHER_INTENT)),
        None => {}
    }
    if let Err(refused) = check_epoch(adj.rate_card_epoch_ms, now_ms) {
        return Ok(Err(refused));
    }
    if nonzero(adj.delta).next().is_none() {
        return Ok(Err(AdjustRefused::Empty));
    }
    let day = metering_bucket(adj.rate_card_epoch_ms / 1_000);
    // Whether an earlier candidate of this call had an uncertain outcome and could still land.
    let mut uncertain = false;
    // Candidates rebuilt because a row changed under them (a wait for memory is not one).
    let mut conflicts = 0;
    loop {
        if conflicts >= PLAN_ATTEMPTS {
            return Err(RecordStoreError::fixed(EXHAUSTED));
        }
        let planned = plan(cells, op, receipt, adj, targets, history, day).await;
        // THE SWITCH (SW-CORR): judged on the committed rows plus the writing node's counts still
        // in memory. A candidate that leans on them (a debit the committed rows alone cannot
        // hold), or a refusal judged on counts while counts were still in memory, waits for one
        // money commit past them and is rebuilt (a refusal is re-judged once, then answered).
        let settled = match &planned {
            Ok(Ok(candidate)) => cells.settle(Some(candidate)).await,
            Ok(Err(refused)) if on_counts(refused) => cells.settle(None).await,
            _ => Ok(false),
        };
        match settled {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) if !uncertain => {
                return Ok(Err(AdjustRefused::Preparation {
                    reason: error.to_string(),
                }));
            }
            Err(_) => return Err(RecordStoreError::fixed(UNKNOWN)),
        }
        let candidate = match planned {
            Ok(Ok(candidate)) => candidate,
            Ok(Err(refused)) if !uncertain => return Ok(Err(refused)),
            // A failed read before anything of this call can land: definitively not applied.
            Err(error) if !uncertain => {
                return Ok(Err(AdjustRefused::Preparation {
                    reason: error.to_string(),
                }));
            }
            Ok(Err(_)) | Err(_) => return Err(RecordStoreError::fixed(UNKNOWN)),
        };
        let (commit, unsure) = drive(cells, &candidate).await?;
        if commit == Commit::Applied {
            return Ok(Ok(CorrectionOutcome::Applied(candidate.deltas)));
        }
        match cells.receipt(op).await? {
            // Our identical candidate landed and only its ack was lost.
            Some(found) if found == receipt && unsure && !uncertain => {
                return Ok(Ok(CorrectionOutcome::Applied(candidate.deltas)));
            }
            Some(found) if found == receipt => return Ok(Ok(CorrectionOutcome::AlreadyApplied)),
            Some(_) => return Err(RecordStoreError::fixed(OTHER_INTENT)),
            // Nothing landed: a row changed under the candidate. Rebuild from a fresh read.
            None => {
                uncertain |= unsure;
                conflicts += 1;
            }
        }
    }
}

/// Whether `refused` was judged on counts (the day's metering, or a target's capacity): NotMetered,
/// Exceeds, Unplaced. Such a refusal judged while the writing node's counts were still in memory
/// (or a cell had rolled past the window still holding them) is re-judged once on a fresh read
/// after the money commit past them ([`CorrectionCells::settle`]) before it is answered.
fn on_counts(refused: &AdjustRefused) -> bool {
    matches!(
        refused,
        AdjustRefused::NotMetered { .. }
            | AdjustRefused::Exceeds { .. }
            | AdjustRefused::Unplaced { .. }
    )
}

/// The one candidate `apply_correction_candidate` would send first (or its refusal), unsent: for
/// a caller that drives the store crossing itself (the retry-safety tests at store level).
#[cfg(test)]
pub(crate) async fn plan_correction<C: CorrectionCells>(
    cells: &C,
    op: OpId,
    adj: &Adjustment<'_, Count>,
    targets: &[(String, u64)],
    history: Option<&History>,
) -> RecordStoreResult<Result<CorrectionCandidate<C::Guard>, AdjustRefused>> {
    let day = metering_bucket(adj.rate_card_epoch_ms / 1_000);
    plan(cells, op, intent_digest(adj), adj, targets, history, day).await
}

/// Send `candidate`; on an uncertain outcome send the IDENTICAL candidate again. Returns the
/// definitive answer and whether any send of it was uncertain.
async fn drive<C: CorrectionCells>(
    cells: &C,
    candidate: &CorrectionCandidate<C::Guard>,
) -> RecordStoreResult<(Commit, bool)> {
    let mut unsure = false;
    let mut sends = 0;
    loop {
        match cells.commit(candidate).await {
            Ok(commit) => return Ok((commit, unsure)),
            Err(error) if sends >= REDRIVES => return Err(error),
            Err(_) => {
                unsure = true;
                sends += 1;
            }
        }
    }
}

/// Read every row the correction depends on and build its one candidate, or refuse it.
async fn plan<C: CorrectionCells>(
    cells: &C,
    op: OpId,
    receipt: [u8; 32],
    adj: &Adjustment<'_, Count>,
    targets: &[(String, u64)],
    history: Option<&History>,
    day: u64,
) -> RecordStoreResult<Result<CorrectionCandidate<C::Guard>, AdjustRefused>> {
    let mut guards = Vec::new();
    let (live, guard) = cells.key_live(adj.key_id).await?;
    guards.push(guard);
    if !live {
        return Ok(Err(AdjustRefused::UnknownKey));
    }
    let at = adj.rate_card_epoch_ms;
    if history.is_some_and(|history| history.current().entry_at(at).is_none()) {
        return Ok(Err(AdjustRefused::NoRateCardInForce { at }));
    }
    if adj.entry_era > at {
        return Ok(Err(AdjustRefused::NotInForce {
            named: adj.entry_era,
            in_force: crate::rate_apply::effective_from_at(at),
        }));
    }

    let mut rows: BTreeMap<UsageAddress, UsageLedger> = BTreeMap::new();
    let mut addresses = Vec::new();
    for (bucket, window) in targets {
        addresses.push(address(bucket, *window));
        addresses.push(address(&era_bucket(bucket), *window));
    }
    addresses.push(address(ADJUST_UP_BUCKET, day));
    addresses.push(address(ADJUST_DOWN_BUCKET, day));
    for row_at in addresses {
        if rows.contains_key(&row_at) {
            continue;
        }
        let (mut row, guard) = cells.usage(&row_at).await?;
        if let Err(reason) = correction::canonical_ledger(&mut row) {
            return Ok(Err(preparation(reason)));
        }
        guards.push(guard);
        rows.insert(row_at, row);
    }
    let (mut metering, guard) = cells.metering(day, adj.key_id).await?;
    guards.push(guard);
    metering.retain(|row| row.key_id == adj.key_id);
    correction::canonical_metering(&mut metering);

    let metered_era = match unique_metered_era(adj, &metering) {
        Ok(era) => era,
        Err(error) => return Ok(Err(preparation(error))),
    };
    if let Some(history) = history {
        if metered_era.entry_id.is_some()
            && history
                .current()
                .rate_card_for_raw_era(metered_era, adj.rate_card_epoch_ms)
                .is_none()
        {
            return Ok(Err(AdjustRefused::NoRateCardInForce {
                at: adj.rate_card_epoch_ms,
            }));
        }
    }
    if let Err(refused) = check_metered(
        adj,
        day,
        &metering,
        &rows[&address(ADJUST_UP_BUCKET, day)],
        &rows[&address(ADJUST_DOWN_BUCKET, day)],
        metered_era,
    ) {
        return Ok(Err(refused));
    }

    let mut after = rows.clone();
    let mut deltas = Deltas::new();
    for (bucket, window) in targets {
        let plain_at = address(bucket, *window);
        let dated_at = address(&era_bucket(bucket), *window);
        let target = match durable_cell(
            bucket,
            rows[&plain_at].clone(),
            rows[&dated_at].clone(),
            *window,
        ) {
            Ok(cell) => cell,
            Err(error) => return Ok(Err(preparation(error))),
        };
        let (dated_segment, historical) = correction_segments(
            &target.lanes,
            adj.lane,
            metered_era,
            adj.rate_card_epoch_ms,
            day,
        );
        for (class, change) in nonzero(adj.delta) {
            if change.is_negative() && dated_segment.is_none() && historical.is_none() {
                return Ok(Err(ledger_cold::ledger_correction_unplaced(
                    bucket, *window, class,
                )));
            }
            let held = |segment: Option<&LaneCell>| {
                segment
                    .and_then(|lane_cell| lane_cell.cur.get(class))
                    .copied()
                    .unwrap_or_default()
            };
            let dated_count = held(dated_segment);
            let capacity = match dated_count.checked_add(held(historical)) {
                Ok(capacity) => capacity,
                Err(error) => return Ok(Err(preparation(error))),
            };
            if moved(capacity, change).is_none() {
                return Ok(Err(AdjustRefused::Exceeds {
                    bucket: bucket.clone(),
                    class: class.into(),
                    count: capacity,
                    delta: change,
                }));
            }
            let mut steps = vec![(plain_at.clone(), adj.lane.to_owned(), change.micros())];
            // A debit consumes the named day's class first; its remainder debits the historical
            // cohort. A credit (a refill after zero included) carries the proven epoch day.
            let dated_change = change.micros().max(-dated_count.micros());
            if dated_change != 0 {
                let cohort = BudgetEra::at(metered_era, day);
                steps.push((
                    dated_at.clone(),
                    cohort_lane(cohort, adj.lane),
                    dated_change,
                ));
            }
            let remainder = change.micros() - dated_change;
            if remainder != 0 {
                let Some(segment) = historical else {
                    return Ok(Err(preparation("historical balance missing")));
                };
                let cohort = segment.cohort();
                if cohort != BudgetEra::from(0) {
                    steps.push((dated_at.clone(), cohort_lane(cohort, adj.lane), remainder));
                }
            }
            for (row_at, lane, micros) in steps {
                if let Err(reason) = shift(&mut after, &mut deltas, &row_at, &lane, class, micros) {
                    return Ok(Err(preparation(reason)));
                }
            }
        }
    }
    let slot = adjustment_slot(adj.key_id, adj.lane, metered_era);
    for (class, change) in nonzero(adj.delta) {
        let bucket = if change > Count::ZERO {
            ADJUST_UP_BUCKET
        } else {
            ADJUST_DOWN_BUCKET
        };
        let Some(magnitude) = change.micros().checked_abs() else {
            return Ok(Err(preparation("adjustment magnitude overflow")));
        };
        if let Err(reason) = shift(
            &mut after,
            &mut deltas,
            &address(bucket, day),
            &slot,
            class,
            magnitude,
        ) {
            return Ok(Err(preparation(reason)));
        }
    }
    Ok(Ok(CorrectionCandidate {
        op,
        receipt,
        guards,
        deltas: deltas
            .into_iter()
            .filter(|(_, micros)| *micros != 0)
            .map(|((address, lane, unit), micros)| CellDelta {
                address,
                lane,
                unit,
                micros,
            })
            .collect(),
    }))
}

/// The receipt body: the digest of the operator's intent (key, set, lane, entry, epoch and every
/// non-zero class delta), never of the plan, so a rebuild or a new process names the same one.
fn intent_digest(adj: &Adjustment<'_, Count>) -> [u8; 32] {
    let mut body = Vec::new();
    let mut field = |part: &[u8]| {
        body.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
        body.extend_from_slice(part);
    };
    field(INTENT_DOMAIN);
    field(adj.key_id.as_bytes());
    field(adj.set.as_bytes());
    field(adj.lane.as_bytes());
    field(&adj.entry_era.to_le_bytes());
    match adj.entry_id {
        Some(id) => field(&id.0),
        None => field(&[]),
    }
    field(&adj.rate_card_epoch_ms.to_le_bytes());
    for (class, change) in nonzero(adj.delta) {
        field(class.as_bytes());
        field(&change.micros().to_le_bytes());
    }
    busbar_contract::crypto::sha256(&body)
}

fn preparation(reason: impl std::fmt::Display) -> AdjustRefused {
    AdjustRefused::Preparation {
        reason: reason.to_string(),
    }
}

fn address(bucket: &str, window: u64) -> UsageAddress {
    UsageAddress {
        bucket_id: bucket.into(),
        window_start: window,
    }
}

/// Move one unit of one lane of the summed row at `row_at` by `change`, refusing a count below
/// zero, and record the change as this candidate's delta.
fn shift(
    after: &mut BTreeMap<UsageAddress, UsageLedger>,
    deltas: &mut Deltas,
    row_at: &UsageAddress,
    lane: &str,
    unit: &str,
    change: i128,
) -> Result<(), &'static str> {
    if change == 0 {
        return Ok(());
    }
    let row = after
        .get_mut(row_at)
        .ok_or("usage correction row was not read")?;
    shift_row(row, lane, unit, change)?;
    let slot = deltas
        .entry((row_at.clone(), lane.to_owned(), unit.to_owned()))
        .or_insert(0);
    *slot = slot
        .checked_add(change)
        .ok_or("raw usage correction count overflow")?;
    Ok(())
}

/// Today's `move_unit` (ledger_correction.rs), on a summed row.
fn shift_row(
    row: &mut UsageLedger,
    lane: &str,
    unit: &str,
    change: i128,
) -> Result<(), &'static str> {
    let position = row
        .lanes
        .iter()
        .position(|candidate| candidate.lane == lane);
    if let Some(position) = position {
        let entry = &mut row.lanes[position];
        let scale = entry.scale;
        let normalized = entry
            .usage_units
            .iter()
            .map(|(k, n)| {
                let count =
                    Count::from_stored(*n, scale).map_err(|_| "invalid stored count scale")?;
                if count.is_negative() {
                    return Err("negative stored usage count");
                }
                Ok((k.clone(), count.micros()))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        entry.usage_units = normalized;
        entry.scale = COUNT_SCALE;
    }
    let count = position
        .and_then(|i| row.lanes[i].usage_units.get(unit))
        .copied()
        .unwrap_or(0);
    let next = count
        .checked_add(change)
        .ok_or("raw usage correction count overflow")?;
    if next < 0 {
        return Err("raw usage correction count out of range");
    }
    if let Some(position) = position {
        if next == 0 {
            row.lanes[position].usage_units.remove(unit);
        } else {
            row.lanes[position].usage_units.insert(unit.into(), next);
        }
    } else if next != 0 {
        row.lanes.push(LaneTokens {
            lane: lane.into(),
            scale: COUNT_SCALE,
            usage_units: BTreeMap::from([(unit.to_owned(), next)]),
        });
    }
    Ok(())
}

/// Today's `unique_metered_era` (ledger_correction.rs): the one raw era the epoch day's metering
/// of the key and lane dates the named entry with.
fn unique_metered_era(
    adj: &Adjustment<'_, Count>,
    rows: &[MeteringRow],
) -> RecordStoreResult<RawRateEra> {
    let mut captured = None;
    for row in rows.iter().filter(|row| {
        row.priced_from_ms == adj.entry_era && on_lane(&row.lane, &row.provider, adj.lane)
    }) {
        let id = match EntryId::parse_metering_version(&row.pricing_version) {
            Some(Some(id)) => Some(id),
            Some(None) => {
                return Err(RecordStoreError::fixed(
                    "malformed versioned metering provenance",
                ));
            }
            None => None,
        };
        let era = RawRateEra {
            effective_from: row.priced_from_ms,
            entry_id: id,
        };
        if adj
            .entry_id
            .is_some_and(|expected| Some(expected) != era.entry_id)
        {
            continue;
        }
        if captured.is_some_and(|previous| previous != era) {
            return Err(RecordStoreError::fixed(
                "correction timestamp names multiple raw rate entries",
            ));
        }
        captured = Some(era);
    }
    if adj.entry_id.is_some() && captured.is_none() {
        return Err(RecordStoreError::fixed(
            "correction names no matching exact metering rate entry",
        ));
    }
    Ok(captured.unwrap_or_else(|| RawRateEra::legacy(adj.entry_era)))
}

/// Today's `check_metered` (ledger_correction.rs): the entry is the one the day's metering dates
/// the lane with, the day metered it, and no class's metered-plus-adjusted count leaves range.
fn check_metered(
    adj: &Adjustment<'_, Count>,
    day: u64,
    metering: &[MeteringRow],
    up: &UsageLedger,
    down: &UsageLedger,
    era: RawRateEra,
) -> Result<(), AdjustRefused> {
    let in_lane = |row: &MeteringRow| on_lane(&row.lane, &row.provider, adj.lane);
    if let Some(in_force) = metering
        .iter()
        .filter(|row| in_lane(row))
        .map(|row| row.priced_from_ms)
        .filter(|era| *era > adj.entry_era && *era <= adj.rate_card_epoch_ms)
        .max()
    {
        return Err(AdjustRefused::NotInForce {
            named: adj.entry_era,
            in_force,
        });
    }
    let dated = |row: &MeteringRow| {
        in_lane(row)
            && row.priced_from_ms == adj.entry_era
            && adj.entry_id.is_none_or(|id| {
                EntryId::parse_metering_version(&row.pricing_version) == Some(Some(id))
            })
    };
    if !metering.iter().any(&dated) {
        return Err(AdjustRefused::NotMetered { day });
    }
    let slot = adjustment_slot(adj.key_id, adj.lane, era);
    for (class, change) in nonzero(adj.delta) {
        let adjusted = |ledger: &UsageLedger| -> Option<Count> {
            match ledger.lanes.iter().find(|row| row.lane == slot) {
                Some(row) => {
                    Count::from_stored(row.usage_units.get(class).copied().unwrap_or(0), row.scale)
                        .ok()
                }
                None => Some(Count::ZERO),
            }
        };
        let count = metering
            .iter()
            .filter(|row| dated(row))
            .try_fold(Count::ZERO, |n, row| {
                n.checked_add(metered_count(row, class).ok()?).ok()
            })
            .and_then(|n| n.checked_add(adjusted(up)?).ok())
            .and_then(|n| n.checked_sub(adjusted(down)?).ok());
        let Some(count) = count else {
            return Err(ledger_cold::ledger_correction_metering_exceeds(
                day,
                class,
                Count::ZERO,
                change,
            ));
        };
        if moved(count, change).is_none() {
            return Err(ledger_cold::ledger_correction_metering_exceeds(
                day, class, count, change,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../governance/tests/correction_candidate_tests.rs"]
mod tests;
