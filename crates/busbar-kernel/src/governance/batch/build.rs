// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BUILDING A UNIT'S [`MoneyTail`] (M10 B2): each fact added exactly as today's in-memory applier
//! applied it, by value, never recomputed. The dark seam ([`super::seam`]) calls these from the
//! appliers themselves, after they published, so a tail is the published cell delta by
//! construction:
//! - admission (`GovState::admit_checked`): per charged cell of `FeeCharge::cells` (the bucket
//!   and the window the fee LANDED on, which may be newer than the request's own window), one
//!   request, and the fee: the flat base in the admission's cohort, or one `per_request` unit on
//!   the plane's fee lane in that cohort ([`admitted`]). Reported when the admission ENDS
//!   (`AdmitGrant::drop`, inside its last unit's end), never at admission (designer ruling
//!   M10-RT-FINDINGS B: a tail carries its unit's NET result; the admission's fee is in memory
//!   only until then);
//! - settlement (`accrue_lanes_targets`): per target actually posted (a rolled target parks under
//!   its own, older window, the same key), each named unit's exact count on its lane in the
//!   settlement's cohort (`accrued`);
//! - a fee refund or a released request: the change the applier actually made to the cell, read
//!   from the cell before and after under the same shard lock (`FeeLeg`, `refunded`,
//!   `released`): a clamped refund (nothing left to take back) adds nothing;
//! - metering: the identity and counts the pending accumulator took ([`metered`]).
//!
//! A HELD SESSION reports cumulative usage. Today a running report publishes nothing (the end
//! bills the last report once). M10 B2b (money doctor's ruling): with
//! [`super::seam::sessions_publish`] on, every accepted running report publishes its DELTA since
//! the session's last published total ([`SessionCursor::advance`]) to the cells, the metering rows
//! and a tail-only item, and the end publishes only the SIGNED remainder
//! ([`SessionCursor::remainder`], negative where the end bills less than was published): the sum
//! of a session's tails is exactly the end bill today's path gives. A report that lowers a class
//! below what was published is refused ([`SessionCursor::lowers`], [`LOWERED_REASON`]).

use std::collections::BTreeMap;

use busbar_contract::count::{Count, CountError};

use super::tail::{CellKey, MeterDelta, MoneyTail, Segment, TailError};
use crate::governance::{
    cohort_tag, parse_cohort_tag, BudgetCell, BudgetEra, FeeCharge, MeterCounts, MeterIdentity,
    MeterKey, MeterKeyRef, ERA_LANE_SEP,
};

/// The stored era of a cohort: its tag, or `None` for the undated legacy-zero cohort (which the
/// dated row never names).
pub(crate) fn era_tag(era: BudgetEra) -> Option<String> {
    (era != BudgetEra::from(0)).then(|| cohort_tag(era))
}

fn key(bucket: &str, window: u64, segment: Segment) -> CellKey {
    CellKey {
        bucket: String::from(bucket),
        window,
        segment,
    }
}

/// The fee segment of a charge in `era`: the flat base, or one `per_request` unit on the plane's
/// fee lane.
fn fee_segment(lane: Option<&str>, era: Option<String>) -> Segment {
    match lane {
        None => Segment::Fee { era },
        Some(lane) => Segment::Unit {
            lane: String::from(lane),
            unit: String::from(busbar_kernel_ledger::cost::PER_REQUEST),
            era,
        },
    }
}

/// THE ADMISSION: one request and one fee on every cell the charge reached, at the window it
/// landed on (`FeeCharge::cells`), in the admission's cohort.
pub fn admitted(tail: &mut MoneyTail, charge: &FeeCharge) -> Result<(), TailError> {
    let era = era_tag(charge.era);
    // The flat base counts whole requests; the plane fee is one `per_request` unit (micro-units).
    let fee = match charge.fee_lane() {
        None => 1,
        Some(_) => Count::ONE.micros(),
    };
    for (bucket, window) in &charge.cells {
        tail.add_cell(key(bucket.as_str(), *window, Segment::Requests), 1)?;
        tail.add_cell(
            key(
                bucket.as_str(),
                *window,
                fee_segment(charge.fee_lane(), era.clone()),
            ),
            fee,
        )?;
    }
    Ok(())
}

/// THE SETTLEMENT: each lane's exact unit counts on every target the applier posted, in `era`.
pub(crate) fn accrued(
    tail: &mut MoneyTail,
    posted: &[(&str, u64)],
    lanes: &[(&str, &BTreeMap<String, Count>)],
    era: BudgetEra,
) -> Result<(), TailError> {
    let tag = era_tag(era);
    for &(bucket, window) in posted {
        for &(lane, units) in lanes {
            for (unit, n) in units {
                let segment = Segment::Unit {
                    lane: String::from(lane),
                    unit: unit.clone(),
                    era: tag.clone(),
                };
                tail.add_cell(key(bucket, window, segment), n.micros())?;
            }
        }
    }
    Ok(())
}

/// A HELD SESSION'S NEGATIVE REMAINDER AS RETURNED (`GovState::record_session_returned`): per
/// class, the micro-units actually given back on `(bucket, window)` (negative), on the lane and in
/// the cohort its running reports were [`accrued`] under, so they net against them exactly. A
/// clamped class carries only what was returned.
pub(crate) fn session_returned(
    tail: &mut MoneyTail,
    bucket: &str,
    window: u64,
    lane: &str,
    era: BudgetEra,
    applied: &BTreeMap<&str, i128>,
) -> Result<(), TailError> {
    let tag = era_tag(era);
    for (unit, change) in applied {
        let segment = Segment::Unit {
            lane: String::from(lane),
            unit: String::from(*unit),
            era: tag.clone(),
        };
        tail.add_cell(key(bucket, window, segment), *change)?;
    }
    Ok(())
}

/// What a fee refund can move on one cell, read under its shard lock: the billable count, the
/// admission cohort's dated fee count, and the plane fee lane's `per_request` count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FeeLeg {
    requests: u64,
    billable: u64,
    era: u64,
    unit: i128,
}

impl FeeLeg {
    /// The cell's refundable counts for a charge in `era` (`lane`: the plane fee lane and unit).
    pub(crate) fn of(cell: &BudgetCell, lane: Option<(&str, &str)>, era: BudgetEra) -> Self {
        let dated = cell
            .fee_eras
            .dated()
            .iter()
            .find(|(at, _)| *at == era)
            .map_or(0, |(_, n)| *n);
        let unit = lane
            .and_then(|(lane, unit)| {
                cell.lanes
                    .iter()
                    .find(|row| &*row.lane == lane && row.cohort() == era)
                    .and_then(|row| row.cur.get(unit))
            })
            .map_or(0, |n| n.micros());
        Self {
            requests: cell.requests,
            billable: cell.billable_requests,
            era: dated,
            unit,
        }
    }
}

/// A FEE REFUND AS APPLIED on `(bucket, window)`: the difference between the cell's counts before
/// and after the refund. The flat base splits as `SegmentedUsage` splits it: the dated cohort's
/// change, and the rest on the undated remainder. Nothing changed (a clamp) adds nothing.
pub(crate) fn refunded(
    tail: &mut MoneyTail,
    bucket: &str,
    window: u64,
    lane: Option<(&str, &str)>,
    era: BudgetEra,
    before: FeeLeg,
    after: FeeLeg,
) -> Result<(), TailError> {
    let tag = era_tag(era);
    match lane {
        None => {
            let billable = i128::from(after.billable) - i128::from(before.billable);
            let dated = i128::from(after.era) - i128::from(before.era);
            if tag.is_some() {
                tail.add_cell(key(bucket, window, Segment::Fee { era: tag }), dated)?;
                tail.add_cell(
                    key(bucket, window, Segment::Fee { era: None }),
                    billable - dated,
                )
            } else {
                tail.add_cell(key(bucket, window, Segment::Fee { era: None }), billable)
            }
        }
        Some((lane, unit)) => {
            let segment = Segment::Unit {
                lane: String::from(lane),
                unit: String::from(unit),
                era: tag,
            };
            tail.add_cell(key(bucket, window, segment), after.unit - before.unit)
        }
    }
}

/// A fee refund into a rolled window: the applier parks one fee back under the charged window.
pub(crate) fn refund_parked(
    tail: &mut MoneyTail,
    bucket: &str,
    window: u64,
    lane: Option<(&str, &str)>,
    era: BudgetEra,
) -> Result<(), TailError> {
    let segment = match lane {
        None => Segment::Fee { era: era_tag(era) },
        Some((lane, unit)) => Segment::Unit {
            lane: String::from(lane),
            unit: String::from(unit),
            era: era_tag(era),
        },
    };
    let unit = if matches!(segment, Segment::Unit { .. }) {
        Count::ONE.micros()
    } else {
        1
    };
    tail.add_cell(key(bucket, window, segment), -unit)
}

/// A RELEASED REQUEST AS APPLIED on `(bucket, window)`: the admission count's change (none when it
/// was already zero); `parked` is the release into a rolled window, which parks one back.
pub(crate) fn released(
    tail: &mut MoneyTail,
    bucket: &str,
    window: u64,
    before: FeeLeg,
    after: FeeLeg,
    parked: bool,
) -> Result<(), TailError> {
    let delta = if parked {
        -1
    } else {
        i128::from(after.requests) - i128::from(before.requests)
    };
    tail.add_cell(key(bucket, window, Segment::Requests), delta)
}

/// What a cell holds of one unit on one lane for `window`, per cohort (its stored era tag): the
/// current rows while the cell is in that window, the window's parked dated rows once it rolled
/// past it. Read under the shard lock before and after a fee-unit refund
/// (`GovState::refund_fee_unit_in_era`), so the tail is the change actually applied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnitLeg(BTreeMap<Option<String>, i128>);

impl UnitLeg {
    pub(crate) fn of(cell: &BudgetCell, window: u64, lane: &str, unit: &str) -> Self {
        let mut held: BTreeMap<Option<String>, i128> = BTreeMap::new();
        if cell.window_start == window {
            for row in cell.lanes.iter().filter(|row| &*row.lane == lane) {
                if let Some(n) = row.cur.get(unit) {
                    *held.entry(era_tag(row.cohort())).or_default() += n.micros();
                }
            }
        } else if cell.window_start > window {
            let parked = cell.rolled_eras.iter().filter(|(at, _)| *at == window);
            for row in parked.flat_map(|(_, debt)| debt.lanes()) {
                let Some((tag, name)) = row.lane().split_once(ERA_LANE_SEP) else {
                    continue;
                };
                let Ok(Some(cohort)) = parse_cohort_tag(tag) else {
                    continue;
                };
                if name != lane {
                    continue;
                }
                if let Some(n) = row.usage_units.get(unit) {
                    *held.entry(era_tag(cohort)).or_default() += *n;
                }
            }
        }
        Self(held)
    }
}

/// A FEE UNIT TAKEN BACK AS APPLIED on `(bucket, window)`: per cohort, what the cell held after
/// less what it held before (micro-units). Nothing changed (a clamp) adds nothing.
pub(crate) fn unit_refunded(
    tail: &mut MoneyTail,
    bucket: &str,
    window: u64,
    lane: &str,
    unit: &str,
    before: &UnitLeg,
    after: &UnitLeg,
) -> Result<(), TailError> {
    let eras: std::collections::BTreeSet<&Option<String>> =
        before.0.keys().chain(after.0.keys()).collect();
    for era in eras {
        let was = before.0.get(era).copied().unwrap_or_default();
        let now = after.0.get(era).copied().unwrap_or_default();
        let segment = Segment::Unit {
            lane: String::from(lane),
            unit: String::from(unit),
            era: era.clone(),
        };
        tail.add_cell(key(bucket, window, segment), now - was)?;
    }
    Ok(())
}

/// The pending identity a borrowed metering key names, as the accumulator spells it.
pub(crate) fn meter_identity(key: MeterKeyRef<'_>) -> MeterIdentity {
    let mut identity = MeterIdentity {
        common: MeterKey::default(),
        role: None,
    };
    key.fill(&mut identity);
    identity
}

/// METERING AS ACCRUED: the identity and the counts the pending accumulator took.
pub fn metered(
    tail: &mut MoneyTail,
    identity: MeterIdentity,
    counts: &MeterCounts,
) -> Result<(), TailError> {
    let delta = MeterDelta::from(counts);
    if delta.is_zero() {
        return Ok(());
    }
    tail.add_meter(identity, delta)
}

/// A HELD SESSION'S TAIL CURSOR: the cumulative counts its tails have carried so far, so each
/// cumulative report tails only its delta. Exact (micro-unit `Count`s), by value, owned by the
/// session's unit. A report that lowers a class tails nothing and leaves the cursor as it was
/// (the money refuses it); the next report at or above the tailed counts tails the whole
/// difference, and the session's end tails the SIGNED difference of its billed counts over the
/// cursor ([`Self::remainder`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionCursor {
    tailed: BTreeMap<String, Count>,
}

impl SessionCursor {
    pub fn new() -> Self {
        Self::default()
    }

    /// The counts tailed so far.
    pub fn tailed(&self) -> &BTreeMap<String, Count> {
        &self.tailed
    }

    /// The delta of `cumulative` over the counts tailed so far, per class (zero classes left
    /// out), and the cursor moved to `cumulative`. Refused, with the cursor unchanged, when a
    /// class went down or a count is negative or out of range.
    pub fn advance(
        &mut self,
        cumulative: &BTreeMap<String, Count>,
    ) -> Result<BTreeMap<String, Count>, TailError> {
        let mut delta = BTreeMap::new();
        for (class, held) in &self.tailed {
            let now = cumulative.get(class).copied().unwrap_or_default();
            if now < *held {
                return Err(TailError::Meter(CountError::Negative));
            }
        }
        for (class, now) in cumulative {
            if now.is_negative() {
                return Err(TailError::Meter(CountError::Negative));
            }
            let held = self.tailed.get(class).copied().unwrap_or_default();
            let step = now.checked_sub(held).map_err(TailError::Meter)?;
            if step.is_negative() {
                return Err(TailError::Meter(CountError::Negative));
            }
            if !step.is_zero() {
                delta.insert(class.clone(), step);
            }
        }
        let mut tailed = BTreeMap::new();
        for (class, now) in cumulative {
            if !now.is_zero() {
                tailed.insert(class.clone(), *now);
            }
        }
        self.tailed = tailed;
        Ok(delta)
    }

    /// Whether `cumulative` states a class below what this cursor already published (a class it
    /// published and no longer names counts as zero). Such a report cannot be honoured: published
    /// money is not unpublished by a tail, so the money refuses it ([`LOWERED_REASON`]).
    pub fn lowers(&self, cumulative: &BTreeMap<String, Count>) -> bool {
        self.tailed
            .iter()
            .any(|(class, held)| cumulative.get(class).copied().unwrap_or_default() < *held)
    }

    /// THE END'S SIGNED REMAINDER (designer M10-SESSION-END-BELOW-PUBLISHED option 1): per class,
    /// `total` (a held session's final billed counts) minus what its running reports already
    /// published, NEGATIVE where the end bills less (a published class `total` leaves out returns
    /// all of it); zero classes left out. The session's tails then sum to exactly `total`. A
    /// negative class only ever returns what this cursor published, so it is bounded by the
    /// session's own published count of that class (designer binding 2). Refused only out of range.
    pub fn remainder(
        &self,
        total: &BTreeMap<String, Count>,
    ) -> Result<BTreeMap<String, Count>, TailError> {
        let mut rest = BTreeMap::new();
        for (class, n) in total {
            let held = self.tailed.get(class).copied().unwrap_or_default();
            let left = n.checked_sub(held).map_err(TailError::Meter)?;
            if !left.is_zero() {
                rest.insert(class.clone(), left);
            }
        }
        for (class, held) in &self.tailed {
            if !total.contains_key(class) && !held.is_zero() {
                let left = Count::ZERO.checked_sub(*held).map_err(TailError::Meter)?;
                rest.insert(class.clone(), left);
            }
        }
        Ok(rest)
    }
}

/// The coded reason a held session's report that LOWERS a class below its published total is
/// refused with (M10 B2b): the report is rejected as invalid usage (`Checkpoint::Unpriced`, so its
/// end audits it unread, BUSBAR-5046, when it was the last) and the session runs on its previous
/// totals. SW registers the metric `busbar_session_usage_lowered_total` over [`lowered_total`].
pub const LOWERED_REASON: &str = "session_usage_lowered";

static LOWERED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many held-session reports (or ends) stated a class below what was already published, in
/// this process ([`LOWERED_REASON`]).
pub fn lowered_total() -> u64 {
    LOWERED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Count one lowered report or end ([`lowered_total`]).
pub fn count_lowered() {
    LOWERED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// The reason a held session's negative remainder that could NOT be returned in full is logged
/// with: the cell no longer held what the session published there (a correction took it, or the
/// cell was released). Never below zero, never silent: what could not be returned is counted
/// ([`session_clamped_total`]) and the tail carries only what was returned.
pub const SESSION_CLAMP_REASON: &str = "session_remainder_clamped";

static SESSION_CLAMPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many (cell, class) returns of a held session's negative remainder were clamped at zero in
/// this process ([`SESSION_CLAMP_REASON`]).
pub fn session_clamped_total() -> u64 {
    SESSION_CLAMPED.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
thread_local! {
    /// The clamped returns counted on this thread (kernel tests only): a test reads its own, never
    /// the process-wide count other tests running in parallel also move.
    static SESSION_CLAMPED_HERE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The clamped returns counted on this thread ([`count_session_clamped`]; kernel tests only).
#[cfg(test)]
pub(crate) fn session_clamped_on_this_thread() -> u64 {
    SESSION_CLAMPED_HERE.with(std::cell::Cell::get)
}

/// Count one clamped return ([`session_clamped_total`]).
pub fn count_session_clamped() {
    SESSION_CLAMPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    SESSION_CLAMPED_HERE.with(|here| here.set(here.get().wrapping_add(1)));
}

/// RULING 5, the unit side: the usage counts a unit's tail moves, per class, on each
/// (bucket, window) it names: every lane and every cohort summed, the plane fee unit (a
/// `per_request` count on a plane's fee lane, whose name ends with the plane separator) left out.
/// A tail folds to its signed line's counts when every bucket it names states exactly the line's
/// usage counts.
pub fn unit_counts(tail: &MoneyTail) -> BTreeMap<(String, u64), BTreeMap<String, i128>> {
    let mut by_cell: BTreeMap<(String, u64), BTreeMap<String, i128>> = BTreeMap::new();
    for (key, delta) in tail.cells() {
        let Segment::Unit { lane, unit, .. } = &key.segment else {
            continue;
        };
        if is_plane_fee(lane, unit) {
            continue;
        }
        let cell = by_cell.entry((key.bucket.clone(), key.window)).or_default();
        let slot = cell.entry(unit.clone()).or_default();
        *slot = slot.saturating_add(*delta);
    }
    let mut moved = BTreeMap::new();
    for (at, cell) in by_cell {
        let mut counts = BTreeMap::new();
        for (unit, n) in cell {
            if n != 0 {
                counts.insert(unit, n);
            }
        }
        if !counts.is_empty() {
            moved.insert(at, counts);
        }
    }
    moved
}

/// RULING 5, the fee side: the fees a unit's tail moves on `(bucket, window)`, in whole requests:
/// the flat base in every cohort, or the plane fee unit.
pub fn fee_count(tail: &MoneyTail, bucket: &str, window: u64) -> i128 {
    tail.cells()
        .filter(|(key, _)| key.bucket == bucket && key.window == window)
        .map(|(key, delta)| match &key.segment {
            Segment::Fee { .. } => *delta,
            Segment::Unit { lane, unit, .. } if is_plane_fee(lane, unit) => {
                *delta / Count::ONE.micros()
            }
            _ => 0,
        })
        .sum()
}

fn is_plane_fee(lane: &str, unit: &str) -> bool {
    unit == busbar_kernel_ledger::cost::PER_REQUEST
        && lane.ends_with(busbar_kernel_ledger::cost::PLANE_LANE_SEP)
}
