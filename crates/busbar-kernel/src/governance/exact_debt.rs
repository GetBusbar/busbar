// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExactLaneDelta {
    #[serde(default)]
    pub(crate) scale: u32,
    pub(crate) lane: String,
    #[serde(with = "decimal_units")]
    pub(crate) usage_units: BTreeMap<String, i128>,
}
impl<'de> serde::Deserialize<'de> for ExactLaneDelta {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            lane: String,
            #[serde(default)]
            scale: u32,
            #[serde(with = "decimal_units")]
            usage_units: BTreeMap<String, i128>,
        }
        let mut row = Stored::deserialize(deserializer)?;
        // Rescaled to micro-units in place: each count is replaced where it sits.
        for count in row.usage_units.values_mut() {
            *count = Count::from_stored(*count, row.scale)
                .map_err(serde::de::Error::custom)?
                .micros();
        }
        Ok(Self::at(row.lane, row.usage_units))
    }
}
impl ExactLaneDelta {
    /// A lane row at the micro-unit scale.
    fn at(lane: String, usage_units: BTreeMap<String, i128>) -> Self {
        Self {
            lane,
            scale: COUNT_SCALE,
            usage_units,
        }
    }
    /// The lane this row counts for.
    pub(crate) fn lane(&self) -> &str {
        &self.lane
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExactUsageDelta {
    #[serde(with = "decimal_count")]
    pub(crate) requests: i128,
    #[serde(with = "decimal_count")]
    pub(crate) billable_requests: i128,
    pub(crate) lanes: Vec<ExactLaneDelta>,
}
impl ExactUsageDelta {
    /// The lane rows.
    pub(crate) fn lanes(&self) -> &[ExactLaneDelta] {
        &self.lanes
    }
    fn lanes_mut(&mut self) -> &mut Vec<ExactLaneDelta> {
        &mut self.lanes
    }
    /// Take an acknowledged chunk off this debt, reading the chunk where it lies: its lane and
    /// unit names are not copied into a second delta first.
    pub(crate) fn subtract(&mut self, chunk: &UsageDelta) {
        let micros = |count: i128, scale: u32| {
            Count::from_stored(count, scale)
                .expect("internally generated raw debt has a valid scale")
                .micros()
        };
        // Every count is read at its scale before anything is taken off, as it was when the
        // chunk was converted whole: a chunk with an invalid scale changes nothing.
        for lane in &chunk.lanes {
            for count in lane.usage_units.values() {
                let _ = micros(*count, lane.scale);
            }
        }
        self.requests = self
            .requests
            .checked_sub(i128::from(chunk.requests))
            .expect("acknowledged request debt overflow");
        self.billable_requests = self
            .billable_requests
            .checked_sub(i128::from(chunk.billable_requests))
            .expect("acknowledged fee debt overflow");
        for lane in &chunk.lanes {
            for (unit, count) in &lane.usage_units {
                self.subtract_unit(&lane.lane, unit, micros(*count, lane.scale))
                    .expect("acknowledged raw debt overflow");
            }
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.requests == 0
            && self.billable_requests == 0
            && crate::off_path::governance::runtime::exact_debt_lanes_zero(self.lanes())
    }
    pub(crate) fn unit(&mut self, lane: &str, unit: &str, change: i128) {
        self.checked_unit(lane, unit, change)
            .expect("raw debt exceeds Count range");
    }

    pub(super) fn checked_unit(
        &mut self,
        lane: &str,
        unit: &str,
        change: i128,
    ) -> Result<(), CountError> {
        if change == 0 {
            return Ok(());
        }
        let position =
            crate::off_path::governance::runtime::exact_debt_lane_index(self.lanes(), lane);
        let rows = self.lanes_mut();
        let row = match position {
            Some(position) => &mut rows[position],
            None => {
                rows.push(ExactLaneDelta::at(lane.into(), BTreeMap::new()));
                rows.last_mut().expect("just inserted raw lane")
            }
        };
        let slot = row.usage_units.entry(unit.into()).or_default();
        *slot = slot.checked_add(change).ok_or(CountError::Overflow)?;
        Ok(())
    }
    fn subtract_unit(&mut self, lane: &str, unit: &str, count: i128) -> Option<()> {
        if let Some(position) =
            crate::off_path::governance::runtime::exact_debt_lane_index(self.lanes(), lane)
        {
            let slot = self.lanes_mut()[position]
                .usage_units
                .entry(unit.into())
                .or_default();
            *slot = slot.checked_sub(count)?;
        } else {
            self.unit(lane, unit, count.checked_neg()?);
        }
        Some(())
    }
    pub(crate) fn merge(&mut self, other: &Self) {
        self.requests = self
            .requests
            .checked_add(other.requests)
            .expect("request debt overflow");
        self.billable_requests = self
            .billable_requests
            .checked_add(other.billable_requests)
            .expect("fee debt overflow");
        for lane in other.lanes() {
            for (unit, count) in &lane.usage_units {
                self.unit(
                    lane.lane(),
                    unit,
                    Count::from_stored(*count, lane.scale)
                        .expect("valid debt scale")
                        .micros(),
                );
            }
        }
    }
    pub(crate) fn of(cell: &BudgetCell, dated: bool) -> Self {
        let mut debt = Self::default();
        if !dated {
            debt.requests = i128::from(cell.requests) - i128::from(cell.flushed_requests);
            debt.billable_requests =
                i128::from(cell.billable_requests) - i128::from(cell.flushed_billable_requests);
        }
        for lane in &cell.lanes {
            if dated && lane.cohort() == BudgetEra::from(0) {
                continue;
            }
            let flushed = if dated {
                &lane.flushed_era
            } else {
                &lane.flushed
            };
            // The undated row borrows the lane name; the dated row names its era only once a
            // unit actually carries debt.
            let mut era_name: Option<String> = None;
            for unit in crate::governance::sorted_union(lane.cur.keys(), flushed.keys()) {
                let change = lane
                    .cur
                    .get(unit)
                    .copied()
                    .unwrap_or_default()
                    .checked_sub(flushed.get(unit).copied().unwrap_or_default())
                    .expect("raw count difference overflow")
                    .micros();
                if change == 0 {
                    continue;
                }
                let name = if dated {
                    era_name
                        .get_or_insert_with(|| cohort_lane(lane.cohort(), &lane.lane))
                        .as_str()
                } else {
                    &*lane.lane
                };
                debt.unit(name, unit, change);
            }
        }
        if dated {
            let (current, flushed) = (cell.fee_eras.dated(), cell.flushed_fee_eras.dated());
            // Flush watermarks normally share the older days in admission order. Skip that
            // common prefix, then emit the remaining differences in stable cohort order.
            let same = current
                .iter()
                .zip(flushed)
                .take_while(|(a, b)| a == b)
                .count();
            let mut changes = BTreeMap::new();
            for &(cohort, count) in &current[same..] {
                changes.insert(cohort, i128::from(count));
            }
            for &(cohort, count) in &flushed[same..] {
                *changes.entry(cohort).or_default() -= i128::from(count);
            }
            for (cohort, change) in changes {
                if change != 0 {
                    // Both fee counts fit u64, including after scaling to micro-units in i128.
                    debt.unit(
                        &cohort_tag(cohort),
                        ERA_FEE_UNIT,
                        change * Count::ONE.micros(),
                    );
                }
            }
        }
        debt
    }
}

mod decimal_count {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(count: &i128, serializer: S) -> Result<S::Ok, S::Error> {
        // The decimal text is written straight into the output (the same JSON string).
        serializer.collect_str(count)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i128, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
mod decimal_units {
    use super::BTreeMap;
    use serde::{Deserializer, Serialize, Serializer};
    /// A count written as its decimal string, in place.
    struct Decimal<'a>(&'a i128);
    impl Serialize for Decimal<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_str(self.0)
        }
    }
    pub fn serialize<S: Serializer>(
        units: &BTreeMap<String, i128>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        // The map is already ordered by unit: stream it, each count as its decimal string.
        serializer.collect_map(units.iter().map(|(unit, count)| (unit, Decimal(count))))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<String, i128>, D::Error> {
        struct Units;
        impl<'de> serde::de::Visitor<'de> for Units {
            type Value = BTreeMap<String, i128>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> Result<Self::Value, A::Error> {
                let mut units = BTreeMap::new();
                while let Some((unit, count)) = entries.next_entry::<String, String>()? {
                    units.insert(unit, count.parse().map_err(serde::de::Error::custom)?);
                }
                Ok(units)
            }
        }
        deserializer.deserialize_map(Units)
    }
}

/// The aggregate row and its dated siblings are two views of the same facts.
/// Allocation and chunking operate on these signed era segments, including the
/// exact undated remainder, then rebuild both views together.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UsageSegment {
    Requests,
    Fee(Option<String>),
    Unit {
        lane: String,
        unit: String,
        era: Option<String>,
    },
}

#[derive(Clone, Default)]
pub(crate) struct SegmentedUsage(pub(crate) BTreeMap<UsageSegment, i128>);
impl SegmentedUsage {
    pub(crate) fn of(plain: &ExactUsageDelta, dated: &ExactUsageDelta) -> RecordStoreResult<Self> {
        let invalid = || RecordStoreError("invalid aggregate/dated raw usage segments".into());
        if dated.requests != 0 || dated.billable_requests != 0 {
            return Err(invalid());
        }
        let mut legacy = plain.clone();
        let mut result = Self::default();
        let mut names = std::collections::BTreeSet::new();
        for lane in dated.lanes() {
            if !names.insert(lane.lane()) {
                return Err(invalid());
            }
            if let Some((era, name)) = lane.lane.split_once(ERA_LANE_SEP) {
                let cohort = parse_cohort_tag(era)?.ok_or_else(invalid)?;
                // Preserve legacy custody validation. A new source-day row can describe a
                // counted unnamed lane, which must remain visible to the pricing refusal.
                if name.is_empty() && cohort.day.is_none() {
                    return Err(invalid());
                }
                for (unit, count) in &lane.usage_units {
                    result.0.insert(
                        UsageSegment::Unit {
                            lane: name.into(),
                            unit: unit.clone(),
                            era: Some(era.into()),
                        },
                        *count,
                    );
                    legacy
                        .subtract_unit(name, unit, *count)
                        .ok_or_else(invalid)?;
                }
            } else {
                if parse_cohort_tag(&lane.lane)?.is_none() {
                    return Err(invalid());
                }
                for (unit, count) in &lane.usage_units {
                    if unit != ERA_FEE_UNIT {
                        return Err(invalid());
                    }
                    result.0.insert(
                        UsageSegment::Fee(Some(lane.lane().into())),
                        *count / 1_000_000,
                    );
                    if *count % 1_000_000 != 0 {
                        return Err(invalid());
                    }
                    legacy.billable_requests = legacy
                        .billable_requests
                        .checked_sub(*count / 1_000_000)
                        .ok_or_else(invalid)?;
                }
            }
        }
        result.0.insert(UsageSegment::Requests, legacy.requests);
        result
            .0
            .insert(UsageSegment::Fee(None), legacy.billable_requests);
        names.clear();
        for lane in legacy.lanes() {
            if !names.insert(lane.lane()) {
                return Err(invalid());
            }
            for (unit, count) in &lane.usage_units {
                result.0.insert(
                    UsageSegment::Unit {
                        lane: lane.lane().into(),
                        unit: unit.clone(),
                        era: None,
                    },
                    *count,
                );
            }
        }
        Ok(result)
    }

    pub(crate) fn deltas(&self) -> (ExactUsageDelta, ExactUsageDelta) {
        let mut plain = ExactUsageDelta::default();
        let mut dated = ExactUsageDelta::default();
        for (segment, count) in &self.0 {
            Self::add(&mut plain, &mut dated, segment, *count);
        }
        (plain, dated)
    }
    pub(crate) fn add(
        plain: &mut ExactUsageDelta,
        dated: &mut ExactUsageDelta,
        segment: &UsageSegment,
        count: i128,
    ) {
        match segment {
            UsageSegment::Requests => {
                plain.requests = plain
                    .requests
                    .checked_add(count)
                    .expect("request segments overflow")
            }
            UsageSegment::Fee(era) => {
                plain.billable_requests = plain
                    .billable_requests
                    .checked_add(count)
                    .expect("fee segments overflow");
                if let Some(era) = era {
                    dated.unit(
                        era,
                        ERA_FEE_UNIT,
                        count.checked_mul(1_000_000).expect("fee count fits Count"),
                    );
                }
            }
            UsageSegment::Unit { lane, unit, era } => {
                plain.unit(lane, unit, count);
                if let Some(era) = era {
                    crate::off_path::governance::runtime::exact_debt_unit_in_era(
                        dated,
                        era,
                        ERA_LANE_SEP,
                        lane,
                        unit,
                        count,
                    );
                }
            }
        }
    }
    /// Only the positive segments, in place: every caller owns the usage it narrows and does not
    /// read it again, so no segment is copied.
    pub(crate) fn positive(mut self) -> Self {
        crate::off_path::governance::runtime::exact_debt_keep_positive(&mut self.0);
        self
    }
    pub(crate) fn merge(&mut self, other: &Self) {
        for (segment, count) in &other.0 {
            let slot = self.0.entry(segment.clone()).or_default();
            *slot = slot.checked_add(*count).expect("raw segment overflow");
        }
    }
    pub(crate) fn subtract(&mut self, other: &Self) -> RecordStoreResult<()> {
        let mut parts = self.0.clone();
        for (segment, count) in &other.0 {
            let current = parts.entry(segment.clone()).or_default();
            *current = current.checked_sub(*count).ok_or_else(|| {
                RecordStoreError("raw usage segment difference exceeds signed custody range".into())
            })?;
        }
        self.0 = parts;
        Ok(())
    }

    pub(crate) fn take_negatives(&mut self, capacity: Option<&Self>) -> Self {
        let mut taken = Self::default();
        for (segment, count) in &mut self.0 {
            if *count >= 0 {
                continue;
            }
            let bound = capacity.map_or(i128::MAX, |capacity| {
                capacity.0.get(segment).copied().unwrap_or(0).max(0)
            });
            let bound = u128::try_from(bound).expect("nonnegative raw segment capacity");
            let amount = i128::try_from(count.unsigned_abs().min(bound))
                .expect("raw segment capacity fits signed Count");
            *count = count
                .checked_add(amount)
                .expect("bounded raw segment refund");
            if amount != 0 {
                taken.0.insert(segment.clone(), -amount);
            }
        }
        taken
    }

    /// Hold this usage's negatives against custody that could still charge: a negative is
    /// first held by positive capacity in its own segment, exactly as [`Self::take_negatives`];
    /// a dated negative (a fee or unit segment with an era) still unheld once its own dated
    /// capacity is spent then falls back to the remaining UNDATED capacity of the same kind
    /// (the fee, or the same lane and unit). Undated custody (an old host or a recovery child
    /// that knows only aggregate totals) covers any day. Never the reverse: an undated negative
    /// is held only by undated capacity, and it is served before any dated fallback.
    ///
    /// Capacity is consumed as it is used, so each unit of capacity holds at most one unit of
    /// refund: in total, held = min(negatives, eligible capacity), with no double use. The held
    /// amounts keep their own segments, so the deferred debt keeps its day.
    ///
    /// Order: own-segment holds first (order-free, each segment has its own capacity); then the
    /// undated fallback serves dated negatives OLDEST DAY FIRST, by the numeric UTC day parsed
    /// from the era tag, never by the tag's text (":172800:" sorts before ":86400:"). An era with
    /// no day (a legacy rate-card tag) predates every dated day and is served first; equal days
    /// keep key order.
    pub(crate) fn take_negatives_with_undated_cover(&mut self, capacity: &Self) -> Self {
        let mut left = capacity.clone().positive();
        let mut taken = Self::default();
        let mut hold = |segment: &UsageSegment, count: &mut i128, source: &UsageSegment| {
            let Some(available) = left.0.get_mut(source) else {
                return;
            };
            // `left` holds only positive segments, and each is only ever reduced to zero.
            let amount = i128::try_from(count.unsigned_abs().min(available.unsigned_abs()))
                .expect("raw segment capacity fits signed Count");
            if amount == 0 {
                return;
            }
            *available -= amount;
            *count = count
                .checked_add(amount)
                .expect("bounded raw segment refund");
            let held = taken.0.entry(segment.clone()).or_default();
            *held = held.checked_sub(amount).expect("bounded raw segment hold");
        };
        for (segment, count) in &mut self.0 {
            if *count < 0 {
                hold(segment, count, segment);
            }
        }
        // Only the keys of the still-negative dated segments, ordered oldest day first.
        let mut dated: Vec<(Option<u64>, UsageSegment)> = self
            .0
            .iter()
            .filter(|(segment, count)| **count < 0 && Self::undated_cover(segment).is_some())
            .map(|(segment, _)| (Self::day(segment), segment.clone()))
            .collect();
        // Stable: equal days keep the map's key order.
        dated.sort_by_key(|(day, _)| *day);
        for (_, segment) in dated {
            let source = Self::undated_cover(&segment).expect("collected as dated");
            let count = self.0.get_mut(&segment).expect("collected from this map");
            hold(&segment, count, &source);
        }
        taken
    }
    /// The undated segment of the same kind (the fee, or the same lane and unit) that may cover
    /// a dated segment; `None` for an undated segment or requests.
    fn undated_cover(segment: &UsageSegment) -> Option<UsageSegment> {
        match segment {
            UsageSegment::Fee(Some(_)) => Some(UsageSegment::Fee(None)),
            UsageSegment::Unit {
                lane,
                unit,
                era: Some(_),
            } => Some(UsageSegment::Unit {
                lane: lane.clone(),
                unit: unit.clone(),
                era: None,
            }),
            _ => None,
        }
    }
    /// The numeric UTC day of a dated segment's era tag; `None` when the tag carries no day.
    fn day(segment: &UsageSegment) -> Option<u64> {
        match segment {
            UsageSegment::Fee(Some(era)) | UsageSegment::Unit { era: Some(era), .. } => {
                parse_cohort_tag(era)
                    .ok()
                    .flatten()
                    .and_then(|cohort| cohort.day)
            }
            _ => None,
        }
    }
    pub(crate) fn is_zero(&self) -> bool {
        crate::off_path::governance::runtime::exact_debt_all_zero(&self.0)
    }
}

/// One immutable wire operation. Its identity remains paired with its body through errors,
/// unwinding, caller cancellation and a later flusher invocation.
#[derive(Clone)]
struct Chunk {
    op: busbar_contract::records::OpId,
    plain: UsageDelta,
    dated: UsageDelta,
}

struct FlightDebt {
    plain: ExactUsageDelta,
    dated: ExactUsageDelta,
    chunk: Option<Chunk>,
    finished: bool,
}

pub(crate) struct BudgetFlushFlight {
    /// The bucket, by the budget map's own key: shared, not copied.
    pub(crate) bucket: Text,
    pub(crate) window: u64,
    debt: std::sync::Mutex<FlightDebt>,
    runner: BudgetFlushRunner,
    durable: Option<crate::off_path::governance::raw_recovery::DurableUsageFlight>,
    /// FEE-DEBT r1 original capture evidence, frozen under the source cell lock.
    fee: Option<Arc<super::fee_debt::FeeCapture>>,
}

/// Serializes flush futures without blocking an executor thread. The guard also releases
/// ownership when a driver future is cancelled; retained debt stays in its flight.
#[derive(Default)]
pub(crate) struct BudgetFlushRunner {
    owner: tokio::sync::Mutex<()>,
}

tokio::task_local! {
    static ACTIVE_FLUSH_RUNNERS: Vec<usize>;
}

pub(crate) struct BudgetFlushRun<'a> {
    _owner: tokio::sync::MutexGuard<'a, ()>,
    identity: usize,
}
impl BudgetFlushRun<'_> {
    /// Task-local scope is installed only while this future is polled. Another
    /// future on the same executor/task can still join the active owner normally.
    pub(super) async fn scope<T>(&self, future: impl std::future::Future<Output = T>) -> T {
        let mut owners = ACTIVE_FLUSH_RUNNERS
            .try_with(Clone::clone)
            .unwrap_or_default();
        owners.push(self.identity);
        ACTIVE_FLUSH_RUNNERS.scope(owners, future).await
    }
}

impl BudgetFlushRunner {
    pub(crate) fn is_running(&self) -> bool {
        self.owner.try_lock().is_err()
    }

    pub(crate) fn try_enter(&self) -> Result<BudgetFlushRun<'_>, &'static str> {
        self.owner
            .try_lock()
            .map(|owner| BudgetFlushRun {
                _owner: owner,
                identity: self as *const Self as usize,
            })
            .map_err(|_| "budget flush already in flight")
    }

    pub(super) async fn enter(
        &self,
        final_flush: bool,
    ) -> Result<BudgetFlushRun<'_>, &'static str> {
        if final_flush {
            let identity = self as *const Self as usize;
            if ACTIVE_FLUSH_RUNNERS
                .try_with(|owners| owners.contains(&identity))
                .unwrap_or(false)
            {
                return Err("final flush reentered its own active Store call");
            }
            Ok(BudgetFlushRun {
                _owner: self.owner.lock().await,
                identity,
            })
        } else {
            self.try_enter()
        }
    }
}

pub(super) struct BudgetDeleteGuard<'a> {
    state: &'a GovState,
    bucket: &'a str,
}
impl Drop for BudgetDeleteGuard<'_> {
    fn drop(&mut self) {
        self.state
            .deleting_budget_buckets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(self.bucket);
    }
}

impl GovState {
    pub(super) fn hold_budget_flush_deletion<'a>(
        &'a self,
        bucket: &'a str,
    ) -> BudgetDeleteGuard<'a> {
        let _cells = self.budget.write(bucket);
        self.deleting_budget_buckets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(bucket.into());
        BudgetDeleteGuard {
            state: self,
            bucket,
        }
    }

    pub(super) fn budget_bucket_deleting(&self, bucket: &str) -> bool {
        self.deleting_budget_buckets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(bucket)
    }

    /// Capture `cell`'s flush flights, one per window that has debt, in window order, handing
    /// each to `keep` as it is captured: no list is made per cell. The flight table holds every
    /// flight too, so a walk that keeps none hands them nowhere.
    pub(super) fn capture_budget_flushes(
        &self,
        bucket: &Text,
        cell: &mut BudgetCell,
        settled: &crate::off_path::governance::raw_recovery::ForeignSettledSnapshot,
        errors: &mut Vec<String>,
        mut keep: impl FnMut(Arc<BudgetFlushFlight>),
    ) {
        if self.budget_bucket_deleting(bucket) {
            return;
        }
        let mut windows = crate::off_path::governance::runtime::exact_debt_flush_windows(
            cell.window_start,
            cell.rolled.iter().map(|(window, _)| *window),
            cell.rolled_eras.iter().map(|(window, _)| *window),
        );
        // A rolled residual can net to zero and disappear from both debt lists.
        windows.extend(cell.fee_deferred.keys().copied());
        for window in windows {
            match self.capture_budget_flush(bucket, cell, settled, window) {
                Ok(Some(flight)) => keep(flight),
                Ok(None) => {}
                Err(error) => errors.push(rendered_error(
                    std::convert::identity,
                    format_args!("{bucket} window {window}: {error}"),
                )),
            }
        }
    }

    /// One window's flush flight, captured from the cell (the flusher, one call per window).
    fn capture_budget_flush(
        &self,
        bucket: &Text,
        cell: &mut BudgetCell,
        settled: &crate::off_path::governance::raw_recovery::ForeignSettledSnapshot,
        window: u64,
    ) -> RecordStoreResult<Option<Arc<BudgetFlushFlight>>> {
        let correcting = cell
            .correction
            .as_ref()
            .is_some_and(|branch| branch.window == window);
        if cell.flushing_windows.contains_key(&window) || (correcting && !self.recovery_enabled()) {
            return Ok(None);
        }
        let original = correcting.then(|| cell.clone());
        let correction_debt = if correcting {
            match Self::take_correction_positives(cell, window) {
                Ok(Some(debt)) => Some(debt),
                Ok(None) => return Ok(None),
                Err(e) => {
                    if let Some(original) = original {
                        *cell = original;
                    }
                    return Err(e);
                }
            }
        } else {
            None
        };
        let mut plain = ExactUsageDelta::default();
        let mut dated = ExactUsageDelta::default();

        if let Some((correction_plain, correction_dated)) = correction_debt {
            plain = correction_plain;
            dated = correction_dated;
        } else {
            for (_, debt) in cell.rolled.iter().filter(|(at, _)| *at == window) {
                plain.merge(debt);
            }
            for (_, debt) in cell.rolled_eras.iter().filter(|(at, _)| *at == window) {
                dated.merge(debt);
            }
            if cell.window_start == window {
                let current = ExactUsageDelta::of(cell, false);
                let current_dated = ExactUsageDelta::of(cell, true);

                plain.merge(&current);
                dated.merge(&current_dated);
            }
        }

        if plain.is_zero() && dated.is_zero() {
            if let Some(original) = original {
                *cell = original;
                return Ok(None);
            }
            return Ok(self.capture_fee_no_write(bucket, cell, window));
        }
        // Freeze the original fee cut with the debt it covers: a later mutation cannot join it.
        let fee = (!correcting && cell.fee_incarnation != 0).then(|| {
            super::fee_debt::FeeCapture::frozen(
                &self.fee_debt,
                bucket,
                cell.fee_incarnation,
                window,
                cell.fee_sequence,
                false,
            )
        });
        // G11: an ordinary capture whose every segment is non-negative is ONE deduped ledger
        // write (the chunk loop in `drive_budget_flush_flight`, its operation id retained with
        // its body until the store answers; the ledger receipt makes a resend exactly-once). For
        // such debt the raw capture would absorb nothing, defer nothing and name no prerequisite:
        // its recovery operation only kept and re-verified the same write (86 store round trips).
        // A correction branch and any debt with a negative segment keep the raw custody, which
        // holds a refund against capacity that could still charge.
        let durable = if self.recovery_enabled()
            && (correcting || Self::debt_has_negative(&plain, &dated))
        {
            // The capture's one reading: the child it makes, by either arm, is first sent at it.
            let sent_at_ms = crate::store::now_ms();
            let prepared = if correcting {
                Self::usage_recovery_child(bucket, window, plain.clone(), dated.clone(), sent_at_ms)
                    .and_then(|child| {
                        let Some(child) = child else {
                            return Ok(
                                crate::off_path::governance::raw_recovery::DurableUsageFlight {
                                    child: None,
                                    prerequisite: None,
                                    deferred_plain: ExactUsageDelta::default(),
                                    deferred_dated: ExactUsageDelta::default(),
                                },
                            );
                        };
                        let parent =
                            self.stage_correction_handoff(bucket, cell, window, child.clone())?;
                        Ok(
                            crate::off_path::governance::raw_recovery::DurableUsageFlight {
                                child: Some(child),
                                prerequisite: Some(parent),
                                deferred_plain: ExactUsageDelta::default(),
                                deferred_dated: ExactUsageDelta::default(),
                            },
                        )
                    })
            } else {
                self.capture_usage_recovery(
                    bucket,
                    window,
                    plain.clone(),
                    dated.clone(),
                    settled,
                    sent_at_ms,
                )
            };
            match prepared {
                Ok(flight) => Some(flight),
                Err(error) => {
                    if let Some(original) = original {
                        *cell = original;
                    }
                    return Err(error);
                }
            }
        } else {
            None
        };
        let (deferred_plain, deferred_dated) = durable
            .as_ref()
            .map(|flight| (flight.deferred_plain.clone(), flight.deferred_dated.clone()))
            .unwrap_or_default();
        let reparks = !deferred_plain.is_zero() || !deferred_dated.is_zero();
        // The capture whose residual this original capture unparks: its witness is consumed here.
        let consumed = if correcting {
            None
        } else {
            cell.fee_deferred
                .get(&window)
                .and_then(std::sync::Weak::upgrade)
        };
        let flight = Arc::new(BudgetFlushFlight {
            bucket: bucket.clone(),
            window,
            debt: std::sync::Mutex::new(FlightDebt {
                plain,
                dated,
                chunk: None,
                finished: false,
            }),
            runner: BudgetFlushRunner::default(),
            durable,
            fee,
        });
        self.budget_flushes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((bucket.clone(), window), flight.clone());
        cell.mutate(|cell| {
            if !correcting {
                crate::off_path::governance::runtime::exact_debt_unpark(&mut cell.rolled, window);
                crate::off_path::governance::runtime::exact_debt_unpark(
                    &mut cell.rolled_eras,
                    window,
                );
                if cell.window_start == window {
                    cell.flushed_requests = cell.requests;
                    cell.flushed_billable_requests = cell.billable_requests;
                    cell.flushed_fee_eras.clone_from(&cell.fee_eras);
                    for lane in &mut cell.lanes {
                        lane.flushed.clone_from(&lane.cur);
                        lane.flushed_era.clone_from(&lane.cur);
                    }
                }
                park_window(&mut cell.rolled, window, deferred_plain.clone());
                park_window(&mut cell.rolled_eras, window, deferred_dated.clone());
                if let Some(fee) = flight.fee.as_ref().filter(|_| reparks) {
                    cell.fee_deferred.insert(window, Arc::downgrade(fee));
                } else {
                    cell.fee_deferred.remove(&window);
                }
            }
            if !correcting {
                cell.fee_captured = cell.fee_sequence;
            }
            cell.flushing += 1;
            *cell.flushing_windows.entry(window).or_default() += 1;
            cell.mark_dirty();
        });
        if let (Some(witness), Some(fee)) = (consumed, flight.fee.as_ref()) {
            witness.defer_to(fee);
        }
        Ok(Some(flight))
    }

    /// Whether this exact debt holds a negative segment (a refund, or a dated view the aggregate
    /// does not cover). Unreadable segments count as negative: the raw capture refuses them.
    fn debt_has_negative(plain: &ExactUsageDelta, dated: &ExactUsageDelta) -> bool {
        !SegmentedUsage::of(plain, dated)
            .is_ok_and(|segments| segments.0.values().all(|count| *count >= 0))
    }

    /// FEE-DEBT r1 honest no-write result: observed original mutations whose exact plain and
    /// dated debt netted to zero inside this finite cut. The existing flight owner retains the
    /// immutable capture; it performs no Store write and is never labelled Applied.
    fn capture_fee_no_write(
        &self,
        bucket: &Text,
        cell: &mut BudgetCell,
        window: u64,
    ) -> Option<Arc<BudgetFlushFlight>> {
        let predecessor = cell
            .fee_deferred
            .get(&window)
            .and_then(std::sync::Weak::upgrade);
        if cell.fee_obligations == 0
            || cell.fee_incarnation == 0
            || (cell.fee_sequence <= cell.fee_captured && predecessor.is_none())
        {
            return None;
        }
        let fee = super::fee_debt::FeeCapture::frozen(
            &self.fee_debt,
            bucket,
            cell.fee_incarnation,
            window,
            cell.fee_sequence,
            true,
        );
        if let Some(predecessor) = predecessor {
            predecessor.defer_to(&fee);
        }
        let flight = Arc::new(BudgetFlushFlight {
            bucket: bucket.clone(),
            window,
            debt: std::sync::Mutex::new(FlightDebt {
                plain: ExactUsageDelta::default(),
                dated: ExactUsageDelta::default(),
                chunk: None,
                finished: false,
            }),
            runner: BudgetFlushRunner::default(),
            durable: None,
            fee: Some(fee),
        });
        self.budget_flushes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((bucket.clone(), window), flight.clone());
        cell.mutate(|cell| {
            cell.fee_deferred.remove(&window);
            cell.fee_captured = cell.fee_sequence;
            cell.flushing += 1;
            *cell.flushing_windows.entry(window).or_default() += 1;
        });
        Some(flight)
    }

    pub(crate) async fn drive_budget_flush_flight(
        &self,
        flight: &Arc<BudgetFlushFlight>,
        final_flush: bool,
    ) -> (usize, Option<RecordStoreError>) {
        let _running = match flight.runner.enter(final_flush).await {
            Ok(running) => running,
            Err(message) => return (0, Some(RecordStoreError(message.into()))),
        };
        // FEE-DEBT r1: associate the retained capture with its original observers before this
        // flight can retire, with every budget, money and checkpoint lock released.
        if let Some(fee) = &flight.fee {
            self.fee_debt.associate(fee);
        }
        let core = match self.core_store() {
            Ok(core) => core,
            Err(error) => return (0, Some(error)),
        };
        let mut confirmed = 0;
        // Applied for fee evidence requires the actual original recovery child Settled. An
        // absorbed prerequisite is never proved by a kept Intent: its obligation transfers to
        // that exact retained owner and waits for the owner's own settled proof.
        let mut fee_applied = true;
        if let Some(durable) = &flight.durable {
            if let Err(error) = self.drive_durable_usage_flight(durable).await {
                return (0, Some(error));
            }
            fee_applied = durable.child.as_ref().is_none_or(|child| {
                self.recovery_event(child.operation_id)
                    .is_some_and(|event| event.state == recovery::RecoveryState::Settled)
            });
            let mut debt = flight.debt.lock().unwrap_or_else(|p| p.into_inner());
            debt.plain = ExactUsageDelta::default();
            debt.dated = ExactUsageDelta::default();
            confirmed = usize::from(durable.child.as_ref().is_some_and(|child| {
                self.recovery_event(child.operation_id)
                    .is_some_and(|event| event.state == recovery::RecoveryState::Settled)
            }));
        }
        loop {
            let chunk = {
                let mut debt = flight.debt.lock().unwrap_or_else(|p| p.into_inner());
                if debt.finished {
                    return (confirmed, None);
                }
                if debt.plain.is_zero() && debt.dated.is_zero() {
                    drop(debt);
                    let mut cells = self.budget.write(&flight.bucket);
                    if let Some(cell) = cells.get_mut(&flight.bucket) {
                        cell.mutate(|cell| {
                            cell.flushing = cell
                                .flushing
                                .checked_sub(1)
                                .expect("flight owns a snapshot");
                            let count = cell
                                .flushing_windows
                                .get_mut(&flight.window)
                                .expect("flight owns its window");
                            *count -= 1;
                            if *count == 0 {
                                cell.flushing_windows.remove(&flight.window);
                            }
                            cell.dirty |= !ExactUsageDelta::of(cell, false).is_zero()
                                || !ExactUsageDelta::of(cell, true).is_zero()
                                || !cell.rolled.is_empty()
                                || !cell.rolled_eras.is_empty();
                        });
                    }
                    flight
                        .debt
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .finished = true;
                    let mut flights = self
                        .budget_flushes
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    // The flight's own shared bucket name: the address copies nothing.
                    let address = (flight.bucket.clone(), flight.window);
                    if flights
                        .get(&address)
                        .is_some_and(|held| Arc::ptr_eq(held, flight))
                    {
                        flights.remove(&address);
                    }
                    drop(flights);
                    drop(cells);
                    if let Some(fee) = &flight.fee {
                        let deferred = flight.durable.as_ref().is_some_and(|durable| {
                            !durable.deferred_plain.is_zero() || !durable.deferred_dated.is_zero()
                        });
                        match flight
                            .durable
                            .as_ref()
                            .and_then(|durable| durable.prerequisite.as_ref())
                        {
                            None => fee.finish(fee_applied, deferred),
                            // Pin the exact owner before this flight (the previous evidence)
                            // retires; a refused pin or unassociated capture is Unresolved.
                            Some(owner) => {
                                let pinned = self.fee_hold(
                                    owner.operation_id,
                                    owner.revision,
                                    owner.body_fingerprint,
                                );
                                let installed = pinned
                                    && fee.finish_transferred(
                                        fee_applied,
                                        deferred,
                                        owner.operation_id,
                                        owner.revision,
                                        owner.body_fingerprint,
                                    );
                                if pinned && !installed {
                                    self.fee_release(owner.operation_id);
                                }
                                if !pinned {
                                    fee.finish(false, deferred);
                                }
                            }
                        }
                    }
                    if let Some(child) = flight
                        .durable
                        .as_ref()
                        .and_then(|durable| durable.child.as_ref())
                    {
                        self.forget_confirmed_recovery(child.operation_id);
                    }
                    return (confirmed, None);
                }
                if debt.chunk.is_none() {
                    let (plain, dated) = match SegmentedUsage::of(&debt.plain, &debt.dated) {
                        Ok(segments) => segments.chunk(),
                        Err(error) => return (confirmed, Some(error)),
                    };
                    debt.chunk = Some(Chunk {
                        op: crate::door::op_id(),
                        plain,
                        dated,
                    });
                }
                debt.chunk
                    .as_ref()
                    .expect("immutable chunk retained")
                    .clone()
            };
            // At most the plain and the dated row: held inline, and the dated bucket is named only
            // when it carries debt.
            let era_bucket = (!chunk.dated.is_zero()).then(|| era_bucket(&flight.bucket));
            let mut cells: smallvec::SmallVec<[(&str, u64, UsageDelta); 2]> =
                smallvec::SmallVec::new();
            if !chunk.plain.is_zero() {
                cells.push((flight.bucket.as_str(), flight.window, chunk.plain.clone()));
            }
            if let Some(era_bucket) = &era_bucket {
                cells.push((era_bucket.as_str(), flight.window, chunk.dated.clone()));
            }

            if let Err(error) = core
                .ledger()
                .add_usage_batch_deduped(chunk.op, &cells)
                .await
            {
                return (confirmed, Some(error));
            }
            let mut debt = flight.debt.lock().unwrap_or_else(|p| p.into_inner());
            debt.plain.subtract(&chunk.plain);
            debt.dated.subtract(&chunk.dated);
            debt.chunk = None;
            confirmed += 1;
        }
    }

    pub(super) async fn resume_budget_flushes(&self, final_flush: bool) -> (usize, Vec<String>) {
        crate::off_path::governance::runtime::exact_debt_resume_flights(
            self,
            &self.budget_flushes,
            None,
            final_flush,
        )
        .await
    }

    pub(super) async fn resume_budget_flush_list(
        &self,
        flights: Vec<Arc<BudgetFlushFlight>>,
        final_flush: bool,
    ) -> (usize, Vec<String>) {
        crate::off_path::governance::runtime::exact_debt_resume_flights(
            self,
            &self.budget_flushes,
            Some(flights),
            final_flush,
        )
        .await
    }

    /// A deleted bucket's in-flight flush flights driven to their outcomes and its raw usage
    /// custody confirmed: what must stand before its owner's tombstone.
    pub(super) async fn settle_budget_flights_for_delete_async(
        &self,
        bucket: &str,
    ) -> RecordStoreResult<()> {
        crate::off_path::governance::runtime::exact_debt_settle_bucket_flights(
            self,
            &self.budget_flushes,
            bucket,
        )
        .await
    }

    /// Whether a native fee observer still owns this bucket's original cell (FEE-DEBT r1).
    pub(super) fn budget_fee_obligated(&self, bucket: &str) -> bool {
        self.budget
            .write(bucket)
            .get(bucket)
            .is_some_and(|cell| cell.fee_obligations != 0)
    }

    /// The bucket itself deleted: its flights settled and no live observer left on its cell.
    pub(super) async fn settle_budget_flush_for_delete_async(
        &self,
        bucket: &str,
    ) -> RecordStoreResult<()> {
        self.settle_budget_flights_for_delete_async(bucket).await?;
        // FEE-DEBT r1: a live native fee observer still owns this original cell; deletion
        // reports it unresolved instead of discarding the frontier it depends on.
        if self.budget_fee_obligated(bucket) {
            return Err(RecordStoreError(
                "deletion requires resolved native fee obligations".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/exact_debt_recovery_math_tests.rs"]
mod recovery_math_tests;

#[cfg(test)]
#[path = "tests/exact_debt_async_flush_ownership_tests.rs"]
mod async_flush_ownership_tests;
