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

/// The budget flush's owner lock. Since D3 no flight exists and nothing enters it, so
/// `is_running` reads false; kept for the drain's and the exit check's readers (manifest: moves to
/// governance/flush_runner.rs).
#[derive(Default)]
pub(crate) struct BudgetFlushRunner {
    owner: tokio::sync::Mutex<()>,
}

impl BudgetFlushRunner {
    pub(crate) fn is_running(&self) -> bool {
        self.owner.try_lock().is_err()
    }
}
