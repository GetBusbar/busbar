// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`MoneyTail`]: the money facts one finished unit carries by value beside its audit line (the
//! outbox entry's money part), and its canonical, versioned byte encoding.
//!
//! What a unit contributes today, and where each fact comes from (read, origin/dev):
//! - admission (`GovState::admit_checked`, governance/state.rs): per charged chain cell
//!   (`FeeCharge::cells`, bucket and window), `requests` +1 ([`Segment::Requests`]); the fee is
//!   either the flat fee base, `billable_requests` +1 split by `fee_eras.charge(era)`
//!   ([`Segment::Fee`], dated by the admission's cohort), or a plane fee, one `per_request` unit on
//!   the plane's fee lane in that cohort (`add_checked_cohort`, a [`Segment::Unit`]);
//! - settlement (`record_counts_then` -> `accrue_count_targets_then`, unit_checkpoint_counts.rs):
//!   per chain target, each named unit's exact count under (lane, cohort `BudgetEra::at(era, now)`)
//!   ([`Segment::Unit`], micro-units); plus the metering row `meter_classes` accrues (key id, UTC
//!   day, metered lane, provider, `priced_from_ms`, group at use, pricing version; per-class counts);
//! - the metered request (`record_lane_metering_attributed`): one metering request on that row;
//! - refunds: `refund_charge` (fee -1, or one fee-lane unit -1, in the charged cohort),
//!   `release_request` (`requests` -1): the same segments, negative.
//!
//! The flusher writes, per (bucket, window), the plain row and the dated row
//! (`ExactUsageDelta::of(cell, false|true)` -> `SegmentedUsage` -> `add_usage_batch_deduped`,
//! exact_debt.rs). [`Segment`] is that `UsageSegment` one to one, so a folded (bucket, window)
//! rebuilds both rows by `SegmentedUsage::deltas` exactly as today. Metering rows were written from
//! `(MeterIdentity, MeterCounts)` by the old metering flush (deleted, D3); [`MeterDelta`] is
//! `MeterCounts` one to one. Metering is never negative today (a refund moves only budget cells);
//! the one exception is a held session's SIGNED remainder (M10 B2b,
//! `MoneyTail::add_session_meter`).
//!
//! Operator usage corrections do NOT share this type: they are admin changes with their own
//! receipt-deduped candidate (plan step C1). They may reuse [`CellKey`] for their targets.

use std::collections::BTreeMap;

use busbar_contract::count::{Count, CountError};
use busbar_contract::records::MeteringPricingV1;

use crate::governance::exact_debt::UsageSegment;
use crate::governance::{cohort_tag, parse_cohort_tag, BudgetEra, MeterCounts, MeterIdentity};

/// The encoding version of a tail with no usage-unread mark (the only one written before the
/// switch; every such tail is byte-identical to before).
pub const TAIL_VERSION: u8 = 1;
/// THE SWITCH (designer SWA condition 1): the encoding version of a tail that carries the
/// usage-unread mark: version 1's layout, then the mark's reason text. A layout TAG beside
/// [`TAIL_VERSION`]'s 1, not a successor version (FORMATS, VERSIONS-ARE-155-PLUS-ONE): both are
/// written and read by 1.6.0, so the 2 stays.
pub const TAIL_VERSION_UNREAD: u8 = 2;
/// The largest encoded tail accepted.
pub const MAX_TAIL_BYTES: usize = 64 * 1024;
/// The most cell deltas one tail carries (a chain is a handful of buckets; each a few segments).
pub const MAX_TAIL_CELLS: usize = 1024;
/// The most metering rows one tail carries.
pub const MAX_TAIL_METERS: usize = 64;
/// The most unit classes one metering row carries.
pub const MAX_METER_UNITS: usize = 256;
/// The longest name (bucket, lane, unit, era tag, key id, provider, group, version) in a tail.
pub const MAX_TAIL_TEXT: usize = 4096;

/// One ledger cell segment of a (bucket, window): today's `UsageSegment`, one to one.
///
/// Counts under [`Self::Requests`] and [`Self::Fee`] are whole requests; counts under
/// [`Self::Unit`] are micro-units (`Count::micros`). An `era` is the cohort's stored tag
/// (`cohort_tag`); `None` is the undated legacy-zero cohort, which today's dated row never names.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Segment {
    /// The admission count (`UsageDelta::requests`).
    Requests,
    /// The billable request count, the flat fee's base (`UsageDelta::billable_requests`, split by
    /// the era each request was admitted under).
    Fee { era: Option<String> },
    /// One named unit's exact count on one lane.
    Unit {
        lane: String,
        unit: String,
        era: Option<String>,
    },
}

/// One cell a tail or a batch moves: the bucket, its window, the segment. The node is the writer's.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CellKey {
    pub bucket: String,
    pub window: u64,
    pub segment: Segment,
}

/// One metering row's counts: today's `MeterCounts`, one to one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeterDelta {
    pub pricing: Option<MeteringPricingV1>,
    pub requests: u64,
    pub usage_units: BTreeMap<String, Count>,
}

/// The money facts of one finished unit, by value. Canonical: no zero delta, no zero metering row,
/// every name bounded, every era tag canonical.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MoneyTail {
    cells: BTreeMap<CellKey, i128>,
    meters: BTreeMap<MeterIdentity, MeterDelta>,
    /// THE USAGE-UNREAD MARK (ruling c: unreadable usage = fee + zero, MARKED): the reason the
    /// unit's usage could not be read, as today's checkpoint carries it (`UnitCheckpoint.unread`).
    /// Not money: the fold ignores it; it rides the tail so the mark is never lost at the switch.
    unread: Option<String>,
}

/// Why a tail was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailError {
    /// The encoding names a version this build has no reading for.
    Version(u8),
    /// The bytes ran out.
    Truncated,
    /// Bytes follow the last row.
    Trailing,
    /// Past a declared bound (bytes, cells, metering rows, unit classes or a name).
    TooLarge,
    /// A name is not UTF-8.
    Utf8,
    /// Rows are not strictly ascending (out of order or repeated).
    Order,
    /// A zero count, or a metering row that counts nothing.
    Zero,
    /// An era tag that is not a canonical dated cohort tag.
    Era,
    /// An unknown segment or pricing tag.
    Tag(u8),
    /// An exact sum left the count range.
    Overflow,
    /// A metering row today's accumulator would refuse.
    Meter(CountError),
}

impl std::fmt::Display for TailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version(version) => write!(f, "money tail version {version} is not readable"),
            Self::Truncated => f.write_str("money tail truncated"),
            Self::Trailing => f.write_str("money tail has trailing bytes"),
            Self::TooLarge => f.write_str("money tail exceeds its bounds"),
            Self::Utf8 => f.write_str("money tail name is not UTF-8"),
            Self::Order => f.write_str("money tail rows are not strictly ascending"),
            Self::Zero => f.write_str("money tail carries a zero count"),
            Self::Era => f.write_str("money tail era tag is not a canonical dated cohort"),
            Self::Tag(tag) => write!(f, "money tail tag {tag} is unknown"),
            Self::Overflow => f.write_str("money tail count overflow"),
            Self::Meter(error) => write!(f, "money tail metering row refused: {error}"),
        }
    }
}

impl std::error::Error for TailError {}

impl From<&UsageSegment> for Segment {
    fn from(segment: &UsageSegment) -> Self {
        match segment {
            UsageSegment::Requests => Self::Requests,
            UsageSegment::Fee(era) => Self::Fee { era: era.clone() },
            UsageSegment::Unit { lane, unit, era } => Self::Unit {
                lane: lane.clone(),
                unit: unit.clone(),
                era: era.clone(),
            },
        }
    }
}

impl From<&Segment> for UsageSegment {
    fn from(segment: &Segment) -> Self {
        match segment {
            Segment::Requests => Self::Requests,
            Segment::Fee { era } => Self::Fee(era.clone()),
            Segment::Unit { lane, unit, era } => Self::Unit {
                lane: lane.clone(),
                unit: unit.clone(),
                era: era.clone(),
            },
        }
    }
}

impl From<&MeterCounts> for MeterDelta {
    fn from(counts: &MeterCounts) -> Self {
        Self {
            pricing: counts.pricing.clone(),
            requests: counts.requests,
            usage_units: counts.usage_units.clone(),
        }
    }
}

impl From<&MeterDelta> for MeterCounts {
    fn from(delta: &MeterDelta) -> Self {
        Self {
            pricing: delta.pricing.clone(),
            requests: delta.requests,
            usage_units: delta.usage_units.clone(),
        }
    }
}

impl MeterDelta {
    /// Nothing counted: `MeterCounts::is_zero`.
    pub fn is_zero(&self) -> bool {
        self.requests == 0
            && !self
                .pricing
                .as_ref()
                .is_some_and(MeteringPricingV1::has_fee_evidence)
            && self.usage_units.values().all(|n| n.is_zero())
    }

    /// The exact sum of two rows of one identity, as `MeterCounts::try_merge` sums them: the
    /// pricing on both or neither (a fee's counters added, checked), the requests checked, each
    /// class checked. Neither row changes.
    pub fn checked_sum(&self, other: &Self) -> Result<Self, CountError> {
        let pricing = match (&self.pricing, &other.pricing) {
            (None, None) => None,
            (Some(held), Some(add)) => Some(held.checked_add(add)?),
            _ => return Err(CountError::Malformed),
        };
        let requests = self
            .requests
            .checked_add(other.requests)
            .ok_or(CountError::Overflow)?;
        let mut usage_units = self.usage_units.clone();
        for (class, n) in &other.usage_units {
            let slot = usage_units.entry(class.clone()).or_default();
            *slot = slot.checked_add(*n)?;
        }
        Ok(Self {
            pricing,
            requests,
            usage_units,
        })
    }

    /// The row as today's accumulator admits it (`MeterCounts::validate` and the role rule of
    /// `try_accrue` in governance/mod.rs), canonical: every class positive, something counted.
    fn check(&self, identity: &MeterIdentity) -> Result<(), TailError> {
        self.admit(identity, false)
    }

    /// [`Self::check`] for a row a HELD SESSION'S SIGNED REMAINDER may have made (the doctor's
    /// ruling allows a negative class there and nowhere else): a class may be negative, and such a
    /// row then carries no fee evidence; still canonical (no zero class, something counted).
    fn check_signed(&self, identity: &MeterIdentity) -> Result<(), TailError> {
        self.admit(identity, true)
    }

    /// Whether a class is negative: only a held session's signed remainder makes one.
    fn is_signed(&self) -> bool {
        self.usage_units.values().any(|n| n.is_negative())
    }

    /// The same row with every zero class left out (a signed sum can net a class to zero).
    fn canonical(mut self) -> Self {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "one sweep of one meter row summed from two rows each checked at MAX_METER_UNITS classes (add_meter and add_session_meter check every delta, the held row was checked when it was kept), so at most 2 x MAX_METER_UNITS, only when a signed session remainder takes part"
            )
        )]
        self.usage_units.retain(|_, n| !n.is_zero());
        self
    }

    fn admit(&self, identity: &MeterIdentity, signed: bool) -> Result<(), TailError> {
        if identity.role != self.pricing.as_ref().map(MeteringPricingV1::identity) {
            return Err(TailError::Meter(CountError::Malformed));
        }
        if let Some(pricing) = &self.pricing {
            let has_units = self.usage_units.values().any(|n| !n.is_zero());
            pricing
                .validate_counts(self.requests, self.requests, has_units)
                .map_err(TailError::Meter)?;
        }
        if self.is_signed() {
            if !signed {
                return Err(TailError::Meter(CountError::Negative));
            }
            // A session's remainder carries usage only, never a fee's evidence.
            if self.pricing.is_some() {
                return Err(TailError::Meter(CountError::Malformed));
            }
        }
        if self.usage_units.values().any(|n| n.is_zero()) || self.is_zero() {
            return Err(TailError::Zero);
        }
        if self.usage_units.len() > MAX_METER_UNITS {
            return Err(TailError::TooLarge);
        }
        Ok(())
    }
}

/// A dated cohort tag exactly as `cohort_tag` renders it; never the undated legacy-zero cohort.
fn check_era(era: Option<&str>) -> Result<(), TailError> {
    let Some(tag) = era else {
        return Ok(());
    };
    match parse_cohort_tag(tag) {
        Ok(Some(cohort)) if cohort != BudgetEra::from(0) && cohort_tag(cohort) == tag => Ok(()),
        _ => Err(TailError::Era),
    }
}

fn check_text(text: &str) -> Result<(), TailError> {
    if text.len() > MAX_TAIL_TEXT {
        return Err(TailError::TooLarge);
    }
    Ok(())
}

fn check_key(key: &CellKey) -> Result<(), TailError> {
    check_text(&key.bucket)?;
    match &key.segment {
        Segment::Requests => Ok(()),
        Segment::Fee { era } => {
            if let Some(era) = era {
                check_text(era)?;
            }
            check_era(era.as_deref())
        }
        Segment::Unit { lane, unit, era } => {
            check_text(lane)?;
            check_text(unit)?;
            if let Some(era) = era {
                check_text(era)?;
            }
            check_era(era.as_deref())
        }
    }
}

fn check_identity(identity: &MeterIdentity) -> Result<(), TailError> {
    let common = &identity.common;
    for text in [&common.0, &common.2, &common.3, &common.5, &common.6] {
        check_text(text)?;
    }
    Ok(())
}

impl MoneyTail {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `delta` to `key`'s cell, exactly (checked). A delta that nets the cell to zero removes
    /// it: the tail is canonical. A refused add changes nothing.
    pub fn add_cell(&mut self, key: CellKey, delta: i128) -> Result<(), TailError> {
        check_key(&key)?;
        if delta == 0 {
            return Ok(());
        }
        let held = self.cells.get(&key).copied().unwrap_or_default();
        let sum = held.checked_add(delta).ok_or(TailError::Overflow)?;
        if sum == 0 {
            self.cells.remove(&key);
        } else {
            self.cells.insert(key, sum);
        }
        Ok(())
    }

    /// Add one metering row's counts under `identity`, as today's accumulator adds them. A
    /// refused add changes nothing.
    pub fn add_meter(
        &mut self,
        identity: MeterIdentity,
        delta: MeterDelta,
    ) -> Result<(), TailError> {
        check_identity(&identity)?;
        delta.check(&identity)?;
        self.merge_meter(identity, delta)
    }

    /// Add one metering row of a HELD SESSION'S SIGNED REMAINDER (designer
    /// M10-SESSION-END-BELOW-PUBLISHED option 1; the doctor's ruling allows a negative metering
    /// class here and nowhere else): a class may be negative, it returns what the session's running
    /// tails published under the same identity. A class that nets to zero leaves the row; a row
    /// that nets to nothing leaves the tail. A refused add changes nothing.
    pub fn add_session_meter(
        &mut self,
        identity: MeterIdentity,
        delta: MeterDelta,
    ) -> Result<(), TailError> {
        check_identity(&identity)?;
        delta.check_signed(&identity)?;
        self.merge_meter(identity, delta)
    }

    /// Add every cell, every metering row and the usage-unread mark of `other` (a tail a unit's
    /// end held back until its settlement, `seam::UnitEnd::hold`), exactly, all or nothing: a
    /// refused add changes nothing.
    pub fn absorb(&mut self, other: &MoneyTail) -> Result<(), TailError> {
        let mut sum = self.clone();
        for (key, delta) in &other.cells {
            sum.add_cell(key.clone(), *delta)?;
        }
        for (identity, delta) in &other.meters {
            if delta.is_signed() {
                sum.add_session_meter(identity.clone(), delta.clone())?;
            } else {
                sum.add_meter(identity.clone(), delta.clone())?;
            }
        }
        if let Some(reason) = &other.unread {
            sum.mark_unread(reason)?;
        }
        *self = sum;
        Ok(())
    }

    /// Sum a checked row into `identity`'s. An ordinary sum is checked as today (never negative);
    /// a sum a signed row takes part in is checked signed and kept canonical.
    fn merge_meter(&mut self, identity: MeterIdentity, delta: MeterDelta) -> Result<(), TailError> {
        let row = match self.meters.get(&identity) {
            Some(held) => {
                let signed = held.is_signed() || delta.is_signed();
                let sum = held.checked_sum(&delta).map_err(|error| match error {
                    CountError::Overflow => TailError::Overflow,
                    other => TailError::Meter(other),
                })?;
                if signed {
                    let sum = sum.canonical();
                    if sum.is_zero() && sum.usage_units.is_empty() && sum.pricing.is_none() {
                        self.meters.remove(&identity);
                        return Ok(());
                    }
                    sum.check_signed(&identity)?;
                    sum
                } else {
                    sum.check(&identity)?;
                    sum
                }
            }
            None => delta,
        };
        self.meters.insert(identity, row);
        Ok(())
    }

    /// The cell deltas, in key order.
    pub fn cells(&self) -> std::collections::btree_map::Iter<'_, CellKey, i128> {
        self.cells.iter()
    }

    /// The metering rows, in identity order.
    pub fn meters(&self) -> std::collections::btree_map::Iter<'_, MeterIdentity, MeterDelta> {
        self.meters.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty() && self.meters.is_empty() && self.unread.is_none()
    }

    /// Mark the unit's usage unreadable for `reason` (the first mark wins, as today's
    /// `Open::unread`). Refused past the text bound, changing nothing.
    pub fn mark_unread(&mut self, reason: &str) -> Result<(), TailError> {
        check_text(reason)?;
        if self.unread.is_none() {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "one owned reason per unit's tail, capped at MAX_TAIL_TEXT by check_text before the copy (the first mark wins)"
                )
            )]
            let owned_reason = Some(reason.to_owned());
            self.unread = owned_reason;
        }
        Ok(())
    }

    /// The usage-unread mark's reason, if the unit's usage could not be read.
    pub fn unread(&self) -> Option<&str> {
        self.unread.as_deref()
    }

    /// Append the canonical encoding to `out`. Refused past a bound, leaving `out` as it was.
    ///
    /// Layout (all integers big-endian): version u8; cell count u32, then per cell in key order:
    /// bucket text, window u64, segment (tag u8: 0 requests, 1 fee + era option, 2 unit + lane
    /// text + unit text + era option), delta i128; metering row count u32, then per row in identity
    /// order: key id text, day u64, lane text, provider text, priced_from_ms u64, group text,
    /// version text, pricing (tag u8: 0 none, 1 usage, 2 request, 3 fee + lane option + charged
    /// u64 + refunded u64 + unknown u64), requests u64, class count u32, then per class in name
    /// order: name text, micro-units i128. A text is its byte length u32 and its UTF-8 bytes; an
    /// option is 0, or 1 and the text. The row's role is not written: it is the pricing's identity.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), TailError> {
        let start = out.len();
        let written = self.write(out);
        if written.is_err() || out.len() - start > MAX_TAIL_BYTES {
            out.truncate(start);
            return Err(written.err().unwrap_or(TailError::TooLarge));
        }
        Ok(())
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), TailError> {
        if self.cells.len() > MAX_TAIL_CELLS || self.meters.len() > MAX_TAIL_METERS {
            return Err(TailError::TooLarge);
        }
        out.push(if self.unread.is_some() {
            TAIL_VERSION_UNREAD
        } else {
            TAIL_VERSION
        });
        put_len(out, self.cells.len())?;
        for (key, delta) in &self.cells {
            put_cell(out, key, *delta)?;
        }
        put_len(out, self.meters.len())?;
        for (identity, delta) in &self.meters {
            put_meter(out, identity, delta)?;
        }
        if let Some(reason) = &self.unread {
            put_text(out, reason)?;
        }
        Ok(())
    }

    /// Read one canonical encoding, strictly: a known version, every bound, strictly ascending
    /// rows, no zero count, canonical era tags, admissible metering rows, nothing after the end.
    pub fn decode(bytes: &[u8]) -> Result<Self, TailError> {
        if bytes.len() > MAX_TAIL_BYTES {
            return Err(TailError::TooLarge);
        }
        let mut reader = Reader { bytes, at: 0 };
        let version = reader.u8()?;
        if version != TAIL_VERSION && version != TAIL_VERSION_UNREAD {
            return Err(TailError::Version(version));
        }
        let mut tail = Self::default();
        let cells = reader.len(MAX_TAIL_CELLS)?;
        for _ in 0..cells {
            let key = CellKey {
                bucket: reader.text()?,
                window: reader.u64()?,
                segment: reader.segment()?,
            };
            let delta = reader.i128()?;
            check_key(&key)?;
            if delta == 0 {
                return Err(TailError::Zero);
            }
            if tail
                .cells
                .last_key_value()
                .is_some_and(|(last, _)| *last >= key)
            {
                return Err(TailError::Order);
            }
            tail.cells.insert(key, delta);
        }
        let meters = reader.len(MAX_TAIL_METERS)?;
        for _ in 0..meters {
            let mut identity = MeterIdentity {
                common: (
                    reader.text()?,
                    reader.u64()?,
                    reader.text()?,
                    reader.text()?,
                    reader.u64()?,
                    reader.text()?,
                    reader.text()?,
                ),
                role: None,
            };
            let pricing = reader.pricing()?;
            identity.role = pricing.as_ref().map(MeteringPricingV1::identity);
            let requests = reader.u64()?;
            let classes = reader.len(MAX_METER_UNITS)?;
            let mut usage_units: BTreeMap<String, Count> = BTreeMap::new();
            for _ in 0..classes {
                let class = reader.text()?;
                let micros = reader.i128()?;
                if usage_units
                    .last_key_value()
                    .is_some_and(|(last, _)| *last >= class)
                {
                    return Err(TailError::Order);
                }
                usage_units.insert(class, Count::from_micros(micros));
            }
            let delta = MeterDelta {
                pricing,
                requests,
                usage_units,
            };
            check_identity(&identity)?;
            // The bytes cannot say whose row it is: a held session's signed remainder may be
            // negative.
            delta.check_signed(&identity)?;
            if tail
                .meters
                .last_key_value()
                .is_some_and(|(last, _)| *last >= identity)
            {
                return Err(TailError::Order);
            }
            tail.meters.insert(identity, delta);
        }
        if version == TAIL_VERSION_UNREAD {
            let reason = reader.text()?;
            check_text(&reason)?;
            tail.unread = Some(reason);
        }
        if reader.at != bytes.len() {
            return Err(TailError::Trailing);
        }
        Ok(tail)
    }
}

fn put_len(out: &mut Vec<u8>, len: usize) -> Result<(), TailError> {
    let len = u32::try_from(len).map_err(|_| TailError::TooLarge)?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn put_text(out: &mut Vec<u8>, text: &str) -> Result<(), TailError> {
    check_text(text)?;
    put_len(out, text.len())?;
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn put_option(out: &mut Vec<u8>, text: Option<&str>) -> Result<(), TailError> {
    match text {
        None => out.push(0),
        Some(text) => {
            out.push(1);
            put_text(out, text)?;
        }
    }
    Ok(())
}

fn put_cell(out: &mut Vec<u8>, key: &CellKey, delta: i128) -> Result<(), TailError> {
    put_text(out, &key.bucket)?;
    out.extend_from_slice(&key.window.to_be_bytes());
    match &key.segment {
        Segment::Requests => out.push(0),
        Segment::Fee { era } => {
            out.push(1);
            put_option(out, era.as_deref())?;
        }
        Segment::Unit { lane, unit, era } => {
            out.push(2);
            put_text(out, lane)?;
            put_text(out, unit)?;
            put_option(out, era.as_deref())?;
        }
    }
    out.extend_from_slice(&delta.to_be_bytes());
    Ok(())
}

fn put_meter(
    out: &mut Vec<u8>,
    identity: &MeterIdentity,
    delta: &MeterDelta,
) -> Result<(), TailError> {
    let common = &identity.common;
    put_text(out, &common.0)?;
    out.extend_from_slice(&common.1.to_be_bytes());
    put_text(out, &common.2)?;
    put_text(out, &common.3)?;
    out.extend_from_slice(&common.4.to_be_bytes());
    put_text(out, &common.5)?;
    put_text(out, &common.6)?;
    match &delta.pricing {
        None => out.push(0),
        Some(MeteringPricingV1::SelectedUsage) => out.push(1),
        Some(MeteringPricingV1::SelectedRequest) => out.push(2),
        Some(MeteringPricingV1::SelectedFee {
            lane,
            charged,
            refunded,
            unknown,
        }) => {
            out.push(3);
            put_option(out, lane.as_deref())?;
            out.extend_from_slice(&charged.to_be_bytes());
            out.extend_from_slice(&refunded.to_be_bytes());
            out.extend_from_slice(&unknown.to_be_bytes());
        }
    }
    out.extend_from_slice(&delta.requests.to_be_bytes());
    if delta.usage_units.len() > MAX_METER_UNITS {
        return Err(TailError::TooLarge);
    }
    put_len(out, delta.usage_units.len())?;
    for (class, n) in &delta.usage_units {
        put_text(out, class)?;
        out.extend_from_slice(&n.micros().to_be_bytes());
    }
    Ok(())
}

/// A strict cursor over one encoded tail.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TailError> {
        let end = self.at.checked_add(n).ok_or(TailError::Truncated)?;
        let taken = self.bytes.get(self.at..end).ok_or(TailError::Truncated)?;
        self.at = end;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], TailError> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn u8(&mut self) -> Result<u8, TailError> {
        Ok(self.array::<1>()?[0])
    }

    fn u64(&mut self) -> Result<u64, TailError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn i128(&mut self) -> Result<i128, TailError> {
        Ok(i128::from_be_bytes(self.array()?))
    }

    /// A count or length, refused past `bound` before anything is read for it.
    fn len(&mut self, bound: usize) -> Result<usize, TailError> {
        let len =
            usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| TailError::TooLarge)?;
        if len > bound {
            return Err(TailError::TooLarge);
        }
        Ok(len)
    }

    fn text(&mut self) -> Result<String, TailError> {
        let len = self.len(MAX_TAIL_TEXT)?;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(String::from)
            .map_err(|_| TailError::Utf8)
    }

    fn option(&mut self) -> Result<Option<String>, TailError> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.text().map(Some),
            tag => Err(TailError::Tag(tag)),
        }
    }

    fn segment(&mut self) -> Result<Segment, TailError> {
        match self.u8()? {
            0 => Ok(Segment::Requests),
            1 => Ok(Segment::Fee {
                era: self.option()?,
            }),
            2 => Ok(Segment::Unit {
                lane: self.text()?,
                unit: self.text()?,
                era: self.option()?,
            }),
            tag => Err(TailError::Tag(tag)),
        }
    }

    fn pricing(&mut self) -> Result<Option<MeteringPricingV1>, TailError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(MeteringPricingV1::SelectedUsage)),
            2 => Ok(Some(MeteringPricingV1::SelectedRequest)),
            3 => Ok(Some(MeteringPricingV1::SelectedFee {
                lane: self.option()?,
                charged: self.u64()?,
                refunded: self.u64()?,
                unknown: self.u64()?,
            })),
            tag => Err(TailError::Tag(tag)),
        }
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/tail_tests.rs"]
mod tests;
