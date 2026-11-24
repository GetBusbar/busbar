// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{LaneTokens, LaneTokensDelta, MeteringDelta, MeteringRow, UsageDelta, UsageLedger};
use crate::count::{Count, CountError, COUNT_SCALE};

fn signed(value: i128, scale: u32) -> Result<i128, CountError> {
    Count::from_stored(value, scale).map(Count::micros)
}

fn nonnegative(value: i128, scale: u32) -> Result<i128, CountError> {
    let value = signed(value, scale)?;
    if value < 0 {
        return Err(CountError::Negative);
    }
    Ok(value)
}

impl LaneTokens {
    pub(super) fn validate_quantities(&self) -> Result<(), CountError> {
        signed(0, self.scale)?;
        self.usage_units
            .values()
            .try_for_each(|value| nonnegative(*value, self.scale).map(|_| ()))
    }

    /// Convert a legacy row exactly once. Failure leaves the entire row unchanged.
    pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
        if self.scale == COUNT_SCALE {
            return self.validate_quantities();
        }
        let values = self
            .usage_units
            .iter()
            .map(|(key, value)| nonnegative(*value, self.scale).map(|v| (key.clone(), v)))
            .collect::<Result<_, _>>()?;
        // Validate an empty row's discriminator too.
        signed(0, self.scale)?;
        self.usage_units = values;
        self.scale = COUNT_SCALE;
        Ok(())
    }

    /// Decode the complete measurement map without rounding.
    pub fn counts(&self) -> Result<std::collections::BTreeMap<String, Count>, CountError> {
        Count::from_stored(0, self.scale)?;
        self.usage_units
            .iter()
            .map(|(key, value)| {
                nonnegative(*value, self.scale)
                    .map(Count::from_micros)
                    .map(|count| (key.clone(), count))
            })
            .collect()
    }
}

impl LaneTokensDelta {
    /// Convert signed changes to micro-units, checking the complete row before mutation.
    pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
        if self.scale == COUNT_SCALE {
            return Ok(());
        }
        let values = self
            .usage_units
            .iter()
            .map(|(key, value)| signed(*value, self.scale).map(|v| (key.clone(), v)))
            .collect::<Result<_, _>>()?;
        signed(0, self.scale)?;
        self.usage_units = values;
        self.scale = COUNT_SCALE;
        Ok(())
    }
}

impl UsageLedger {
    /// Apply a signed delta atomically at scale six, refusing aggregate overflow.
    /// Ordinary refunds preserve the established floor at zero, including `i128::MIN`.
    pub fn checked_apply_delta(&mut self, delta: &UsageDelta) -> Result<(), CountError> {
        let mut row = self.clone();
        let mut delta = delta.clone();
        // The private copies can be normalized in place. Only publish after the entire delta succeeds.
        for lane in &mut row.lanes {
            lane.normalize_scale6()?;
        }
        for lane in &mut delta.lanes {
            lane.normalize_scale6()?;
        }
        for change in delta.lanes {
            let position = row.lanes.iter().position(|lane| lane.lane == change.lane);
            let lane = match position {
                Some(position) => &mut row.lanes[position],
                None => {
                    row.lanes.push(LaneTokens {
                        scale: COUNT_SCALE,
                        lane: change.lane,
                        usage_units: Default::default(),
                    });
                    row.lanes.last_mut().expect("inserted lane")
                }
            };
            for (class, change) in change.usage_units {
                let count = lane.usage_units.entry(class).or_default();
                *count = count
                    .checked_add(change)
                    .ok_or(CountError::Overflow)?
                    .max(0);
            }
        }
        row.requests = row.requests.saturating_add_signed(delta.requests);
        row.billable_requests = row
            .billable_requests
            .saturating_add_signed(delta.billable_requests);
        *self = row;
        Ok(())
    }

    /// Normalize all lane rows atomically in memory; admission and fee counters are unscaled.
    pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
        if self.lanes.iter().all(|lane| lane.scale == COUNT_SCALE) {
            return self
                .lanes
                .iter_mut()
                .try_for_each(LaneTokens::normalize_scale6);
        }
        let mut lanes = self.lanes.clone();
        for row in &mut lanes {
            row.normalize_scale6()?;
        }
        self.lanes = lanes;
        Ok(())
    }
}

impl UsageDelta {
    /// Normalize all signed lane rows atomically; request deltas remain whole numbers.
    pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
        if self.lanes.iter().all(|lane| lane.scale == COUNT_SCALE) {
            return Ok(());
        }
        let mut lanes = self.lanes.clone();
        for row in &mut lanes {
            row.normalize_scale6()?;
        }
        self.lanes = lanes;
        Ok(())
    }
}

macro_rules! metering {
    ($ty:ty) => {
        impl $ty {
            /// Normalize every class count atomically; request counters are unscaled.
            pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
                // Validate the declared scale even if the row has no class quantities.
                Count::from_stored(0, self.scale)?;
                if let Some(pricing) = &self.pricing {
                    pricing.validate_counts(
                        self.requests,
                        self.billable_requests,
                        self.usage_units.values().any(|n| *n != 0),
                    )?;
                }
                if self.scale == COUNT_SCALE {
                    return self
                        .usage_units
                        .values()
                        .try_for_each(|value| nonnegative(*value, COUNT_SCALE).map(|_| ()));
                }
                let mut row = self.clone();
                for value in row.usage_units.values_mut() {
                    *value = nonnegative(*value, row.scale)?;
                }
                row.scale = COUNT_SCALE;
                *self = row;
                Ok(())
            }
        }
    };
}
metering!(MeteringDelta);
metering!(MeteringRow);

impl MeteringRow {
    /// Add measurements atomically, rejecting a quantity outside the declared store range.
    pub fn checked_add_delta(&mut self, delta: &MeteringDelta) -> Result<(), CountError> {
        let mut row = self.clone();
        let mut delta = delta.clone();
        row.normalize_scale6()?;
        delta.normalize_scale6()?;
        row.pricing = match (&row.pricing, &delta.pricing) {
            (None, None) => None,
            (Some(before), Some(add)) => Some(before.checked_add(add)?),
            _ => return Err(CountError::Malformed),
        };
        let add = |a: i128, b: i128| {
            nonnegative(a.checked_add(b).ok_or(CountError::Overflow)?, COUNT_SCALE)
        };
        for (class, amount) in delta.usage_units {
            let count = row.usage_units.entry(class).or_default();
            *count = add(*count, amount)?;
        }
        if row.pricing.is_some() {
            row.requests = row
                .requests
                .checked_add(delta.requests)
                .ok_or(CountError::Overflow)?;
            row.billable_requests = row
                .billable_requests
                .checked_add(delta.billable_requests)
                .ok_or(CountError::Overflow)?;
        } else {
            row.requests = row.requests.saturating_add(delta.requests);
            row.billable_requests = row
                .billable_requests
                .saturating_add(delta.billable_requests);
        }
        *self = row;
        Ok(())
    }
}

pub(super) fn is_whole(scale: &u32) -> bool {
    *scale == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn legacy_migration_is_exact_reentrant_and_atomic() {
        let mut ledger: UsageLedger = crate::json::parse_str(
            r#"{"requests":1,"lanes":[{"lane":"m","usage_units":{"input":27}}]}"#,
        )
        .unwrap();
        ledger.normalize_scale6().unwrap();
        assert_eq!(ledger.lanes[0].scale, 6);
        assert_eq!(ledger.lanes[0].usage_units["input"], 27_000_000);
        let once = ledger.clone();
        let (allocations, result) =
            crate::alloc_counter::allocations_with(|| ledger.normalize_scale6());
        assert_eq!(result, Ok(()));
        assert_eq!(allocations, 0);
        assert_eq!(ledger, once);
        ledger.lanes[0].scale = 0;
        ledger.lanes[0].usage_units.insert("input".into(), 27);
        ledger.lanes.push(LaneTokens {
            scale: 0,
            lane: "overflow".into(),
            usage_units: BTreeMap::from([("input".into(), i128::MAX)]),
        });
        let before = ledger.clone();
        assert_eq!(ledger.normalize_scale6(), Err(CountError::OutOfRange));
        assert_eq!(ledger, before);
    }

    #[test]
    fn fractional_delta_adds_to_legacy_quantity_without_reinterpreting_it() {
        let mut ledger = UsageLedger {
            lanes: vec![LaneTokens {
                scale: 0,
                lane: "m".into(),
                usage_units: BTreeMap::from([("input".into(), 27)]),
            }],
            ..Default::default()
        };
        ledger
            .checked_apply_delta(&UsageDelta {
                lanes: vec![LaneTokensDelta {
                    scale: 6,
                    lane: "m".into(),
                    usage_units: BTreeMap::from([("input".into(), 500_000)]),
                }],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            ledger.lanes[0].counts().unwrap()["input"],
            Count::parse("27.5").unwrap()
        );
        let wire = crate::json::to_vec(&ledger).unwrap();
        let back: UsageLedger = crate::json::parse(&wire).unwrap();
        assert_eq!(back, ledger);
        let before = ledger.clone();
        assert!(ledger
            .checked_apply_delta(&UsageDelta {
                lanes: vec![LaneTokensDelta {
                    scale: 6,
                    lane: "m".into(),
                    usage_units: BTreeMap::from([("input".into(), i128::MAX)])
                }],
                ..Default::default()
            })
            .is_err());
        assert_eq!(ledger, before);
    }

    #[test]
    fn decimal_json_stays_numeric_and_exact() {
        for text in ["27.5", "27.1", "27.0", "1e3", "0.000001"] {
            let count: Count = crate::json::parse_str(text).unwrap();
            assert_eq!(count, Count::parse(text).unwrap());
            let back: Count =
                crate::json::parse_str(&crate::json::to_string(&count).unwrap()).unwrap();
            assert_eq!(back, count);
        }
        assert!(crate::json::parse_str::<Count>("0.0000001").is_err());
    }
}
