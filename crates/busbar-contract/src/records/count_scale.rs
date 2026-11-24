// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{MeteringDelta, MeteringRow, ModelTokens, ModelTokensDelta, UsageDelta, UsageLedger};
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

impl ModelTokens {
    /// Convert a legacy row exactly once. Failure leaves the entire row unchanged.
    pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
        if self.scale == COUNT_SCALE {
            return self
                .usage_units
                .values()
                .try_for_each(|n| nonnegative(*n, COUNT_SCALE).map(|_| ()));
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

impl ModelTokensDelta {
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
        for model in &mut row.models {
            model.normalize_scale6()?;
        }
        for model in &mut delta.models {
            model.normalize_scale6()?;
        }
        for change in delta.models {
            let position = row
                .models
                .iter()
                .position(|model| model.model == change.model);
            let model = match position {
                Some(position) => &mut row.models[position],
                None => {
                    row.models.push(ModelTokens {
                        scale: COUNT_SCALE,
                        model: change.model,
                        usage_units: Default::default(),
                    });
                    row.models.last_mut().expect("inserted model")
                }
            };
            for (class, change) in change.usage_units {
                let count = model.usage_units.entry(class).or_default();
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

    /// Normalize all models atomically in memory; admission and fee counters are unscaled.
    pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
        if self.models.iter().all(|model| model.scale == COUNT_SCALE) {
            return self
                .models
                .iter_mut()
                .try_for_each(ModelTokens::normalize_scale6);
        }
        let mut models = self.models.clone();
        for row in &mut models {
            row.normalize_scale6()?;
        }
        self.models = models;
        Ok(())
    }
}

impl UsageDelta {
    /// Normalize all signed models atomically; request deltas remain whole numbers.
    pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
        if self.models.iter().all(|model| model.scale == COUNT_SCALE) {
            return Ok(());
        }
        let mut models = self.models.clone();
        for row in &mut models {
            row.normalize_scale6()?;
        }
        self.models = models;
        Ok(())
    }
}

macro_rules! metering {
    ($ty:ty) => {
        impl $ty {
            /// Normalize quantity columns and open counts atomically; request counters are unscaled.
            pub fn normalize_scale6(&mut self) -> Result<(), CountError> {
                let mut row = self.clone();
                if let Some(pricing) = &row.pricing {
                    pricing.validate_counts(
                        row.requests,
                        row.billable_requests,
                        [
                            row.tokens_input,
                            row.tokens_output,
                            row.tokens_cache_read,
                            row.tokens_cache_write,
                        ]
                        .into_iter()
                        .chain(row.usage_units.values().copied())
                        .any(|n| n != 0),
                    )?;
                }
                row.tokens_input = nonnegative(row.tokens_input, row.scale)?;
                row.tokens_output = nonnegative(row.tokens_output, row.scale)?;
                row.tokens_cache_read = nonnegative(row.tokens_cache_read, row.scale)?;
                row.tokens_cache_write = nonnegative(row.tokens_cache_write, row.scale)?;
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
        row.tokens_input = add(row.tokens_input, delta.tokens_input)?;
        row.tokens_output = add(row.tokens_output, delta.tokens_output)?;
        row.tokens_cache_read = add(row.tokens_cache_read, delta.tokens_cache_read)?;
        row.tokens_cache_write = add(row.tokens_cache_write, delta.tokens_cache_write)?;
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
            r#"{"requests":1,"models":[{"model":"m","usage_units":{"input":27}}]}"#,
        )
        .unwrap();
        ledger.normalize_scale6().unwrap();
        assert_eq!(ledger.models[0].scale, 6);
        assert_eq!(ledger.models[0].usage_units["input"], 27_000_000);
        let once = ledger.clone();
        let (allocations, result) =
            crate::alloc_counter::allocations_with(|| ledger.normalize_scale6());
        assert_eq!(result, Ok(()));
        assert_eq!(allocations, 0);
        assert_eq!(ledger, once);
        ledger.models[0].scale = 0;
        ledger.models[0].usage_units.insert("input".into(), 27);
        ledger.models.push(ModelTokens {
            scale: 0,
            model: "overflow".into(),
            usage_units: BTreeMap::from([("input".into(), i128::MAX)]),
        });
        let before = ledger.clone();
        assert_eq!(ledger.normalize_scale6(), Err(CountError::OutOfRange));
        assert_eq!(ledger, before);
    }

    #[test]
    fn fractional_delta_adds_to_legacy_quantity_without_reinterpreting_it() {
        let mut ledger = UsageLedger {
            models: vec![ModelTokens {
                scale: 0,
                model: "m".into(),
                usage_units: BTreeMap::from([("input".into(), 27)]),
            }],
            ..Default::default()
        };
        ledger
            .checked_apply_delta(&UsageDelta {
                models: vec![ModelTokensDelta {
                    scale: 6,
                    model: "m".into(),
                    usage_units: BTreeMap::from([("input".into(), 500_000)]),
                }],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            ledger.models[0].counts().unwrap()["input"],
            Count::parse("27.5").unwrap()
        );
        let wire = crate::json::to_vec(&ledger).unwrap();
        let back: UsageLedger = crate::json::parse(&wire).unwrap();
        assert_eq!(back, ledger);
        let before = ledger.clone();
        assert!(ledger
            .checked_apply_delta(&UsageDelta {
                models: vec![ModelTokensDelta {
                    scale: 6,
                    model: "m".into(),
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
