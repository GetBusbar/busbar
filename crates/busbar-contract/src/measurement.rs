// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit sources and measurement classes.
//!
//! Kind-neutral factual usage. Plugins name units and cumulative quantities; only the host
//! supplies attribution, operation identity, durable storage and prices. No capabilities cross
//! this interface. A missing class is unobserved, never an implied zero.
//!
//! The unit sources and [`UnitCount`] are defined here, moved out of the old plugin interface
//! folder `abi/` (`abi::measurement`, re-exported by `abi::plane`); the class-name rules are the
//! artifact metadata crate's, re-exported.

pub use busbar_artifact_verifier::metadata::measurement::*;

/// Legacy plane-only estimate; rejected by common measurement batches.
pub const UNITS_ESTIMATED: u32 = 0;
/// A factual whole-unit report; pricing and attribution belong to the host.
pub const UNITS_REPORTED: u32 = 1;
/// [`UnitCount::source`]: the legacy plane's floor for a delivered reply whose far-end usage could not be
pub const UNITS_FLOOR: u32 = 2;
/// An estimated count whose amount is an exact scale-six mantissa; never billed.
pub const UNITS_ESTIMATED_MICROS: u32 = 3;
/// A reported count whose amount is an exact scale-six mantissa.
pub const UNITS_REPORTED_MICROS: u32 = 4;
/// A usage floor whose amount is an exact scale-six mantissa.
pub const UNITS_FLOOR_MICROS: u32 = 5;

/// Legacy plane source eligibility. This supplies neither a price nor attribution authority.
pub const fn units_bill(source: u32) -> bool {
    matches!(
        source,
        UNITS_REPORTED | UNITS_FLOOR | UNITS_REPORTED_MICROS | UNITS_FLOOR_MICROS
    )
}

/// One exact cumulative raw count. A running report for a unit is cumulative and never lower than the
/// previous report of the same class and source.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UnitCount {
    /// Index into the owning declaration list (common Statement or legacy plane tail).
    pub class: u32,
    /// Whole-unit source 0/1/2, or the corresponding explicit micro-unit source 3/4/5.
    pub source: u32,
    /// The cumulative count, interpreted using `source`; legacy whole values are unchanged. Never lower than
    /// the previous report's count for the same class and source.
    pub amount: u64,
}

impl UnitCount {
    /// Read the measurement without changing the legacy whole-unit source codes.
    pub fn count(self) -> Result<crate::Count, crate::count::CountError> {
        let scale = match self.source {
            UNITS_ESTIMATED | UNITS_REPORTED | UNITS_FLOOR => 0,
            UNITS_ESTIMATED_MICROS | UNITS_REPORTED_MICROS | UNITS_FLOOR_MICROS => 6,
            _ => return Err(crate::count::CountError::UnknownScale),
        };
        crate::Count::from_stored(i128::from(self.amount), scale)
    }

    /// Encode a nonnegative measurement within the declared signed store range.
    /// Whole counts retain their original source and amount; fractional counts explicitly name scale six.
    pub fn from_count(
        class: u32,
        source: u32,
        count: crate::Count,
    ) -> Result<Self, crate::count::CountError> {
        use crate::count::CountError;
        if count.is_negative() {
            return Err(CountError::Negative);
        }
        if !count.fits_a_64_bit_column() {
            return Err(CountError::OutOfRange);
        }
        let base = match source {
            UNITS_ESTIMATED | UNITS_ESTIMATED_MICROS => UNITS_ESTIMATED,
            UNITS_REPORTED | UNITS_REPORTED_MICROS => UNITS_REPORTED,
            UNITS_FLOOR | UNITS_FLOOR_MICROS => UNITS_FLOOR,
            _ => return Err(CountError::UnknownScale),
        };
        let micros = u64::try_from(count.micros()).map_err(|_| CountError::OutOfRange)?;
        Ok(if micros.is_multiple_of(1_000_000) {
            Self {
                class,
                source: base,
                amount: micros / 1_000_000,
            }
        } else {
            Self {
                class,
                source: base + 3,
                amount: micros,
            }
        })
    }
}
