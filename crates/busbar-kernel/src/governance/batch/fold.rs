// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The pure money fold: the tails of a sealed line range summed into per-cell deltas and metering
//! rows. Deterministic (ordered maps), exact (whole requests and micro-unit counts, checked; never a
//! float, never a wrap), era-preserving (the era is part of the cell key) and order-independent:
//! `fold(a, b) == fold(b, a)`, and the fold of a range equals the merge of the folds of its parts.
//!
//! Order-independence holds for refusals too: each cell sums its credits (positive tail deltas) and
//! its debits (negative tail deltas) apart, so a sum overflows exactly when the total of one sign
//! leaves the range, whatever the order; the net (credit + debit) never overflows. Metering counts
//! are summed per class as ONE signed sum: they are never negative except a held session's SIGNED
//! remainder (B2b, `MoneyTail::add_session_meter`), which returns what its running tails
//! published. A class that nets to zero leaves its row and a row that counts nothing leaves the
//! batch. Bound: a metering overflow refusal is order-independent while every tail of a class has
//! one sign; with a remainder it is refused only when a partial sum leaves the i128 micro-unit range,
//! which no real usage reaches (one class would need above 1.7e32 micro-units).

use std::collections::BTreeMap;

use busbar_contract::count::CountError;

use super::tail::{CellKey, MeterDelta, MoneyTail};
use crate::governance::MeterIdentity;

/// One cell's folded sum: the positive tail deltas and the negative tail deltas, each exact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CellSum {
    credit: i128,
    debit: i128,
}

impl CellSum {
    /// The cell's net delta: what the writer adds to the node's cell. Never overflows: the credit
    /// is never negative and the debit never positive.
    pub fn net(self) -> i128 {
        self.credit + self.debit
    }

    /// The sum of the positive tail deltas.
    pub fn credit(self) -> i128 {
        self.credit
    }

    /// The sum of the negative tail deltas.
    pub fn debit(self) -> i128 {
        self.debit
    }

    fn with(self, delta: i128) -> Option<Self> {
        if delta >= 0 {
            Some(Self {
                credit: self.credit.checked_add(delta)?,
                debit: self.debit,
            })
        } else {
            Some(Self {
                credit: self.credit,
                debit: self.debit.checked_add(delta)?,
            })
        }
    }

    fn plus(self, other: Self) -> Option<Self> {
        Some(Self {
            credit: self.credit.checked_add(other.credit)?,
            debit: self.debit.checked_add(other.debit)?,
        })
    }
}

/// Why a fold was refused. A refused step changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// A cell's credits or debits left the exact range.
    CellOverflow(CellKey),
    /// A metering row's sum was refused (an overflow, or pricing on one side only).
    Meter(Box<MeterIdentity>, CountError),
}

impl std::fmt::Display for FoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CellOverflow(key) => write!(
                f,
                "money fold overflow on bucket {} window {}",
                key.bucket, key.window
            ),
            Self::Meter(identity, error) => write!(
                f,
                "money fold metering row of key {} refused: {error}",
                identity.common.0
            ),
        }
    }
}

impl std::error::Error for FoldError {}

/// The folded money of a line range: per node-cell deltas keyed (bucket, window, segment), the
/// segment naming the lane, unit and era, and the metering rows. The writer adds the node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MoneyBatch {
    cells: BTreeMap<CellKey, CellSum>,
    meters: BTreeMap<MeterIdentity, MeterDelta>,
}

/// Sum `tails` into one batch. Pure: reads nothing but the tails.
pub fn fold<'a>(tails: impl Iterator<Item = &'a MoneyTail>) -> Result<MoneyBatch, FoldError> {
    let mut batch = MoneyBatch::default();
    for tail in tails {
        batch.add_tail(tail)?;
    }
    Ok(batch)
}

impl MoneyBatch {
    /// Add one tail, all or nothing.
    pub fn add_tail(&mut self, tail: &MoneyTail) -> Result<(), FoldError> {
        for (key, delta) in tail.cells() {
            let held = self.cells.get(key).copied().unwrap_or_default();
            if held.with(*delta).is_none() {
                return Err(FoldError::CellOverflow(key.clone()));
            }
        }
        for (identity, delta) in tail.meters() {
            if let Some(held) = self.meters.get(identity) {
                held.checked_sum(delta)
                    .map_err(|error| FoldError::Meter(Box::new(identity.clone()), error))?;
            }
        }
        for (key, delta) in tail.cells() {
            let slot = self.cells.entry(key.clone()).or_default();
            *slot = slot
                .with(*delta)
                .expect("cell sum checked before any cell changed");
        }
        for (identity, delta) in tail.meters() {
            self.add_meter(identity, delta);
        }
        Ok(())
    }

    /// Merge another batch (the fold of an adjacent range), all or nothing.
    pub fn merge(&mut self, other: &Self) -> Result<(), FoldError> {
        for (key, sum) in &other.cells {
            let held = self.cells.get(key).copied().unwrap_or_default();
            if held.plus(*sum).is_none() {
                return Err(FoldError::CellOverflow(key.clone()));
            }
        }
        for (identity, delta) in &other.meters {
            if let Some(held) = self.meters.get(identity) {
                held.checked_sum(delta)
                    .map_err(|error| FoldError::Meter(Box::new(identity.clone()), error))?;
            }
        }
        for (key, sum) in &other.cells {
            let slot = self.cells.entry(key.clone()).or_default();
            *slot = slot
                .plus(*sum)
                .expect("cell sum checked before any cell changed");
        }
        for (identity, delta) in &other.meters {
            self.add_meter(identity, delta);
        }
        Ok(())
    }

    fn add_meter(&mut self, identity: &MeterIdentity, delta: &MeterDelta) {
        let mut row = match self.meters.get(identity) {
            Some(held) => held
                .checked_sum(delta)
                .expect("metering sum checked before any row changed"),
            None => delta.clone(),
        };
        // A signed session remainder can net a class, or the whole row, to zero (B2E).
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyBatch::add_tail in MoneyWriter, never per request): one sweep of one meter row summed from two tails' rows each checked at MAX_METER_UNITS classes, so at most 2 x MAX_METER_UNITS"
            )
        )]
        row.usage_units.retain(|_, n| !n.is_zero());
        if row.is_zero() {
            self.meters.remove(identity);
        } else {
            self.meters.insert(identity.clone(), row);
        }
    }

    /// The per node-cell net deltas the writer adds, in key order; a cell that nets to zero is
    /// skipped (today's flusher writes nothing for it either).
    pub fn cells(&self) -> impl Iterator<Item = (&CellKey, i128)> + '_ {
        self.cells
            .iter()
            .map(|(key, sum)| (key, sum.net()))
            .filter(|(_, net)| *net != 0)
    }

    /// One cell's net delta (zero when the batch does not move it).
    pub fn cell(&self, key: &CellKey) -> i128 {
        self.cells.get(key).copied().unwrap_or_default().net()
    }

    /// One cell's credits and debits.
    pub fn cell_sum(&self, key: &CellKey) -> CellSum {
        self.cells.get(key).copied().unwrap_or_default()
    }

    /// The metering rows, in identity order.
    pub fn meters(&self) -> std::collections::btree_map::Iter<'_, MeterIdentity, MeterDelta> {
        self.meters.iter()
    }

    /// Nothing to write: every cell nets to zero and no metering row.
    pub fn is_empty(&self) -> bool {
        self.meters.is_empty() && self.cells.values().all(|sum| sum.net() == 0)
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fold_tests.rs"]
mod tests;
