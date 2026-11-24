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
//! are never negative, so the same holds for them.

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
}

/// Why a fold was refused. A refused step changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// A cell's credits or debits left the exact range.
    CellOverflow(CellKey),
    /// A metering row's sum was refused (an overflow, or pricing on one side only).
    Meter(MeterIdentity, CountError),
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
    let _ = tails;
    todo!("M10 B1 red: the fold is not written yet")
}

impl MoneyBatch {
    /// Add one tail, all or nothing.
    pub fn add_tail(&mut self, tail: &MoneyTail) -> Result<(), FoldError> {
        let _ = tail;
        todo!("M10 B1 red: the fold is not written yet")
    }

    /// Merge another batch (the fold of an adjacent range), all or nothing.
    pub fn merge(&mut self, other: &Self) -> Result<(), FoldError> {
        let _ = other;
        todo!("M10 B1 red: the fold is not written yet")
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
#[path = "tests/fold_tests.rs"]
mod tests;
