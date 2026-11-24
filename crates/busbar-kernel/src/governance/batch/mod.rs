// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 money cold path (MONEY-COLD-PATH-BUILD step B1): the money facts one finished unit carries
//! BY VALUE beside its audit line ([`MoneyTail`]), and the pure fold that sums the tails of a sealed
//! line range into per-cell deltas ([`fold`], [`MoneyBatch`]).
//!
//! DARK until the switch (SW): nothing in production builds a tail or folds one yet. The items are
//! `pub` on the lib seam (so the dark code needs no `dead_code` escape, which the source rules
//! forbid); the seam (B2) builds tails and the journal candidate (B3) writes the batch.
//!
//! A tail is outside the signed audit body. Its cell key is today's ledger cell segment
//! ([`crate::governance::exact_debt::UsageSegment`], mirrored one to one by [`Segment`]) under its
//! (bucket, window); its counts are today's exact counts (whole requests, micro-unit `Count`s); its
//! metering rows are today's pending metering identity and counts. The writer adds the node.

pub mod final_flush;
pub mod fold;
pub mod tail;

pub use fold::{fold, CellSum, FoldError, MoneyBatch};
pub use tail::{
    CellKey, MeterDelta, MoneyTail, Segment, TailError, MAX_METER_UNITS, MAX_TAIL_BYTES,
    MAX_TAIL_CELLS, MAX_TAIL_METERS, MAX_TAIL_TEXT, TAIL_VERSION,
};

#[cfg(test)]
#[path = "tests/equivalence_tests.rs"]
mod equivalence_tests;
