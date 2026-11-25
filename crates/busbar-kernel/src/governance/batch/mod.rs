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
//!
//! B2: the tail of a finished unit is built at the seam from what the appliers applied ([`seam`],
//! [`build`]) and rides in the core outbox item beside its line, or alone ([`item`]).

pub mod build;
pub mod compact;
pub mod final_flush;
pub mod fold;
pub mod hydrate;
pub mod item;
pub mod run_riders;
pub mod run_tail;
pub mod seam;
pub mod tail;

pub use build::{admitted, fee_count, metered, unit_counts, SessionCursor};
pub use fold::{fold, CellSum, FoldError, MoneyBatch};
pub use hydrate::{
    bucket_totals, metering_totals, metering_totals_and_deficits, BucketDeficits, BucketTotals,
    ColdReadPolicy, ColdReads, ColdTick, DeficitAt, Deficits, HydrateRefusal,
};
pub use item::{decode_range, range_tails, OutboxItem, TailBytes};
pub use seam::{Built, TailEvent};
pub use tail::{
    CellKey, MeterDelta, MoneyTail, Segment, TailError, MAX_METER_UNITS, MAX_TAIL_BYTES,
    MAX_TAIL_CELLS, MAX_TAIL_METERS, MAX_TAIL_TEXT, TAIL_VERSION, TAIL_VERSION_UNREAD,
};

#[cfg(test)]
#[path = "tests/equivalence_tests.rs"]
mod equivalence_tests;

#[cfg(test)]
#[path = "tests/seam_tests.rs"]
mod seam_tests;

#[cfg(test)]
#[path = "tests/item_tests.rs"]
mod item_tests;

/// The money assertions ported from the custody suites D1-D5 delete (M10 DEL).
#[cfg(test)]
#[path = "tests/mod.rs"]
mod ported;
