// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! The money arithmetic: a dated rate-card history, the quantities a posting stores, and the lookup
//! that turns the two into a price.
//!
//! Everything here is a pure function over integers. No clock, no store and no plane appears in
//! this crate, and the one configured value it reads — an open meter class's rate, [`UnitRate`] — is
//! read exactly, by integer arithmetic over its digits, so an auditor can re-derive an invoice from
//! the source by hand.
//!
//! # The three layers
//!
//! ```text
//!   layer 0   QUANTITIES   what happened, and when            immutable, the truth
//!   layer 1   HISTORY      what things cost, and since when   append-only, sequenced
//!   layer 2   LOOKUP       price(layer 0, layer 1)            pure, derived, never truth
//! ```
//!
//! Layer zero is [`Posting`]: quantities per meter class, the lane, the fee count, the tier and the
//! instant. Layer one is [`History`]: entries of `(effective_from, rate_card)`, appended and never
//! rewritten. Layer two is [`price`]. Nothing priced is stored: a posting carries no figure, so
//! every price is the lookup's answer at the moment it is asked.
//!
//! # The five clauses, and where each one lives
//!
//! 1. **Rates.** Config carries micro-units per quantity as a decimal. The one conversion to the
//!    integer nano-unit rate happens once, at the config intake. The reserved four classes arrive
//!    as the double the config parser read: [`nano_rate`] reads that double's shortest decimal text
//!    and multiplies its digits by a thousand in integers, never multiplying the double itself. An
//!    open class's rate ([`UnitRate`]) is parsed from the configured text, exactly, and never
//!    crosses a double. Either way a rate that is not a whole number of nano-units is REFUSED,
//!    never rounded (OWNER rule 21): rate card build rounds nothing. After that point no decimal number
//!    touches money again — the rate card is built from the integers.
//! 2. **Storage.** A posting stores QUANTITIES and the instant they happened, and nothing priced.
//!    See [`Posting`].
//! 3. **Projections.** Minor units and micro-units are read-only views of the summed nano-units,
//!    each truncating exactly once at the very end, and each CHECKED: a figure the served type
//!    cannot hold refuses, never pins. See [`Money::of_nanos`], [`Money::micros_i64`] and
//!    [`Money::minor_i64`]. The divisor is [`NANOS_PER_CENT`] — THE ONE SCALE, and the only one there
//!    is.
//! 4. **Append-only.** A rate card is never replaced. A price change APPENDS a [`PriceEntry`], and a
//!    posting prices at whatever [`HistoryView::rate_card_at`] resolves for its own instant, so an edit
//!    prices what happens after it rather than what happened before it. See [`History::append`].
//! 5. **Tier.** One multiplier per chain, in basis points, applied once over the summed pre-tier
//!    amount — a single divide, never a sum of per-line floors, rounded HALF-TO-EVEN because it is
//!    a per-N-units division term (#44, restated at #81). There is ONE implementation of it,
//!    [`checked_apply_tier`], applied by the one function at the exact scale and refusing an
//!    overflow; the billed figure is the single truncation of its answer (clause three).
//!
//! # Money is UNITLESS
//!
//! #66 (owner-locked): *"Money is UNITLESS abstract cost — no currency type,
//! no symbol … rate card + ledger + views are unitless numbers."* There is no currency type in this
//! crate, no currency argument to any function here, and exactly one scale — [`NANOS_PER_CENT`] —
//! which is therefore not a choice anything can make. What a figure is DISPLAYED as, and in what
//! denomination, belongs to the operator's dashboard and is invisible from here
//! (`docs/configuration.md`, `rate_card` and `per_request_fee`).
//!
//! That absence is a money property, not a tidiness one. A scale that could be NAMED could be named
//! differently by two readers of the same figures, or moved by a request body — and moving it moves
//! every figure on the rate card by a power of ten with no conversion and nothing said.
//!
//! # The two readers
//!
//! [`price`] is the settlement lookup. [`MeteredRow`] projects usage endpoint rows into the
//! canonical pricing inputs, either at one rate card or through dated history. [`Tally`] accumulates
//! borrowed bucket rows. Their figures project through [`Money`]'s checked narrowings.

mod history;
mod posting;
mod project;
mod rate;
mod rollup;
mod spelled;
mod unit_rate;
mod view;

/// The exact count type the one function prices — re-exported so a caller driving a
pub use busbar_contract::count::Count;
pub(crate) use history::Cover;
pub use history::{
    price_era, Author, EntryId, EntryKey, History, HistorySeq, HistoryView, PriceEntry,
    PriceEntryDraft, RawRateEra, ENTRY_ID_LEN, ENTRY_KEY_LEN,
};
pub use posting::{
    checked_apply_tier, price, price_at_rate_card, price_fail_closed, Posting, Priced, PricedLine,
    Quantity, Unpriceable, FEE_CLASS, STANDARD_TIER_BP,
};
pub use project::MeteredRow;
pub use rate::{
    compose_plane_rate_cards, fee_lane_of, flat_rate_card_present, measurement_lane, nano_rate,
    plane_fee_lane, representable_nano_rate, split_measurement_lane, split_plane_lane, CellPrices,
    ClassPrice, FeeRefused, FeeTarget, FeeUnits, LaneClass, LanePricing, LaneRates, PlaneFees,
    RateCard, MEASUREMENT_LANE_PREFIX, PER_REQUEST, PER_SESSION, WILDCARD,
};
pub use rollup::budget_remaining;
pub use unit_rate::UnitRate;
pub use view::{
    nanos_of_exact, price as price_ledger, price_exact, price_in_view, whole, LedgerEntry, Money,
    MoneyError, Tally, EXACT_SCALE, MONEY_SCALE, PLANE_LANE_SEP,
};

/// **THE ONE SCALE.** Nano-units in one minor unit: ten million.
pub const NANOS_PER_CENT: u128 = 10_000_000;

/// Nano-units in one micro-unit, for the finer of the two read projections.
pub const NANOS_PER_MICRO: u128 = 1_000;

/// Micro-units in one minor unit — [`NANOS_PER_CENT`] over [`NANOS_PER_MICRO`] — the factor the
pub const MICROS_PER_CENT: i64 = 10_000;

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
