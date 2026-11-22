// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LEDGER CRATE'S COLD CODE (LINT-RULES LR-167): the refusals its request-path modules build,
//! out of line. A priced posting never reaches any of them.

use crate::cost::{EntryKey, MoneyError};

/// A configured rate's refusal, spelled once into the `String` the configuration check reports.
#[cold]
pub(crate) fn refusal(text: std::fmt::Arguments<'_>) -> String {
    std::fmt::format(text)
}

/// The tally's refusal of a lane the rate card in force does not name; its text names the lane.
#[cold]
pub(crate) fn tally_lane_unpriced(
    rate_card_seq: Option<EntryKey>,
    lane: &dyn std::fmt::Display,
) -> MoneyError {
    MoneyError::LaneUnpriced {
        rate_card_seq,
        lane: format!("{lane}"),
    }
}

/// The tally's refusal of a class the rate card in force names no price for; its text names the lane
/// and the class.
#[cold]
pub(crate) fn tally_class_unpriced(
    rate_card_seq: Option<EntryKey>,
    lane: &dyn std::fmt::Display,
    class: &dyn std::fmt::Display,
) -> MoneyError {
    MoneyError::ClassUnpriced {
        rate_card_seq,
        lane: format!("{lane}"),
        class: format!("{class}"),
    }
}
