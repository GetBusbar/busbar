// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What is kept of the selected unit's checkpoint facts: the original fee's captured state and
//! its completion observer ([`fee`]), the captured-audit bound, and the refusal of a stored
//! checkpoint that still carries the retired selected `partitions` (never written by a released
//! build: the selected-session money path was deleted before 1.6.0 shipped).

use serde::Deserialize;

/// The captured-audit bound: a unit's captured audit facts are kept whole up to it; facts over it
/// are kept as a bounded record of their size and SHA-256 (BUSBAR-2061, the kernel's
/// `plane_driver::money::captured_facts`), and the request is never cut for it.
pub const MAX_AUDIT_BYTES: usize = 1024 * 1024;

mod fee;
pub use fee::{CapturedFee, FeeBasis, FeeResult, SelectedFeeCompletion};

/// The refusal a stored checkpoint carrying selected partitions is read with.
pub const RETIRED_PARTITIONS: &str =
    "a unit checkpoint carrying selected partitions (pre-release record) is refused";

/// The retired selected `partitions` member of a stored checkpoint. It has no value: reading one
/// is refused by name ([`RETIRED_PARTITIONS`]), so the record is never misread or silently
/// dropped. An absent (or `null`) member reads as nothing, as before.
pub(crate) enum RetiredSelectedPartitions {}

impl<'de> Deserialize<'de> for RetiredSelectedPartitions {
    /// Refused in the one form the JSON facade names (an unknown member, with its path: RULING
    /// NO-SERDE-JSON-LEFTOVERS (b)); every other refusal reaches its reader as the input-free
    /// "does not match the expected type", which would not name the retired member. The reason
    /// after `expected` is [`RETIRED_PARTITIONS`], a fixed text: no input is quoted.
    fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        Err(serde::de::Error::custom(format_args!(
            "unknown field `partitions`, expected no such member: {RETIRED_PARTITIONS}"
        )))
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "../tests/unit_checkpoint_record_tests.rs"]
mod record_tests;
