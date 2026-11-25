// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What is kept of the selected unit's checkpoint facts: the original fee's captured state and
//! its completion observer ([`fee`]), the captured-audit bound, and the refusal of a stored
//! checkpoint that still carries the retired selected `partitions` (never written by a released
//! build: the selected-session money path was deleted before 1.6.0 shipped).

use serde::Deserialize;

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
    fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        Err(serde::de::Error::custom(RETIRED_PARTITIONS))
    }
}

#[cfg(test)]
#[path = "../tests/unit_checkpoint_record_tests.rs"]
mod record_tests;
