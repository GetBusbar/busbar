// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settled part of an `open` answer, every kind (IF §8.8, round 31 §47, round 33 §49): INSTANCE, then an
//! optional CONFIG and CORE_CFG*. The grammar lives in the SDK
//! (`busbar_plugin_sdk::host_side::codec::settled`); core maps what it read onto [`SettledOut`] and applies the
//! LIMITS value to its own limits.

use busbar_plugin_sdk::host_side::answer::Answer;
#[cfg(test)]
use busbar_plugin_sdk::host_side::caller::InstanceLimits;
use busbar_plugin_sdk::host_side::codec::settled::{self as sdk, Settled};
use busbar_plugin_sdk::records::{RecErr, Records};
use busbar_plugin_sdk::types::KindCode;

use crate::SettledOut;

fn mapped(out: Settled<'_>) -> SettledOut<'_> {
    SettledOut {
        config: out.config,
        core_cfg: out.core_cfg,
    }
}

/// Kind-blind extraction for limits; admission must use [`for_purpose`] with the opening kind.
pub fn decode_settled<'o>(a: &Answer<'o>) -> Result<Option<SettledOut<'o>>, RecErr> {
    sdk::decode_settled(a).map(|out| out.map(mapped))
}

/// The LIMITS bounds and readers (a migrating open's LIMITS fragment): the sdk's (one codec).
pub use busbar_plugin_sdk::host_side::codec::settled::{
    settled_limits, with_limits_json, MAX_INFLIGHT, MAX_LIMIT_MS,
};

/// The settled part judged against the open's purpose and kind (see
/// `busbar_plugin_sdk::host_side::codec::settled::for_purpose`).
pub fn for_purpose<'a>(
    recs: Records<'a>,
    converting: bool,
    kind: KindCode,
) -> Result<Option<SettledOut<'a>>, RecErr> {
    sdk::for_purpose(recs, converting, kind).map(|out| out.map(mapped))
}

#[cfg(test)]
#[path = "settled_tests.rs"]
mod tests;
