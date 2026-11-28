// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settled part of an `open` answer, every kind (IF §8.8, round 31 §47, round 33 §49): INSTANCE, then an
//! optional CONFIG and CORE_CFG*. The grammar lives in the SDK
//! (`busbar_plugin_sdk::host_side::codec::settled`); core maps what it read onto [`SettledOut`] and applies the
//! LIMITS value to its own limits.

use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
use busbar_plugin_sdk::host_side::answer::Answer;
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

/// The longest any limits duration may be (IF §12.22), in milliseconds.
pub const MAX_LIMIT_MS: u32 = 600_000;
/// The most concurrent port calls an instance may be held to (IF §12.22).
pub const MAX_INFLIGHT: u32 = 65_535;

/// `base` with the answer's LIMITS fragment (the old bag's timeout and concurrency, handed back by a migrating
/// `open`) applied in memory: every number the kind default left unset (0) takes the plugin's value, clamped to
/// [`MAX_LIMIT_MS`] and [`MAX_INFLIGHT`]. Nothing is filed into config.yaml; a boot that migrates nothing carries no
/// fragment and the instance runs at the kind's defaults.
pub fn settled_limits(base: InstanceLimits, a: &Answer<'_>) -> InstanceLimits {
    sdk::limits_json(a).map_or(base, |json| with_limits_json(base, json))
}

/// [`settled_limits`] over one LIMITS value (a JSON object): unknown keys and non-numbers are ignored.
pub fn with_limits_json(mut base: InstanceLimits, json: &[u8]) -> InstanceLimits {
    let Ok(value) = json::parse_value(json) else {
        return base;
    };
    let Some(map) = value.as_object() else {
        return base;
    };
    let pick = |key: &str, cap: u32| {
        map.get(&key)
            .and_then(json::Value::as_u64)
            .map(|v| u32::try_from(v).unwrap_or(cap).min(cap))
    };
    if base.timeout_ms == 0 {
        base.timeout_ms = pick("timeout_ms", MAX_LIMIT_MS).unwrap_or(0);
    }
    if base.connect_timeout_ms == 0 {
        base.connect_timeout_ms = pick("connect_timeout_ms", MAX_LIMIT_MS).unwrap_or(0);
    }
    if base.max_inflight == 0 {
        base.max_inflight = pick("max_inflight", MAX_INFLIGHT).unwrap_or(0);
    }
    base
}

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
