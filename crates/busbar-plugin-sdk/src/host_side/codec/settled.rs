// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side decoder for the settled portion of an `open` answer: `INSTANCE`, optional `CONFIG`, and `CORE_CFG*`.
//! Stops before kind-specific start facts ([`crate::generic::start_facts`]); only start facts may follow the first.

use crate::generic::is_start_fact;
use crate::host_side::answer::Answer;
use crate::records::{CoreCfgRec, Rec, RecErr, Records, core_cfg, tag};
use crate::types::KindCode;

/// Settled `open` answer slice: canonical `CONFIG` bytes and validated `CORE_CFG` records.
pub struct Settled<'o> {
    pub config: &'o [u8],
    pub core_cfg: Records<'o>,
}

/// Kind-blind extraction for limits; admission must use [`for_purpose`] with the opening kind.
pub fn decode_settled<'o>(a: &Answer<'o>) -> Result<Option<Settled<'o>>, RecErr> {
    settled_records(a.records(), None)
}

/// Extracts the JSON value of the first `LIMITS` `CORE_CFG` record, if present and well-formed.
pub fn limits_json<'o>(a: &Answer<'o>) -> Option<&'o [u8]> {
    let Ok(Some(out)) = decode_settled(a) else {
        return None;
    };
    for rec in out.core_cfg {
        let Ok(rec) = rec else { continue };
        let Ok((head, tail)) = rec.pod_tail::<CoreCfgRec>() else {
            continue;
        };
        if head.section != core_cfg::LIMITS {
            continue;
        }
        return usize::try_from(head.name_len)
            .ok()
            .and_then(|name_len| tail.get(name_len..));
    }
    None
}

/// Splits a `CORE_CFG` record into `(section, name, value_json)`.
pub fn core_cfg_record<'a>(rec: &Rec<'a>) -> Result<(u32, &'a [u8], &'a [u8]), RecErr> {
    let (head, tail) = rec.pod_tail::<CoreCfgRec>()?;
    let name_len = usize::try_from(head.name_len).map_err(|_| RecErr::Size)?;
    let (name, value) = tail.split_at_checked(name_len).ok_or(RecErr::Size)?;
    Ok((head.section, name, value))
}

/// `[a-z0-9_.-]{1,64}`, except LIMITS and LIFT, which are always the opening instance's own (empty name).
fn name_ok(section: u32, name: &[u8]) -> bool {
    if matches!(section, core_cfg::LIMITS | core_cfg::LIFT) {
        return name.is_empty();
    }
    (1..=64).contains(&name.len())
        && name
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

/// One CORE_CFG record: its name follows the grammar and its value is UTF-8 (JSON is core's to parse).
fn core_cfg_ok(rec: &Rec<'_>) -> Result<(), RecErr> {
    let (head, tail) = rec.pod_tail::<CoreCfgRec>()?;
    let name_len = usize::try_from(head.name_len).map_err(|_| RecErr::Size)?;
    let (name, value) = tail.split_at_checked(name_len).ok_or(RecErr::Size)?;
    if !name_ok(head.section, name) {
        return Err(RecErr::Size);
    }
    core::str::from_utf8(value).map_err(|_| RecErr::Utf8)?;
    Ok(())
}

/// The grammar behind [`decode_settled`], over the answer's records (TOKEN already excluded). `kind` is the opening
/// kind; None (kind-blind, for limits only) admits every kind's trailing record.
fn settled_records(
    mut recs: Records<'_>,
    kind: Option<KindCode>,
) -> Result<Option<Settled<'_>>, RecErr> {
    match recs.next_rec().transpose()? {
        Some(rec) if rec.tag == tag::INSTANCE => {}
        Some(rec) => return Err(RecErr::Unknown(rec.tag)),
        None => return Err(RecErr::Truncated),
    }
    let mut config = None;
    // The answer's bytes from the first CORE_CFG on, and how many of them the CORE_CFG run takes.
    let mut core: Option<(&[u8], usize)> = None;
    loop {
        let before = recs.rest();
        let Some(rec) = recs.next_rec().transpose()? else {
            break;
        };
        match rec.tag {
            tag::CONFIG if config.is_none() && core.is_none() => {
                core::str::from_utf8(rec.body).map_err(|_| RecErr::Utf8)?;
                config = Some(rec.body);
            }
            tag::CORE_CFG if config.is_some() => {
                core_cfg_ok(&rec)?;
                let used = before.len() - recs.rest().len();
                core = Some(match core {
                    Some((start, taken)) => (start, taken + used),
                    None => (before, used),
                });
            }
            // Kind-specific start facts terminate the settled prefix; only start facts may follow.
            other if is_start_fact(kind, other) => {
                while let Some(rest) = recs.next_rec() {
                    let rest = rest?;
                    if !is_start_fact(kind, rest.tag) {
                        return Err(RecErr::Unknown(rest.tag));
                    }
                }
                break;
            }
            other => return Err(RecErr::Unknown(other)),
        }
    }
    Ok(config.map(|config| Settled {
        config,
        core_cfg: match core {
            Some((start, taken)) => Records::new(start.get(..taken).unwrap_or_default()),
            None => Records::new(&[]),
        },
    }))
}

/// Decodes the settled prefix validated against `kind` and `converting`.
/// Non-converting opens reject all `CORE_CFG` sections except `TRUST_APPROVAL`; missing `CONFIG` returns `Ok(None)`.
pub fn for_purpose<'a>(
    recs: Records<'a>,
    converting: bool,
    kind: KindCode,
) -> Result<Option<Settled<'a>>, RecErr> {
    let out = settled_records(recs, Some(kind))?;
    if let (Some(settled), false) = (&out, converting) {
        for rec in Records::new(settled.core_cfg.rest()) {
            let rec = rec?;
            let (head, _) = rec.pod_tail::<CoreCfgRec>()?;
            if head.section != core_cfg::TRUST_APPROVAL {
                return Err(RecErr::Unknown(tag::CORE_CFG));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "settled_tests.rs"]
mod tests;

/// Maximum allowed timeout duration in milliseconds.
pub const MAX_LIMIT_MS: u32 = 600_000;
/// Maximum allowed concurrent calls per instance.
pub const MAX_INFLIGHT: u32 = 65_535;

/// Applies a migrating `open` answer's `LIMITS` fragment onto zero fields in `base`, clamped to protocol bounds.
#[cfg(feature = "json")]
pub fn settled_limits(
    base: crate::host_side::caller::InstanceLimits,
    a: &Answer<'_>,
) -> crate::host_side::caller::InstanceLimits {
    limits_json(a).map_or(base, |json| with_limits_json(base, json))
}

/// [`settled_limits`] over one LIMITS value (a JSON object): unknown keys and non-numbers are ignored.
#[cfg(feature = "json")]
pub fn with_limits_json(
    mut base: crate::host_side::caller::InstanceLimits,
    json: &[u8],
) -> crate::host_side::caller::InstanceLimits {
    use crate::json::{JsonContainerTrait as _, JsonValueTrait as _};
    let Ok(value) = crate::json::parse_value(json) else {
        return base;
    };
    let Some(map) = value.as_object() else {
        return base;
    };
    let pick = |key: &str, cap: u32| {
        map.get(&key)
            .and_then(crate::json::Value::as_u64)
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
