// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1d, the request body cap (PLUG-NEEDS-2 r27; ARCH-X01, 19 Nov 16:16, security first). 1.5.5's
//! `limits.request_body_max_bytes` was one number with two uses: the inbound body cap (a 413) and
//! the cap on a body the gateway buffers to translate. In 1.6.0 core keeps the first (its own
//! inbound cap, never moved: moving it would delete it), and the plane 1.5.5 was (the one that
//! declares legacy names, [`LegacyPlane`]) reads the second at `<term>.limits.request_body_max_bytes`.
//! The upgrade COPIES the 1.5.5 value there, as written (a reference stays a reference), so both
//! caps stay what the operator set. Nothing is copied when the 1.5.5 config set no value, and a value
//! already written in the plane's block is the operator's: it is kept, never overwritten.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::escape_control;
use crate::moves::lookup;
use crate::patch::schema_insert;
use crate::{LegacyPlane, Refusal};

/// Core's own section and key: the 1.5.5 path, the same path inside the plane's block.
const LIMITS: &str = "limits";
const BODY_CAP: &str = "request_body_max_bytes";

/// 1d: copy the 1.5.5 body cap into the legacy plane's block.
///
/// # Errors
/// CONFIG when the plane block or its `limits` as written is not a mapping (nothing is written).
pub(crate) fn copy_body_cap(
    root: &mut Pairs,
    legacy: Option<&LegacyPlane>,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some(legacy) = legacy else {
        return Ok(());
    };
    let Some(value) = lookup(root, &[LIMITS, BODY_CAP])
        .filter(|value| !value.is_null())
        .cloned()
    else {
        return Ok(());
    };
    let term = escape_control(&legacy.term);
    let path = format!("{term}.{LIMITS}.{BODY_CAP}");
    let block = mapping(root, &legacy.term, true, &term)?;
    let limits = mapping(block, LIMITS, false, &format!("{term}.{LIMITS}"))?;
    if limits.get_key(BODY_CAP).is_some_and(|held| !held.is_null()) {
        report.push(format!(
            "{path}: kept as written; the 1.5.5 `{LIMITS}.{BODY_CAP}` stays core's inbound body cap"
        ));
        return Ok(());
    }
    limits.insert_key(BODY_CAP, value);
    report.push(format!(
        "`{LIMITS}.{BODY_CAP}` copied to `{path}`: 1.5.5 capped both the inbound body and the body \
         it buffers to translate with it; core keeps it as its inbound body cap, and the plane whose \
         root term is `{term}` reads its translate cap there"
    ));
    Ok(())
}

/// The mapping at `key` of `parent`, made when absent or null (a top-level key at the schema's
/// position). `Err` names `path` when it holds another kind.
pub(crate) fn mapping<'a>(
    parent: &'a mut Pairs,
    key: &str,
    top: bool,
    path: &str,
) -> Result<&'a mut Pairs, Refusal> {
    if !parent.contains_key(key) {
        if top {
            schema_insert(parent, key, Value::Map(Pairs::new()));
        } else {
            parent.insert_key(key, Value::Map(Pairs::new()));
        }
    }
    let slot = parent
        .get_key_mut(key)
        .ok_or_else(|| Refusal::Config(format!("`{path}` could not be written")))?;
    if slot.is_null() {
        *slot = Value::Map(Pairs::new());
    }
    match slot {
        Value::Map(inner) => Ok(inner),
        _ => Err(Refusal::Config(format!(
            "`{path}` is not a mapping, and the upgrade carries a 1.5.5 setting into it; write it \
             as a mapping, then boot again; nothing was written"
        ))),
    }
}
