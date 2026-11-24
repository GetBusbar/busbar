// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook wire helpers core keeps: the reply side, the declared-word catalogue, and the
//! fail-closed `restrict` parser. The request projection a hook sees is built from what the
//! serving plane declares (see `busbar-kernel` `plane_driver::port_hooks::view`), not here.

/// The REPLY side: what the host reads back of a hook's 1.5.5 JSON.
pub mod reply;

/// The words admitted hook images declare, judged generically (core reserves none).
pub mod words;

/// A parsed, validated `restrict` reply: the set of tags a surviving candidate must carry at least
/// one of. FAIL-CLOSED — `parse_restrict` returns `None` for a malformed/empty restrict so the caller
/// routes it to `on_error`, never to an accidental allow-all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictReply {
    pub tags_any: Vec<String>,
}

/// Parse the untyped `restrict` value fail-closed. A well-formed restrict is
/// `{"tags_any": [non-empty strings]}`; anything else, or an all-blank list, is `None`.
pub fn parse_restrict(value: &crate::json::Value) -> Option<RestrictReply> {
    use crate::json::{JsonContainerTrait as _, JsonValueTrait as _};
    let tags_any: Vec<String> = value
        .get("tags_any")?
        .as_array()?
        .iter()
        .map(|t| t.as_str())
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    if tags_any.is_empty() {
        return None;
    }
    Some(RestrictReply { tags_any })
}
