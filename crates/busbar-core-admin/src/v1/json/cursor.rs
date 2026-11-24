// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one pagination parameter (ADMIN-API-1.6 section 7.1).
//!
//! A cursor is `k1.<op>.<filter-digest>.<last-sort-key>`: opaque to clients. The next page starts
//! strictly after the last key served in the list’s sort order. Inserts or deletions before that
//! point leave the cursor unchanged. A row inserted before the cursor requires a new traversal.
//! It is bound to the operation and to the filters that produced it; used anywhere else it is 400
//! `cursor_mismatch`. The legacy `o:` offset cursor is gone: it is `malformed_cursor`.
//!
//! A sort key that is already opaque base64url binary (the `/audit` feed cursor) is carried as
//! `k2.<op>.<filter-digest>.<base64url>`, encoded once, never hex over base64. Such a list takes
//! a cursor of at most 2048 bytes in the URL and a longer one only in the `X-Busbar-Cursor`
//! request header ([`window_with`]). Such a list mints only `k2` and never reads a `k1` cursor bound
//! to it ([`Window::legacy`]: one from before it did); it answers that list's restart instead.
//!
//! `limit` has one rule on every list: absent is the list's default; a decimal integer is clamped
//! to `1..=LIST_LIMIT_MAX`; anything else (`abc`, `-1`, `2.5`, empty) is 400 `invalid_query_value`.

use std::collections::HashMap;

use axum::response::Response;

use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::{AdminError, Page, LIST_LIMIT_MAX};

use super::err_json_cond;

const VERSION: &str = "k1";

/// A parsed page request: resume strictly after `after`, return at most `limit` rows.
pub struct Window {
    pub(crate) after: Option<String>,
    pub(crate) limit: usize,
    /// A list that takes only the opaque form ([`window_with`]) was sent a well-formed `k1` cursor
    /// bound to it: one from before that list minted `k2` only. `after` is then `None`; the list
    /// answers its restart (`/audit`: `410 cursor_expired`), never reads from it.
    pub(crate) legacy: bool,
}

/// FNV-1a over the filter text: binds a cursor to its filters. Not a security digest.
fn fnv(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The digest of the named filter parameters present in `q`, in name order.
pub(crate) fn filter_digest(q: &HashMap<String, String>, names: &[&str]) -> String {
    let mut sorted: Vec<&str> = names.to_vec();
    sorted.sort();
    let mut text = String::new();
    for name in sorted {
        if let Some(value) = q.get(name) {
            text.push_str(name);
            text.push('=');
            text.push_str(value);
            text.push('\n');
        }
    }
    format!("{:016x}", fnv(&text))
}

/// The digest of every query pair that is not paging (`limit`, `cursor`), repeats included.
pub(crate) fn filter_digest_of_pairs(pairs: &[(String, String)]) -> String {
    let mut kept: Vec<String> = pairs
        .iter()
        .filter(|(name, _)| name != "limit" && name != "cursor")
        .map(|(name, value)| format!("{name}={value}\n"))
        .collect();
    kept.sort();
    format!("{:016x}", fnv(&kept.concat()))
}

/// The zero-padded sort key of a number, so keys compare as strings in numeric order.
pub(crate) fn numeric_key(n: u64) -> String {
    format!("{n:020}")
}

pub(crate) fn encode(op: &str, filter: &str, last_key: &str) -> String {
    format!("{VERSION}.{op}.{filter}.{}", hex::encode(last_key))
}

/// The opaque form: `k2.<op>.<filter-digest>.<base64url>`, for a sort key that is already opaque
/// base64url binary (the `/audit` feed cursor, `v4:` and its base64url): it is carried as it is,
/// never hex-encoded over base64 (M6-audit-late-fork ruling c). Any other key is [`encode`]d.
pub(crate) fn encode_key(op: &str, filter: &str, last_key: &str) -> String {
    match last_key.strip_prefix(OPAQUE_KEY) {
        Some(binary) => format!("{OPAQUE}.{op}.{filter}.{binary}"),
        None => encode(op, filter, last_key),
    }
}

/// The version tag of the opaque form, and the sort-key prefix it carries.
const OPAQUE: &str = "k2";
const OPAQUE_KEY: &str = "v4:";

/// The longest cursor a URL carries (`?cursor=`). A longer one is sent in [`CURSOR_HEADER`].
pub const URL_CURSOR_MAX: usize = 2048;

/// The request header a cursor longer than [`URL_CURSOR_MAX`] is sent in (any cursor may be).
pub const CURSOR_HEADER: &str = "x-busbar-cursor";

/// The longest cursor [`CURSOR_HEADER`] carries: the longest `/audit` mints in its `k2` wrapper, and
/// within what the admin listener takes in a request header (its HTTP/2 server's header list is 16
/// KiB; this leaves 4 KiB for the request's other headers; Designer 2A 14:22 B3).
pub const HEADER_CURSOR_MAX: usize = 11 * 1024 + 512;

// The header carries every cursor `/audit` mints: the kernel's longest key in its `k2` wrapper.
const _: () = assert!(HEADER_CURSOR_MAX >= busbar_kernel::audit::cursor::KEY_MAX + 256);

#[cfg(feature = "fuzz")]
fn decode(raw: &str) -> Option<(&str, &str, String)> {
    decode_form(raw).map(|(_, op, filter, key)| (op, filter, key))
}

/// [`decode`], and whether the cursor is the opaque `k2` form.
fn decode_form(raw: &str) -> Option<(bool, &str, &str, String)> {
    let (opaque, rest) = match raw.strip_prefix(OPAQUE).and_then(|r| r.strip_prefix('.')) {
        Some(rest) => (true, rest),
        None => (false, raw.strip_prefix(VERSION)?.strip_prefix('.')?),
    };
    // Instance/view operation names include dots. The last two components remain unambiguous:
    // filter digests contain no dots, and the sort key is hex (k1) or base64url (k2).
    let (bound, encoded_key) = rest.rsplit_once('.')?;
    let (op, filter) = bound.rsplit_once('.')?;
    if op.is_empty() {
        return None;
    }
    if opaque {
        let base64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if encoded_key.is_empty() || !encoded_key.bytes().all(base64url) {
            return None;
        }
        return Some((true, op, filter, format!("{OPAQUE_KEY}{encoded_key}")));
    }
    let key = String::from_utf8(hex::decode(encoded_key).ok()?).ok()?;
    Some((false, op, filter, key))
}

/// The cursor codec for the engine fuzz harness (`fuzz/`; feature `fuzz`, off by default: no
/// shipped build holds it). It adds no logic: [`window`] reads a client's `cursor` through the same
/// `decode`, and list pages mint theirs with the same `encode`.
#[cfg(feature = "fuzz")]
pub mod fuzz_entry {
    /// The operation, filter digest and sort key a client `cursor` names, if it is well formed.
    #[must_use]
    pub fn decode(raw: &str) -> Option<(&str, &str, String)> {
        super::decode(raw)
    }

    /// The cursor a page of operation `op` under filter digest `filter` mints after `last_key`.
    #[must_use]
    pub fn encode(op: &str, filter: &str, last_key: &str) -> String {
        super::encode(op, filter, last_key)
    }
}

fn mismatch() -> Response {
    err_json_cond(
        &AdminError::Validation(
            "this `cursor` was issued for another operation or another set of filters".into(),
        ),
        Cond::CursorMismatch,
    )
}

/// The one `limit` rule of every admin list: absent is `default_limit`; a decimal integer is
/// clamped to `1..=LIST_LIMIT_MAX`; anything else is refused with the reason it gives.
pub fn limit(q: &HashMap<String, String>, default_limit: usize) -> Result<usize, String> {
    match q.get("limit") {
        None => Ok(default_limit.clamp(1, LIST_LIMIT_MAX)),
        Some(raw) => {
            let digits = !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit());
            if !digits {
                // The words `GET /keys` has always answered (keys_error_wire.json pins them).
                return Err(format!(
                    "invalid `limit`: expected an integer (max {LIST_LIMIT_MAX})"
                ));
            }
            // All digits: a value past `usize` is just very large, so it clamps like one.
            Ok(raw
                .parse::<usize>()
                .unwrap_or(LIST_LIMIT_MAX)
                .clamp(1, LIST_LIMIT_MAX))
        }
    }
}

/// `410 cursor_expired`: the cursor is below what is still held; `oldest_available` is a cursor
/// that starts at the oldest retained row.
pub(crate) fn expired(oldest_available: String) -> Response {
    busbar_kernel::admin::gate::admin_error_envelope_with(
        410,
        "invalid_request",
        Some("cursor_expired"),
        "this `cursor` is older than the rows still held; restart from `oldest_available`",
        &busbar_contract::json::json!({ "oldest_available": oldest_available }),
    )
}

/// `409 conflict`, reason `cursor_key_unshared`: more than one node serves this deployment and none
/// holds a shared cursor key (no `auth.signing_key` is configured), so a cursor minted on one node
/// would be refused by every other: no cursor is handed out (Designer 2A 14:22 B2). The remedy is the
/// same `auth.signing_key` on every node.
pub(crate) fn unshared() -> Response {
    busbar_kernel::admin::gate::admin_error_envelope_with(
        409,
        "conflict",
        Some("cursor_key_unshared"),
        "more than one node serves and no `auth.signing_key` is configured, so an audit cursor minted on one node is refused by the others; configure the same `auth.signing_key` on every node",
        &busbar_contract::json::json!({}),
    )
}

/// `409 conflict`, reason `cursor_capacity`: the rows behind this read's position span more LIVE
/// chains than one cursor carries the evidence of within its cap ([`HEADER_CURSOR_MAX`]: about 190
/// without gaps or forks; an ended chain read to its end leaves the cursor, Designer 2A 14:20 ruling
/// c), so no cursor is minted (the server never hands out a cursor it would refuse) and nothing is
/// skipped. The fleet walk continues one chain at a time (`chain=`), whose cursor always fits.
pub(crate) fn capacity() -> Response {
    busbar_kernel::admin::gate::admin_error_envelope_with(
        409,
        "conflict",
        Some("cursor_capacity"),
        "the rows behind this read span more live chains than one `cursor` can carry; read each chain with `chain=`",
        &busbar_contract::json::json!({}),
    )
}

/// Parses `cursor` and `limit` for operation `op` under the filter digest `filter`.
pub fn window(
    q: &HashMap<String, String>,
    op: &str,
    filter: &str,
    default_limit: usize,
) -> Result<Window, Box<Response>> {
    window_in(q, None, usize::MAX, false, op, filter, default_limit)
}

/// [`window`] for a list that mints only the opaque `k2` form (`/audit`), the cursor taken from
/// the `?cursor=` query (at most [`URL_CURSOR_MAX`] bytes) or from `header` (the
/// [`CURSOR_HEADER`] value), never both. A `k1` cursor bound to it is [`Window::legacy`].
pub fn window_with(
    q: &HashMap<String, String>,
    header: Option<&str>,
    op: &str,
    filter: &str,
    default_limit: usize,
) -> Result<Window, Box<Response>> {
    window_in(q, header, URL_CURSOR_MAX, true, op, filter, default_limit)
}

fn window_in(
    q: &HashMap<String, String>,
    header: Option<&str>,
    url_max: usize,
    opaque_only: bool,
    op: &str,
    filter: &str,
    default_limit: usize,
) -> Result<Window, Box<Response>> {
    let malformed = |why: &str| {
        Box::new(err_json_cond(
            &AdminError::Validation(why.into()),
            Cond::MalformedCursor,
        ))
    };
    let limit = limit(q, default_limit).map_err(|why| {
        Box::new(err_json_cond(
            &AdminError::Validation(why),
            Cond::InvalidQueryValue,
        ))
    })?;
    let raw = match (q.get("cursor"), header) {
        (Some(_), Some(_)) => {
            return Err(malformed(
                "send the pagination cursor in the `cursor` query or the `X-Busbar-Cursor` header, not both",
            ))
        }
        (Some(raw), None) if raw.len() > url_max => {
            return Err(malformed(
                "a pagination cursor longer than 2048 bytes is sent in the `X-Busbar-Cursor` header, never in the URL",
            ))
        }
        (None, Some(raw)) if raw.len() > HEADER_CURSOR_MAX => {
            return Err(malformed("invalid pagination cursor"))
        }
        (Some(raw), None) => Some(raw.as_str()),
        (None, header) => header,
    };
    let mut legacy = false;
    let after = match raw {
        None => None,
        Some(raw) => match decode_form(raw) {
            None => {
                return Err(Box::new(err_json_cond(
                    &AdminError::Validation("invalid pagination cursor".into()),
                    Cond::MalformedCursor,
                )))
            }
            Some((opaque, cursor_op, cursor_filter, key)) => {
                if cursor_op != op || cursor_filter != filter {
                    return Err(Box::new(mismatch()));
                }
                legacy = opaque_only && !opaque;
                (!legacy).then_some(key)
            }
        },
    };
    Ok(Window {
        after,
        limit,
        legacy,
    })
}

/// One keyset page of `items`, served in ascending `key` order (descending when `descending`). Rows at or before the cursor are dropped, so a row deleted
/// between pages cannot make the next page skip or repeat another. `next_cursor` is null at the end.
pub fn keyset<T>(
    mut items: Vec<T>,
    w: &Window,
    op: &str,
    filter: &str,
    key: impl Fn(&T) -> String,
    descending: bool,
) -> Page<T> {
    items.sort_by_cached_key(|item| key(item));
    if descending {
        items.reverse();
    }
    let mut rest: Vec<T> = items
        .into_iter()
        .filter(|item| match &w.after {
            None => true,
            Some(after) if descending => key(item).as_str() < after.as_str(),
            Some(after) => key(item).as_str() > after.as_str(),
        })
        .collect();
    let more = rest.len() > w.limit;
    rest.truncate(w.limit);
    let next_cursor = if more {
        rest.last().map(|item| encode(op, filter, &key(item)))
    } else {
        None
    };
    Page {
        items: rest,
        next_cursor,
    }
}

/// A service list (`Page::single`) cut to its keyset page for `w`.
pub(crate) fn paged<T>(
    listed: Result<Page<T>, AdminError>,
    w: &Window,
    op: &str,
    key: impl Fn(&T) -> String,
) -> Result<Page<T>, AdminError> {
    listed.map(|page| keyset(page.items, w, op, "", key, false))
}

#[cfg(test)]
#[path = "tests/cursor_tests.rs"]
mod tests;
