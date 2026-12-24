// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Decoded `D_ENDPOINT_PATH` declarations validated once at admission (never on the request path).

use busbar_plugin_sdk::records::{
    endpoint_purpose, tag as generic, EndpointPathRec, RecErr, ENDPOINT_PATH_MAX,
};
use zerocopy::FromBytes as _;

/// Purpose of a declared endpoint config path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Core dials this host for the instance (eligible for `private_reach`).
    Fetch,
    /// Browser login redirect target; grants no outbound reach.
    BrowserRedirect,
}

impl Purpose {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Purpose::Fetch => "fetch",
            Purpose::BrowserRedirect => "browser-redirect",
        }
    }
}

/// Decoded `D_ENDPOINT_PATH` entry with RFC 6901 tokens (`*` matches any array/object element).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointPath {
    pub purpose: Purpose,
    pub pointer: Box<str>,
    pub tokens: Box<[Box<str>]>,
}

pub const ENDPOINT_PATH_TOKENS_MAX: usize = 8;
pub const ENDPOINT_PATH_BYTES_MAX: usize = 256;

/// Parses a non-empty RFC 6901 JSON Pointer into unescaped tokens (`~0`, `~1`).
pub fn pointer_tokens(text: &str) -> Option<Box<[Box<str>]>> {
    let rest = text.strip_prefix('/')?;
    rest.split('/')
        .map(|token| {
            let mut decoded = String::with_capacity(token.len());
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                if c != '~' {
                    decoded.push(c);
                    continue;
                }
                match chars.next()? {
                    '0' => decoded.push('~'),
                    '1' => decoded.push('/'),
                    _ => return None,
                }
            }
            Some(decoded.into_boxed_str())
        })
        .collect()
}

fn nested_or_same(a: &[Box<str>], b: &[Box<str>]) -> bool {
    a.iter()
        .zip(b)
        .all(|(a, b)| a == b || &**a == "*" || &**b == "*")
}

/// Returns true if a core-written config `pointer` overlaps any declared endpoint path (or is not a
/// valid non-empty RFC 6901 pointer, failing closed).
#[must_use]
pub fn overlaps_endpoint_path(paths: &[EndpointPath], pointer: &str) -> bool {
    pointer_tokens(pointer)
        .is_none_or(|core| paths.iter().any(|p| nested_or_same(&p.tokens, &core)))
}

// First token must be literal and at most one wildcard `*` is permitted to bound bag traversal.
fn well_formed(pointer: &str, tokens: &[Box<str>]) -> bool {
    pointer.len() <= ENDPOINT_PATH_BYTES_MAX
        && tokens.len() <= ENDPOINT_PATH_TOKENS_MAX
        && tokens.first().is_some_and(|head| &**head != "*")
        && tokens.iter().filter(|t| &***t == "*").count() <= 1
}

/// Decodes and validates all `D_ENDPOINT_PATH` items in describe order, rejecting malformed
/// pointers (a `D_TRUST_PATH` one included), overlapping endpoint paths, excess items, and an endpoint
/// path at, above or under a `D_TRUST_PATH` position (binding replaces that whole node with a handle).
pub fn decode_endpoint_paths<'a>(
    items: impl IntoIterator<Item = (u16, &'a [u8])> + Clone,
) -> Result<Box<[EndpointPath]>, RecErr> {
    let trust: Vec<Box<[Box<str>]>> = items
        .clone()
        .into_iter()
        .filter(|(t, _)| *t == generic::D_TRUST_PATH)
        .map(|(_, b)| {
            let pointer = core::str::from_utf8(b).map_err(|_| RecErr::Utf8)?;
            pointer_tokens(pointer).ok_or(RecErr::Size)
        })
        .collect::<Result<_, _>>()?;
    let mut out: Vec<EndpointPath> = Vec::new();
    for (item, body) in items {
        if item != generic::D_ENDPOINT_PATH {
            continue;
        }
        let (rec, tail) = EndpointPathRec::read_from_prefix(body).map_err(|_| RecErr::Size)?;
        let purpose = match rec.purpose {
            endpoint_purpose::FETCH => Purpose::Fetch,
            endpoint_purpose::BROWSER_REDIRECT => Purpose::BrowserRedirect,
            _ => return Err(RecErr::Size),
        };
        let pointer = core::str::from_utf8(tail).map_err(|_| RecErr::Utf8)?;
        let decoded = pointer_tokens(pointer).ok_or(RecErr::Size)?;
        if rec._r != 0
            || out.len() == ENDPOINT_PATH_MAX
            || !well_formed(pointer, &decoded)
            || out
                .iter()
                .any(|prior| nested_or_same(&prior.tokens, &decoded))
            || trust.iter().any(|t| nested_or_same(t, &decoded))
        {
            return Err(RecErr::Size);
        }
        out.push(EndpointPath {
            purpose,
            pointer: pointer.into(),
            tokens: decoded,
        });
    }
    Ok(out.into())
}

#[cfg(test)]
#[path = "endpoint_paths_tests.rs"]
mod tests;
