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

fn overlaps(a: &[Box<str>], b: &[Box<str>]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a == b || &**a == "*" || &**b == "*")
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
/// pointers, overlapping endpoint paths, excess items, or overlaps with `D_TRUST_PATH`.
pub fn decode_endpoint_paths<'a>(
    items: impl IntoIterator<Item = (u16, &'a [u8])> + Clone,
) -> Result<Box<[EndpointPath]>, RecErr> {
    let trust: Vec<Box<[Box<str>]>> = items
        .clone()
        .into_iter()
        .filter(|(t, _)| *t == generic::D_TRUST_PATH)
        .filter_map(|(_, b)| core::str::from_utf8(b).ok().and_then(pointer_tokens))
        .collect();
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
            || trust.iter().any(|t| overlaps(t, &decoded))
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
mod limit_bounds {
    use super::*;
    use zerocopy::IntoBytes as _;

    /// One D_ENDPOINT_PATH item body: a fetch purpose and `pointer`.
    fn item(pointer: &str) -> Vec<u8> {
        let rec = EndpointPathRec {
            purpose: endpoint_purpose::FETCH,
            _r: 0,
        };
        let mut body = rec.as_bytes().to_vec();
        body.extend_from_slice(pointer.as_bytes());
        body
    }

    fn decode(pointer: &str) -> Result<Box<[EndpointPath]>, RecErr> {
        let body = item(pointer);
        decode_endpoint_paths([(generic::D_ENDPOINT_PATH, body.as_slice())])
    }

    #[test]
    fn endpoint_path_bytes_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(ENDPOINT_PATH_BYTES_MAX, 256);
        // One token, 256 bytes as written: admitted.
        let at_limit = format!("/{}", "h".repeat(255));
        assert_eq!(at_limit.len(), 256);
        let paths = decode(&at_limit).expect("256 bytes are within the grammar");
        assert_eq!(paths.len(), 1);
        assert_eq!(&*paths[0].pointer, at_limit.as_str());
        // 257 bytes: refused.
        let over = format!("/{}", "h".repeat(256));
        assert_eq!(over.len(), 257);
        assert!(matches!(decode(&over), Err(RecErr::Size)));
    }

    #[test]
    fn endpoint_path_tokens_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(ENDPOINT_PATH_TOKENS_MAX, 8);
        let pointer = |n: usize| (0..n).map(|i| format!("/t{i}")).collect::<String>();
        // Eight tokens: admitted.
        let paths = decode(&pointer(8)).expect("8 tokens are within the grammar");
        assert_eq!(paths[0].tokens.len(), 8);
        // Nine: refused.
        assert!(matches!(decode(&pointer(9)), Err(RecErr::Size)));
    }
}
