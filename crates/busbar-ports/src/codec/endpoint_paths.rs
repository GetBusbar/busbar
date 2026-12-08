// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every kind (INTERFACE-MOVE row 17, row 13 folded in): the D_ENDPOINT_PATH describe items, decoded and judged
//! once at admission. Each names one config position whose operator-written value names a host, and what that
//! host is for (`fetch`: core dials it for the instance; `browser-redirect`: a browser login is sent there). Read
//! at check time only (validate, boot, apply), never on a request.

use busbar_plugin_sdk::records::{
    endpoint_purpose, tag as generic, EndpointPathRec, RecErr, ENDPOINT_PATH_MAX,
};
use zerocopy::FromBytes as _;

/// What the host at a declared endpoint position is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Core dials it for the instance: the one purpose whose value names a host for private reach.
    Fetch,
    /// A browser login is sent to it: the origin a redirect login may answer with. Grants no reach.
    BrowserRedirect,
}

impl Purpose {
    /// The purpose word as the docs, `--validate` and `--list-plugins` spell it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Purpose::Fetch => "fetch",
            Purpose::BrowserRedirect => "browser-redirect",
        }
    }
}

/// One declared endpoint position: its purpose, the pointer as the image wrote it, and its decoded tokens (`*` =
/// every array element or object member).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointPath {
    pub purpose: Purpose,
    pub pointer: Box<str>,
    pub tokens: Box<[Box<str>]>,
}

/// The most tokens one declared endpoint pointer may have.
pub const ENDPOINT_PATH_TOKENS_MAX: usize = 8;
/// The most bytes one declared endpoint pointer may have, as written.
pub const ENDPOINT_PATH_BYTES_MAX: usize = 256;

/// The decoded tokens of RFC 6901 pointer `text` (`~0`, `~1`); `None` when it is not one or is `""` (the whole
/// bag names no one host). THE ONE pointer parser of the endpoint-path rule: the private-reach judgement and the
/// settle check read every describe pointer they compare (D_ENDPOINT_PATH, D_SECRET_PATH, D_REF_PATH) through it.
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

/// Whether two token lists can name one concrete position (`*` meets any token).
fn overlaps(a: &[Box<str>], b: &[Box<str>]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a == b || &**a == "*" || &**b == "*")
}

/// Whether two declared endpoint paths overlap: one may name a position the other names, or a position under
/// it (`*` meets any token; the shorter is compared as a prefix). Two paths that overlap would let one value
/// count under two declarations, so no two may.
fn nested_or_same(a: &[Box<str>], b: &[Box<str>]) -> bool {
    a.iter()
        .zip(b)
        .all(|(a, b)| a == b || &**a == "*" || &**b == "*")
}

/// Designer 2A-move E6 (and 17:19 RC1, row 26 R10; 20:28 j1): THE ONE overlap function between the declared
/// endpoint paths and `pointer`, a position core writes its own value at (the loader's `instance::CORE_WRITTEN`:
/// an export's D_SCOPES_PATH, a plane's D_PUBLIC_URL_PATH and D_ROUTE_AUTH_PATH; and a plane's
/// D_CALLER_UPSTREAMS_PATH), by the rule two declared paths are held to ([`nested_or_same`]: the same position,
/// one under the other, or meeting through `*`). Admission refuses such a describe, so a core-written value is never
/// at an endpoint position and the settle check needs no exception for it. A `pointer` that is not an RFC 6901
/// member pointer (`""` included) counts as overlapping: it is refused, never dropped from the comparison.
#[must_use]
pub fn overlaps_endpoint_path(paths: &[EndpointPath], pointer: &str) -> bool {
    pointer_tokens(pointer)
        .is_none_or(|core| paths.iter().any(|p| nested_or_same(&p.tokens, &core)))
}

/// The endpoint-path grammar (designer 2A-move E1): at most `ENDPOINT_PATH_BYTES_MAX` bytes as written and
/// `ENDPOINT_PATH_TOKENS_MAX` tokens, the first token literal, `*` in at most one token. The walk over a bag is
/// then bounded by the bag itself, never multiplied by the declaration.
fn well_formed(pointer: &str, tokens: &[Box<str>]) -> bool {
    pointer.len() <= ENDPOINT_PATH_BYTES_MAX
        && tokens.len() <= ENDPOINT_PATH_TOKENS_MAX
        && tokens.first().is_some_and(|head| &**head != "*")
        && tokens.iter().filter(|t| &***t == "*").count() <= 1
}

/// The image's D_ENDPOINT_PATH items in describe order. `RecErr::Size` (DescribeInvalid at the caller): a body
/// shorter than EndpointPathRec, a nonzero `_r`, an unknown purpose, a pointer that is not UTF-8 or not an RFC
/// 6901 pointer, `""`, a pointer outside the grammar ([`well_formed`]), a pointer that overlaps another declared
/// one (whatever their purposes; the same pointer twice included), more than `ENDPOINT_PATH_MAX` items, or a
/// position a D_TRUST_PATH item of the same describe may also name (a PEM is never an endpoint).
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
