// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every kind (INTERFACE-MOVE row 17, row 13 folded in): the D_ENDPOINT_PATH describe items, decoded and judged
//! once at admission. Each names one config position whose operator-written value names a host, and what that
//! host is for (`fetch`: core dials it for the instance; `browser-redirect`: a browser login is sent there). Read
//! at check time only (validate, boot, apply), never on a request.

use busbar_plugin_abi::records::{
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

/// The decoded tokens of RFC 6901 pointer `text`; `None` when it is not one or is `""` (the whole bag names no
/// one host).
fn tokens(text: &str) -> Option<Box<[Box<str>]>> {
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

/// The image's D_ENDPOINT_PATH items in describe order. `RecErr::Size` (DescribeInvalid at the caller): a body
/// shorter than EndpointPathRec, a nonzero `_r`, an unknown purpose, a pointer that is not UTF-8 or not an RFC
/// 6901 pointer, `""`, a pointer stated twice (whatever its purpose), more than `ENDPOINT_PATH_MAX` items, or a
/// position a D_TRUST_PATH item of the same describe may also name (a PEM is never an endpoint).
pub fn decode_endpoint_paths<'a>(
    items: impl IntoIterator<Item = (u16, &'a [u8])> + Clone,
) -> Result<Box<[EndpointPath]>, RecErr> {
    let trust: Vec<Box<[Box<str>]>> = items
        .clone()
        .into_iter()
        .filter(|(t, _)| *t == generic::D_TRUST_PATH)
        .filter_map(|(_, b)| core::str::from_utf8(b).ok().and_then(tokens))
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
        let decoded = tokens(pointer).ok_or(RecErr::Size)?;
        if rec._r != 0
            || out.len() == ENDPOINT_PATH_MAX
            || out.iter().any(|prior| &*prior.pointer == pointer)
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
