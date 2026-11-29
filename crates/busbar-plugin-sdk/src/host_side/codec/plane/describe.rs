// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane describe rules that read record bytes or judge one record's own fields (IF §8.6): word grammars,
//! one D_HEAD_SPAN item, the RouteRec rules. Each answers what the bytes say and refuses exactly what the
//! interface refuses; a refusal is the describe field name the loader turns into its `DescribeInvalid`.

use crate::plane::{self as p, tag as t};
use crate::records::{Rec, RecErr, Records, U32Rec};

/// `RouteRec.methods` bits. IF gap: the MIN-3 abi names no method bits; these are the kept encoding of
/// busbar-contract abi/transport/route.rs (`METHOD_GET` = 1, `METHOD_POST` = 1 << 2), which K8C's path claims
/// also read (§12.26).
pub const METHOD_GET: u32 = 1;
pub const METHOD_POST: u32 = 1 << 2;
const ROUTE_BITS: u32 =
    p::ROUTE_CATALOG | p::ROUTE_ADMIN | p::ROUTE_LINE | p::ROUTE_RECOVERY | p::ROUTE_UPGRADE;
/// D_MOUNT's grammar: `/` then one or more `/`-separated segments of RFC 3986 unreserved characters
/// (`[A-Za-z0-9._~-]`), none empty, `.` or `..` (so the resource `<public_url><mount>` is a path no
/// normalisation moves), no trailing `/`, at most 128 bytes.
pub fn mount_ok(mount: &str) -> bool {
    mount.len() <= 128
        && mount.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|segment| {
                !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
            })
        })
}

/// The spans core opens itself: a plane may not state either as a route's entry span.
pub const CORE_SPANS: [&str; 2] = ["forward", "forward_once"];

/// A 1.6 name: `[a-z]` then up to `max - 1` of `[a-z0-9]` and `extra`.
pub fn name_ok(w: &str, max: usize, extra: &[u8]) -> bool {
    let b = w.as_bytes();
    (1..=max).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(c))
}

/// One D_HEAD_SPAN rule as the plane stated it (see [`head_span`]): the head field, the optional prefix and span,
/// and each (route, own) it is read on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadSpanRule {
    pub field: Box<str>,
    pub prefix: Option<Box<str>>,
    pub span: Option<Box<str>>,
    pub routes: Box<[(u32, bool)]>,
}

/// One D_HEAD_SPAN rule, its nested records in order: HS_FIELD, HS_PREFIX?, HS_SPAN?, HS_ROUTE+. A
/// field name off `[a-z0-9-]{1,128}`, a prefix outside 1..=128 bytes, a span name off D_ROUTE_SPAN's
/// grammar or one of core's own spans, an `own` other than 0 or 1, a route named twice, no route
/// or a record out of that order is refused. Whether each route is declared is judged once the
/// describe is whole.
pub fn head_span(body: &[u8]) -> Result<HeadSpanRule, &'static str> {
    let bad = "describe.head_span";
    let parts = Records::new(body)
        .collect::<Result<Vec<Rec<'_>>, RecErr>>()
        .map_err(|_| bad)?;
    let mut at = 0;
    let mut next_if = |tag: u16| {
        let r = parts.get(at).filter(|r| r.tag == tag)?;
        at += 1;
        Some(r)
    };
    let field = next_if(t::HS_FIELD).ok_or(bad)?.text().map_err(|_| bad)?;
    let lower = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
    if !(1..=128).contains(&field.len()) || !field.bytes().all(lower) {
        return Err(bad);
    }
    let prefix = match next_if(t::HS_PREFIX) {
        Some(r) => {
            let prefix = r.text().map_err(|_| bad)?;
            if !(1..=128).contains(&prefix.len()) {
                return Err(bad);
            }
            Some(prefix.into())
        }
        None => None,
    };
    let span = match next_if(t::HS_SPAN) {
        Some(r) => {
            let name = r.text().map_err(|_| bad)?;
            if !name_ok(name, 32, b"_") || CORE_SPANS.contains(&name) {
                return Err(bad);
            }
            Some(name.into())
        }
        None => None,
    };
    let mut routes: Vec<(u32, bool)> = Vec::new();
    while let Some(r) = next_if(t::HS_ROUTE) {
        let on: p::HeadRouteRec = r.pod().map_err(|_| bad)?;
        if on.own > 1 || routes.iter().any(|(route, _)| *route == on.route) {
            return Err(bad);
        }
        routes.push((on.route, on.own == 1));
    }
    if routes.is_empty() || at != parts.len() {
        return Err(bad);
    }
    Ok(HeadSpanRule {
        field: field.into(),
        prefix,
        span,
        routes: routes.into(),
    })
}

/// A dotted config path (D_ADOPTS_ROOT): 1..=128 bytes of dot-separated `[a-z0-9_-]` segments.
pub fn dotted_ok(w: &str) -> bool {
    (1..=128).contains(&w.len())
        && w.split('.').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
        })
}

/// One D_ROUTE_MEDIA's policy: whether the load rules admit it: `accepts` 1..=1 (a wider range is
/// a later decision), no flag outside MS_REMOTE | MS_MIRROR_ONLY, and MS_REMOTE only with MS_MIRROR_ONLY
/// (the remote leg is the one that mirrors the accepted caller leg).
pub fn route_media_ok(accepts: u32, flags: u32) -> bool {
    let known = p::MS_REMOTE | p::MS_MIRROR_ONLY;
    let remote_mirrors = flags & p::MS_REMOTE == 0 || flags & p::MS_MIRROR_ONLY != 0;
    accepts == 1 && flags & !known == 0 && remote_mirrors
}

/// The RouteRec.flags rules of §8.6 (rounds 8, 10 and 13). The callers are judged by [`caller_rules`].
pub fn route_rules(r: &p::RouteRec) -> Result<(), &'static str> {
    if r.flags & !ROUTE_BITS != 0 || r.methods == 0 {
        return Err("describe.route");
    }
    let alone = |bit: u32| r.flags & bit == 0 || r.flags == bit;
    if !alone(p::ROUTE_LINE) || !alone(p::ROUTE_RECOVERY) || !alone(p::ROUTE_UPGRADE) {
        return Err("describe.route.flags");
    }
    if r.flags & p::ROUTE_LINE != 0 && r.methods != METHOD_POST {
        return Err("describe.route_line");
    }
    if r.flags & p::ROUTE_RECOVERY != 0 && r.methods != METHOD_GET {
        return Err("describe.route_recovery");
    }
    if r.flags & p::ROUTE_UPGRADE != 0 && r.methods != METHOD_GET {
        return Err("describe.route_upgrade");
    }
    if r.flags & p::ROUTE_ADMIN != 0 && r.flags & p::ROUTE_CATALOG != 0 {
        return Err("describe.route_admin");
    }
    Ok(())
}

/// The caller-class rules of a route (1.6.0, in place of the retired mask rules): a ROUTE_RECOVERY route
/// and a ROUTE_ADMIN route are CALLER_HOLDER only (a verified principal; an operator on an admin route).
pub fn caller_rules(flags: u32, class: u32) -> Result<(), &'static str> {
    if flags & p::ROUTE_RECOVERY != 0 && class != p::CALLER_HOLDER {
        return Err("describe.route_recovery");
    }
    if flags & p::ROUTE_ADMIN != 0 && class != p::CALLER_HOLDER {
        return Err("describe.route_admin");
    }
    Ok(())
}

/// A content document name (D_CONTENT_TYPE, D_OUTPUT_CONTENT_TYPE): `[a-z0-9][a-z0-9.+-]{0,63}`.
pub fn is_content_type_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".+-".contains(c))
}

/// A protocol word: `[A-Za-z0-9._-]{1,max}`.
pub fn word_ok(w: &str, max: usize) -> bool {
    (1..=max).contains(&w.len())
        && w.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// A run lifetime a WORK_OPEN may state (INTERFACE-MOVE row 2): 1..=RUN_LIFETIME_MAX_S seconds.
pub fn run_lifetime_ok(seconds: u32) -> bool {
    (1..=p::RUN_LIFETIME_MAX_S).contains(&seconds)
}

/// Whether `recs` holds a WORK_OPEN whose run lifetime is missing or outside [`run_lifetime_ok`].
pub fn bad_run_lifetime(recs: Records<'_>) -> bool {
    recs.filter_map(Result::ok)
        .filter(|rec| rec.tag == t::WORK)
        .filter_map(|rec| rec.pod_tail::<p::WorkRec>().ok())
        .filter(|(w, _)| w.op == p::WORK_OPEN)
        .any(|(_, tail)| {
            let lifetime = Records::new(tail)
                .filter_map(Result::ok)
                .find(|r| r.tag == t::WK_LIFETIME)
                .and_then(|r| r.pod::<U32Rec>().ok());
            !lifetime.is_some_and(|l| l._r == 0 && run_lifetime_ok(l.value))
        })
}
