// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Path claims per listener: at most one instance per (method set, path pattern) on each listener (IF §12.26).
//! THE ONE PATH-CLAIM RULE. It is decided once per configuration generation, at assembly, before any listener
//! binds: `plugin_routes::build_route_table` (every generation's plugin route table, and the opened export
//! routes it is completed with) judges every plugin route's form with [`claim_form`] and every pair of claims
//! with [`first_overlap`], so nothing is mounted twice, nothing is silently shadowed and axum never panics on a
//! config load.

use std::collections::HashMap;
use std::fmt::Write as _;

/// Core-written refusal text for config load (operator vocabulary only); the caller wraps it in its existing
/// config error. §12.26's; §12.25 (`hooks::strategy`) refuses with its own typed `StrategyRefused`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRefused(pub String);
/// Which listener a claim is mounted on. `Export(i)` = the dedicated listener of export instance index i, when
/// the operator gave it one; otherwise its scopes are claims on `Data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ListenerId {
    Data,
    Admin,
    Export(u32),
}
/// K8. One claim; `owner` is operator vocabulary ("export prom-a"), or "core". `methods` = the bit encoding of plane
/// `RouteRec.methods` (§8.6); an export scope claims the GET bit.
pub struct PathClaim<'a> {
    pub listener: ListenerId,
    pub methods: u32,
    pub pattern: &'a str,
    pub owner: &'a str,
}
/// Refuses the first overlapping pair: the text names both owners and the pattern. The pair is the first claim
/// that overlaps an earlier one, with that earlier claim, so the text is stable across loads.
///
/// Two claims overlap when axum would refuse or shadow them: on the same listener, with intersecting method
/// sets, the patterns are equal after normalising parameter names (`{a}`, `:a` → one parameter; `{*a}`, `*a` →
/// one wildcard), the literal segments compared without letter case (`/Metrics` is `/metrics`).
pub fn check_path_claims(claims: &[PathClaim<'_>]) -> Result<(), ConfigRefused> {
    match first_overlap(claims) {
        Some((i, j)) => Err(refused(&claims[i], &claims[j])),
        None => Ok(()),
    }
}

/// The first overlapping pair as `(earlier, later)` indices into `claims` (see [`check_path_claims`] for
/// what overlaps). A caller that renders its own coded refusal reads the pair here, so the rule is one.
pub(crate) fn first_overlap(claims: &[PathClaim<'_>]) -> Option<(usize, usize)> {
    let mut seen: HashMap<(ListenerId, String), Vec<usize>> = HashMap::with_capacity(claims.len());
    for (j, claim) in claims.iter().enumerate() {
        let earlier = seen
            .entry((claim.listener, shape(claim.pattern)))
            .or_default();
        if let Some(&i) = earlier
            .iter()
            .find(|&&i| claims[i].methods & claim.methods != 0)
        {
            return Some((i, j));
        }
        earlier.push(j);
    }
    None
}

/// Whether `pattern` is a canonical route pattern a plugin may claim, else why not. A claim is compared by
/// its text, so a path a request could reach under another spelling is refused rather than folded: it
/// starts with `/`, has no empty segment (no `//`, no trailing `/`, not `/` alone), no `.` or `..`
/// segment, no percent-encoding, backslash, `?`, `#`, space or control character, and no legacy `:name` /
/// `*name` segment. A parameter (`{name}`) or a catch-all (`{*name}`) is a whole segment, and a catch-all
/// is the last one. Where a pattern may appear at all is the caller's placement rule.
pub(crate) fn claim_form(pattern: &str) -> Result<(), &'static str> {
    let Some(rest) = pattern.strip_prefix('/') else {
        return Err("a route path starts with `/`");
    };
    if pattern
        .bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'%' | b'\\' | b'?' | b'#'))
    {
        return Err(
            "a route path holds no percent-encoding, backslash, `?`, `#`, space or control character",
        );
    }
    let mut segments = rest.split('/').peekable();
    while let Some(segment) = segments.next() {
        if segment.is_empty() {
            return Err("a route path has no empty segment (no `//`, no trailing `/`)");
        }
        if segment == "." || segment == ".." {
            return Err("a route path has no `.` or `..` segment");
        }
        if segment.starts_with(':') || segment.starts_with('*') {
            return Err("a parameter is written `{name}` and a catch-all `{*name}`");
        }
        if !segment.contains(['{', '}']) {
            continue;
        }
        let inner = segment
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .filter(|s| !s.contains(['{', '}']));
        match inner {
            Some(name) if name.strip_prefix('*').unwrap_or(name).is_empty() => {
                return Err("a parameter or catch-all is named");
            }
            Some(name) if name.starts_with('*') && segments.peek().is_some() => {
                return Err("a catch-all is the last segment of its route path");
            }
            Some(_) => {}
            None => return Err("a parameter or catch-all is a whole segment"),
        }
    }
    Ok(())
}

/// The pattern with every parameter name dropped and its literal segments lower-cased: the shape two claims
/// are compared by (axum's router matches on the parameter-free shape; letter case never separates owners).
fn shape(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    for (n, segment) in pattern.split('/').enumerate() {
        if n > 0 {
            out.push('/');
        }
        let inner = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}'));
        match inner {
            Some(name) if name.starts_with('*') => out.push_str("{*}"),
            Some(_) => out.push_str("{}"),
            None if segment.starts_with('*') => out.push_str("{*}"),
            None if segment.starts_with(':') => out.push_str("{}"),
            None => out.extend(segment.chars().map(|c| c.to_ascii_lowercase())),
        }
    }
    out
}

fn listener_words(listener: ListenerId) -> &'static str {
    match listener {
        ListenerId::Data => "the data listener",
        ListenerId::Admin => "the admin listener",
        ListenerId::Export(_) => "a dedicated export listener",
    }
}

fn refused(first: &PathClaim<'_>, second: &PathClaim<'_>) -> ConfigRefused {
    let on = listener_words(second.listener);
    let mut text = String::new();
    let _ = if first.owner == CORE || second.owner == CORE {
        let (core, other) = if first.owner == CORE {
            (first, second)
        } else {
            (second, first)
        };
        write!(
            text,
            "{} claims `{}` on {on}, which overlaps the core route `{}`",
            other.owner, other.pattern, core.pattern
        )
    } else if first.pattern == second.pattern {
        write!(
            text,
            "{} and {} both claim `{}` on {on} with a shared method",
            first.owner, second.owner, second.pattern
        )
    } else {
        write!(
            text,
            "{} and {} both claim `{}` on {on} with a shared method (`{}` has the same shape)",
            first.owner, second.owner, second.pattern, first.pattern
        )
    };
    text.push_str("; a path is served by at most one owner per listener");
    ConfigRefused(text)
}

/// The owner word of core's own routes.
const CORE: &str = "core";

#[cfg(test)]
#[path = "tests/path_claims_tests.rs"]
mod tests;
