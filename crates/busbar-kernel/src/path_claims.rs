// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Path claims per listener: at most one instance per (method set, path pattern) on each listener (IF §12.26).
//! THE ONE PATH-CLAIM RULE. It is decided once per configuration generation, at assembly, before any listener
//! binds: `plugin_routes::build_route_table` (every generation's plugin route table, and the opened export
//! routes it is completed with) judges every plugin route's form with [`claim_form`] and every pair of claims
//! with [`first_overlap`], so nothing is mounted twice, nothing is silently shadowed and axum never panics on a
//! config load.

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
/// `RouteRec.methods` (§8.6); an export scope claims the GET bit and, as it is served for HEAD too, the HEAD bit.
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
/// one wildcard), the literal segments compared without letter case (`/Metrics` is `/metrics`). One owner's
/// two patterns that the router cannot both mount overlap whatever their methods (see [`first_overlap`]).
pub fn check_path_claims(claims: &[PathClaim<'_>]) -> Result<(), ConfigRefused> {
    match first_overlap(claims, &|_: usize| Claimant::Plugin { free: false }) {
        Some((i, j)) => Err(refused(&claims[i], &claims[j])),
        None => Ok(()),
    }
}

/// What a claim is to the one rule, beside its listener, methods, pattern and owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Claimant {
    /// A plugin route; `free` = the scrape sink's literal path outside every instance's namespace.
    Plugin { free: bool },
    /// A route a seated plane instance mounts on the data listeners (a data or upgrade route).
    Plane,
}

/// The first overlapping pair as `(earlier, later)` indices into `claims`; `claimant(i)` says what
/// claim `i` is. A caller that renders its own coded refusal reads the pair here, so the rule is one.
/// On one listener two claims overlap when:
///
/// * their shapes are equal (parameter names dropped, letter case folded) and their methods meet;
/// * they are one owner's, or a plugin's and a plane's, and the router cannot mount both whatever
///   their methods ([`mount_conflict`]: two spellings of one shape, a parameter beside a catch-all
///   or two catch-alls at one level), so a mount never panics;
/// * a plugin's free path is reached by a plane's pattern: the literal would take every request on
///   that path from the plane, whatever the methods;
/// * a plane's pattern lies inside a hook or export instance's namespace ([`intrudes`]): one
///   instance would take a path in the prefix another owns alone, whatever the methods.
///
/// Two plane instances' routes are not judged against each other here: the data listener's guest
/// list orders them (CG-62, shared listings included).
pub(crate) fn first_overlap(
    claims: &[PathClaim<'_>],
    claimant: &dyn Fn(usize) -> Claimant,
) -> Option<(usize, usize)> {
    let shapes: Vec<String> = claims.iter().map(|claim| shape(claim.pattern)).collect();
    (1..claims.len()).find_map(|j| {
        (0..j)
            .find(|&i| overlaps(claims, &shapes, claimant, i, j))
            .map(|i| (i, j))
    })
}

fn overlaps(
    claims: &[PathClaim<'_>],
    shapes: &[String],
    claimant: &dyn Fn(usize) -> Claimant,
    i: usize,
    j: usize,
) -> bool {
    let (a, b) = (&claims[i], &claims[j]);
    if a.listener != b.listener {
        return false;
    }
    let (ka, kb) = (claimant(i), claimant(j));
    let one_owner = a.owner == b.owner;
    let mixed = (ka == Claimant::Plane) != (kb == Claimant::Plane);
    if !one_owner && !mixed && ka == Claimant::Plane {
        return false;
    }
    if shapes[i] == shapes[j] && a.methods & b.methods != 0 {
        return true;
    }
    if (one_owner || mixed) && a.pattern != b.pattern && mount_conflict(a.pattern, b.pattern) {
        return true;
    }
    mixed && (reaches(a, kb, b) || reaches(b, ka, a) || intrudes(a, ka, b) || intrudes(b, kb, a))
}

/// Whether `plane` (a claim of `kind`) sits inside the namespace of `plugin`'s instance: the prefix
/// `/hooks/<instance>` or `/exports/<instance>` it owns alone (`plugin_routes::confine`), named by
/// the plane pattern's leading literal segments, letter case folded. The router prefers a literal,
/// so such a plane route would take requests on a path that instance owns, whatever the methods.
/// A parameter in the plane pattern there takes nothing from the instance's own routes (their
/// literal wins), so it is not counted as inside; nor can it be: a shipped plane may lead with a
/// parameter (`/{name}/v1/messages`), and counting it would refuse that plane beside any hook or
/// export. An unmatched path in the namespace reaches such a plane as a parameter value, and its
/// own admission answers it.
fn intrudes(plane: &PathClaim<'_>, kind: Claimant, plugin: &PathClaim<'_>) -> bool {
    kind == Claimant::Plane
        && namespace(plugin.pattern).is_some_and(|root| {
            let folded = plane.pattern.to_ascii_lowercase();
            folded == root || folded.starts_with(&format!("{root}/"))
        })
}

/// The namespace a plugin pattern lies in (`/hooks/<instance>` or `/exports/<instance>`, lower-cased);
/// `None` for a free path or one of core's admin paths (placement puts no plugin route under
/// `/hooks` or `/exports` outside its own instance's prefix).
fn namespace(pattern: &str) -> Option<String> {
    let mut segments = pattern.split('/').skip(1);
    match (segments.next(), segments.next()) {
        (Some(ns @ ("hooks" | "exports")), Some(instance)) if !instance.is_empty() => {
            Some(format!("/{ns}/{instance}").to_ascii_lowercase())
        }
        _ => None,
    }
}

/// Whether `pattern` (a plane's) reaches `literal`, a plugin's free path, letter case folded.
fn reaches(pattern: &PathClaim<'_>, kind: Claimant, literal: &PathClaim<'_>) -> bool {
    kind == Claimant::Plugin { free: true }
        && pattern.pattern.contains('{')
        && busbar_contract::route::path_matches(
            busbar_contract::route::PATH_PATTERN,
            &pattern.pattern.to_ascii_lowercase(),
            &literal.pattern.to_ascii_lowercase(),
        )
}

/// Whether two distinct route patterns collide in the router's path tree, so the router cannot
/// mount both. The router (matchit 0.8) holds one path tree and normalises parameter names before
/// inserting. Walking two patterns segment by segment with their parameters normalised, equal
/// segments continue, and differing literals, or a literal beside a parameter or catch-all (a
/// literal wins), diverge without conflict; a parameter beside a catch-all, or two catch-alls,
/// conflict. Two different patterns that normalise to one route (they differ only by a
/// parameter's name) conflict.
pub(crate) fn mount_conflict(a: &str, b: &str) -> bool {
    enum Seg<'a> {
        Literal(&'a str),
        Param,
        CatchAll,
    }
    /// The characters of one segment with every `{name}` inside it written `{}`, as the router keys it.
    fn normalized(s: &str) -> impl Iterator<Item = char> + '_ {
        let mut rest = s;
        let mut pending = None;
        std::iter::from_fn(move || {
            if let Some(c) = pending.take() {
                return Some(c);
            }
            let mut chars = rest.chars();
            let c = chars.next()?;
            if c == '{' {
                if let Some(close) = rest.find('}') {
                    pending = Some('}');
                    rest = &rest[close + 1..];
                    return Some('{');
                }
            }
            rest = chars.as_str();
            Some(c)
        })
    }
    /// One segment: a catch-all, a lone parameter, or a literal (compared as the router keys it).
    fn seg(s: &str) -> Seg<'_> {
        if s.starts_with("{*") && s.ends_with('}') {
            return Seg::CatchAll;
        }
        if normalized(s).eq("{}".chars()) {
            Seg::Param
        } else {
            Seg::Literal(s)
        }
    }
    let (mut x, mut y) = (a.split('/'), b.split('/'));
    loop {
        match (x.next(), y.next()) {
            (Some(p), Some(q)) => match (seg(p), seg(q)) {
                (Seg::Literal(p), Seg::Literal(q)) => {
                    if normalized(p).ne(normalized(q)) {
                        return false;
                    }
                }
                (Seg::Literal(_), _) | (_, Seg::Literal(_)) => return false,
                (Seg::Param, Seg::Param) => {}
                _ => return true,
            },
            // One route once normalised: the two differ only by a parameter's name.
            (None, None) => return true,
            _ => return false,
        }
    }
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
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/path_claims_tests.rs"]
mod tests;
