// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ROUTE MATCH VOCABULARY, defined once (spec: THE DESIGN, Auth points and guest lists, step 3):

use std::collections::{HashMap, HashSet};

use crate::grammar::{next_seg, one_level_under, segs_match, PathSeg, SegRef};

/// A route read into Rust: what the kernel orders and matches, and what
/// [`crate::route::check_route_view`] judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteView<'a> {
    /// `METHOD_*` bits.
    pub methods: u32,
    /// `PATH_*`.
    pub path_form: u32,
    /// The path.
    pub path: &'a str,
    /// The field predicates: `(FIELD_*, name, value)`.
    pub fields: Vec<(u32, &'a str, &'a [u8])>,
    /// The claimant's own order.
    pub rung: u32,
}

impl RouteView<'_> {
    /// Whether the path and every field predicate hold for a request, whatever its method.
    #[must_use]
    pub fn path_and_fields_match(&self, path: &str, fields: &[(&str, &[u8])]) -> bool {
        path_matches(self.path_form, self.path, path)
            && self
                .fields
                .iter()
                .all(|(op, name, value)| field_holds(*op, name, value, fields))
    }

    /// Whether the route admits `method`.
    #[must_use]
    pub fn admits(&self, method: &str) -> bool {
        self.methods == METHOD_ANY || self.methods & method_bit(method) != 0
    }
}

/// The `METHOD_*` bit of a request method; `0` for one outside the vocabulary.
#[must_use]
pub fn method_bit(method: &str) -> u32 {
    match method {
        "GET" => METHOD_GET,
        "HEAD" => METHOD_HEAD,
        "POST" => METHOD_POST,
        "PUT" => METHOD_PUT,
        "PATCH" => METHOD_PATCH,
        "DELETE" => METHOD_DELETE,
        "OPTIONS" => METHOD_OPTIONS,
        "CONNECT" => METHOD_CONNECT,
        "TRACE" => METHOD_TRACE,
        _ => 0,
    }
}

/// Parses the [`PATH_PATTERN`] grammar into borrowed segments. Returns `None` for invalid syntax.
#[must_use]
pub fn pattern_segments(pattern: &str) -> Option<Vec<SegRef<'_>>> {
    PatternSegments::new(pattern).collect()
}

#[derive(Clone)]
struct PatternSegments<'a> {
    remaining: &'a str,
    saw_plus: bool,
}

impl<'a> PatternSegments<'a> {
    fn new(pattern: &'a str) -> Self {
        Self {
            remaining: pattern.trim_end_matches('/'),
            saw_plus: false,
        }
    }
}

impl<'a> Iterator for PatternSegments<'a> {
    // An invalid segment yields `Some(None)` so callers can distinguish it from the end.
    type Item = Option<SegRef<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let (s, remaining) = next_seg(self.remaining)?;
        self.remaining = remaining;
        let seg = match s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
            Some(name) => match (name.strip_prefix('*'), name.strip_suffix('+')) {
                (Some(rest), _) if !rest.is_empty() && remaining.is_empty() => Some(SegRef::Tail),
                (Some(_), _) => None,
                (None, Some(rest))
                    if !rest.is_empty() && !rest.contains(['{', '}', '+']) && !self.saw_plus =>
                {
                    self.saw_plus = true;
                    Some(SegRef::Plus)
                }
                (None, None) if !name.is_empty() && !name.contains(['{', '}']) => Some(SegRef::Var),
                _ => None,
            },
            None if s.contains(['{', '}']) => None,
            None => Some(SegRef::Lit(s)),
        };
        Some(seg)
    }
}

/// AN INTERNER OF ROUTE LITERALS, owned by its holder. The grammar's selectors hold `'static`
/// spellings, so a route the kernel orders by CG-62 needs them; each distinct string is copied once
/// for the life of the process and asking this interner again returns the same pointer. It is a
/// plain value: the contract holds no instance (no static), the caller passes its own in, and a
/// holder that keeps one across reloads adds nothing for routes it has seen.
#[derive(Debug, Default)]
pub struct Interner {
    strings: HashSet<&'static str>,
    patterns: HashMap<&'static str, &'static [PathSeg]>,
}

impl Interner {
    /// `s` as a `'static` spelling, one copy per distinct string in this interner.
    #[must_use]
    pub fn intern(&mut self, s: &str) -> &'static str {
        if let Some(s) = self.strings.get(s).copied() {
            return s;
        }
        let s: &'static str = Box::leak(s.to_owned().into_boxed_str());
        self.strings.insert(s);
        s
    }

    /// A `PATH_PATTERN` as the grammar's `'static` segments, parsed and kept once per distinct
    #[must_use]
    pub fn intern_pattern(&mut self, pattern: &str) -> Option<&'static [PathSeg]> {
        let seen = self.strings.get(pattern).copied();
        if let Some(segs) = seen.and_then(|k| self.patterns.get(k).copied()) {
            return Some(segs);
        }
        let spelled = pattern_segments(pattern)?;
        let key = self.intern(pattern);
        let mut segs = Vec::with_capacity(spelled.len());
        for s in spelled {
            segs.push(match s {
                SegRef::Lit(l) => PathSeg::Lit(self.intern(l)),
                SegRef::Var => PathSeg::Var,
                SegRef::Tail => PathSeg::Tail,
                SegRef::Plus => PathSeg::Plus,
            });
        }
        let segs: &'static [PathSeg] = Vec::leak(segs);
        self.patterns.insert(key, segs);
        Some(segs)
    }

    /// How many distinct strings and patterns this interner holds (strings, patterns).
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (self.strings.len(), self.patterns.len())
    }
}

/// Whether `path` matches a route's path in `form`. Invalid patterns never match.
#[must_use]
pub fn path_matches(form: u32, route_path: &str, path: &str) -> bool {
    match form {
        PATH_EXACT => path == route_path,
        PATH_PATTERN => {
            let segments = PatternSegments::new(route_path);
            // Validate the whole pattern before matching, which may stop before visiting every segment.
            segments.clone().all(|seg| seg.is_some()) && segs_match(segments.flatten(), path)
        }
        PATH_PREFIX => one_level_under(route_path, path),
        PATH_SUFFIX => path.ends_with(route_path),
        PATH_CONTAINS => path.contains(route_path),
        _ => false,
    }
}

/// Whether one field predicate holds over a head's field lines (`(name, value)`, names in any
#[must_use]
pub fn field_holds(op: u32, name: &str, value: &[u8], fields: &[(&str, &[u8])]) -> bool {
    fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .any(|(_, v)| match op {
            FIELD_PRESENT => true,
            FIELD_VALUE_PREFIX => v.starts_with(value),
            _ => false,
        })
}

/// The numbers that cross the plugin boundary live once, in the sdk (`busbar_plugin_sdk::codes`).
pub use busbar_plugin_sdk::codes::route::{
    FIELD_PRESENT, FIELD_VALUE_PREFIX, METHOD_ANY, METHOD_CONNECT, METHOD_DELETE, METHOD_GET,
    METHOD_HEAD, METHOD_OPTIONS, METHOD_PATCH, METHOD_POST, METHOD_PUT, METHOD_TRACE,
    PATH_CONTAINS, PATH_EXACT, PATH_PATTERN, PATH_PREFIX, PATH_SUFFIX,
};
