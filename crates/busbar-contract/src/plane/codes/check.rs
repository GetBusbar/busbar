// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE CLAIM READERS: the raw-affix match and the claim grammar's selector of one claim.

use super::{CLAIM_EXACT, CLAIM_PATTERN};
use crate::abi::mechanism::check::{fault, Fault, Rule};
use crate::grammar::{PathSeg, Selector};

/// THE PATTERN GRAMMAR, once: the target starts with `/`, and each `/`-separated segment is a
fn pattern_shape(target: &str) -> Result<(), Fault> {
    let bad = || fault(Rule::Contradiction, "claim.pattern");
    let rest = target.strip_prefix('/').ok_or_else(bad)?;
    let (mut placeholders, mut spans) = (0, 0);
    for seg in rest.split('/') {
        match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(n) if !n.is_empty() && !n.contains(['{', '}']) => {
                placeholders += 1;
                if let Some(name) = n.strip_suffix('+') {
                    if name.is_empty() || name.contains('+') {
                        return Err(bad());
                    }
                    spans += 1;
                }
            }
            None if !seg.is_empty() && !seg.contains(['{', '}']) => {}
            _ => return Err(bad()),
        }
    }
    if placeholders == 0 {
        return Err(fault(Rule::Missing, "claim.pattern"));
    }
    if spans > 1 {
        return Err(fault(Rule::Contradiction, "claim.pattern.spans"));
    }
    Ok(())
}

/// A `CLAIM_RAW_AFFIX` target's two affixes, `(prefix, suffix)`, or `None` when it is not one:
#[must_use]
pub fn raw_affix(target: &str) -> Option<(&str, &str)> {
    let (prefix, suffix) = target.split_once('*')?;
    (prefix.starts_with('/') && !suffix.is_empty() && !suffix.contains('*'))
        .then_some((prefix, suffix))
}

/// Whether the raw path starts with the claim's prefix and ends with its suffix.
/// The comparisons operate on undecoded bytes and may overlap.
#[must_use]
pub fn raw_affix_matches(target: &str, path: &str) -> bool {
    raw_affix(target)
        .is_some_and(|(prefix, suffix)| path.starts_with(prefix) && path.ends_with(suffix))
}

/// A [`CLAIM_PATTERN`] target read as its segment pattern, by the one grammar
pub fn claim_pattern(target: &'static str) -> Result<Vec<PathSeg>, Fault> {
    pattern_shape(target)?;
    Ok(target[1..]
        .split('/')
        .map(|seg| {
            if seg.starts_with('{') && seg.ends_with("+}") {
                PathSeg::Plus
            } else if seg.starts_with('{') {
                PathSeg::Var
            } else {
                PathSeg::Lit(seg)
            }
        })
        .collect())
}

/// THE HOST'S READING OF ONE PLANE CLAIM as the claim grammar's selector: [`CLAIM_EXACT`] is
pub fn claim_selector(
    target: &'static str,
    flags: u32,
    keep: impl FnOnce(Vec<PathSeg>) -> &'static [PathSeg],
) -> Result<Selector, Fault> {
    match (flags & CLAIM_EXACT != 0, flags & CLAIM_PATTERN != 0) {
        (true, true) => Err(fault(Rule::Contradiction, "claim.flags")),
        (true, false) => Ok(Selector::ExactPath(target)),
        (false, true) => Ok(Selector::PathPattern(keep(claim_pattern(target)?))),
        (false, false) => Ok(Selector::PrefixOneLevel(target)),
    }
}
