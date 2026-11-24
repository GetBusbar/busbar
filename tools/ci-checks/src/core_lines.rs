// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `core-lines` job: a DOWN-ONLY ratchet on product code lines per shipped core crate
//! (CORE-SIZE-PLAN). Baseline: `ci/size/core-lines.tsv`.

use std::collections::BTreeMap;
use std::path::Path;

use super::Outcome;

/// Product lines of one file's text (stub).
pub(crate) fn count_lines(_text: &str) -> usize {
    0
}

/// Whether a file, given by its `/`-separated path under a crate's `src`, is counted (stub).
pub(crate) fn counted_path(_rel: &str) -> bool {
    true
}

/// The baseline rows, `<crate>\t<lines>` (stub).
pub(crate) fn parse_baseline(_text: &str) -> Result<BTreeMap<String, usize>, String> {
    Ok(BTreeMap::new())
}

/// Findings (above baseline, or a crate not in it) and warnings (below it) (stub).
pub(crate) fn compare(
    _baseline: &BTreeMap<String, usize>,
    _now: &BTreeMap<String, usize>,
) -> (Vec<String>, Vec<String>) {
    (Vec::new(), Vec::new())
}

/// The per-crate counts of the tree, with a `total` row (stub).
pub(crate) fn count_tree(_root: &Path) -> Result<BTreeMap<String, usize>, String> {
    Ok(BTreeMap::new())
}

pub(crate) fn core_lines(_root: &Path) -> Outcome {
    Ok(Vec::new())
}
