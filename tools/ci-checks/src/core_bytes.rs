// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `core-bytes` job: a DOWN-ONLY ratchet on the size in bytes of the core-only release binary
//! (CORE-SIZE-PLAN). Baseline: `ci/size/core-bytes.tsv`.

use std::path::Path;

use super::Outcome;

/// The baseline rows `(target, profile, bytes)` (stub).
pub(crate) fn parse_rows(_text: &str) -> Result<Vec<(String, String, u64)>, String> {
    Ok(Vec::new())
}

/// `(findings, warnings)` for a measured size against the baseline text (stub).
pub(crate) fn check(
    _baseline: &str,
    _target: &str,
    _profile: &str,
    _bytes: u64,
) -> Result<(Vec<String>, Vec<String>), String> {
    Ok((Vec::new(), Vec::new()))
}

/// `core-bytes <binary> --target <triple> --profile <profile>` (stub).
pub(crate) fn core_bytes(_root: &Path, _args: &[String]) -> Outcome {
    Ok(Vec::new())
}
