// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Checks for three nonempty ASCII decimal components separated by dots.
/// Leading zeros are allowed. A pre-release (after the first `-`) and build metadata (after the
/// first `+`) hold no empty `.`-separated identifier; their characters are not checked.
#[must_use]
pub fn valid_semver(v: &str) -> bool {
    let (rest, build) = v.split_once('+').unwrap_or((v, "none"));
    let (core, pre) = rest.split_once('-').unwrap_or((rest, "none"));
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    core.split('.').count() == 3
        && core.split('.').all(digits)
        && [pre, build]
            .iter()
            .all(|suffix| suffix.split('.').all(|id| !id.is_empty()))
}
