// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RELEASE STAMP (RC1-VERSION-STRINGS, PM 24 Nov 2026): the one version this engine REPORTS, and the one
//! comparison of this engine against a plugin stamp's engine range.
//!
//! The Cargo manifests stay `1.6.0`; the release a build is cut from is stamped at build time. `busbar-release
//! build` hands every cargo build the release version (the tag without its `v`) as `BUSBAR_RELEASE_VERSION`, so a
//! build from `v1.6.0-rc.1` reports `1.6.0-rc.1` in `busbar --version`, GET `/api/v1/admin/info`, the start line,
//! the build-info metric and the commit-upgrade check, all through [`RELEASE`]. A build without the variable (every
//! dev and CI build) reports the crate version. The stamp is decided once, at compile time: a value that is not the
//! crate version or a pre-release of it (`1.6.0-<identifiers>`) is a compile error, never a binary that claims
//! another release.
//!
//! Ordering is SemVer 2.0 precedence ([`crate::semver`], the one comparator): 1.5.5 < 1.6.0-rc.1 < 1.6.0. A plugin
//! stamp's engine bounds are plain `x.y.z` triples, and this engine compares itself against them as the release
//! it is ([`engine_in_range`]): a pre-release of 1.6.0 is above every 1.5.x and below 1.6.0, so a plugin that
//! states `engine_min: "1.6.0"` is not admitted by 1.6.0-rc.1.

use busbar_plugin_abi::versions::{EngineVersion, ENGINE};

/// This crate's version: the engine's, checked against busbar-plugin-abi's [`ENGINE`] below.
const PACKAGE: &str = env!("CARGO_PKG_VERSION");

/// The version this build reports: [`PACKAGE`], or the release version it was stamped with.
pub const RELEASE: &str = release(PACKAGE, option_env!("BUSBAR_RELEASE_VERSION"));

/// Whether [`RELEASE`] is a pre-release (1.6.0-rc.1 of the engine 1.6.0).
pub const PRE_RELEASE: bool = RELEASE.len() != PACKAGE.len();

const _: () = assert!(
    is_engine(PACKAGE, ENGINE),
    "busbar-artifact-metadata's version is not busbar-plugin-abi's engine version"
);

/// The stamp itself is busbar-plugin-abi's, the one definition a plugin's stamp uses too.
pub use busbar_plugin_abi::versions::{release, stamps};

/// Whether this engine ([`ENGINE`], reporting [`RELEASE`]) lies in a plugin stamp's engine range `[min, max]`.
#[must_use]
pub fn engine_in_range(min: EngineVersion, max: EngineVersion) -> bool {
    in_range(ENGINE, PRE_RELEASE, min, max)
}

/// Whether the engine `engine` (a pre-release of it when `pre_release`) lies in `[min, max]`, both plain releases,
/// by SemVer precedence.
#[must_use]
pub fn in_range(
    engine: EngineVersion,
    pre_release: bool,
    min: EngineVersion,
    max: EngineVersion,
) -> bool {
    // A pre-release of `engine` is above every release below it and below `engine` itself: it clears `min` only
    // when `min` is below `engine`, and stays under `max` whenever `engine` does.
    let above_min = if pre_release {
        min < engine
    } else {
        min <= engine
    };
    above_min && engine <= max
}

/// Whether `package` (`x.y.z`) is the engine version `engine`.
const fn is_engine(package: &str, engine: EngineVersion) -> bool {
    let b = package.as_bytes();
    let want = [engine.major, engine.minor, engine.patch];
    let (mut part, mut at) = (0, 0);
    while part < 3 {
        let start = at;
        let mut value: u32 = 0;
        while at < b.len() && b[at].is_ascii_digit() {
            value = value * 10 + (b[at] - b'0') as u32;
            if value > u16::MAX as u32 {
                return false;
            }
            at += 1;
        }
        if at == start || value != want[part] as u32 {
            return false;
        }
        part += 1;
        if part < 3 {
            if at >= b.len() || b[at] != b'.' {
                return false;
            }
            at += 1;
        }
    }
    at == b.len()
}

#[cfg(test)]
#[path = "tests/release_tests.rs"]
mod tests;
