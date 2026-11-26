// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// BUILD-SCRIPT CODE, NOT A TEST: this file is `include!`d by crates/busbar/build.rs and runs at
// build time. It sits in src/tests/ only so the core-lines ratchet (which does not count tests/
// directories or build.rs) leaves it out; main.rs mounts it under #[cfg(test)] solely to unit-test
// the decision. Product code does not belong in src/tests/ (the tools/ci-checks tests-mount guard,
// landing separately, refuses any src/tests/ mount outside cfg(test)).

// TIER-HARNESS (2A-sec, PM-INBOX 20992/21083/21219): a tier or release build never carries the
// test harness. `test-harness` compiles in HARNESS-SIGN's first-party key hook (root/boot.rs: the
// conformance gate's harness binary trusts a throwaway key from BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY),
// so an artifact built with it would trust whatever key its environment names. `busbar-release`
// sets RELEASE_BUILD_ENV on every engine cargo build it runs (qa, main, rc, final, the nightly
// rehearsal, the Windows VM and the Mac release alike), and this build script refuses the feature
// under it: the build fails before a harness binary exists.
//
// Keyed on the explicit variable, not on `release-engine`: `cargo check --workspace --all-features`
// (the compile gate) turns both features on and must keep compiling.
//
// `include!`d by build.rs and mounted by main.rs under `#[cfg(test)]`, so the decision is
// unit-tested without a release build. Build-script code only (like test_source_gen.rs beside it):
// no shipped binary compiles it, so it sits outside the core-lines product tree.

/// The variable only a tier build sets (busbar-release `RELEASE_BUILD_ENV`).
pub(crate) const RELEASE_BUILD_ENV: &str = "BUSBAR_RELEASE_BUILD";

/// Why this build must not be produced, or `None` when it may: `test_harness` is whether cargo
/// enabled the package's `test-harness` feature (CARGO_FEATURE_TEST_HARNESS), `release_build` the
/// value of RELEASE_BUILD_ENV in the build's environment (an empty value is unset).
pub(crate) fn harness_refusal(test_harness: bool, release_build: Option<&str>) -> Option<String> {
    let tier = release_build.filter(|v| !v.is_empty())?;
    test_harness.then(|| {
        format!(
            "TIER-HARNESS: this is a tier build ({RELEASE_BUILD_ENV}={tier}) and the `test-harness` \
             feature is on. The harness compiles in a first-party key hook \
             (BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY) that no released artifact may carry: build the \
             release without `test-harness`, or the harness without {RELEASE_BUILD_ENV}."
        )
    })
}
