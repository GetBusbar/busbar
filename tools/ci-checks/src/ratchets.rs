// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The nightly ratchets (busbar-release pipeline/check/deep.yml `ratchets`), one command each:
//!
//! - `size --baseline <tsv> [--binary <elf>] [--out <dir>]`: the release binary's code size per crate
//!   and per first-party function family, held to the committed baseline (`binary_size.rs`).
//! - `fork-pins`: fork drift (`forks.rs`), and every fork row cites its upstream pull request, none
//!   merged and released while the row stays (`upstream.rs`).
//! - `fleet-compile`: every plugin the engine pins type-checks against this commit (`fleet_pins.rs`).

use std::path::Path;

use crate::Outcome;

mod binary_size;
mod fleet_pins;
mod forks;
mod upstream;

pub(crate) fn size(root: &Path, rest: &[String]) -> Outcome {
    binary_size::run(root, rest)
}

pub(crate) fn fork_pins(root: &Path, rest: &[String]) -> Outcome {
    forks::run(root, rest)
}

pub(crate) fn fleet_compile(root: &Path, rest: &[String]) -> Outcome {
    fleet_pins::run(root, rest)
}

#[cfg(test)]
#[path = "ratchets_tests.rs"]
mod tests;

#[cfg(test)]
mod upstream_tests;
