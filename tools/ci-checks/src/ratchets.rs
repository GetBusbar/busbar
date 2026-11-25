// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The nightly ratchets (busbar-release pipeline/check/deep.yml `ratchets`), one command each:
//!
//! - `size --baseline <tsv> [--binary <elf>] [--out <dir>]`: the release binary's code size per crate
//!   and per first-party function family, held to the committed baseline (`binary_size.rs`).
//! - `fork-pins`: fork drift (`forks.rs`).
//! - `fleet-compile`: every plugin the engine pins type-checks against this commit (`fleet_pins.rs`).

use std::path::Path;

use crate::Outcome;

mod binary_size;

pub(crate) fn size(root: &Path, rest: &[String]) -> Outcome {
    binary_size::run(root, rest)
}

pub(crate) fn fork_pins(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("fork-pins: not implemented yet".to_owned())
}

pub(crate) fn fleet_compile(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("fleet-compile: not implemented yet".to_owned())
}

#[cfg(test)]
#[path = "ratchets_tests.rs"]
mod tests;
