// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The nightly ratchets: `size --baseline <tsv>` (binary size), `fork-pins` (fork drift),
//! `fleet-compile` (every plugin the engine pins type-checks against this commit). Scaffold: the dispatch
//! in main.rs is final; the bodies and `ratchets_tests.rs` are the program.

use std::path::Path;

use crate::Outcome;

pub(crate) fn size(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("size: not implemented yet".to_owned())
}

pub(crate) fn fork_pins(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("fork-pins: not implemented yet".to_owned())
}

pub(crate) fn fleet_compile(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("fleet-compile: not implemented yet".to_owned())
}
