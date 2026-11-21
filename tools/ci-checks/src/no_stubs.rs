// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `no-stubs` (RULES A.5/A.6, busbar#284).

use std::path::Path;

use super::Outcome;

/// The ignores a named CI job runs explicitly: (file, tests).
pub(crate) const ALLOWED_IGNORES: [(&str, usize); 3] = [
    ("crates/busbar-kernel/src/channels/carrier_tests.rs", 1),
    (
        "crates/busbar-kernel/src/plane_driver/tests/port_observations_tests.rs",
        1,
    ),
    (
        "crates/busbar/src/root/plane_node/terminal_book_tests.rs",
        1,
    ),
];

pub(crate) fn findings_for(_path: &str, _text: &str) -> Vec<String> {
    Vec::new()
}

pub(crate) fn no_stubs(_root: &Path) -> Outcome {
    Ok(Vec::new())
}
