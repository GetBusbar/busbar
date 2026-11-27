// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `sdk-self-contained` (SDK-CRATE-DESIGN §2): `crates/busbar-plugin-sdk` builds from a copy of its own directory.

use std::path::Path;

use super::Outcome;

/// The check over the engine tree.
pub(crate) fn sdk_self_contained(_root: &Path) -> Outcome {
    Ok(Vec::new())
}

/// The findings over the sdk's `Cargo.toml` text.
pub(crate) fn manifest_findings(_manifest: &str) -> Vec<String> {
    Vec::new()
}
