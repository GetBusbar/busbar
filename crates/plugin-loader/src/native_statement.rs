// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Canonical metadata Statement rendering for native plugin images from their stamp and admitted describe.

use busbar_plugin_sdk::stamp::Stamp;

use crate::instance::Described;

/// Renders the canonical Statement bytes from a verified `stamp` and admitted `described` metadata.
///
/// # Errors
/// Returns an error if `stamp` and `described` disagree on kind or if a field cannot be encoded.
pub fn render(stamp: &Stamp, described: &Described) -> Result<Vec<u8>, String> {
    let kind = described.kind as u32;
    if stamp.kind != kind {
        return Err(format!(
            "native stamp kind {} is not its describe's kind {kind}",
            stamp.kind
        ));
    }
    let schema = described.schema.as_deref().unwrap_or_default();
    crate::sign::native_statement(stamp, schema.as_bytes())
}

#[cfg(test)]
#[path = "tests/native_statement_tests.rs"]
mod tests;
