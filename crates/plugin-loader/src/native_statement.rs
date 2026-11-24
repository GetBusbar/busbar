// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A NATIVE (MIN-3) IMAGE'S STATEMENT RENDERING: the canonical Statement rendering
//! (`busbar_artifact_metadata::rendering`, the format a door's Statement renders to) made from
//! what a native image states about itself: its verified stamp (name, version, kind, kind ABI) and
//! its admitted describe (its settings schema). A native image has no door and no `'static`
//! Statement, so a reader that must not open the plugin has no rendering to read unless one is
//! made from these facts; this is the one producer, safe, and it reads no plugin memory.
//!
//! What the native ABI does not state is rendered empty, never guessed: it has no Statement
//! sections and no URL-scheme claims (no describe tag states either), no door needs (a native
//! image's egress is its describe's, judged at open), no kind tail, no extensions and no answers.
//! `max_inflight` is zero (the empty declaration's; the host bounds in-flight calls itself). The
//! rendering carries the admitted D_SCHEMA as public JSON when present.
//! `Manifest::settings_schema_text` prefers the Statement schema and falls back to the legacy
//! manifest schema when the Statement contains none.

//! The rendering itself is [`crate::sign::native_statement`]: pack signs it, manifest validation
//! and admission rebuild it and compare byte for byte.

use busbar_plugin_abi::stamp::Stamp;

use crate::instance::Described;

/// The canonical Statement rendering of the native image whose verified stamp is `stamp` and whose
/// admitted describe is `described`.
///
/// # Errors
///
/// The stamp and the describe name different kinds (they are not one image's), or a field does not
/// fit the rendering (`busbar_artifact_metadata::rendering::Unwritable`).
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
