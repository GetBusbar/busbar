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
//! settings schema is the describe's D_SCHEMA as admission accepted it, as public JSON: a
//! Statement's schema is authoritative (`Manifest::settings_schema_text`), so the rendering
//! carries it.

use busbar_artifact_metadata::rendering::{write, Read, ReadBlob};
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
    let settings_schema = match described.schema.as_deref() {
        Some(schema) => ReadBlob {
            fmt: busbar_artifact_metadata::BLOB_JSON,
            flags: 0,
            bytes: schema.as_bytes().to_vec(),
        },
        None => absent(),
    };
    let stated = Read {
        mechanism_version: busbar_artifact_metadata::versions::MECHANISM.raw(),
        kind,
        kind_abi: stamp.kind_abi,
        max_inflight: 0,
        name: crate::scan::text(&stamp.name).to_owned(),
        version: crate::scan::text(&stamp.version).to_owned(),
        families: Vec::new(),
        diag_ids: Vec::new(),
        kind_tail_size: 0,
        kind_tail: Vec::new(),
        extensions: absent(),
        secret_refs: Vec::new(),
        settings_schema,
        marks: 0,
        mark_words: Vec::new(),
        rewrites: Vec::new(),
        sections: Vec::new(),
        needs: Vec::new(),
        target_from: String::new(),
        trust_from: String::new(),
        answers: Vec::new(),
        claims: Vec::new(),
        measurement_classes: Vec::new(),
    };
    write(&stated).map_err(|e| format!("native Statement {} does not render", e.what))
}

/// A blob the image does not state.
fn absent() -> ReadBlob {
    ReadBlob {
        fmt: busbar_contract::abi::mechanism::call::BLOB_ABSENT,
        flags: 0,
        bytes: Vec::new(),
    }
}

#[cfg(test)]
#[path = "tests/native_statement_tests.rs"]
mod tests;
