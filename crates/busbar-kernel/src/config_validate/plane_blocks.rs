// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core validates only core. Each plane owns the grammar and the rules of the one root block it
//! declared (its root term): core hands that block, whole and unread, to the plane's own check and
//! reports what the plane refuses, in the plane's words. Core never opens the block.

use busbar_contract::yaml::Value;

/// A plane's own check over its root block: `term` is the root term the plane declared, `block` is
/// that whole block as the operator wrote it. The answer is every refusal the plane raised, each a
/// complete operator line (the plane emits its own diagnostic codes).
pub type PlaneBlockCheck = fn(term: &str, block: &Value) -> Result<(), Vec<String>>;

static PLANE_BLOCK_CHECK: std::sync::OnceLock<PlaneBlockCheck> = std::sync::OnceLock::new();

/// Install the composition root's plane check: it runs the check of the plane that declared
/// `term` over `block`, offline (no instance is opened). Installed once per process; the first
/// installation stands.
pub fn install_plane_block_check(check: PlaneBlockCheck) {
    let _ = PLANE_BLOCK_CHECK.set(check);
}

/// Every refusal the planes raise over their blocks, in block order. With no check installed (a
/// build with no composition root) nothing is judged here; each plane still refuses its block when
/// its instance opens.
pub(super) fn plane_block_refusals<'a>(
    blocks: impl IntoIterator<Item = (&'a str, &'a Value)>,
    errors: &mut Vec<String>,
) {
    let Some(check) = PLANE_BLOCK_CHECK.get() else {
        return;
    };
    for (term, block) in blocks {
        if let Err(refusals) = check(term, block) {
            errors.extend(refusals);
        }
    }
}
