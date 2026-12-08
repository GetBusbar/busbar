// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generator against the committed `dist/default/openapi.json` (the document the product serves),
//! on every MR pipeline: `busbar_openapi_gen::committed`. The comparison with the distribution's planes
//! seated is dist/default's `served_openapi_equals_committed_file`, at the release candidate.

use std::path::PathBuf;

use busbar_openapi_gen::committed;

/// The committed document.
fn path() -> PathBuf {
    // The issuer grammar is its owner's, as the composition root installs it, once per process.
    static ISSUER: std::sync::Once = std::sync::Once::new();
    ISSUER.call_once(busbar_core_oauth2::install::<busbar_core_oauth2::NoConnections>);
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist/default/openapi.json")
}

#[test]
fn openapi_json_matches_committed_file() {
    committed::check_file(&path()).unwrap_or_else(|stale| panic!("{stale}"));
}
