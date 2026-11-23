// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The default distribution's admin API document (`[package.metadata.busbar.admin-openapi]` in
//! dist/default/Cargo.toml): the build embeds the committed `openapi.json`, `main` installs it into
//! the admin service, and `GET /api/v1/admin/openapi.json` serves exactly those bytes.

/// The committed document this distribution publishes.
const COMMITTED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/busbar-core-admin/src/v1/json/openapi.json"
));

#[test]
fn the_build_embeds_and_installs_the_committed_document() {
    let gz = crate::ADMIN_OPENAPI_GZ
        .expect("the default distribution embeds its admin API document (build.rs)");
    crate::install_admin_openapi();
    assert!(
        busbar_core_admin::install_openapi_document(gz),
        "the embedded document is the installed one, and installing it again changes nothing"
    );
    let served = busbar_core_admin::v1::json::openapi_document();
    assert!(
        served == COMMITTED,
        "the served document is the committed openapi.json byte for byte \
         ({} bytes served, {} committed)",
        served.len(),
        COMMITTED.len()
    );
}
