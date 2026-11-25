// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The client credential fields the default distribution states in packaging
//! (`dist/default/Cargo.toml`: `[package.metadata.busbar.client-credentials] fields` and
//! `[package.metadata.busbar.operator-auth] retired_header`), stated in this test process as the
//! composition root states them at assembly (`root::min3_auth::state_client_credentials`), before a
//! test reads what core withholds. Core's own list names none of them (G04).

/// The default distribution's manifest.
const MANIFEST: &str = include_str!("../../../../../dist/default/Cargo.toml");

/// `key`'s value in the manifest's `[table]`, its quotes taken off.
fn packaging(table: &str, key: &str) -> Option<&'static str> {
    let header = format!("[{table}]");
    let mut inside = false;
    for line in MANIFEST.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') {
            inside = code == header;
            continue;
        }
        if let (true, Some((name, value))) = (inside, code.split_once('=')) {
            if name.trim() == key {
                return Some(value.trim().trim_matches('"'));
            }
        }
    }
    None
}

/// State the default distribution's client credential fields for this process, once, as the root does
/// at assembly, and return them.
pub(crate) fn stated() -> &'static [Box<str>] {
    static STATED: std::sync::Once = std::sync::Once::new();
    STATED.call_once(|| {
        let fields = packaging("package.metadata.busbar.client-credentials", "fields")
            .expect("the default distribution states its client credential fields");
        let retired = packaging("package.metadata.busbar.operator-auth", "retired_header")
            .expect("the default distribution states the operator credential's retired header");
        busbar_contract::conn::codes::state_credential_fields(
            fields.split_whitespace().chain([retired]),
        )
        .expect("the default distribution's client credential fields are stated");
    });
    busbar_contract::conn::codes::stated_credential_fields()
}

/// The header the default distribution states the operator credential was retired from
/// (`[package.metadata.busbar.operator-auth] retired_header`), as the root reads it once.
pub(crate) fn retired_header() -> &'static str {
    packaging("package.metadata.busbar.operator-auth", "retired_header")
        .expect("the default distribution states the operator credential's retired header")
}
