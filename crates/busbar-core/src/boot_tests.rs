// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The config line boot states at start: LOCKED, or mutable over the configured Store.

const BASE: &str = "config_version: 1\nauth: {chain: [anonymous]}\n";

#[test]
fn a_locked_config_says_locked_and_not_mutable() {
    let settled = busbar_config::load::read(&format!("{BASE}config: {{locked: true}}\n")).unwrap();
    assert_eq!(
        super::config_line(&settled, &[]).as_deref(),
        Some(
            "config is LOCKED (config.locked: true): admin-API config mutations are refused; edit \
             config.yaml and POST /config/reload to change config"
        )
    );
}

#[test]
fn an_unlocked_config_without_a_store_says_nothing() {
    let settled = busbar_config::load::read(BASE).unwrap();
    assert_eq!(super::config_line(&settled, &[]), None);
}

/// rc1's `instance_name` (min3_boot.rs) is the image's alias, never the root term its block is written under: it
/// scopes the plane's stored records and its RECORD NEEDs, so a store rc1 wrote is read under the same name.
#[test]
fn a_plane_instance_is_named_as_rc1_names_it() {
    busbar_engine::audit::register_plane_names(&[
        ("pools", "llm"),
        ("tools", "mcp"),
        ("agents", "a2a"),
        ("streams", "streaming"),
        ("decisions", "decisions"),
    ]);
    for (term, instance) in [
        ("pools", "llm"),
        ("tools", "mcp"),
        ("agents", "a2a"),
        ("streams", "streaming"),
        ("decisions", "decisions"),
    ] {
        let plane = busbar_config::Plane {
            term: term.to_owned(),
            ..busbar_config::Plane::default()
        };
        assert_eq!(super::instance(&plane), instance);
    }
}
