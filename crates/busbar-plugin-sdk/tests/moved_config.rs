// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings grammar a plugin reads its own delivered settings with, moved here from busbar-contract
//! (owner: core is opaque to a plugin's settings, the plugin validates them; shared code lives once, in the sdk):
//! `section` (the section split and its reserved words), `config::UpstreamCreds`, `yaml` (the typed reading and
//! its refusal texts), `diagnostic` (the coded refusal shape), and the key-pin reader in `net`.

use busbar_plugin_sdk::config::UpstreamCreds;
use busbar_plugin_sdk::section::{self, read_section};

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    url: String,
}

#[test]
fn a_section_splits_into_its_reserved_knobs_and_registrations() {
    let text = br#"{"hooks":["h"],"upstream_credentials":"passthrough","one":{"url":"https://example.test"}}"#;
    let read = read_section::<Entry>(text, "tools", "MCP server", |_, _| Ok(())).unwrap();
    assert_eq!(read.hooks, ["h"]);
    assert_eq!(read.upstream_credentials, Some(UpstreamCreds::Passthrough));
    assert_eq!(read.entries["one"].url, "https://example.test");
}

#[test]
fn a_registration_named_with_a_reserved_word_is_refused_by_its_code() {
    let text = br#"{"hooks":{"url":"https://example.test"}}"#;
    let refused = read_section::<Entry>(text, "tools", "MCP server", |_, _| Ok(())).unwrap_err();
    assert!(refused.starts_with("BUSBAR-3101: "), "{refused}");
    assert_eq!(
        busbar_plugin_sdk::diagnostic::CONFIG_RESERVED_NAME.code,
        3101
    );
}

#[test]
fn a_wrong_shape_names_the_key_and_quotes_no_value() {
    let text = br#"{"one":{"url":"https://example.test","secret":"hunter2"}}"#;
    let refused = read_section::<Entry>(text, "tools", "MCP server", |_, _| Ok(())).unwrap_err();
    assert!(
        refused.starts_with("the MCP server `one` in `tools:` does not match the expected type"),
        "{refused}"
    );
    assert!(!refused.contains("hunter2"), "{refused}");
}

#[test]
fn an_entry_timeout_reads_in_milliseconds() {
    assert_eq!(section::entry_timeout_ms("2s"), Ok(2000));
    assert!(section::entry_timeout_ms("0s").is_err());
    assert!(section::RESERVED_SECTION_KEYS.contains(&"hooks"));
    assert_eq!(busbar_plugin_sdk::plane_words::MEMBER_TIER_KEY, "tier");
}

#[test]
fn a_key_pin_reads_to_its_canonical_spelling() {
    let plain = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    assert_eq!(
        busbar_plugin_sdk::net::canonical_key_pin(plain).as_deref(),
        Ok("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    );
    assert!(busbar_plugin_sdk::net::canonical_key_pin("sha256/short").is_err());
    assert_eq!(busbar_plugin_sdk::net::KEY_PIN_TAG, "sha256/");
}
