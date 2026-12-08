// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The configuration reference states what the 1.6.0 binary does (XC-F07, XC-F09).
//!
//! - The provider catalog path resolves `--providers`, then a nonempty `BUSBAR_PROVIDERS` launcher
//!   variable (`root/cli.rs` `argv_with_env`, `root/retired_env.rs` `providers_path`), then
//!   `providers_file:`, then `providers.yaml` beside config.yaml. The file table and the lookup order
//!   at the top of the page both name the launcher variable.
//! - `auth.signing_keys_verify_only` is optional with an empty list by default; its table row has
//!   the page's five columns and carries the rotation limits in Notes.

const CONFIGURATION_MD: &str = include_str!("../../../../docs/configuration.md");

/// The cells of the one table row whose first cell is `first`.
fn row<'a>(page: &'a str, first: &str) -> Vec<&'a str> {
    let rows: Vec<&str> = page
        .lines()
        .filter(|line| {
            line.trim_start()
                .strip_prefix('|')
                .and_then(|rest| rest.split('|').next())
                .is_some_and(|cell| cell.trim() == first)
        })
        .collect();
    assert_eq!(rows.len(), 1, "expected one `{first}` row: {rows:?}");
    let line = rows[0].trim();
    line[1..line.len() - 1].split('|').map(str::trim).collect()
}

/// `needles` appear in `text` in this order.
fn in_order(text: &str, needles: &[&str]) -> bool {
    let mut rest = text;
    needles.iter().all(|needle| match rest.find(needle) {
        Some(at) => {
            rest = &rest[at + needle.len()..];
            true
        }
        None => false,
    })
}

#[test]
fn the_provider_catalog_row_names_the_launcher_variable() {
    let cells = row(CONFIGURATION_MD, "Provider catalog");
    assert!(
        cells.iter().any(|cell| cell.contains("`BUSBAR_PROVIDERS`")),
        "the provider catalog override cell omits BUSBAR_PROVIDERS: {cells:?}"
    );
}

#[test]
fn the_lookup_order_puts_the_launcher_variable_between_the_flag_and_the_key() {
    let intro = CONFIGURATION_MD.split("\n## ").next().expect("page intro");
    let ordered = intro.split("\n\n").any(|paragraph| {
        in_order(
            paragraph,
            &[
                "`--providers`",
                ">",
                "`BUSBAR_PROVIDERS`",
                ">",
                "`providers_file:`",
                ">",
                "`providers.yaml`",
            ],
        )
    });
    assert!(
        ordered,
        "the catalog lookup order must read --providers > BUSBAR_PROVIDERS > providers_file: > \
         providers.yaml"
    );
}

#[test]
fn signing_keys_verify_only_is_optional_with_an_empty_default() {
    let cells = row(CONFIGURATION_MD, "`signing_keys_verify_only`");
    assert_eq!(
        cells.len(),
        5,
        "Field | Type | Required | Default | Notes: {cells:?}"
    );
    assert_eq!(cells[1], "list of secret references");
    assert_eq!(cells[2], "no", "Required: {cells:?}");
    assert_eq!(cells[3], "`[]`", "Default: {cells:?}");
    assert!(
        cells[4].contains("At most 2 older"),
        "the rotation limits are in Notes: {cells:?}"
    );
}

const MIGRATION_MD: &str = include_str!("../../../../docs/migration-1.6.md");

/// A refused 1.5.5 plugin is printed and not loaded; no audit record is written on a plugin
/// refusal, and the download link appears only when the plugin's name is known
/// (`busbar-artifact-verifier` `Refusal::named`).
#[test]
fn migration_note_states_what_a_refused_155_plugin_gets() {
    let at = MIGRATION_MD
        .find("**1.5.5 plugins are refused.**")
        .expect("the 1.5.5 plugin refusal bullet");
    let end = MIGRATION_MD[at..]
        .find("\n- ")
        .map_or(MIGRATION_MD.len(), |n| at + n + 1);
    let bullet = MIGRATION_MD[at..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !bullet.contains("an audit record"),
        "a plugin refusal writes no audit record: {bullet}"
    );
    assert!(
        bullet.contains("an explanation"),
        "the explanation: {bullet}"
    );
    assert!(
        bullet.contains("a download link when the plugin's name is known"),
        "the link is conditional on a known name: {bullet}"
    );
}
