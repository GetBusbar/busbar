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

const THREAT_MODEL_MD: &str = include_str!("../../../../THREAT_MODEL.md");

/// The threat model with every run of whitespace folded to one space, so a wrapped sentence matches.
fn guard_export_flat(page: &str) -> String {
    page.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// T1 states what a guard-refused export URL does: the check-time refusals name the instance
/// (BUSBAR-3132, BUSBAR-3160), the dial-time refusal is BUSBAR-5051 per delivery with the exporter
/// still enabled, and nothing "disables" the exporter.
#[test]
fn the_threat_model_states_what_a_guard_refused_export_url_does() {
    let flat = guard_export_flat(THREAT_MODEL_MD);
    assert!(
        !flat.contains("disables that exporter with a diagnostic"),
        "no code path disables an exporter for a refused URL"
    );
    for needle in [
        "BUSBAR-3132",
        "BUSBAR-3160",
        "BUSBAR-5051",
        "the exporter stays enabled",
    ] {
        assert!(flat.contains(needle), "T1 must state `{needle}`");
    }
}

/// The T1 connect-time bullet covers export and open-web destinations, not only provider dials.
#[test]
fn the_threat_model_connect_bullet_covers_export_and_open_web_destinations() {
    let flat = guard_export_flat(THREAT_MODEL_MD);
    let at = flat
        .find("**At connect**")
        .expect("T1 has an at-connect bullet");
    let bullet = &flat[at..];
    let end = bullet
        .find("- The connector never follows")
        .unwrap_or(bullet.len());
    assert!(
        bullet[..end].contains("export and open-web destinations"),
        "the connect-time bullet: {}",
        &bullet[..end]
    );
}
