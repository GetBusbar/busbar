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

const SECURITY_SIGNING_MD: &str = include_str!("../../../../SECURITY.md");

/// The "Supported versions" section of SECURITY.md, up to the backport policy heading.
fn security_supported_section(page: &str) -> &str {
    let start = page
        .find("## Supported versions")
        .expect("Supported versions heading");
    let rest = &page[start..];
    &rest[..rest
        .find("## Security backport policy")
        .unwrap_or(rest.len())]
}

#[test]
fn security_md_does_not_claim_signed_version_tags() {
    let section = security_supported_section(SECURITY_SIGNING_MD);
    assert!(
        !section.contains("signed version tag"),
        "released tags are annotated but carry no signature: {section}"
    );
}

#[test]
fn security_md_names_what_is_signed_and_how_it_is_verified() {
    let section = security_supported_section(SECURITY_SIGNING_MD);
    assert!(
        in_order(
            section,
            &[
                "SHA256SUMS",
                "cosign",
                "release/engine-artifacts.pub",
                "docs/verify.md"
            ]
        ),
        "name the signed SHA256SUMS, cosign, the committed key and the verify guide: {section}"
    );
    assert!(
        section.contains("git tags are not signed"),
        "state that git tags are not signed: {section}"
    );
}
