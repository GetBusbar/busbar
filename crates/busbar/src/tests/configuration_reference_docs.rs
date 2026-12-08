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

const SECURITY_SUPPORTED_MD: &str = include_str!("../../../../SECURITY.md");

/// The bullet of the supported-lines list that begins with `**<line>**`.
fn security_supported_line<'a>(page: &'a str, line: &str) -> &'a str {
    let marker = format!("- **{line}**");
    page.lines()
        .find(|l| l.starts_with(&marker))
        .unwrap_or_else(|| panic!("no supported-lines bullet for {line}"))
}

#[test]
fn security_md_lists_every_line_the_policy_still_supports() {
    // The policy keeps a line for 12 months after x.y.0 (or 6 months after the next x.y.0, if later).
    for (line, tag, until) in [
        ("1.4.x", "`v1.4.0`, 2026-07-19", "until 2027-07-19"),
        ("1.3.x", "`v1.3.0`, 2026-07-13", "until 2027-07-13"),
        ("1.2.x", "`v1.2.0`, 2026-07-10", "until 2027-07-10"),
        ("1.1.x", "`v1.1.0`, 2026-06-30", "until 2027-06-30"),
        ("1.0.x", "`v1.0.0`, 2026-06-21", "until 2027-06-21"),
    ] {
        let bullet = security_supported_line(SECURITY_SUPPORTED_MD, line);
        assert!(bullet.contains(tag), "{bullet}");
        assert!(bullet.contains(until), "{bullet}");
    }
}
