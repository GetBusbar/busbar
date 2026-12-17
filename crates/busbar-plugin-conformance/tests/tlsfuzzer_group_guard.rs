// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PM ruling (1 Dec): a group-related NOT APPLICABLE row is never excused for a group the listener supports. The
//! supported list is the one the table already hands the suites: the `--groups` argument row of
//! test-tls13-no-unknown-groups.py (aws-lc-rs DEFAULT_KX_GROUPS and the backend's P-521). Every `probe` row whose reason is about groups must
//! name no supported group in its probe name.

use std::path::PathBuf;

fn table() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn rows(table: &str) -> Vec<Vec<&str>> {
    table
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| l.split('\t').collect())
        .collect()
}

#[test]
fn no_group_row_is_excused_for_a_group_the_listener_supports() {
    // The listener's key exchange groups (crates/busbar-crypto-backend/src/tls.rs):
    // X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, then X25519, P-256, P-384 and P-521
    // (aws-lc-rs DEFAULT_KX_GROUPS + backend P-521 + hybrid ML-KEM). Kept here AND in the table's
    // `--groups` row on purpose: changing the supported set takes an edit in both places.
    let supported_groups = [
        "x25519mlkem768",
        "secp256r1mlkem768",
        "secp384r1mlkem1024",
        "x25519",
        "secp256r1",
        "secp384r1",
        "secp521r1",
    ];
    let t = table();
    let all = rows(&t);
    let groups_row = all
        .iter()
        .find(|f| {
            f.len() == 5
                && f[0] == "arg"
                && f[1] == "test-tls13-no-unknown-groups.py"
                && f[3].starts_with("--groups ")
        })
        .expect("the listener's supported groups row");
    assert!(
        groups_row[4].contains("DEFAULT_KX_GROUPS"),
        "the supported list is the provider's: {groups_row:?}"
    );
    let supported: Vec<&str> = groups_row[3]
        .strip_prefix("--groups ")
        .expect("--groups <list>")
        .split(',')
        .collect();
    assert_eq!(
        supported, supported_groups,
        "the table's --groups row is the provider's DEFAULT_KX_GROUPS and the backend's P-521; change both on purpose"
    );
    let mut checked = 0;
    for f in all
        .iter()
        .filter(|f| f.len() == 6 && f[0] == "probe" && f[5].to_lowercase().contains("group"))
    {
        checked += 1;
        let named: Vec<&str> = f[3]
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        for g in &supported {
            assert!(
                !named.contains(g),
                "{} p{} {:?} is excused as a group row but names {g}, a group the listener supports",
                f[1],
                f[2],
                f[3]
            );
        }
    }
    // Exactly the group rows the table holds (26 before the eight secp521r1 NOT APPLICABLE rows dropped, p78352),
    // so a dropped or added group row is a deliberate edit here too.
    assert_eq!(checked, 18, "the group rows are checked");
}
