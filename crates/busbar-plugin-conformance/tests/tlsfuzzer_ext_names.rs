// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A `-E` argument (test-tls13-certificate-request.py and its kin) names each expected extension as `name:MSG`, and
//! the script resolves the name through tlslite-ng's `ExtensionType` (tlsfuzzer helpers.py `_ext_name_to_id`: an
//! integer first, then the attribute). The tlslite-ng the instrument pins has no `certificate_authorities` attribute,
//! so the profile 1 row `-E certificate_authorities:CR ...` crashed the script before its first probe (pipeline 75413,
//! job 314496: AttributeError, "without summary" p1:test-tls13-certificate-request.py). An extension the pinned
//! tlslite-ng does not name is written as its IANA id (certificate_authorities is 47, RFC 8446 4.2.4).

use std::path::PathBuf;

/// Extension names the pinned tlslite-ng's `ExtensionType` lacks: write these as their ids.
const UNNAMED_AT_THE_PIN: [(&str, u16); 1] = [("certificate_authorities", 47)];

fn applicability() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance/tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Every `name:MSG` spec that follows a `-E` in an `arg` or `entry` row, with its row.
fn ext_specs(table: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in table.lines().filter(|l| !l.trim_start().starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 4 || !(f[0] == "arg" || f[0] == "entry") {
            continue;
        }
        let mut in_e = false;
        for tok in f[3].split(' ') {
            if tok.starts_with('-') {
                in_e = tok == "-E";
            } else if in_e {
                out.push((tok.to_owned(), format!("{} {} {}", f[0], f[1], f[2])));
            }
        }
    }
    out
}

#[test]
fn every_expected_extension_is_named_so_the_pinned_tlslite_ng_resolves_it() {
    let table = applicability();
    let specs = ext_specs(&table);
    assert!(
        specs.iter().any(|(s, _)| s.ends_with(":CR")),
        "the certificate-request rows carry -E specs: {specs:?}"
    );
    for (spec, row) in &specs {
        let name = spec.split(':').next().unwrap_or_default();
        for (unnamed, id) in UNNAMED_AT_THE_PIN {
            assert!(
                name != unnamed,
                "{row}: -E {spec} names {unnamed}, which the pinned tlslite-ng's ExtensionType lacks \
                 (the script dies before its first probe); write its id {id}"
            );
        }
    }
}
