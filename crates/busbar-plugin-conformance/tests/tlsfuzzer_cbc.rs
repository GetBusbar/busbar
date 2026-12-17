// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! test-fuzzed-plaintext.py tests CBC de-padding and MAC verification: it replaces a record's whole plaintext (data,
//! MAC and padding) and expects bad_record_mac, and upstream's own help says "test requires CBC mode ciphers". Under
//! an AEAD suite the replaced plaintext is sealed validly, so the listener rightly reads every probe as application
//! data (pipeline 72744: 24150 failed probes, each answered with an HTTP 400). The listener offers no CBC suite, so the
//! script is NOT APPLICABLE as a whole (PM ruling: CBC is N/A) and is never run under an AEAD `-C`.

use std::path::PathBuf;

fn applicability() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance/tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The table's rows of `kind` for `script`, as their five tab-separated columns.
fn rows(table: &str, kind: &str, script: &str) -> Vec<Vec<String>> {
    table
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| l.split('\t').map(str::to_owned).collect::<Vec<_>>())
        .filter(|f| f.len() == 5 && f[0] == kind && f[1] == script)
        .collect()
}

#[test]
fn the_cbc_only_fuzzed_plaintext_script_is_not_applicable_and_never_run_under_an_aead_suite() {
    let table = applicability();
    let script = "test-fuzzed-plaintext.py";
    let named = rows(&table, "script", script);
    assert!(
        named.len() == 1
            && named[0][4].starts_with("NOT APPLICABLE")
            && named[0][4].contains("CBC"),
        "{script} is named NOT APPLICABLE for its CBC-only probes: {named:?}"
    );
    for kind in ["arg", "entry"] {
        let more = rows(&table, kind, script);
        assert!(
            more.is_empty(),
            "{script} has no {kind} row: the script row excludes it wherever it appears: {more:?}"
        );
    }
}
