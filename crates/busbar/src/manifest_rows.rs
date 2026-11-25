// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// THE MANIFEST ROW READER, shared by `build.rs` and every generator test through
// `src/linked_gen.rs` (which `include!`s it), and mounted alone by the test-source generator
// test, which reads rows and nothing else.

/// The rows of `[table]` in manifest order, and whether the table is present at all: no table and a table with
/// no row both give no row. [`metadata_map`] refuses the second; a table that may be empty reads this.
pub fn metadata_rows(manifest: &str, table: &str) -> (bool, Vec<(String, String)>) {
    let header = format!("[{table}]");
    let (mut in_table, mut present) = (false, false);
    let mut rows = Vec::new();
    for line in manifest.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') {
            in_table = code == header;
            present |= in_table;
            continue;
        }
        if !in_table {
            continue;
        }
        if let Some((key, value)) = code.split_once('=') {
            rows.push((
                key.trim().trim_matches('"').to_string(),
                value.trim().trim_matches('"').to_string(),
            ));
        }
    }
    (present, rows)
}

pub fn metadata_map(manifest: &str, table: &str) -> Vec<(String, String)> {
    let (present, rows) = metadata_rows(manifest, table);
    assert!(
        !present || !rows.is_empty(),
        "Cargo.toml: `[{table}]` is empty"
    );
    rows
}

pub fn metadata_value(manifest: &str, table: &str, key: &str) -> Option<String> {
    let header = format!("[{table}]");
    let mut in_table = false;
    for line in manifest.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') {
            in_table = code == header;
            continue;
        }
        if let (true, Some((k, v))) = (in_table, code.split_once('=')) {
            if k.trim().trim_matches('"') == key {
                return Some(v.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}
