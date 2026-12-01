// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core knows kinds (owner, 23 Nov; PM ruling A3 (2)): the admin service names no vendor's credential field. The
//! issued-credential mint is generic (the issued kind, a public id and a secret), and the secret rule's generic
//! `_key` tail already covers every vendor's `*_key` field, so no AWS-shaped name is core-admin's to say. Test code
//! (a `tests` directory, a `tests`/`*_tests`/`test_*` file) is not read.

use std::path::{Path, PathBuf};

/// Vendor credential words core-admin's product source may not hold (lower-case; `aws` as a whole word).
const FIELDS: [&str; 2] = ["secret_access_key", "access_key_id"];
const VENDOR_WORDS: [&str; 1] = ["aws"];

fn test_file(file: &Path) -> bool {
    let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    stem == "tests"
        || stem.ends_with("_tests")
        || stem.starts_with("test_")
        || file
            .components()
            .any(|part| matches!(part.as_os_str().to_str(), Some("tests" | "test_support")))
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read core-admin source directory") {
        let path = entry.expect("read core-admin source entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn core_admin_source_names_no_vendor_credential_field() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(
        !files.is_empty(),
        "no core-admin source found (the walk is broken)"
    );
    let mut found = Vec::new();
    for file in files
        .iter()
        .filter(|f| !test_file(f.strip_prefix(&src).unwrap_or(f)))
    {
        let text = std::fs::read_to_string(file).expect("read core-admin source file");
        for (n, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            let words: Vec<&str> = lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|w| !w.is_empty())
                .collect();
            if FIELDS.iter().any(|f| lower.contains(f))
                || VENDOR_WORDS.iter().any(|v| words.contains(v))
            {
                found.push(format!("{}:{}: {}", file.display(), n + 1, line.trim()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "core-admin names a vendor credential field:\n{}",
        found.join("\n")
    );
}
