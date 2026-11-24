// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests of the `core-bytes` ratchet.

use crate::core_bytes::{check, core_bytes, parse_rows};
use crate::repo_root;

const BASE: &str =
    "# c\naarch64-unknown-linux-gnu\tthin-cgu16\t1000\naarch64-unknown-linux-gnu\tfat1\t900\n";

#[test]
fn rows_parse_and_comments_are_skipped() {
    let rows = parse_rows(BASE).expect("parses");
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0],
        (
            "aarch64-unknown-linux-gnu".to_owned(),
            "thin-cgu16".to_owned(),
            1000
        )
    );
    assert!(parse_rows("a\tb\n").is_err());
    assert!(parse_rows("a\tb\tx\n").is_err());
}

#[test]
fn equal_size_is_clean() {
    let (findings, warnings) =
        check(BASE, "aarch64-unknown-linux-gnu", "thin-cgu16", 1000).expect("runs");
    assert!(findings.is_empty() && warnings.is_empty());
}

#[test]
fn above_baseline_fails_naming_both() {
    let (findings, _) = check(BASE, "aarch64-unknown-linux-gnu", "thin-cgu16", 1001).expect("runs");
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].contains("1000") && findings[0].contains("1001"));
    assert!(findings[0].contains("a ratchet only goes down"));
}

#[test]
fn below_baseline_warns_to_lower() {
    let (findings, warnings) = check(BASE, "aarch64-unknown-linux-gnu", "fat1", 800).expect("runs");
    assert!(findings.is_empty());
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("lower ci/size/core-bytes.tsv") && w.contains("to 800")),
        "{warnings:?}"
    );
}

#[test]
fn a_target_or_profile_without_a_row_is_an_error() {
    assert!(check(BASE, "x86_64-unknown-linux-gnu", "thin-cgu16", 1).is_err());
    assert!(check(BASE, "aarch64-unknown-linux-gnu", "nope", 1).is_err());
}

fn temp_binary(name: &str, len: usize) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-core-bytes-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("busbar-core");
    std::fs::write(&file, vec![0u8; len]).expect("write");
    file
}

fn args(file: &std::path::Path, profile: &str) -> Vec<String> {
    vec![
        file.display().to_string(),
        "--target".to_owned(),
        "aarch64-unknown-linux-gnu".to_owned(),
        "--profile".to_owned(),
        profile.to_owned(),
    ]
}

#[test]
fn a_file_over_the_committed_row_fails_and_under_it_passes() {
    let text =
        std::fs::read_to_string(repo_root().join("ci/size/core-bytes.tsv")).expect("baseline");
    let seed = parse_rows(&text)
        .expect("parses")
        .into_iter()
        .find(|row| row.0 == "aarch64-unknown-linux-gnu" && row.1 == "thin-cgu16")
        .expect("seed row");
    assert_eq!(seed.2, 86_822_536);
    let over = temp_binary("over", usize::try_from(seed.2).expect("fits") + 1);
    let findings = core_bytes(&repo_root(), &args(&over, "thin-cgu16")).expect("runs");
    assert_eq!(findings.len(), 1, "{findings:?}");
    std::fs::remove_dir_all(over.parent().expect("dir")).ok();
    let under = temp_binary("under", 10);
    assert!(core_bytes(&repo_root(), &args(&under, "thin-cgu16"))
        .expect("runs")
        .is_empty());
    std::fs::remove_dir_all(under.parent().expect("dir")).ok();
}

#[test]
fn missing_arguments_or_file_are_errors() {
    assert!(core_bytes(&repo_root(), &[]).is_err());
    assert!(core_bytes(
        &repo_root(),
        &args(std::path::Path::new("/nonexistent/busbar"), "thin-cgu16")
    )
    .is_err());
}
