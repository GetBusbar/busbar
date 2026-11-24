// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E18-TURNON: the core boundary scan (rules S1-S11, no allowlist) run over the engine tree itself, with the
//! words taken from `plugins.yaml`. Every finding is printed as rule, file:line, word. It stays red until every
//! ARCH package has landed; a finding is a NEEDS row for the package that owns the file, never an allowlist entry.

use std::process::Command;

#[test]
fn core_tree_has_zero_boundary_findings() {
    let output = Command::new(env!("CARGO_BIN_EXE_busbar-ci-checks"))
        .arg("core-boundary")
        .output()
        .expect("run busbar-ci-checks core-boundary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "core-boundary found violations in the real tree:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("core-boundary: clean"),
        "core-boundary did not report clean:\n{stdout}\n{stderr}"
    );
}

/// INTERFACE-MOVE rows 3, 5, 6 and 7 remove four boundary groups whole, so none of their findings is
/// left in the real tree while the rest of the scan is still red:
/// - G05 (row 3): the pinned llm plane's member-key constants leave `busbar-contract` `section.rs`;
/// - G06a (row 5): the two host-side refusal codes leave the plane ABI module (`plane/codes`);
/// - G09b (row 6): the budget-bucket hook wire field is `member_set`, not the plugin word;
/// - G16 (row 7): the `shapes.tsv` first column is `protocol`, not the plugin word.
#[test]
fn the_interface_move_leaves_no_finding_of_its_four_boundary_groups() {
    let output = Command::new(env!("CARGO_BIN_EXE_busbar-ci-checks"))
        .arg("core-boundary")
        .output()
        .expect("run busbar-ci-checks core-boundary");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // (group, file or module prefix, rule, the words the group's findings name; empty: any word).
    let groups: [(&str, &str, &str, &[&str]); 6] = [
        (
            "G05",
            "crates/busbar-contract/src/section.rs:",
            "(S2 concept-words)",
            &["`llm`", "`pool`", "`pools`", "`model`", "`models`"],
        ),
        (
            "G06a",
            "crates/busbar-contract/src/plane/codes",
            "(S5 abi-kind-neutral)",
            &[],
        ),
        (
            "G09b",
            "crates/busbar-contract/src/hooks.rs:",
            "(S2 concept-words)",
            &["`pool`"],
        ),
        (
            "G09b",
            "crates/busbar-kernel/src/plane_driver/native_hook_bindings.rs:",
            "(S2 concept-words)",
            &["`pool`"],
        ),
        (
            "G09b",
            "crates/busbar-kernel/src/governance/state.rs:",
            "(S2 concept-words)",
            &["`pool`"],
        ),
        (
            "G16",
            "crates/busbar-plugin-test/src/spec.rs:",
            "(S2 concept-words)",
            &["`dialect`", "`dialects`"],
        ),
    ];
    let mut left: Vec<String> = Vec::new();
    for line in text.lines() {
        for (group, prefix, rule, words) in &groups {
            if line.starts_with(prefix)
                && line.contains(rule)
                && (words.is_empty() || words.iter().any(|word| line.contains(word)))
            {
                left.push(format!("{group}: {line}"));
            }
        }
    }
    assert!(
        left.is_empty(),
        "the interface move's boundary groups still have findings:\n{}",
        left.join("\n")
    );
}

/// The root of the engine tree this crate sits in (`tools/ci-checks/../..`).
fn engine_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `declares` is a retired key: the contract-ABI range comes from the signed image and `pack` refuses
/// `--declares-file` (plugin-loader `pack.rs`). No `plugins.yaml` row and no `scripts/ci-product-pins.json`
/// entry may carry it, or it points at a `declares.json` the plugin repos no longer hold.
#[test]
fn plugins_yaml_declares_names_no_retired_file() {
    let root = engine_root();
    let yaml = std::fs::read_to_string(root.join("plugins.yaml")).expect("read plugins.yaml");
    let pins = std::fs::read_to_string(root.join("scripts/ci-product-pins.json"))
        .expect("read scripts/ci-product-pins.json");
    let mut found: Vec<String> = Vec::new();
    for (n, line) in yaml.lines().enumerate() {
        if line.trim_start().starts_with("declares:") {
            found.push(format!("plugins.yaml:{}: {}", n + 1, line.trim()));
        }
    }
    for (n, line) in pins.lines().enumerate() {
        if line.trim_start().starts_with("\"declares\"") {
            found.push(format!(
                "scripts/ci-product-pins.json:{}: {}",
                n + 1,
                line.trim()
            ));
        }
    }
    assert!(
        found.is_empty(),
        "the retired `declares` key is still carried:\n{}",
        found.join("\n")
    );
}
