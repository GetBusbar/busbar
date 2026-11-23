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
