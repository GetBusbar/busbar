// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DEPENDENCY HEALTH (owner, 7 Dec 2026): rcgen rests on yasna, which pins bit-vec 0.9.1
//! (CVE-2026-68510) and has not taken the fix, so it counts as unmaintained. Tests may keep it; a
//! shipped build may not. In the graph a release build of the default distribution
//! (`busbar-default`) resolves (normal and build edges, every target platform, default features,
//! `cargo tree -e normal,build`), neither rcgen nor yasna appears. The DTLS session certificate is
//! DER written on `der` and signed by AWS-LC (busbar-crypto-backend dtls.rs). Red: any non-dev edge
//! that reaches either crate, such as the backend's `tls` feature naming rcgen again. Core alone
//! carries the same check (crates/busbar/tests/release_graph_has_no_rcgen.rs).

use std::path::Path;
use std::process::Command;

/// The crates a shipped graph may not hold.
const BANNED: [&str; 2] = ["rcgen", "yasna"];

#[test]
fn release_graph_has_no_rcgen() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let output = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into()))
        .args(["tree", "--manifest-path"])
        .arg(&manifest)
        .args([
            "--package",
            "busbar-default",
            "--edges",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--locked",
        ])
        .output()
        .expect("run cargo tree");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("cargo tree prints UTF-8");
    assert!(
        tree.lines()
            .any(|line| line.starts_with("busbar-crypto-backend ")),
        "the release graph reaches the crypto backend:\n{tree}"
    );
    let reached: Vec<&str> = tree
        .lines()
        .filter(|line| BANNED.iter().any(|c| line.starts_with(&format!("{c} "))))
        .collect();
    assert!(
        reached.is_empty(),
        "a non-dev dependency edge brings {reached:?} into the release graph of busbar-default:\n{tree}"
    );
}
