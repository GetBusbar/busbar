// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DEPENDENCY HEALTH (owner, 7 Dec 2026; RCGEN-OUT): rcgen rests on yasna, which pins
//! bit-vec 0.9.1 (CVE-2026-68510) and has not taken the fix, so it counts as unmaintained.
//! Neither shipped code nor tests may pull rcgen, yasna, x509-parser, der-parser, asn1-rs, or
//! pem (`cargo tree -e all --target all --locked`). Test certificates are written with `x509-cert`
//! and signed through `busbar-crypto` (`busbar_crypto::testing::cert`). Core alone carries the
//! same check (crates/busbar/tests/release_graph_has_no_rcgen.rs).

use std::path::Path;
use std::process::Command;

/// The crates the distribution graph may not hold, on any edge.
const BANNED: [&str; 6] = [
    "rcgen",
    "yasna",
    "x509-parser",
    "der-parser",
    "asn1-rs",
    "pem",
];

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
            "all",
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
        "a dependency edge brings {reached:?} into the graph of busbar-default:\n{tree}"
    );
}
