// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RELEASE-ENGINE, the bundle's half (designer 2B-console 15:51: the rc is built as the final is built): the
//! default distribution (`busbar-default`) has an opt-in `release-engine` feature that reaches the loader's release
//! mode (`busbar-plugin-loader/release-engine`), and does not turn it on by default. Asked of Cargo's own resolution
//! of this manifest (`cargo tree --locked`), with and without the feature. A root test: it runs in the release
//! candidate over the lock the `bundle` job assembled (OWNER RULINGS R5, #25: the engine pipeline never resolves
//! dist/default). The engine's own binary (`busbar`) is held by crates/busbar/tests/release_engine_feature.rs.

use std::path::Path;
use std::process::Command;

/// The features Cargo resolves for `busbar-plugin-loader` in busbar-default's normal graph, with `features`.
fn loader_features(features: &[&str]) -> String {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let mut command =
        Command::new(std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into()));
    command
        .args(["tree", "--manifest-path"])
        .arg(&manifest)
        .args([
            "--package",
            "busbar-default",
            "--edges",
            "normal,build,features",
            "--target",
            "all",
            "--invert",
            "busbar-plugin-loader",
            "--prefix",
            "none",
            "--format",
            "{p} {f}",
            "--no-dedupe",
            "--locked",
        ]);
    if !features.is_empty() {
        command.args(["--features", &features.join(",")]);
    }
    let output = command.output().expect("run cargo tree");
    assert!(
        output.status.success(),
        "cargo tree busbar-default --features {features:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("cargo tree prints UTF-8");
    assert!(
        tree.lines()
            .any(|line| line.starts_with("busbar-plugin-loader ")),
        "busbar-default reaches the loader:\n{tree}"
    );
    tree
}

fn release_mode(tree: &str) -> bool {
    tree.lines()
        .any(|line| line.starts_with("busbar-plugin-loader") && line.contains("release-engine"))
}

#[test]
fn the_default_distribution_reaches_the_loader_s_release_mode_only_when_asked() {
    assert!(
        !release_mode(&loader_features(&[])),
        "busbar-default: a default build is a dev engine"
    );
    assert!(
        release_mode(&loader_features(&["release-engine"])),
        "busbar-default --features release-engine builds the loader in release mode"
    );
}
