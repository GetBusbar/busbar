// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RELEASE-ENGINE (designer 2B-console 15:51: the rc is built as the final is built): both shipped binaries,
//! core alone (`busbar`, crates/busbar) and the default distribution (`busbar-default`, dist/default), have an
//! opt-in `release-engine` feature that reaches the loader's release mode (`busbar-plugin-loader/release-engine`),
//! and neither turns it on by default. Asked of Cargo's own resolution of each manifest (`cargo tree`), with
//! and without the feature.

use std::path::Path;
use std::process::Command;

/// The features Cargo resolves for `busbar-plugin-loader` in `package`'s normal graph, with `features`.
fn loader_features(manifest: &str, package: &str, features: &[&str]) -> String {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join(manifest);
    let mut command =
        Command::new(std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into()));
    command
        .args(["tree", "--manifest-path"])
        .arg(&manifest)
        .args([
            "--package",
            package,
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
        "cargo tree {package} --features {features:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("cargo tree prints UTF-8");
    assert!(
        tree.lines()
            .any(|line| line.starts_with("busbar-plugin-loader ")),
        "{package} reaches the loader:\n{tree}"
    );
    tree
}

fn release_mode(tree: &str) -> bool {
    tree.lines()
        .any(|line| line.starts_with("busbar-plugin-loader") && line.contains("release-engine"))
}

#[test]
fn both_binaries_reach_the_loader_s_release_mode_only_when_asked() {
    for (manifest, package) in [
        ("Cargo.toml", "busbar"),
        ("../../dist/default/Cargo.toml", "busbar-default"),
    ] {
        assert!(
            !release_mode(&loader_features(manifest, package, &[])),
            "{package}: a default build is a dev engine"
        );
        assert!(
            release_mode(&loader_features(manifest, package, &["release-engine"])),
            "{package} --features release-engine builds the loader in release mode"
        );
    }
}

/// The mode this test binary's own loader was built in is the one its feature asked for.
#[test]
fn this_build_s_loader_mode_follows_the_feature() {
    use busbar_plugin_sdk::versions::Build;
    let want = if cfg!(feature = "release-engine") {
        Build::Release
    } else {
        Build::Dev
    };
    assert_eq!(busbar_plugin_loader::agree::build(), want);
}
