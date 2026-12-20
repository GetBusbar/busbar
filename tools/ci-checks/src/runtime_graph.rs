// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `runtime-graph` (owner rulings DEPENDENCY HEALTH and PROD vs TEST DEPS, 7 Dec): no shipped graph
//! reaches a crate the owner ruled unmaintained. jsonschema's regex engine, fancy-regex, pins bit-set 0.8
//! and so bit-vec 0.8 (CVE-2026-68510) and has not taken the fix in five months: jsonschema may stay in
//! test code (dev-dependencies, the test harness, build-time utilities) and nowhere else.
//!
//! Shipped are the engine binary (`busbar`), the plugin pack CLI (`busbar-plugin-loader`, feature `pack`),
//! the plugin sdk every plugin image links (`busbar-plugin-sdk`), and the bundled default distribution
//! (`busbar-default`, `dist/default/Cargo.toml`). Their feature-resolved graphs (every feature and target,
//! normal and build edges: what links into a release binary) build none of [`TEST_ONLY`]; dev edges do
//! not count.

use std::collections::BTreeMap;
use std::path::Path;

use super::{cargo_tree_edges, reached, Outcome};

/// The root-workspace packages whose graphs ship.
pub(crate) const SHIPPED: [&str; 3] = ["busbar", "busbar-plugin-loader", "busbar-plugin-sdk"];
/// The bundled default distribution manifest and package, checked alongside [`SHIPPED`].
pub(crate) const SHIPPED_DIST_MANIFEST: &str = "dist/default/Cargo.toml";
pub(crate) const SHIPPED_DIST_PACKAGE: &str = "busbar-default";
/// Crates allowed in test code only.
pub(crate) const TEST_ONLY: [&str; 4] =
    ["jsonschema", "jsonschema-regex", "fancy-regex", "bit-set"];

pub(crate) fn runtime_graph(root: &Path) -> Outcome {
    let mut select = Vec::new();
    for package in SHIPPED {
        select.extend(["--package", package]);
    }
    let tree = cargo_tree_edges(root, &select, "normal,build")?;
    let mut findings = runtime_reached(&tree);
    let dist_tree = cargo_tree_edges(
        root,
        &[
            "--manifest-path",
            SHIPPED_DIST_MANIFEST,
            "--package",
            SHIPPED_DIST_PACKAGE,
        ],
        "normal,build",
    )?;
    findings.extend(
        runtime_reached(&dist_tree)
            .into_iter()
            .map(|finding| format!("dist/default: {finding}")),
    );
    Ok(findings)
}

/// Each test-only crate in a `cargo tree --prefix depth` listing, with the path that reaches it.
pub(crate) fn runtime_reached(tree: &str) -> Vec<String> {
    reached(
        tree,
        &TEST_ONLY,
        "on a shipped (normal or build) edge, where only maintained crates may be",
        &BTreeMap::new(),
    )
    .0
}
