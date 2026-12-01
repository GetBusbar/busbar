// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine holds no plane claims (owner ruling #14, 30 Nov: "each plane declares its own claims
//! in its own repo"). What a plane supports is its own `features.toml` (busbar.plane.features/1) and
//! the suites that judge it are its own `testing/conformance/suites.tsv`, both in the plane's
//! repository and read by the plane's pipeline. The engine's conformance catalog
//! (`conformance/registry.toml`, `conformance/ci-coverage.json`) names no plane, no plane suite and
//! no plane repository, and the engine carries no plane declaration of its own.

use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

const PLANE_REPO: &str = "GetBusbar/busbar-plane-";

#[test]
fn the_registry_names_no_plane_and_no_plane_suite() {
    let registry = read("conformance/registry.toml");
    let offending: Vec<&str> = registry
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter(|l| l.starts_with("plane =") || l.starts_with("plane=") || l.contains(PLANE_REPO))
        .collect();
    assert!(
        offending.is_empty(),
        "conformance/registry.toml holds plane claims (they belong in each plane's features.toml): {offending:?}"
    );
    // Nor a plane declaration or case mapping of its own anywhere the release tooling would look.
    for rel in [
        "features.toml",
        "conformance/features.toml",
        "conformance/feature-cases",
    ] {
        assert!(
            !root().join(rel).exists(),
            "{rel}: a plane claim declaration or mapping in the engine tree"
        );
    }
}

#[test]
fn the_ci_coverage_catalog_registers_no_plane_suite() {
    let coverage = read("conformance/ci-coverage.json");
    let offending: Vec<&str> = coverage
        .lines()
        .map(str::trim)
        .filter(|l| l.contains(PLANE_REPO))
        .collect();
    assert!(
        offending.is_empty(),
        "conformance/ci-coverage.json registers plane suites (each plane lists its own in testing/conformance/suites.tsv): {offending:?}"
    );
}
