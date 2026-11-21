// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE R7/R8: the SDK's default dependency set is unchanged by the opt-in helpers. Every
//! dependency outside the fixed default set is optional, and the helpers' third-party crates are reached only
//! through their own feature, never `default` or `host`.

const MANIFEST: &str = include_str!("../Cargo.toml");

/// The `[section]` body of the manifest, as lines without comments.
fn section(name: &str) -> Vec<&'static str> {
    let head = format!("[{name}]");
    MANIFEST
        .lines()
        .skip_while(|l| l.trim() != head)
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

#[test]
fn the_default_dependency_set_is_unchanged() {
    let required: Vec<&str> = section("dependencies")
        .into_iter()
        .filter(|l| !l.contains("optional = true"))
        .map(|l| l.split([' ', '=']).next().unwrap_or(""))
        .collect();
    assert_eq!(
        required,
        ["busbar-secure", "zerocopy", "busbar-ffi", "zeroize"]
    );
}

#[test]
fn the_helpers_dependencies_stay_behind_their_features() {
    let features = section("features");
    let feature = |name: &str| {
        features
            .iter()
            .find(|l| l.starts_with(&format!("{name} =")))
            .copied()
            .unwrap_or_else(|| panic!("feature {name}"))
    };
    assert_eq!(feature("default"), "default = []");
    for dep in ["hyper", "busbar-json", "serde"] {
        assert!(
            !feature("host").contains(&format!("dep:{dep}")),
            "{dep} is not in host"
        );
    }
    assert!(feature("memio").contains("dep:hyper"));
    assert!(feature("json").contains("dep:busbar-json"));
    for dep in ["hyper", "busbar-json", "serde"] {
        let line = section("dependencies")
            .into_iter()
            .find(|l| l.starts_with(&format!("{dep} =")))
            .unwrap_or_else(|| panic!("dependency {dep}"));
        assert!(line.contains("optional = true"), "{dep} is optional");
    }
}
