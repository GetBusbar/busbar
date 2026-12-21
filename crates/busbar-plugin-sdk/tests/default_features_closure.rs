// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the SDK's default dependency closure stays fixed (`busbar-ffi`, `zerocopy`, `zeroize`)
//! and opt-in helper dependencies remain strictly feature-gated.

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
    assert_eq!(required, ["busbar-ffi", "zerocopy", "zeroize"]);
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
    for dep in ["hyper", "serde_json", "serde"] {
        assert!(
            !feature("host").contains(&format!("dep:{dep}")),
            "{dep} is not in host"
        );
    }
    assert!(feature("memio").contains("dep:hyper"));
    assert!(feature("json").contains("dep:serde_json"));
    for dep in ["hyper", "serde_json", "serde"] {
        let line = section("dependencies")
            .into_iter()
            .find(|l| l.starts_with(&format!("{dep} =")))
            .unwrap_or_else(|| panic!("dependency {dep}"));
        assert!(line.contains("optional = true"), "{dep} is optional");
    }
}

/// S2: the codec helper (`codec`) reaches its one third-party crate, base64, only through its own feature,
/// and pulls nothing of `host` with it.
#[test]
fn the_codec_helper_stays_behind_its_feature() {
    let features = section("features");
    let codec = features
        .iter()
        .find(|l| l.starts_with("codec ="))
        .copied()
        .unwrap_or_else(|| panic!("feature codec"));
    assert_eq!(codec, r#"codec = ["dep:base64"]"#);
}

/// S5, S6: `date` and `http1` are plain modules: their features add no dependency and sit in neither
/// `default` nor `host`.
#[test]
fn the_dependency_free_helpers_stay_behind_their_features() {
    let features = section("features");
    for name in ["date", "http1"] {
        let line = features
            .iter()
            .find(|l| l.starts_with(&format!("{name} =")))
            .copied()
            .unwrap_or_else(|| panic!("feature {name}"));
        assert_eq!(line, format!("{name} = []"));
    }
}
