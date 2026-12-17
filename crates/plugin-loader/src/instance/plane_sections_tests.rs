// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WP1-GAP-plane-sections r3 (adopted) §2.2, condition B3.

use super::*;

const CORE: [&str; 4] = ["auth", "store", "export", "issuer"];

fn core(key: &str) -> bool {
    CORE.contains(&key)
}

/// Core's rule (`recognizer::section_key`), over this test's core keys.
fn key<'a>(root_term: Option<&'a str>, instance: &'a str) -> &'a str {
    root_term.filter(|term| !core(term)).unwrap_or(instance)
}

#[test]
fn a_plane_answers_to_its_alias_else_its_identity() {
    let sections = plane_sections(
        [
            ("busbar-plane-tools", "tools", None),
            ("acme-plane", "", None),
        ],
        core,
        key,
    )
    .expect("distinct instance names");
    assert_eq!(
        sections.identity_of_section("tools"),
        Some("busbar-plane-tools")
    );
    assert_eq!(
        sections.identity_of_section("acme-plane"),
        Some("acme-plane")
    );
    assert_eq!(
        sections.identity_of_section("busbar-plane-tools"),
        None,
        "an aliased plane answers to its alias only"
    );
    assert_eq!(
        sections.identity_of_section("interactions"),
        None,
        "a dev shape names no plane (rule R)"
    );
    assert_eq!(
        sections.names().collect::<Vec<_>>(),
        ["acme-plane", "tools"]
    );
}

/// DESIGN-REFINE G2: a section is keyed by the root term the plane states; a plane stating none,
/// or a core key, is keyed by its instance name.
#[test]
fn a_planes_section_key_is_its_root_term() {
    let sections = plane_sections(
        [
            ("busbar-plane-models", "models", Some("pools")),
            ("busbar-plane-tools", "tools", Some("store")),
            ("acme-plane", "", None),
        ],
        core,
        key,
    )
    .expect("distinct keys");
    assert_eq!(
        sections.section_keys().collect::<Vec<_>>(),
        [
            ("acme-plane", "acme-plane"),
            ("pools", "models"),
            ("tools", "tools")
        ]
    );
    assert_eq!(
        sections.identity_of_section("models"),
        Some("busbar-plane-models"),
        "the instance name stays the identity's name"
    );
}

#[test]
fn two_planes_stating_one_root_term_are_refused_naming_both() {
    let refused = plane_sections(
        [
            ("one", "tools", Some("tools")),
            ("two", "tools2", Some("tools")),
        ],
        core,
        key,
    )
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the plane images `one` and `two` both answer to the configuration section `tools:`; \
         remove one"
    );
    let against_a_name = plane_sections(
        [("one", "tools", None), ("two", "tools2", Some("tools"))],
        core,
        key,
    )
    .unwrap_err();
    assert!(
        matches!(against_a_name, InstanceNameRefusal::SharedKey { ref key, .. } if key == "tools"),
        "{against_a_name}"
    );
}

#[test]
fn two_planes_answering_one_instance_name_are_refused() {
    let refused = plane_sections(
        [("one", "models", None), ("two", "models", None)],
        core,
        key,
    )
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the plane images `one` and `two` both answer to the instance name `models`; remove one"
    );
}

/// B3: the collision check compares the instance name and labels the field it compared.
#[test]
fn a_plane_named_like_a_core_section_is_refused_naming_the_compared_field() {
    let by_alias = plane_sections([("busbar-plane-x", "store", None)], core, key).unwrap_err();
    assert_eq!(
        by_alias.to_string(),
        "plane `busbar-plane-x`: its alias `store` names a core configuration section; a plane \
         instance may not take a core section's name"
    );
    let by_identity = plane_sections([("auth", "", None)], core, key).unwrap_err();
    assert_eq!(
        by_identity.to_string(),
        "plane `auth`: its identity `auth` names a core configuration section; a plane instance \
         may not take a core section's name"
    );
}
