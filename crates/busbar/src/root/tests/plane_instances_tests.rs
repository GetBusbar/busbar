// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LAW 7 at the plane instances (ONE-PATH.md:26-28, DESIGN-REFINE section 16): an admitted plane
//! image whose section the document does not write is not opened; writing the section, empty
//! included, is serving it. No `enabled` word exists.

use std::collections::BTreeMap;

use busbar_contract::yaml::Value;
use busbar_kernel::config::Grammar;

use super::{plane_instances, PlaneImage};

fn image(identity: &str, alias: &str) -> PlaneImage {
    PlaneImage {
        identity: identity.to_owned(),
        alias: alias.to_owned(),
    }
}

fn section(text: &str) -> Value {
    busbar_contract::yaml::from_str::<Value>(text).expect("the section parses")
}

/// No section, no plane: the image stays admitted, but no instance is made for it, so nothing
/// opens, routes, ticks or logs for it. The plane whose section is written is the one instance.
#[test]
fn an_image_with_no_section_makes_no_instance() {
    let sections = BTreeMap::from([("alpha", section("canonical_uri: https://tools.example\n"))]);
    let planes = plane_instances(
        &[
            image("busbar-plane-alpha", "alpha"),
            image("busbar-plane-beta", "beta"),
            image("busbar-plane-x", ""),
        ],
        &sections,
        &Default::default(),
        &Grammar::empty(),
    )
    .expect("the instances");
    assert_eq!(
        planes
            .iter()
            .map(|plane| (plane.identity.as_str(), plane.name.as_str()))
            .collect::<Vec<_>>(),
        [("busbar-plane-alpha", "alpha")],
        "only the plane whose section the document writes is an instance"
    );
    assert!(
        plane_instances(
            &[image("busbar-plane-beta", "beta")],
            &BTreeMap::new(),
            &Default::default(),
            &Grammar::empty()
        )
        .expect("a document with no plane section")
        .is_empty(),
        "a document that writes no plane section opens no plane"
    );
}

/// A present section opens its plane even when it states nothing: `tools: {}` serves the plane at
/// its defaults, and the plane is handed exactly that empty block.
#[test]
fn an_empty_section_opens_it() {
    let sections = BTreeMap::from([("alpha", section("{}\n"))]);
    let planes = plane_instances(
        &[
            image("busbar-plane-alpha", "alpha"),
            image("busbar-plane-beta", "beta"),
        ],
        &sections,
        &Default::default(),
        &Grammar::empty(),
    )
    .expect("the instances");
    assert_eq!(planes.len(), 1, "the empty section opens its plane alone");
    assert_eq!(
        (planes[0].name.as_str(), planes[0].config.as_slice()),
        ("alpha", &b"{}"[..])
    );
}

/// Two images answering one instance name are refused whether or not the document writes that
/// section: the refusal is about the images, not the document.
#[test]
fn two_images_on_one_name_are_refused_with_no_section_written() {
    let refusal = plane_instances(
        &[
            image("busbar-plane-a", "dup"),
            image("busbar-plane-b", "dup"),
        ],
        &BTreeMap::new(),
        &Default::default(),
        &Grammar::empty(),
    )
    .err()
    .expect("one instance name, two images");
    assert!(
        refusal.contains("`busbar-plane-a`") && refusal.contains("`busbar-plane-b`"),
        "{refusal}"
    );
}

/// G:18 (DESIGN-REFINE section 16): a plane refusing its section is reported with 1.5.5's text
/// and the position of the section's own key in the file, the key written at the document's top.
#[test]
fn a_refused_section_is_reported_at_its_key() {
    let text = "providers: {}\nstore:\n  module: x\nalpha:\n  tools: 3\n";
    assert_eq!(
        super::section_refusal(text, "alpha", "tools: expected a map"),
        "config.yaml: invalid YAML: alpha: tools: expected a map at line 4 column 1"
    );
    let indented = "'pools':\n  a: 1\n";
    assert_eq!(
        super::section_refusal(indented, "pools", "why"),
        "config.yaml: invalid YAML: pools: why at line 1 column 1"
    );
    assert_eq!(
        super::section_refusal("a: 1\n", "alpha", "why"),
        "config.yaml: invalid YAML: alpha: why",
        "a key the file does not write is named without a position"
    );
}

/// `--stdio` picks its plane only among the planes that open: an image whose section the
/// document does not write is not one of them, however it is linked.
#[test]
fn stdio_picks_only_among_the_planes_that_open() {
    let sections = BTreeMap::from([("alpha", section("{}\n"))]);
    let planes = [
        image("busbar-plane-alpha", "alpha"),
        image("busbar-plane-beta", "beta"),
        image("busbar-plane-x", ""),
    ];
    assert_eq!(
        super::written_planes(&planes, &sections)
            .iter()
            .map(|plane| plane.identity.as_str())
            .collect::<Vec<_>>(),
        ["busbar-plane-alpha"]
    );
    assert!(super::written_planes(&planes, &BTreeMap::new()).is_empty());
}
