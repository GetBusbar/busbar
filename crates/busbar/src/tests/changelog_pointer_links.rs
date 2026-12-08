// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.6.0 CHANGELOG sentence that points readers at the connection catalog, delegated
//! credentials, architecture, output gates and readiness pages names pages and anchors that exist.

use std::path::PathBuf;

const CHANGELOG_MD: &str = include_str!("../../../../CHANGELOG.md");

/// The GitHub-style anchor of a markdown heading line.
fn slug(heading: &str) -> String {
    heading
        .trim_start_matches('#')
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

#[test]
fn the_changelog_pointer_sentence_links_resolve_to_pages_and_anchors() {
    let line = CHANGELOG_MD
        .lines()
        .find(|l| l.starts_with("- Connections for all five planes are in"))
        .expect("the CHANGELOG carries the pointer sentence");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut checked = 0;
    for part in line.split("](").skip(1) {
        let target = part.split(')').next().expect("a link target");
        let (file, anchor) = match target.split_once('#') {
            Some((file, anchor)) => (file, Some(anchor)),
            None => (target, None),
        };
        let page = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|e| panic!("`{file}` does not read: {e}"));
        if let Some(anchor) = anchor {
            let found = page
                .lines()
                .any(|l| l.starts_with('#') && slug(l) == anchor)
                || page.contains(&format!("id=\"{anchor}\""));
            assert!(found, "`{file}` has no heading or anchor `{anchor}`");
        }
        checked += 1;
    }
    assert_eq!(checked, 5, "the sentence points at five pages");
}
