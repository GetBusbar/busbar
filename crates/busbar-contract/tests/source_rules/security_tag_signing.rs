// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SECURITY.md "Supported versions" states how a release is trusted: the `v<V>` git tags are annotated but
//! not signed, release integrity rests on the signed artifacts, and the G-15 `verify-tag` gate is planned,
//! not enforced. A page that claimed signed tags (or an enforced tag gate) would promise a check no release
//! runs.

const SECURITY_MD: &str = include_str!("../../../../SECURITY.md");

/// The "Supported versions" section, with its line breaks folded to single spaces.
fn supported_versions() -> String {
    let start = SECURITY_MD
        .find("## Supported versions")
        .expect("SECURITY.md has a Supported versions section");
    let rest = &SECURITY_MD[start..];
    let end = rest[2..].find("\n## ").map_or(rest.len(), |at| at + 2);
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn security_md_says_tags_are_unsigned_and_integrity_rests_on_the_signed_artifacts() {
    let section = supported_versions();
    for claim in [
        "The git tags `v<V>` are annotated but git tags are not signed",
        "Release integrity rests on those signed artifacts, not on the tag",
        "the G-15 `verify-tag` note",
        "describe a planned tag gate that is not yet enforced",
    ] {
        assert!(
            section.contains(claim),
            "SECURITY.md Supported versions must state: {claim}\n{section}"
        );
    }
    for wrong in [
        "tags are signed",
        "signed tag",
        "signed git tag",
        "signed version tag",
        "gate is enforced",
    ] {
        assert!(
            !section.contains(wrong),
            "SECURITY.md Supported versions must not claim `{wrong}`: no release signs its tag or runs the G-15 gate\n{section}"
        );
    }
}
