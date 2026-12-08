// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ABI LOCK's BASE identity (W-ABI-LOCK v2.1, R1): the sdk's canonical sections (`include/busbar/`) against
//! the frozen base (`crates/busbar-plugin-sdk/abi/base/`, owner-locked). A kind's BASE section never changes in
//! its major; the generic section only grows, with a higher core minor; a missing or new section is a major.
//! `.added` changes are reported, not refused (the revision gate is in report mode). The fixtures below hold each
//! class; the last test holds the tree.

use std::path::{Path, PathBuf};

use busbar_abi_canon::classify::{classify, sections_in_dir};
use busbar_abi_canon::Section;

fn sec(name: &str, text: &str) -> Section {
    Section {
        name: name.to_owned(),
        text: text.to_owned(),
    }
}

/// A generic section at core `2.minor` with `extra` lines after the frozen ones.
fn generic(minor: u32, extra: &str) -> Section {
    sec(
        "generic",
        &format!(
            "#define BBC_GENERIC_CORE ((uint32_t)0x2u)\n#define BBC_GENERIC_CORE_MINOR ((uint32_t)0x{minor:x}u)\n\
             #define BBC_GENERIC_NEED_FLAG_REC_GET ((uint32_t)0x1u)\n{extra}"
        ),
    )
}

fn base() -> Vec<Section> {
    vec![
        generic(0, ""),
        sec("store", "#define BBC_STORE_TAG_A ((uint16_t)0x0100u)\n"),
        sec(
            "store.added",
            "#define BBC_STORE_TAG_B ((uint16_t)0x0101u)\n",
        ),
    ]
}

fn with(name: &str, section: Section) -> Vec<Section> {
    base()
        .into_iter()
        .map(|s| if s.name == name { section.clone() } else { s })
        .collect()
}

#[test]
fn an_unchanged_contract_has_no_finding() {
    let verdict = classify(&base(), &base());
    assert!(verdict.findings.is_empty(), "{:?}", verdict.findings);
}

#[test]
fn a_changed_kind_base_line_is_a_major() {
    let head = with(
        "store",
        sec("store", "#define BBC_STORE_TAG_A ((uint16_t)0x0102u)\n"),
    );
    let verdict = classify(&base(), &head);
    assert!(
        verdict.findings.iter().any(|f| f.starts_with("store:")),
        "a kind's BASE edit is a major: {verdict:?}"
    );
}

#[test]
fn a_kind_base_addition_is_a_major() {
    let head = with(
        "store",
        sec(
            "store",
            "#define BBC_STORE_TAG_A ((uint16_t)0x0100u)\n#define BBC_STORE_TAG_C ((uint16_t)0x0103u)\n",
        ),
    );
    let verdict = classify(&base(), &head);
    assert!(
        verdict.findings.iter().any(|f| f.starts_with("store:")),
        "a kind grows only through its .added section: {verdict:?}"
    );
}

#[test]
fn a_removed_section_is_a_major() {
    let head: Vec<Section> = base().into_iter().filter(|s| s.name != "store").collect();
    let verdict = classify(&base(), &head);
    assert!(
        verdict.findings.iter().any(|f| f.starts_with("store:")),
        "{verdict:?}"
    );
}

#[test]
fn a_new_section_is_a_major() {
    let mut head = base();
    head.push(sec(
        "relay",
        "#define BBC_RELAY_TAG_A ((uint16_t)0x0100u)\n",
    ));
    let verdict = classify(&base(), &head);
    assert!(
        verdict.findings.iter().any(|f| f.starts_with("relay:")),
        "{verdict:?}"
    );
}

/// The H-MCP-AUTHZ shape: generic.h grew (REC_SEALED) and the core minor did not move.
#[test]
fn a_generic_addition_without_a_minor_bump_is_refused() {
    let head = with(
        "generic",
        generic(
            0,
            "#define BBC_GENERIC_NEED_FLAG_REC_SEALED ((uint32_t)0x8u)\n",
        ),
    );
    let verdict = classify(&base(), &head);
    assert!(
        verdict.findings.iter().any(|f| f.starts_with("generic:")),
        "an addition to generic is core 2.1, never 2.0 grown: {verdict:?}"
    );
}

#[test]
fn a_generic_addition_with_a_minor_bump_is_additive() {
    let head = with(
        "generic",
        generic(
            1,
            "#define BBC_GENERIC_NEED_FLAG_REC_SEALED ((uint32_t)0x8u)\n",
        ),
    );
    let verdict = classify(&base(), &head);
    assert!(verdict.findings.is_empty(), "{verdict:?}");
    assert!(
        verdict.report.iter().any(|r| r.contains("generic 2.1")),
        "the addition is reported as core 2.1: {verdict:?}"
    );
}

#[test]
fn a_changed_generic_line_is_a_major_even_with_a_minor_bump() {
    let head = with(
        "generic",
        sec(
            "generic",
            "#define BBC_GENERIC_CORE ((uint32_t)0x2u)\n#define BBC_GENERIC_CORE_MINOR ((uint32_t)0x1u)\n\
             #define BBC_GENERIC_NEED_FLAG_REC_GET ((uint32_t)0x9u)\n",
        ),
    );
    let verdict = classify(&base(), &head);
    assert!(
        verdict.findings.iter().any(|f| f.starts_with("generic:")),
        "{verdict:?}"
    );
}

#[test]
fn a_lower_core_minor_is_refused() {
    let base = with("generic", generic(2, ""));
    let head = with("generic", generic(1, ""));
    let verdict = classify(&base, &head);
    assert!(
        verdict.findings.iter().any(|f| f.starts_with("generic:")),
        "{verdict:?}"
    );
}

#[test]
fn an_added_section_change_is_reported_not_refused() {
    let head = with(
        "store.added",
        sec(
            "store.added",
            "#define BBC_STORE_TAG_D ((uint16_t)0x0104u)\n",
        ),
    );
    let verdict = classify(&base(), &head);
    assert!(verdict.findings.is_empty(), "{verdict:?}");
    assert!(
        verdict.report.iter().any(|r| r.starts_with("store.added:")),
        "a dropped closed line is reported (revision gate in report mode): {verdict:?}"
    );
}

fn sdk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/busbar-plugin-sdk")
}

/// The tree: today's sections against the frozen base. A finding here is a major: it lands only with the owner's
/// `abi-major` approval, together with a new frozen base.
#[test]
fn the_tree_keeps_every_frozen_base_section() {
    let base = sections_in_dir(&sdk().join("abi/base")).expect("the frozen base reads");
    let head = sections_in_dir(&sdk().join("include/busbar")).expect("the sections read");
    assert_eq!(
        base.len(),
        15,
        "the frozen base holds generic, 7 kinds and 7 .added sections"
    );
    let verdict = classify(&base, &head);
    for line in &verdict.report {
        println!("abi-lock report: {line}");
    }
    assert!(
        verdict.findings.is_empty(),
        "the plugin ABI's BASE moved (a major needs the owner's abi-major approval):\n{}",
        verdict.findings.join("\n")
    );
}
