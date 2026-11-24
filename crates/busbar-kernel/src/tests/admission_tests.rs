// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pins the statement-sections check behind plugin admission: every accept and every refusal
//! (its rule and its field), in the order the check reports them, and the `valid` verdict
//! `ConfigurationDeclaration::from_statement` derives from it.

use busbar_contract::abi::mechanism::check::{Fault, Rule};
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::plugin_settings::sugar_words::{
    SECTION_CONSUMED, SECTION_DECLARING, SECTION_REQUIRED, SECTION_SELECTS,
};
use busbar_contract::rendering::{Read, ReadBlob};

use crate::admission::ConfigurationDeclaration;

/// The statement-sections check over plain `(name, flags)` rows.
fn check(sections: &[(&str, u32)]) -> Result<(), Fault> {
    let got = busbar_contract::plugin_settings::sugar_words::check_statement_sections(sections);
    assert_eq!(got, legacy_check(sections), "the legacy check disagrees");
    got
}

/// The legacy check over `door::Section`, kept for one commit to prove the plain check equal.
fn legacy_check(sections: &[(&str, u32)]) -> Result<(), Fault> {
    use busbar_contract::abi::mechanism::{call::AbiStr, check, door::Section};
    let sections: Vec<_> = sections
        .iter()
        .map(|(name, flags)| Section {
            name: AbiStr::over(name.as_bytes()),
            flags: *flags,
            _reserved: 0,
        })
        .collect();
    check::check_statement_sections(&sections)
}

fn refused(rule: Rule, field: &'static str) -> Result<(), Fault> {
    Err(Fault { rule, field })
}

const KNOWN: u32 = SECTION_DECLARING | SECTION_REQUIRED | SECTION_CONSUMED | SECTION_SELECTS;

#[test]
fn sections_that_are_named_with_known_flags_are_accepted() {
    assert_eq!(check(&[]), Ok(()));
    assert_eq!(check(&[("a", 0)]), Ok(()));
    for flags in 0..=KNOWN {
        if flags & !KNOWN != 0 || (flags & SECTION_DECLARING != 0 && flags & SECTION_SELECTS != 0) {
            continue;
        }
        assert_eq!(check(&[("a", flags)]), Ok(()), "flags {flags:#x}");
    }
    assert_eq!(
        check(&[
            ("verb", SECTION_DECLARING | SECTION_REQUIRED),
            ("providers", SECTION_CONSUMED | SECTION_REQUIRED),
            (
                "tools",
                SECTION_CONSUMED | SECTION_REQUIRED | SECTION_SELECTS
            ),
        ]),
        Ok(())
    );
}

#[test]
fn names_are_judged_only_for_presence() {
    // No duplicate, reserved-word, character-set or length rule: any non-empty name passes.
    assert_eq!(check(&[("a", 0), ("a", 0)]), Ok(()));
    assert_eq!(
        check(&[("a", SECTION_DECLARING), ("a", SECTION_CONSUMED)]),
        Ok(())
    );
    for name in [" ", "plugins", "settings", "x.y", "Ünïcode", "\0"] {
        assert_eq!(check(&[(name, 0)]), Ok(()), "{name:?}");
    }
    let long = "n".repeat(100_000);
    assert_eq!(check(&[(long.as_str(), 0)]), Ok(()));
}

#[test]
fn there_is_no_section_count_limit() {
    let names: Vec<String> = (0..10_000).map(|i| format!("s{i}")).collect();
    let mut rows: Vec<(&str, u32)> = names
        .iter()
        .map(|n| (n.as_str(), SECTION_CONSUMED))
        .collect();
    rows[5_000].1 = SECTION_DECLARING;
    assert_eq!(check(&rows), Ok(()));
}

#[test]
fn an_empty_name_is_missing() {
    assert_eq!(check(&[("", 0)]), refused(Rule::Missing, "section.name"));
    assert_eq!(
        check(&[("a", 0), ("", SECTION_CONSUMED)]),
        refused(Rule::Missing, "section.name")
    );
}

#[test]
fn an_unknown_flag_bit_is_an_unknown_code() {
    for bit in (0..32).map(|b| 1u32 << b).filter(|b| b & KNOWN == 0) {
        assert_eq!(
            check(&[("a", bit)]),
            refused(Rule::UnknownCode, "section.flags"),
            "bit {bit:#x}"
        );
        assert_eq!(
            check(&[("a", SECTION_CONSUMED | bit)]),
            refused(Rule::UnknownCode, "section.flags"),
            "bit {bit:#x}"
        );
    }
    assert_eq!(
        check(&[("a", u32::MAX)]),
        refused(Rule::UnknownCode, "section.flags")
    );
}

#[test]
fn declaring_and_selecting_together_is_a_contradiction() {
    assert_eq!(
        check(&[("a", SECTION_DECLARING | SECTION_SELECTS)]),
        refused(Rule::Contradiction, "section.flags")
    );
    assert_eq!(
        check(&[("a", KNOWN)]),
        refused(Rule::Contradiction, "section.flags")
    );
}

#[test]
fn more_than_one_declaring_section_is_not_exactly_one() {
    assert_eq!(
        check(&[("a", SECTION_DECLARING), ("b", SECTION_DECLARING)]),
        refused(Rule::NotExactlyOne, "section.flags")
    );
    assert_eq!(
        check(&[
            ("a", SECTION_DECLARING | SECTION_REQUIRED),
            ("b", SECTION_CONSUMED),
            ("c", SECTION_DECLARING | SECTION_CONSUMED),
        ]),
        refused(Rule::NotExactlyOne, "section.flags")
    );
}

#[test]
fn the_first_refusal_in_order_is_the_one_reported() {
    // Within a section: name, then unknown bits, then the contradiction.
    assert_eq!(
        check(&[("", 1 << 3)]),
        refused(Rule::Missing, "section.name")
    );
    assert_eq!(
        check(&[("", SECTION_DECLARING | SECTION_SELECTS)]),
        refused(Rule::Missing, "section.name")
    );
    assert_eq!(
        check(&[("a", SECTION_DECLARING | SECTION_SELECTS | (1 << 3))]),
        refused(Rule::UnknownCode, "section.flags")
    );
    // Across sections: the first faulty section, in Statement order.
    assert_eq!(
        check(&[("a", 1 << 3), ("", 0)]),
        refused(Rule::UnknownCode, "section.flags")
    );
    assert_eq!(
        check(&[("", 0), ("a", 1 << 3)]),
        refused(Rule::Missing, "section.name")
    );
    // Every section is judged before the declaring count.
    assert_eq!(
        check(&[("a", SECTION_DECLARING), ("b", SECTION_DECLARING), ("", 0),]),
        refused(Rule::Missing, "section.name")
    );
    assert_eq!(
        check(&[
            ("a", SECTION_DECLARING),
            ("b", SECTION_DECLARING),
            ("c", SECTION_DECLARING | SECTION_SELECTS),
        ]),
        refused(Rule::Contradiction, "section.flags")
    );
}

fn statement(kind: KindCode, sections: &[(&str, u32)], claims: &[&str]) -> Read {
    let blob = || ReadBlob {
        fmt: 0,
        flags: 0,
        bytes: Vec::new(),
    };
    Read {
        mechanism_version: 0,
        kind: kind as u32,
        kind_abi: 0,
        max_inflight: 0,
        name: "fixture".into(),
        version: "0.0.0".into(),
        families: Vec::new(),
        diag_ids: Vec::new(),
        kind_tail_size: 0,
        kind_tail: Vec::new(),
        extensions: blob(),
        secret_refs: Vec::new(),
        settings_schema: blob(),
        marks: 0,
        mark_words: Vec::new(),
        rewrites: Vec::new(),
        sections: sections.iter().map(|(n, f)| ((*n).into(), *f)).collect(),
        needs: Vec::new(),
        target_from: String::new(),
        trust_from: String::new(),
        answers: Vec::new(),
        claims: claims.iter().map(|c| (*c).into()).collect(),
        measurement_classes: Vec::new(),
    }
}

fn valid(kind: KindCode, sections: &[(&str, u32)], claims: &[&str]) -> bool {
    let read = statement(kind, sections, claims);
    let declaration = ConfigurationDeclaration::from_statement(&read);
    // The declaration carries the Statement's rows verbatim, valid or not.
    assert_eq!(declaration.sections, read.sections);
    assert_eq!(declaration.claims, read.claims);
    declaration.valid
}

#[test]
fn the_declaration_is_valid_exactly_when_the_sections_check_passes() {
    for kind in KindCode::ALL {
        assert!(valid(kind, &[], &[]), "{kind:?}");
        assert!(valid(kind, &[("verb", SECTION_DECLARING)], &[]), "{kind:?}");
        assert!(valid(kind, &[("a", 0), ("a", 0)], &[]), "{kind:?}");
        assert!(!valid(kind, &[("", 0)], &[]), "{kind:?}");
        assert!(!valid(kind, &[("a", 1 << 3)], &[]), "{kind:?}");
        assert!(
            !valid(
                kind,
                &[("a", SECTION_DECLARING), ("b", SECTION_DECLARING)],
                &[]
            ),
            "{kind:?}"
        );
    }
    assert!(!valid(
        KindCode::Plane,
        &[("a", SECTION_DECLARING | SECTION_SELECTS)],
        &[]
    ));
}

#[test]
fn only_a_plane_may_state_a_selecting_section() {
    for kind in KindCode::ALL {
        assert_eq!(
            valid(kind, &[("a", SECTION_SELECTS)], &[]),
            kind == KindCode::Plane,
            "{kind:?}"
        );
        assert_eq!(
            valid(
                kind,
                &[
                    ("verb", SECTION_DECLARING),
                    ("b", SECTION_CONSUMED | SECTION_SELECTS)
                ],
                &[]
            ),
            kind == KindCode::Plane,
            "{kind:?}"
        );
    }
}

#[test]
fn only_a_transport_may_state_claims_and_each_claim_is_named() {
    for kind in KindCode::ALL {
        assert_eq!(
            valid(kind, &[], &["https"]),
            kind == KindCode::Transport,
            "{kind:?}"
        );
    }
    assert!(valid(KindCode::Transport, &[], &["http", "https", "http"]));
    assert!(valid(KindCode::Transport, &[], &[" "]));
    assert!(!valid(KindCode::Transport, &[], &[""]));
    assert!(!valid(KindCode::Transport, &[], &["https", ""]));
    assert!(!valid(KindCode::Transport, &[("", 0)], &["https"]));
    assert!(!valid(
        KindCode::Transport,
        &[("a", SECTION_SELECTS)],
        &["https"]
    ));
}
