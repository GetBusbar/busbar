// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ARCH-E14 red-first (D4): the admin API reports what the planes declared, in kind terms.
//! `/kinds` names each plane's root config term from its own declaration (core holds no list of
//! them), and `/usage` reports counts per declared class, with no token fields of its own.

use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel::plane_driver::registry::PlaneDeclaration;

/// A planted plane declaring `term` as its one root config term.
const fn plane(key: &'static str, term: &'static str) -> PlaneDeclaration {
    PlaneDeclaration {
        key,
        fallback: false,
        config_section: term,
        scope_kinds: &[],
        subject_noun: "member",
        admin_noun: "member",
        audit_kind: "member",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        price_optional: &[],
        billable_classes: &[],
        class_parents: &[],
        fee_units: &[],
        metric_families: &[],
        served_op_classes: &[],
        record_attributes: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
    }
}

/// Five planted planes; the terms are the planes' words, read back, never core's.
static PLANES: [PlaneDeclaration; 5] = [
    plane("planted-one", "pools"),
    plane("planted-two", "tools"),
    plane("planted-three", "agents"),
    plane("planted-four", "decisions"),
    plane("planted-five", "streams"),
];

#[test]
fn kinds_lists_root_terms_from_declarations() {
    let terms: Vec<String> = PLANES
        .iter()
        .map(|decl| {
            crate::v1::json::kinds::plane_facts(decl)["root_term"]
                .as_str()
                .unwrap_or_else(|| panic!("plane {} reports no root_term", decl.key))
                .to_owned()
        })
        .collect();
    assert_eq!(terms, ["pools", "tools", "agents", "decisions", "streams"]);
}

/// E14 (DESIGN-REFINE section 16): discovery lists a linked plane whose section the document does
/// not write as `served: false`, and one it writes as `served: true`.
#[test]
fn an_unopened_plane_is_listed_served_false() {
    use busbar_contract::json::Map;
    for (configured, want) in [(false, false), (true, true)] {
        let mut row = Map::new();
        crate::v1::json::kinds::plane_row_members(&mut row, &PLANES[1], configured);
        assert_eq!(
            row.get(&"root_term").and_then(|v| v.as_str()),
            Some("tools")
        );
        assert_eq!(row.get(&"served").and_then(|v| v.as_bool()), Some(want));
    }
}
