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

/// `/usage` counts ride in `classes` (the plane's declared units) and rows name a `member`; core
/// serves no token field and no model dimension (D3, D4b; owner, 19 Nov: nothing is locked before
/// 1.6.0 ships).
#[cfg(feature = "openapi-schema")]
#[test]
fn kinds_lists_root_terms_usage_has_no_token_fields() {
    let doc = crate::v1::json::openapi_doc();
    let schemas = &doc["components"]["schemas"];
    let breakdown = &schemas["UsageBreakdown"]["properties"];
    assert!(
        breakdown.get("classes").is_some(),
        "usage reports declared classes"
    );
    for field in [
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_creation",
    ] {
        assert!(
            breakdown.get(field).is_none(),
            "usage still serves the core token field `{field}`"
        );
    }
    assert!(
        schemas.get("ModelUsageView").is_none(),
        "usage still serves a per-model row"
    );
}
