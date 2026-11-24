// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The nested-destination resolution ([`plane_serving`]) and its one-server guard

use super::*;

/// The class a requesting plane names.
const CLASS: OpClassId = OpClassId::new("summarize");

/// A declaration keyed `key` serving exactly `served`.
fn decl(key: &'static str, served: &'static [ServedOpClass]) -> PlaneDeclaration {
    PlaneDeclaration {
        key,
        fallback: false,
        config_section: key,
        scope_kinds: &[],
        subject_noun: key,
        admin_noun: key,
        audit_kind: key,
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        billable_classes: &[],
        class_parents: &[],
        fee_units: &[],
        metric_families: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: crate::member_set::MemberSetWords::CORE,
        want_keys: &[],
        served_op_classes: served,
        record_attributes: &[],
    }
}

/// A row serving [`CLASS`] under the display name `Summarizer`.
const SERVES_CLASS: &[ServedOpClass] = &[ServedOpClass {
    op: CLASS,
    name: "Summarizer",
}];

/// A row serving a DIFFERENT class.
const SERVES_OTHER: &[ServedOpClass] = &[ServedOpClass {
    op: OpClassId::new("translate"),
    name: "Translator",
}];

#[test]
fn one_class_has_one_server() {
    let b = decl("beta", SERVES_CLASS);
    let c = decl("gamma", SERVES_CLASS);
    let o = decl("omega", SERVES_OTHER);
    assert_eq!(check_served_op_classes(&[&b, &o]), Ok(()));
    let refused = check_served_op_classes(&[&b, &o, &c]).unwrap_err();
    assert!(
        refused.contains("`gamma`") && refused.contains("`beta`") && refused.contains("summarize"),
        "the refusal names both planes and the class: {refused}"
    );
}

/// A plane keeps exactly the record kinds it declares — the verdict the
#[test]
fn a_plane_declares_the_record_kinds_it_keeps_and_no_other() {
    let keeps = PlaneDeclaration {
        record_kinds: &["task", "task_event"],
        ..decl("keeper", &[])
    };
    assert!(declares_record_kind(&keeps, "task"));
    assert!(declares_record_kind(&keeps, "task_event"));
    assert!(
        !declares_record_kind(&keeps, "call"),
        "another plane's kind"
    );
    assert!(
        !declares_record_kind(&decl("none", &[]), "task"),
        "a plane that keeps none"
    );
}
