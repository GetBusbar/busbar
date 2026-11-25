// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a plane declares about itself: the record kinds it keeps.

use super::*;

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
        price_optional: &[],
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
