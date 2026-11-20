// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve (ONE-PATH step 3): the one grant judgement, identical for every plane. A key restricted
//! on one resource kind holds no grant of another kind; an unrestricted key holds every declared
//! kind; an explicit empty grant holds nothing; a kind nobody declared, an empty kind or name, and
//! an admin credential are never approved. The admission walk and the ENTITLE answer both judge
//! through these functions, so the two cannot disagree.

use busbar_contract::records::{AdminGrant, ScopeRef, VirtualKey};

use super::grant::{approves, entitles, holds_kind};

const KIND_A: &str = "kind_a";
const KIND_B: &str = "kind_b";

fn scope(kind: &str, value: &str) -> ScopeRef {
    ScopeRef {
        kind: kind.to_owned(),
        value: value.to_owned(),
    }
}

fn key(allowed_scopes: Option<Vec<ScopeRef>>) -> VirtualKey {
    VirtualKey {
        id: "vk_restricted".to_owned(),
        enabled: true,
        allowed_scopes,
        ..VirtualKey::default()
    }
}

/// The kinds the loaded planes declare in this test: `kind_a` and `kind_b`, nothing else.
fn declared(kind: &str) -> bool {
    kind == KIND_A || kind == KIND_B
}

#[test]
fn a_key_restricted_on_one_kind_is_denied_a_resource_of_another_kind() {
    let restricted = key(Some(vec![scope(KIND_A, "x")]));
    assert!(!approves(&restricted, Some(KIND_B), "y"));
    assert!(
        !approves(&restricted, Some(KIND_B), "x"),
        "the same name under another kind is another resource"
    );
    assert!(!holds_kind(&restricted, KIND_B));
    assert!(!entitles(&restricted, "kind_b:y", declared));
    assert!(!entitles(&restricted, "kind_b:x", declared));
}

#[test]
fn a_key_restricted_on_one_kind_reaches_exactly_its_named_resources() {
    let restricted = key(Some(vec![scope(KIND_A, "x")]));
    assert!(approves(&restricted, Some(KIND_A), "x"));
    assert!(!approves(&restricted, Some(KIND_A), "y"));
    assert!(holds_kind(&restricted, KIND_A));
    assert!(entitles(&restricted, "kind_a:x", declared));
    assert!(!entitles(&restricted, "kind_a:y", declared));
}

#[test]
fn an_unrestricted_key_is_granted_every_declared_kind() {
    let open = key(None);
    assert!(approves(&open, Some(KIND_A), "x"));
    assert!(approves(&open, Some(KIND_B), "y"));
    assert!(approves(&open, None, "y"), "a route that declares no kind");
    assert!(holds_kind(&open, KIND_B));
    assert!(entitles(&open, "kind_b:y", declared));
}

#[test]
fn an_explicit_empty_grant_reaches_nothing() {
    let none = key(Some(Vec::new()));
    assert!(!approves(&none, Some(KIND_A), "x"));
    assert!(!approves(&none, None, "x"));
    assert!(!holds_kind(&none, KIND_A));
    assert!(!entitles(&none, "kind_a:x", declared));
}

#[test]
fn a_kind_nobody_declared_is_denied_even_to_an_unrestricted_key() {
    let open = key(None);
    assert!(!entitles(&open, "kind_c:x", declared));
    let restricted = key(Some(vec![scope("kind_c", "x")]));
    assert!(
        !entitles(&restricted, "kind_c:x", declared),
        "a grant of an undeclared kind is no grant"
    );
}

#[test]
fn a_question_that_names_no_kind_or_no_resource_is_denied() {
    let open = key(None);
    for grant in ["kind_a", ":x", "kind_a:", ""] {
        assert!(!entitles(&open, grant, declared), "{grant:?}");
    }
    assert!(!approves(&open, Some(""), "x"), "an empty kind is no kind");
    assert!(!holds_kind(&open, ""));
}

#[test]
fn a_restricted_key_without_a_kind_declared_by_the_route_is_denied() {
    let restricted = key(Some(vec![scope(KIND_A, "x")]));
    assert!(
        !approves(&restricted, None, "x"),
        "a route that declares no kind admits only an unrestricted key"
    );
}

#[test]
fn an_admin_credential_holds_no_data_plane_grant() {
    let admin = VirtualKey {
        admin: Some(AdminGrant {
            scope: "full".to_owned(),
            verbs: Vec::new(),
        }),
        ..key(None)
    };
    assert!(!approves(&admin, Some(KIND_A), "x"));
    assert!(!approves(&admin, None, "x"));
    assert!(!holds_kind(&admin, KIND_A));
    assert!(!entitles(&admin, "kind_a:x", declared));
}
