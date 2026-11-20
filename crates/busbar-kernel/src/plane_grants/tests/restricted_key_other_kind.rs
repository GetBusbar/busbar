// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve (ONE-PATH step 3): the one grant judgement, identical for every plane. KEY ACCESS IS
//! DENY BY DEFAULT (ARCH-DECISIONS 7): a key or role binding reaches only the kinds it is granted;
//! per kind a list is those items, `["*"]` all, `[]` or absent none; a key with no `allowed_*`
//! reaches nothing, and a kind installed later is reachable by no existing key. The admission walk
//! and the ENTITLE answer both judge through these functions, so the two cannot disagree. The
//! kinds are stub planes' (`zed`, `yak`): core names none.

use busbar_contract::records::{AdminGrant, ScopeRef, VirtualKey};

use super::grant::{approves, entitles, holds_kind, union, well_formed, Grants};

const ZED: &str = "zed";
const YAK: &str = "yak";

fn scope(kind: &str, value: &str) -> ScopeRef {
    ScopeRef {
        kind: kind.to_owned(),
        value: value.to_owned(),
    }
}

fn key(allowed_scopes: Option<Vec<ScopeRef>>) -> VirtualKey {
    VirtualKey {
        id: "vk_scoped".to_owned(),
        enabled: true,
        allowed_scopes,
        ..VirtualKey::default()
    }
}

/// The kinds the loaded stub planes declare: `zed` and `yak`, nothing else.
fn declared(kind: &str) -> bool {
    kind == ZED || kind == YAK
}

/// Deny by default: a key that states no grant at all reaches nothing of any kind.
#[test]
fn a_key_with_no_grant_lists_reaches_nothing() {
    let bare = key(None);
    assert!(!approves(&bare, Some(ZED), "x"));
    assert!(!approves(&bare, Some(YAK), "y"));
    assert!(!approves(&bare, None, "y"), "a route that declares no kind");
    assert!(!holds_kind(&bare, ZED));
    assert!(!holds_kind(&bare, YAK));
    assert!(!entitles(&bare, "zed:x", declared));
    assert!(!entitles(&bare, "yak:y", declared));
}

/// N06c/N06d: a key granted one kind is refused an item of a kind it is not granted.
#[test]
fn a_key_granted_one_kind_is_refused_an_item_of_another_kind() {
    let granted = key(Some(vec![scope(ZED, "x")]));
    assert!(!approves(&granted, Some(YAK), "y"));
    assert!(
        !approves(&granted, Some(YAK), "x"),
        "the same name under another kind is another item"
    );
    assert!(!holds_kind(&granted, YAK));
    assert!(!entitles(&granted, "yak:y", declared));
    assert!(!entitles(&granted, "yak:x", declared));
}

#[test]
fn a_key_granted_one_kind_reaches_exactly_its_listed_items() {
    let granted = key(Some(vec![scope(ZED, "x")]));
    assert!(approves(&granted, Some(ZED), "x"));
    assert!(!approves(&granted, Some(ZED), "y"));
    assert!(holds_kind(&granted, ZED));
    assert!(entitles(&granted, "zed:x", declared));
    assert!(!entitles(&granted, "zed:y", declared));
}

#[test]
fn a_wildcard_reaches_every_item_of_its_kind_only() {
    let granted = key(Some(vec![scope(ZED, "x"), scope(YAK, "*")]));
    assert!(approves(&granted, Some(YAK), "y"));
    assert!(approves(&granted, Some(YAK), "anything"));
    assert!(holds_kind(&granted, YAK));
    assert!(entitles(&granted, "yak:y", declared));
    assert!(approves(&granted, Some(ZED), "x"));
    assert!(
        !approves(&granted, Some(ZED), "y"),
        "the wildcard of one kind widens no other kind"
    );
}

#[test]
fn every_kind_granted_all_reaches_every_declared_item() {
    let all = key(Some(vec![scope(ZED, "*"), scope(YAK, "*")]));
    assert!(approves(&all, Some(ZED), "x"));
    assert!(approves(&all, Some(YAK), "y"));
    assert!(entitles(&all, "zed:x", declared));
    assert!(entitles(&all, "yak:y", declared));
    assert!(
        !approves(&all, None, "x"),
        "a route that declares no kind approves no key"
    );
}

#[test]
fn an_explicit_empty_list_reaches_nothing() {
    let none = key(Some(Vec::new()));
    assert!(!approves(&none, Some(ZED), "x"));
    assert!(!approves(&none, Some(YAK), "y"));
    assert!(!approves(&none, None, "x"));
    assert!(!holds_kind(&none, ZED));
    assert!(!entitles(&none, "zed:x", declared));
}

#[test]
fn a_wildcard_beside_a_name_is_invalid_and_grants_nothing_of_its_kind() {
    let mixed = vec![scope(YAK, "*"), scope(YAK, "a"), scope(ZED, "x")];
    assert!(!well_formed(&mixed));
    assert!(well_formed(&[scope(YAK, "*"), scope(ZED, "x")]));
    assert!(well_formed(&[scope(YAK, "a"), scope(YAK, "b")]));
    let granted = key(Some(mixed));
    assert!(!approves(&granted, Some(YAK), "a"));
    assert!(!approves(&granted, Some(YAK), "b"));
    assert!(!holds_kind(&granted, YAK));
    assert!(
        approves(&granted, Some(ZED), "x"),
        "a malformed kind takes nothing from another"
    );
}

/// A role that states no grant adds nothing to the union: it never widens it.
#[test]
fn a_role_with_no_grant_lists_adds_nothing_to_the_union() {
    let zed_x = vec![scope(ZED, "x")];
    let joined = union([Some(zed_x.as_slice()), None]);
    let grants = Grants::stated(Some(joined.as_slice()));
    assert!(grants.permits(ZED, "x"));
    assert!(!grants.permits(YAK, "y"));
    assert!(union([None, None]).is_empty());
}

#[test]
fn the_union_of_roles_is_per_kind() {
    let zed_x = vec![scope(ZED, "x")];
    let yak_y = vec![scope(YAK, "y")];
    let yak_all = vec![scope(YAK, "*")];
    let joined = union([Some(zed_x.as_slice()), Some(yak_y.as_slice())]);
    let grants = Grants::stated(Some(joined.as_slice()));
    assert!(grants.permits(ZED, "x"));
    assert!(grants.permits(YAK, "y"));
    assert!(!grants.permits(YAK, "z"));
    let joined = union([
        Some(yak_y.as_slice()),
        Some(yak_all.as_slice()),
        Some(zed_x.as_slice()),
    ]);
    assert!(well_formed(&joined), "a wildcard stands alone in the union");
    let grants = Grants::stated(Some(joined.as_slice()));
    assert!(grants.permits(YAK, "z"));
    assert!(!grants.permits(ZED, "y"));
    let joined = union([Some(&[][..]), Some(zed_x.as_slice())]);
    assert!(!Grants::stated(Some(joined.as_slice())).permits(YAK, "y"));
}

/// A kind a plane declares after the key was written is reachable by no existing key.
#[test]
fn a_kind_declared_after_the_key_is_reachable_by_no_existing_key() {
    let later = |kind: &str| declared(kind) || kind == "newkind";
    let all = key(Some(vec![scope(ZED, "*"), scope(YAK, "*")]));
    assert!(!entitles(&all, "newkind:x", later));
    assert!(!approves(&all, Some("newkind"), "x"));
    assert!(!entitles(&key(None), "newkind:x", later));
    assert!(!entitles(&key(Some(Vec::new())), "newkind:x", later));
}

#[test]
fn a_kind_nobody_declared_is_refused_even_to_a_key_granted_it() {
    let granted = key(Some(vec![scope("kind_c", "x"), scope("kind_c", "*")]));
    assert!(!entitles(&granted, "kind_c:x", declared));
    let granted = key(Some(vec![scope("kind_c", "x")]));
    assert!(
        !entitles(&granted, "kind_c:x", declared),
        "a grant of an undeclared kind is no grant"
    );
}

#[test]
fn a_question_that_names_no_kind_or_no_item_is_refused() {
    let all = key(Some(vec![scope(ZED, "*")]));
    for grant in ["zed", ":x", "zed:", ""] {
        assert!(!entitles(&all, grant, declared), "{grant:?}");
    }
    assert!(!approves(&all, Some(""), "x"), "an empty kind is no kind");
    assert!(!holds_kind(&all, ""));
}

#[test]
fn an_admin_credential_holds_no_data_plane_grant() {
    let admin = VirtualKey {
        admin: Some(AdminGrant {
            scope: "full".to_owned(),
            verbs: Vec::new(),
        }),
        ..key(Some(vec![scope(ZED, "*")]))
    };
    assert!(!approves(&admin, Some(ZED), "x"));
    assert!(!approves(&admin, None, "x"));
    assert!(!holds_kind(&admin, ZED));
    assert!(!entitles(&admin, "zed:x", declared));
}

/// Stub plane declarations, `(root term, scope kinds)`, as the registry states them: a pool plane
/// whose kind is singular, a decisions plane whose kind is its root term, a stream plane whose
/// kind is neither, and an agent plane.
const PLANES: [(&str, &[&str]); 4] = [
    ("pools", &["pool"]),
    ("decisions", &["decisions"]),
    ("streams", &["streaming"]),
    ("agents", &["agent"]),
];

/// The grant name is `allowed_<root term>` exactly as the plane declares it: never a kind with an
/// `s` appended (R30: `allowed_decisionss`, `allowed_streamss`).
#[test]
fn a_grant_field_is_allowed_and_the_root_term_never_pluralised() {
    use super::grant::grant_field_in;
    assert_eq!(
        grant_field_in(PLANES, "decisions").as_deref(),
        Some("allowed_decisions")
    );
    assert_eq!(
        grant_field_in(PLANES, "streaming").as_deref(),
        Some("allowed_streams")
    );
    assert_eq!(
        grant_field_in(PLANES, "pool").as_deref(),
        Some("allowed_pools")
    );
    assert_eq!(
        grant_field_in(PLANES, "agent").as_deref(),
        Some("allowed_agents")
    );
    assert_eq!(
        grant_field_in(PLANES, "undeclared"),
        None,
        "a kind no plane declares has no grant field"
    );
}

#[test]
fn a_grant_field_names_back_the_kind_its_plane_declares() {
    use super::grant::grant_kind_in;
    assert_eq!(
        grant_kind_in(PLANES, "allowed_decisions"),
        Some("decisions")
    );
    assert_eq!(grant_kind_in(PLANES, "allowed_streams"), Some("streaming"));
    assert_eq!(grant_kind_in(PLANES, "allowed_pools"), Some("pool"));
    for field in [
        "allowed_decisionss",
        "allowed_streamss",
        "allowed_streamings",
        "allowed_",
        "decisions",
        "allowed_nothing",
    ] {
        assert_eq!(grant_kind_in(PLANES, field), None, "{field}");
    }
}
