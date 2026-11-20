// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve (ONE-PATH step 3, GRANT-SCOPE): the one grant judgement, identical for every plane.
//! A grant that states no `allowed_<kind>s` is unscoped and reaches everything; a grant that
//! states any is scoped, and per kind a list is those items, `["*"]` all, `[]` none and an
//! unstated kind none. The admission walk and the ENTITLE answer both judge through these
//! functions, so the two cannot disagree. The kinds are stub planes' (`zed`, `yak`): core names
//! none.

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

/// N06c/N06d: a key scoped on one kind is refused an item of a kind it does not state.
#[test]
fn a_key_scoped_on_one_kind_is_refused_an_item_of_another_kind() {
    let scoped = key(Some(vec![scope(ZED, "x")]));
    assert!(!approves(&scoped, Some(YAK), "y"));
    assert!(
        !approves(&scoped, Some(YAK), "x"),
        "the same name under another kind is another item"
    );
    assert!(!holds_kind(&scoped, YAK));
    assert!(!entitles(&scoped, "yak:y", declared));
    assert!(!entitles(&scoped, "yak:x", declared));
}

#[test]
fn a_key_scoped_on_one_kind_reaches_exactly_its_listed_items() {
    let scoped = key(Some(vec![scope(ZED, "x")]));
    assert!(approves(&scoped, Some(ZED), "x"));
    assert!(!approves(&scoped, Some(ZED), "y"));
    assert!(holds_kind(&scoped, ZED));
    assert!(entitles(&scoped, "zed:x", declared));
    assert!(!entitles(&scoped, "zed:y", declared));
}

#[test]
fn an_unscoped_key_reaches_every_item_of_every_declared_kind() {
    let open = key(None);
    assert!(approves(&open, Some(ZED), "x"));
    assert!(approves(&open, Some(YAK), "y"));
    assert!(approves(&open, None, "y"), "a route that declares no kind");
    assert!(holds_kind(&open, YAK));
    assert!(entitles(&open, "yak:y", declared));
    assert!(entitles(&open, "zed:x", declared));
}

#[test]
fn a_wildcard_reaches_every_item_of_its_kind_only() {
    let scoped = key(Some(vec![scope(ZED, "x"), scope(YAK, "*")]));
    assert!(approves(&scoped, Some(YAK), "y"));
    assert!(approves(&scoped, Some(YAK), "anything"));
    assert!(entitles(&scoped, "yak:y", declared));
    assert!(approves(&scoped, Some(ZED), "x"));
    assert!(
        !approves(&scoped, Some(ZED), "y"),
        "the wildcard of one kind widens no other kind"
    );
}

#[test]
fn an_explicit_empty_list_reaches_nothing_of_its_kind() {
    let scoped = key(Some(vec![scope(ZED, "x")]));
    // `yak: []` states no member: the grant is scoped and yak reaches nothing.
    assert!(!approves(&scoped, Some(YAK), "y"));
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
    let scoped = key(Some(mixed));
    assert!(!approves(&scoped, Some(YAK), "a"));
    assert!(!approves(&scoped, Some(YAK), "b"));
    assert!(!holds_kind(&scoped, YAK));
    assert!(
        approves(&scoped, Some(ZED), "x"),
        "a malformed kind takes nothing from another"
    );
}

#[test]
fn the_union_of_a_scoped_and_an_unscoped_role_reaches_everything() {
    let zed_only = vec![scope(ZED, "x")];
    let joined = union([Some(zed_only.as_slice()), None]);
    assert!(joined.is_none(), "an unscoped role widens the union to all");
    assert!(Grants::stated(joined.as_deref()).permits(YAK, "y"));
}

#[test]
fn the_union_of_scoped_roles_is_per_kind() {
    let zed_x = vec![scope(ZED, "x")];
    let yak_y = vec![scope(YAK, "y")];
    let yak_all = vec![scope(YAK, "*")];
    let joined = union([Some(zed_x.as_slice()), Some(yak_y.as_slice())]);
    let grants = Grants::stated(joined.as_deref());
    assert!(grants.permits(ZED, "x"));
    assert!(grants.permits(YAK, "y"));
    assert!(!grants.permits(YAK, "z"));
    let joined = union([
        Some(yak_y.as_slice()),
        Some(yak_all.as_slice()),
        Some(zed_x.as_slice()),
    ]);
    let joined = joined.expect("every role is scoped");
    assert!(well_formed(&joined), "a wildcard stands alone in the union");
    let grants = Grants::stated(Some(joined.as_slice()));
    assert!(grants.permits(YAK, "z"));
    assert!(!grants.permits(ZED, "y"));
    let none = union([Some(&[][..]), Some(zed_x.as_slice())]);
    assert!(!Grants::stated(none.as_deref()).permits(YAK, "y"));
}

/// A kind a plane declares after the grant was written is reachable by unscoped grants only.
#[test]
fn a_kind_declared_after_the_grant_reaches_only_unscoped_grants() {
    let later = |kind: &str| declared(kind) || kind == "newkind";
    let scoped = key(Some(vec![scope(ZED, "*"), scope(YAK, "*")]));
    assert!(!entitles(&scoped, "newkind:x", later));
    assert!(!approves(&scoped, Some("newkind"), "x"));
    assert!(entitles(&key(None), "newkind:x", later));
}

#[test]
fn a_kind_nobody_declared_is_refused_even_to_an_unscoped_key() {
    assert!(!entitles(&key(None), "kind_c:x", declared));
    let scoped = key(Some(vec![scope("kind_c", "x")]));
    assert!(
        !entitles(&scoped, "kind_c:x", declared),
        "a grant of an undeclared kind is no grant"
    );
}

#[test]
fn a_question_that_names_no_kind_or_no_item_is_refused() {
    let open = key(None);
    for grant in ["zed", ":x", "zed:", ""] {
        assert!(!entitles(&open, grant, declared), "{grant:?}");
    }
    assert!(!approves(&open, Some(""), "x"), "an empty kind is no kind");
    assert!(!holds_kind(&open, ""));
}

#[test]
fn a_scoped_key_on_a_route_that_declares_no_kind_is_refused() {
    let scoped = key(Some(vec![scope(ZED, "*")]));
    assert!(
        !approves(&scoped, None, "x"),
        "a route that declares no kind admits only an unscoped grant"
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
    assert!(!approves(&admin, Some(ZED), "x"));
    assert!(!approves(&admin, None, "x"));
    assert!(!holds_kind(&admin, ZED));
    assert!(!entitles(&admin, "zed:x", declared));
}
