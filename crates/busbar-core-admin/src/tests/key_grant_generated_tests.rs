// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GENERIC-MEMBERS (SECURITY, red first): a mint or PATCH body's grant of a plane's member sets is the
//! plane's generated `allowed_<root term>`, lifted and judged like every other plane grant. With no plane
//! declaring a root term, its field is an unknown member of the body and the body is refused, never read
//! as no grant or as every grant. A PATCH stating a plane's grant replaces that grant of EVERY kind the
//! plane declares: no old scope of a stated kind survives beside the new list.

use super::*;
use busbar_contract::member_set::MemberSetWords;
use busbar_contract::records::ScopeRef;
use busbar_kernel::test_hooks::member_sets::{bind, Described};

/// A plane whose one grant `allowed_fleet` grants its convoys and its member sets of the kind `pool`.
const FLEET: Described = Described {
    key: "fleet",
    fallback: true,
    root_term: "fleet",
    words: MemberSetWords {
        set: "convoy",
        sets: "convoys",
        member: "truck",
        members: "trucks",
    },
    scope_kinds: &["convoy", "pool"],
    member_paths: &["/trucks/*"],
    member_set_paths: &["/convoys/*"],
};

/// A mint body as `create_key` reads it: the plane grants lifted, the rest read as [`CreateKeyReq`].
fn mint_body(body: Value) -> Option<(CreateKeyReq, Option<Vec<ScopeRef>>)> {
    lift_plane_grants(body).and_then(|(rest, plane)| {
        serde_json::from_value::<CreateKeyReq>(rest)
            .ok()
            .map(|req| (req, plane))
    })
}

/// A PATCH body as `update_key` reads it.
fn patch_body(body: Value) -> Option<(UpdateKeyReq, Option<Vec<ScopeRef>>, Vec<String>)> {
    let stated = stated_grant_kinds(&body);
    lift_plane_grants(body).and_then(|(rest, plane)| {
        serde_json::from_value::<UpdateKeyReq>(rest)
            .ok()
            .map(|req| (req, plane, stated))
    })
}

/// (b) No plane declares the root term `pools`: a mint or PATCH carrying `allowed_pools` is refused.
#[test]
fn allowed_pools_is_refused_when_no_plane_declares_it() {
    bind(&[FLEET]);
    for grant in [json!(["a"]), json!([]), json!(["*"])] {
        assert!(
            mint_body(json!({"name": "k", "allowed_pools": grant})).is_none(),
            "a mint naming no loaded plane's grant is refused: {grant}"
        );
        assert!(
            patch_body(json!({"allowed_pools": grant})).is_none(),
            "a PATCH naming no loaded plane's grant is refused: {grant}"
        );
    }
    assert!(mint_body(json!({"name": "k", "allowed_fleets": ["a"]})).is_none());
    let (_, plane) = mint_body(json!({"name": "k", "allowed_fleet": ["north"]}))
        .expect("the loaded plane's grant is read");
    assert_eq!(
        plane,
        Some(vec![
            ScopeRef::of("convoy", "north"),
            ScopeRef::of("pool", "north")
        ]),
        "one list grants every kind the plane declares"
    );
}

/// (d) A PATCH of `allowed_fleet` replaces the key's grant of every kind the plane declares: the old
/// `convoy` and `pool` scopes are removed, never kept beside the new list.
#[test]
fn a_patch_of_a_plane_grant_replaces_every_kind_it_grants() {
    bind(&[FLEET]);
    let before = vec![
        ScopeRef::of("convoy", "north"),
        ScopeRef::of("pool", "north"),
        ScopeRef::of("other", "kept"),
    ];
    let (_, plane, stated) =
        patch_body(json!({"allowed_fleet": ["south"]})).expect("the PATCH body is read");
    // `update_key`'s replacement: the stated kinds' old scopes go, the lifted list comes in.
    let mut after: Vec<ScopeRef> = before
        .iter()
        .filter(|scope| !stated.contains(&scope.kind))
        .cloned()
        .collect();
    after.extend(plane.into_iter().flatten());
    assert!(
        !after.contains(&ScopeRef::of("pool", "north")),
        "the old grant of a stated kind is removed: {after:?}"
    );
    assert!(
        !after.contains(&ScopeRef::of("convoy", "north")),
        "{after:?}"
    );
    assert!(after.contains(&ScopeRef::of("pool", "south")), "{after:?}");
    assert!(
        after.contains(&ScopeRef::of("convoy", "south")),
        "{after:?}"
    );
    assert!(
        after.contains(&ScopeRef::of("other", "kept")),
        "a kind not stated keeps its grant"
    );

    // A PATCH stating the plane's grant empty removes every kind it grants.
    let (_, plane, stated) =
        patch_body(json!({"allowed_fleet": []})).expect("the PATCH body is read");
    let emptied: Vec<ScopeRef> = before
        .iter()
        .filter(|scope| !stated.contains(&scope.kind))
        .cloned()
        .chain(plane.into_iter().flatten())
        .collect();
    assert_eq!(emptied, vec![ScopeRef::of("other", "kept")]);
}

/// C2: two mints stating the same scopes in a different order make the same key for every consumer:
/// the lifted grant, the stored bytes, the ETag basis and admission.
#[test]
fn the_same_scopes_stated_in_another_order_make_the_same_key() {
    bind(&[FLEET]);
    let lifted = |names: Value| {
        mint_body(json!({"name": "k", "allowed_fleet": names}))
            .and_then(|(_, plane)| plane)
            .expect("the grant lifts")
    };
    let key = |scopes: Vec<ScopeRef>| busbar_contract::records::VirtualKey {
        id: "vk_c2".to_owned(),
        name: "k".to_owned(),
        enabled: true,
        allowed_scopes: Some(scopes),
        ..busbar_contract::records::VirtualKey::default()
    };
    let (a, b) = (
        lifted(json!(["north", "south"])),
        lifted(json!(["south", "north"])),
    );
    assert_eq!(a, b, "the lifted grant");
    let (ka, kb) = (key(a), key(b));
    assert_eq!(
        busbar_contract::json::to_vec(&ka).expect("encodes"),
        busbar_contract::json::to_vec(&kb).expect("encodes"),
        "the stored bytes"
    );
    assert_eq!(etag_basis(&ka), etag_basis(&kb), "the ETag basis");
    let (ga, gb) = (
        busbar_kernel::plane_grants::grant::Grants::of(&ka),
        busbar_kernel::plane_grants::grant::Grants::of(&kb),
    );
    for kind in ["convoy", "pool"] {
        for item in ["north", "south", "east"] {
            assert_eq!(
                ga.permits(kind, item),
                gb.permits(kind, item),
                "admission of {kind}:{item}"
            );
        }
    }
}
