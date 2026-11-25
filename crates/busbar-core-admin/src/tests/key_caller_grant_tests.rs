// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK K1, K4, K5 (designer 2A-sec 15:44, "THE KEYS-MINTED GRANT"): a key's caller-credential grant is
//! the role binding's own one word, `allow_caller_credential: [<member set>]`, on the mint body, the PATCH
//! body and every key view. It is lifted by the same lift as the plane grants into the key's stored
//! scopes as kind `caller_credential`, so the one reach check judges it; each name is a Caller-source
//! member set of the live configuration or `*`, else the mint is refused 400 with a published code.

use super::*;
use busbar_contract::records::ScopeRef;
use busbar_kernel::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND;
use busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL;

fn mint_body(body: Value) -> Option<(CreateKeyReq, Option<Vec<ScopeRef>>)> {
    lift_plane_grants(body).and_then(|(rest, plane)| {
        <CreateKeyReq as serde::Deserialize>::deserialize(rest)
            .ok()
            .map(|req| (req, plane))
    })
}

fn patch_body(body: Value) -> Option<(UpdateKeyReq, Option<Vec<ScopeRef>>, Vec<String>)> {
    let stated = stated_grant_kinds(&body);
    lift_plane_grants(body).and_then(|(rest, plane)| {
        <UpdateKeyReq as serde::Deserialize>::deserialize(rest)
            .ok()
            .map(|req| (req, plane, stated))
    })
}

fn caller(set: &str) -> ScopeRef {
    ScopeRef::of(CALLER_CREDENTIAL_KIND, set)
}

/// K1: the mint and the PATCH lift `allow_caller_credential` into kind `caller_credential`, the one
/// spelling (`allowed_caller_credential` is no field of either). A PATCH stating it replaces the
/// key's caller-credential grant whole; one stating `null` leaves it.
#[test]
fn the_mint_and_patch_bodies_lift_allow_caller_credential() {
    assert_eq!(
        mint_body(json!({"name": "k", ALLOW_CALLER_CREDENTIAL: ["byok"]})).map(|(_, plane)| plane),
        Some(Some(vec![caller("byok")])),
        "the mint lifts the grant into the key's scopes"
    );
    assert!(
        mint_body(json!({"name": "k", "allowed_caller_credential": ["byok"]})).is_none(),
        "one fact, one spelling"
    );
    let patched = patch_body(json!({ ALLOW_CALLER_CREDENTIAL: ["byok", "other"] }))
        .map(|(_, plane, stated)| (plane, stated));
    assert_eq!(
        patched,
        Some((
            Some(vec![caller("byok"), caller("other")]),
            vec![CALLER_CREDENTIAL_KIND.to_owned()]
        )),
        "a PATCH stating the grant replaces that kind"
    );
    assert_eq!(
        patch_body(json!({ ALLOW_CALLER_CREDENTIAL: null }))
            .map(|(_, plane, stated)| (plane, stated)),
        Some((None, Vec::new())),
        "`null` states nothing"
    );
    assert!(
        mint_body(json!({"name": "k", ALLOW_CALLER_CREDENTIAL: "byok"})).is_none(),
        "a list of names, never a bare string"
    );
}

/// K1 and K5: every key view, and the before/after of a key's audit row, state the list under the one
/// word: `[]` on a scoped key that holds none, `null` on a key stating no grant list. A key that holds
/// none keeps its stored ETag basis byte for byte (the member is absent from it).
#[test]
fn every_key_view_states_the_caller_credential_grant() {
    let key = |scopes: Option<Vec<ScopeRef>>| VirtualKey {
        id: "vk_byok".into(),
        name: "byok".into(),
        enabled: true,
        allowed_scopes: scopes,
        ..VirtualKey::default()
    };
    let granted = key(Some(vec![caller("byok")]));
    assert_eq!(key_meta(&granted)[ALLOW_CALLER_CREDENTIAL], json!(["byok"]));
    assert_eq!(
        grant_view(&granted)[ALLOW_CALLER_CREDENTIAL],
        json!(["byok"])
    );
    assert_eq!(
        etag_basis(&granted)[ALLOW_CALLER_CREDENTIAL],
        json!(["byok"]),
        "the grant is part of the stored row's ETag"
    );
    let scoped = key(Some(Vec::new()));
    assert_eq!(key_meta(&scoped)[ALLOW_CALLER_CREDENTIAL], json!([]));
    assert!(etag_basis(&scoped).get(ALLOW_CALLER_CREDENTIAL).is_none());
    let unscoped = key(None);
    assert!(key_meta(&unscoped)
        .as_object()
        .is_some_and(|view| view.get(ALLOW_CALLER_CREDENTIAL) == Some(&Value::Null)));
}

/// K4: each name is a Caller-source member set of the live configuration or `*`; any other name is
/// refused with BUSBAR-3188, naming it, never a value. A grant of no name refuses nothing.
#[test]
fn a_mint_naming_no_caller_source_set_is_refused_with_its_code() {
    let live = ["byok"];
    assert_eq!(caller_grant_refusal(&live, Some(&[caller("byok")])), None);
    assert_eq!(caller_grant_refusal(&live, Some(&[caller("*")])), None);
    assert_eq!(caller_grant_refusal(&live, None), None);
    assert_eq!(
        caller_grant_refusal(&[], Some(&[ScopeRef::of("pool", "fast")])),
        None,
        "a plane grant is not judged here"
    );
    let refused = caller_grant_refusal(&live, Some(&[caller("byok"), caller("gone")]));
    assert!(
        refused
            .as_deref()
            .is_some_and(|text| text.starts_with("BUSBAR-3188") && text.contains("`gone`")),
        "{refused:?}"
    );
    assert!(
        caller_grant_refusal(&[], Some(&[caller("byok")])).is_some(),
        "no Caller-source set is live: every name is refused"
    );
}

/// J-K1 (designer 2A-sec-B 16:18): the lift never maps a PLANE term onto core's reserved grant kind: core's own
/// field name (`allow_caller_credential`) is its only source. A plane grant whose kinds name `caller_credential`
/// is refused by the lift, never stored as the caller-credential grant.
#[test]
fn the_lift_never_maps_a_plane_term_onto_the_reserved_kind() {
    busbar_kernel::test_hooks::member_sets::declare_grant("jk1term", &[CALLER_CREDENTIAL_KIND]);
    let lifted = mint_body(json!({"name": "k", "allowed_jk1term": ["*"]}));
    assert!(
        !lifted
            .as_ref()
            .and_then(|(_, plane)| plane.as_ref())
            .is_some_and(|scopes| scopes.iter().any(|s| s.kind == CALLER_CREDENTIAL_KIND)),
        "a plane term never lifts onto the reserved kind: {:?}",
        lifted.map(|(_, plane)| plane)
    );
}

/// KC2 tail (designer 2A-sec 19:43): a refused mint or PATCH that asked the caller-credential grant writes a row
/// naming the grant asked for, by its word only: `allow_caller_credential`, never the set names it listed (live
/// or not). A body that asked no caller-credential grant states nothing of it.
#[test]
fn kc2_a_refused_rows_statement_names_the_caller_grant_word_only() {
    let asked = refused_grant_asked(Some(&[caller("team-a"), ScopeRef::of("pool", "fast")]));
    assert_eq!(
        asked,
        Some(json!({ "asked": [ALLOW_CALLER_CREDENTIAL] })),
        "the refused row names the grant asked for"
    );
    let text = asked.map(|asked| asked.to_string()).unwrap_or_default();
    assert!(
        !text.contains("team-a") && !text.contains("fast"),
        "the word only, never a set name: {text}"
    );
    assert_eq!(
        refused_grant_asked(Some(&[caller("*")])),
        Some(json!({ "asked": [ALLOW_CALLER_CREDENTIAL] }))
    );
    assert_eq!(
        refused_grant_asked(Some(&[ScopeRef::of("pool", "fast")])),
        None,
        "a body asking no caller-credential grant states nothing of it"
    );
    assert_eq!(refused_grant_asked(None), None);
}
