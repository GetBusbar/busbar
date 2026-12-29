// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn post_keys_honors_enabled_false() {
    let (keys, groups) = (
        Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        Groups::default(),
    );
    let ans = mint_issuing_audited(
        &keys,
        &groups,
        br#"{"name":"disabled-key","enabled":false}"#,
        &[],
        &Caller::plain("full", None),
        None,
        &mut None,
    );
    assert_eq!(
        ans.status, 201,
        "POST /keys with enabled:false must succeed: {}",
        ans.body
    );
    assert!(
        ans.body.contains(r#""enabled":false"#),
        "response must report enabled:false: {}",
        ans.body
    );
    let stored = keys.list().into_iter().next().expect("minted key");
    assert!(!stored.enabled, "stored key must be disabled");
}

fn signed() -> Keys {
    Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok())
}

/// The reason and the words of a refusal.
fn told(ans: &Answer) -> (&str, &str) {
    let refusal = ans.refusal.as_deref();
    refusal.map_or(("", ""), |(reason, why)| (*reason, why.as_str()))
}

#[test]
fn a_mint_whose_enabled_is_no_boolean_creates_no_group() {
    let (keys, groups) = (signed(), Groups::from_config("groups:\n  team-a: {}\n"));
    let before = groups.generation();
    let asked = br#"{"name":"k","group":"leaf","parent":"team-a","enabled":"yes"}"#;
    let ans = mint(&keys, &groups, asked);
    assert_eq!(ans.status, 400, "{}", ans.body);
    assert!(!groups.exists("leaf"), "a refused mint left its group");
    assert_eq!(groups.generation(), before);
}

#[test]
fn a_mint_the_store_cannot_be_asked_about_says_it_may_be_retried() {
    let (keys, groups) = (signed(), Groups::default());
    let (store, held) = crate::issuer::shared_tests::fixture::store("keys-store-away");
    keys.attach_store(store).expect("attach");
    crate::lock_of(&held).calls_left = Some(0);
    let ans = mint(&keys, &groups, br#"{"name":"ci"}"#);
    assert_eq!((ans.status, told(&ans).0), (503, "store_unavailable"));
}

#[test]
fn a_full_key_table_is_told_what_makes_room() {
    let ans = store_err("create_key", "key_table_full: delete unused keys");
    let told = (ans.status, told(&ans));
    assert_eq!(told, (409, ("at_key_cap", "delete unused keys")));
}

#[test]
fn a_view_always_states_the_caller_credential_grant() {
    let (keys, groups) = (signed(), Groups::default());
    let listed = mint(&keys, &groups, br#"{"name":"a","allowed_pools":["*"]}"#).body;
    let none = r#""allow_caller_credential":[]"#;
    assert!(listed.contains(none), "{listed}");
    let bare = mint(&keys, &groups, br#"{"name":"b"}"#).body;
    let unstated = r#""allow_caller_credential":null"#;
    assert!(bare.contains(unstated), "{bare}");
}

#[test]
fn a_self_serve_key_names_the_provider_that_minted_it() {
    let (keys, exp) = (signed(), now_s() + 600);
    let issued = keys.issue_self(("okta", "alice"), Vec::new(), "user:alice".into(), exp);
    let (key, _) = issued.expect("issues");
    let shown = view(&keys, &key, None);
    let via = r#""minted_via":"okta","idp_subject":"alice""#;
    assert!(shown.contains(via), "{shown}");
    let minted = mint(&keys, &Groups::default(), br#"{"name":"k"}"#).body;
    let none = r#""minted_via":null,"idp_subject":null"#;
    assert!(minted.contains(none), "{minted}");
}

#[test]
fn a_token_is_written_into_room_for_all_that_follows_it() {
    let keys = signed();
    let labels = (0..16).map(|n| (format!("l{n}"), "v".repeat(256)));
    let asked = Mint {
        name: "k".to_owned(),
        labels: labels.collect(),
        ..Mint::default()
    };
    let (key, _) = keys.mint(asked).expect("mints");
    let body = view(&keys, &key, Some(("t.t.t", 1)));
    assert!(body.ends_with(r#","token":"t.t.t"}"#), "{body}");
    let room = body.capacity() - body.len();
    assert!(room >= 4000, "{room} bytes are left to its caller");
}
