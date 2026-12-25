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
