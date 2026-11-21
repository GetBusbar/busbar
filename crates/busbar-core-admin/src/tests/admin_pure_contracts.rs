// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

const LOCKED_CONFIG_MUTATION_MESSAGE: &str = "config mutation refused: this busbar has no writable Store-backed config overlay (the config is locked, or it names no `store:`); edit config.yaml and reload";

#[tokio::test]
async fn test_persist_root_without_an_overlay_errs() {
    let result = busbar_kernel::config::overlay::persist_root_async(
        None,
        &busbar_kernel::config::overlay::RootSettings::default(),
    )
    .await;
    assert!(
        result.is_err(),
        "persist_root(None, ..) must NOT silently succeed — a None backend means a locked config, so \
         the mutation is refused, never falsely reported as persisted"
    );
    let msg = result.unwrap_err();
    assert_eq!(
        msg, LOCKED_CONFIG_MUTATION_MESSAGE,
        "the error must explain the locked/no-overlay posture: {msg}"
    );
}

#[test]
fn test_config_settings_scope_matrix() {
    use axum::http::Method;
    assert_eq!(
        crate::v1::contract::required_scope(&Method::PUT, "/api/v1/admin/config/settings").as_str(),
        "full",
        "PUT /config/settings is a full-scope mutation"
    );
    assert_eq!(
        crate::v1::contract::required_scope(&Method::GET, "/api/v1/admin/config/settings").as_str(),
        "read-only",
        "GET /config/settings is read-only"
    );

    assert_eq!(
        crate::v1::contract::required_scope(&Method::DELETE, "/api/v1/admin/overlay/root").as_str(),
        "full",
        "a root reset is a full-scope mutation"
    );
}

#[test]
fn key_replay_names_match_the_actual_http_controls() {
    assert_eq!(
        crate::idempotency::create_replay_key("stuck-mint"),
        "create:10:stuck-mint"
    );
    let id = "actual-key-id";
    assert_eq!(
        crate::idempotency::rotate_replay_key(id, "stuck-rotate"),
        format!("rotate:{}:{id}:12:stuck-rotate", id.len())
    );
}

/// A mint names the issued kind an admitted auth plugin declares, never a plugin-specific field
/// (CC-37): the kind is judged against the declaration, and no plugin's own spelling is accepted.
#[test]
fn a_mint_issues_only_the_kind_an_admitted_auth_plugin_declares() {
    let req =
        |body: serde_json::Value| -> super::CreateKeyReq { serde_json::from_value(body).unwrap() };
    use busbar_kernel::issued::{IssuedShape, IssuedShapes};
    let shape = IssuedShape {
        id_prefix: "PK".into(),
        id_len: 6,
        id_alphabet: "ABC".into(),
        secret_len: 8,
        secret_alphabet: "xyz".into(),
    };
    let declared = |kind: &str| IssuedShapes::new(vec![(kind, shape.clone())]);
    let none = IssuedShapes::default();
    let plain = req(serde_json::json!({"name": "plain"}));
    assert_eq!(plain.issued_kind(&declared("planted-kind")), Ok(None));
    assert_eq!(plain.issued_kind(&none), Ok(None));

    let named = req(serde_json::json!({"name": "n", "issue": ["planted-kind"]}));
    assert_eq!(
        named.issued_kind(&declared("planted-kind")),
        Ok(Some((
            "planted-kind".to_owned(),
            busbar_contract::auth_calls::IssuedShape {
                id_prefix: "PK".into(),
                id_len: 6,
                id_alphabet: "ABC".into(),
                secret_len: 8,
                secret_alphabet: "xyz".into(),
            }
        ))),
        "the mint carries the declaring plugin's shape"
    );
    assert!(named.issued_kind(&declared("other-kind")).is_err());
    assert!(named.issued_kind(&none).is_err());

    let two = req(serde_json::json!({"name": "two", "issue": ["planted-kind", "planted-kind"]}));
    assert!(two.issued_kind(&declared("planted-kind")).is_err());
    assert!(
        serde_json::from_value::<super::CreateKeyReq>(
            serde_json::json!({"name": "l", "issue_aws_credential": true})
        )
        .is_err(),
        "a plugin-specific mint flag is not a core field"
    );
    let audience = req(serde_json::json!({
        "name": "a", "audience": "https://gateway.example/x", "issue": ["planted-kind"]
    }));
    assert!(audience.validate_audience().is_err());
}

#[test]
fn audience_key_mint_validates_explicit_scope_without_changing_default_requests() {
    for body in [
        serde_json::json!({"name": "plain"}),
        serde_json::json!({"name": "scoped", "audience": "https://gateway.example/v1/realtime"}),
    ] {
        let req: super::CreateKeyReq = serde_json::from_value(body).unwrap();
        assert!(req.validate_audience().is_ok());
    }
    for body in [
        serde_json::json!({"name": "empty", "audience": ""}),
        serde_json::json!({"name": "blank", "audience": "  "}),
        serde_json::json!({"name": "unsupported", "audience": "https://gateway.example/v1/realtime", "issue": ["planted-kind"]}),
    ] {
        let req: super::CreateKeyReq = serde_json::from_value(body).unwrap();
        assert!(req.validate_audience().is_err());
    }
    assert!(serde_json::from_value::<super::CreateKeyReq>(
        serde_json::json!({"name": "wrong-type", "audience": 7})
    )
    .is_err());
}

/// GRANT-SCOPE rule 3 at the mint door: `["*"]` alone grants every item of one kind; `*` beside
/// another item, in any kind's list, is refused.
#[test]
fn a_wildcard_grant_stands_alone() {
    let scope = |kind: &str, value: &str| busbar_contract::records::ScopeRef {
        kind: kind.into(),
        value: value.into(),
    };
    let star = vec!["*".to_string()];
    let mixed = vec!["*".to_string(), "a".to_string()];
    assert_eq!(super::wildcard_refusal(None, None), None);
    assert_eq!(super::wildcard_refusal(Some(&star), None), None);
    assert!(super::wildcard_refusal(Some(&mixed), None).is_some());
    assert_eq!(
        super::wildcard_refusal(None, Some(&[scope("zed", "*"), scope("yak", "b")])),
        None
    );
    assert!(super::wildcard_refusal(None, Some(&[scope("zed", "*"), scope("zed", "b")])).is_some());
}

/// ARCH-DECISIONS §7: a key minted with no `allowed_*` member reaches nothing. The mint stores it
/// scoped and empty (never unscoped); a stated grant of any kind is kept as written.
#[test]
fn a_mint_with_no_grant_reaches_nothing() {
    let req =
        |body: serde_json::Value| -> super::CreateKeyReq { serde_json::from_value(body).unwrap() };
    let mut bare = req(serde_json::json!({"name": "bare"}));
    bare.deny_by_default(false);
    assert_eq!(bare.allowed_pools, Some(Vec::new()));

    let mut other_kind = req(serde_json::json!({"name": "other"}));
    other_kind.deny_by_default(true);
    assert_eq!(
        other_kind.allowed_pools, None,
        "another kind's grant scopes the key"
    );

    let mut all = req(serde_json::json!({"name": "all", "allowed_pools": ["*"]}));
    all.deny_by_default(false);
    assert_eq!(all.allowed_pools, Some(vec!["*".to_string()]));
}
