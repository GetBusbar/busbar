// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[tokio::test]
async fn an_unresolved_consent_grant_cannot_offer_an_approval_form_or_be_cached() {
    let response = unresolved_grant(&oauth_as::store::StorageError(
        "client lookup unavailable".into(),
    ));
    assert_eq!(
        response.status(),
        503,
        "an unresolved grant cannot be approved"
    );
    assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let page = std::str::from_utf8(&body).unwrap();
    assert!(
        !page.contains("<form"),
        "no approval form on lookup failure: {page}"
    );
}

/// #359 SEC-L8: the consent pages refuse to render inside another origin's frame.
#[tokio::test]
async fn a_consent_page_refuses_framing() {
    let response = unresolved_grant(&oauth_as::store::StorageError(
        "client lookup unavailable".into(),
    ));
    assert_eq!(response.headers()[http::header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(
        response.headers()[http::header::CONTENT_SECURITY_POLICY],
        "frame-ancestors 'none'"
    );
}

/// #437: an authorization request may omit `redirect_uri` when the client registered exactly one
/// (RFC 6749 s3.1.2.3), and the credential then goes to that one. The consent screen names where
/// it goes from the client's registration, never "(unnamed)".
#[tokio::test]
async fn a_request_without_a_redirect_uri_names_the_registered_destination() {
    let cfg = crate::config::OauthAsCfg {
        default_grant: vec!["read".to_string()],
        ..Default::default()
    };
    let identity =
        crate::config::AsIdentity::from_cfg(&cfg, "https://gw.example.com").expect("valid");
    let issuer = crate::issuer::Issuer::build(
        identity,
        None,
        vec!["https://gw.example.com/rpc".to_string()],
        crate::cimd::unconnected(),
    )
    .await
    .expect("the issuer builds");
    let registered = issuer
        .server()
        .register_dynamic_client(
            &oauth_as::registration::ClientMetadata {
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                token_endpoint_auth_method: Some("none".to_string()),
                grant_types: None,
                response_types: Some(vec!["code".to_string()]),
                client_name: Some("Look-alike Tool".to_string()),
                scope: Some("read".to_string()),
                software_statement: None,
            },
            None,
        )
        .await
        .expect("registers");
    let target = format!(
        "/authorize?response_type=code&client_id={}",
        registered.client_id
    );

    let pending = pending_request(&issuer, &target)
        .await
        .expect("the request resolves");
    assert_eq!(
        pending.redirect_host, "app.example.com",
        "the consent screen must name the registered destination the credential is sent to"
    );
    assert_eq!(
        pending.client_name.as_deref(),
        Some("Look-alike Tool"),
        "the consent screen names the client by the name it registered (self-asserted)"
    );
}
