// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the issuer answers core about a bearer token presented at a route of this same deployment
//! (the seam's `judge`): live only while its own store holds it, with the token's own facts, and
//! the audience it was granted for, which core compares with the route's for equality.

use base64::Engine as _;
use busbar_kernel::issuer::seam::IssuerVerdict;
use oauth_as::store::Storage as _;

use crate::config::OauthAsCfg;
use crate::testkit::{code_token, register_client, Serving, CLIENT_ID, PUBLIC_URL, RESOURCE};

const OTHER_RESOURCE: &str = "https://gw.example.com/resource/b";

async fn issuer() -> Serving {
    let config = OauthAsCfg {
        default_grant: vec!["read".into()],
        ..Default::default()
    };
    let issuer = Serving::naming(
        Some(&config),
        &[RESOURCE, OTHER_RESOURCE],
        crate::testkit::memory_store().await,
    )
    .await;
    register_client(&issuer).await;
    issuer
}

async fn bearer_at(issuer: &Serving, token: &str, url: &str) -> IssuerVerdict {
    let bearer = format!("Bearer {token}");
    issuer
        .judge("POST", url, &[("authorization", bearer.as_str())])
        .await
}

#[tokio::test]
async fn a_live_token_carries_its_own_facts() {
    let issuer = issuer().await;
    let access = code_token(&issuer, Some(RESOURCE), None).await;
    let IssuerVerdict::Live(issued) = bearer_at(&issuer, &access, RESOURCE).await else {
        panic!("a held, unexpired token this issuer minted is live");
    };
    assert_eq!(issued.subject(), "busbar-operator");
    assert_eq!(issued.client, CLIENT_ID);
    assert_eq!(issued.scopes, ["read"]);
    assert_eq!(issued.audience, RESOURCE);
    assert!(!issued.bound, "a bearer token proves no key");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs();
    assert!(issued.live_until_s > now, "live until its expiry");
}

#[tokio::test]
async fn a_token_names_only_the_resource_it_was_granted_for() {
    let issuer = issuer().await;
    let access = code_token(&issuer, Some(RESOURCE), None).await;
    for url in [
        RESOURCE,
        OTHER_RESOURCE,
        "https://gw.example.com/resource/a/",
    ] {
        let IssuerVerdict::Live(issued) = bearer_at(&issuer, &access, url).await else {
            panic!("a held, unexpired token is live");
        };
        assert_eq!(
            issued.audience, RESOURCE,
            "at {url}: a resource indicator is never widened or rewritten"
        );
    }
}

#[tokio::test]
async fn a_revoked_token_is_dead_at_once() {
    let issuer = issuer().await;
    let access = code_token(&issuer, Some(RESOURCE), None).await;
    assert!(matches!(
        bearer_at(&issuer, &access, RESOURCE).await,
        IssuerVerdict::Live(_)
    ));
    issuer
        .server()
        .store()
        .delete_token(&access)
        .await
        .expect("revocation removes the record");
    assert_eq!(
        bearer_at(&issuer, &access, RESOURCE).await,
        IssuerVerdict::Dead,
        "its signature and expiry are unchanged; its issuer no longer holds it"
    );
}

#[tokio::test]
async fn a_token_that_names_this_issuer_and_was_never_issued_is_dead() {
    let issuer = issuer().await;
    let access = code_token(&issuer, Some(RESOURCE), None).await;
    // The issued token with one byte of its signature changed: it still names this issuer. The
    // first character of the signature is changed, not the last: the last base64url character of
    // a 64-byte signature carries padding bits, and a non-canonical one is not a JWS at all.
    let at = access.rfind('.').expect("a compact JWS has three parts") + 1;
    let first = access.as_bytes()[at];
    let mut forged = access.clone();
    forged.replace_range(at..=at, if first == b'A' { "B" } else { "A" });
    assert_eq!(
        bearer_at(&issuer, &forged, RESOURCE).await,
        IssuerVerdict::Dead
    );
}

#[tokio::test]
async fn a_token_of_another_issuer_is_not_this_issuers_to_judge() {
    let issuer = issuer().await;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let foreign = format!(
        "{}.{}.{}",
        b64.encode(br#"{"alg":"ES256","typ":"at+jwt"}"#),
        b64.encode(
            format!(r#"{{"iss":"https://idp.example.com","aud":"{RESOURCE}","sub":"u"}}"#)
                .as_bytes()
        ),
        b64.encode(b"signature"),
    );
    assert_eq!(
        bearer_at(&issuer, &foreign, RESOURCE).await,
        IssuerVerdict::NotMine
    );
    assert_eq!(
        bearer_at(&issuer, "opaque-reference-token", RESOURCE).await,
        IssuerVerdict::NotMine,
        "not a JWT: this issuer mints only JWTs"
    );
    let access = code_token(&issuer, Some(RESOURCE), None).await;
    assert_eq!(
        issuer.judge("POST", RESOURCE, &[]).await,
        IssuerVerdict::NotMine,
        "no credential is no one's"
    );
    let basic = format!("Basic {access}");
    assert_eq!(
        issuer
            .judge("POST", RESOURCE, &[("authorization", basic.as_str())])
            .await,
        IssuerVerdict::NotMine,
        "a scheme this issuer never issues under"
    );
}

#[tokio::test]
async fn a_grant_that_named_no_resource_stands_on_the_issuer_as_its_audience() {
    let issuer = issuer().await;
    let access = code_token(&issuer, None, None).await;
    // Two resources and none named: its signed `aud` is the issuer itself, which no
    // audience-bound route admits.
    let IssuerVerdict::Live(issued) = bearer_at(&issuer, &access, RESOURCE).await else {
        panic!("a held, unexpired token is live");
    };
    assert_eq!(issued.audience, PUBLIC_URL);
}

/// With no `access_token_ttl_secs` set, the identity's lifetime is 600 s, and a token minted under
/// it is live until 600 s after it was minted (no sooner, no later).
#[tokio::test]
async fn default_access_token_ttl_fires_at_its_published_value() {
    let identity = crate::config::AsIdentity::from_cfg(&OauthAsCfg::default(), PUBLIC_URL)
        .expect("the defaults validate");
    assert_eq!(
        identity.access_token_ttl,
        std::time::Duration::from_secs(600)
    );
    let issuer = issuer().await;
    let secs = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_secs()
    };
    let before = secs();
    let access = code_token(&issuer, Some(RESOURCE), None).await;
    let after = secs();
    let IssuerVerdict::Live(issued) = bearer_at(&issuer, &access, RESOURCE).await else {
        panic!("a held, unexpired token this issuer minted is live");
    };
    assert!(
        issued.live_until_s >= before + 600 && issued.live_until_s <= after + 600,
        "live until 600 s after it was minted: {} not in [{}, {}]",
        issued.live_until_s,
        before + 600,
        after + 600
    );
}
