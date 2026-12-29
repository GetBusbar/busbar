// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the issuer's own paths and the operator's pages answer: consent and device forms, registration, metadata,
//! a store that does not answer, and tokens of a client taken out of the configuration.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_engine::pipeline::{Door as _, Opened};
use oauth_as::client::{Client, ClientAuth, ClientId};
use oauth_as::device::{DeviceGrant, DeviceGrantState};
use oauth_as::grant::GrantType;
use oauth_as::scope::ScopeSet;
use oauth_as::store::Storage as _;

use super::shared_tests::{
    bare_request, encoded, field, fixture, held_token, issuer_over, parts, request_with, runtime,
};
use super::{Issuer, CONSENT_PATH, METADATA_PATH, OPERATOR_DEVICE_PATH};

pub(super) const ADMIN: &str = "http://127.0.0.1:9090";
pub(super) fn client(id: &str, redirect: &str) -> Client {
    let scope = ScopeSet::from_tokens(["api:read".to_owned()]).expect("scope");
    Client {
        client_id: ClientId::new(id),
        auth: ClientAuth::Public,
        grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        redirect_uris: vec![redirect.to_owned()],
        allowed_scopes: scope.clone(),
        default_scopes: scope,
        name: Some(id.to_owned()),
        registration: None,
    }
}

/// The start of the page's one-time form: its cookie and its CSRF token.
pub(super) fn form_of(page: &Opened) -> (String, String) {
    let cookie = field(page, "set-cookie").and_then(|jar| jar.split(';').next());
    let csrf = page
        .body
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next());
    (
        cookie.expect("the form's cookie").to_owned(),
        csrf.expect("the form's token").to_owned(),
    )
}

pub(super) async fn operator(
    issuer: &Issuer,
    method: &str,
    target: &str,
    fields: &[(&str, &str)],
    body: String,
) -> Opened {
    let request = request_with(fields, body.into_bytes());
    let answer = issuer.operator(method, target, &request).await;
    answer.expect("an operator page")
}

pub(super) async fn consent_page(issuer: &Issuer, back: &str) -> Opened {
    let target = format!(
        "{CONSENT_PATH}?return={}&ref={}",
        encoded(back),
        "a".repeat(64)
    );
    operator(issuer, "GET", &target, &[], String::new()).await
}

#[test]
fn the_consent_page_shows_an_app_redirect_whole_and_a_website_by_its_host() {
    let (issuer, _held) = issuer_over("page-redirects", false);
    runtime().block_on(async {
        let shown = |uri: &'static str| {
            let issuer = &issuer;
            async move {
                let store = issuer.server.store();
                store.put_client(client("app", uri)).await.expect("client");
                let back = format!("/authorize?client_id=app&redirect_uri={}", encoded(uri));
                let page = consent_page(issuer, &back).await;
                assert_eq!(page.status, 200, "{}", page.body);
                page.body
            }
        };
        let app = shown("com.evil.app://claude.ai/callback").await;
        assert!(
            app.contains("<code>com.evil.app://claude.ai/callback</code>")
                && app.contains("<strong>com.evil.app:</strong>"),
            "{app}"
        );
        let local = shown("http://127.0.0.1:9999/cb").await;
        assert!(
            local.contains("<code>http://127.0.0.1:9999/cb</code>"),
            "{local}"
        );
        let site = shown("https://claude.ai/callback").await;
        assert!(site.contains("<code>claude.ai</code>"), "{site}");
        assert!(!site.contains("<strong>"), "{site}");
    });
}

pub(super) fn device_grant(user_code: &str) -> DeviceGrant {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("now")
        .as_secs();
    let until = UNIX_EPOCH + Duration::from_secs(fixture::OBSERVED_AT.max(now) + 600);
    DeviceGrant {
        device_code: format!("device-{user_code}"),
        user_code: user_code.to_owned(),
        client_id: ClientId::new("tv"),
        scope: ScopeSet::from_tokens(["api:read".to_owned()]).expect("scope"),
        state: DeviceGrantState::Pending,
        created_at: UNIX_EPOCH + Duration::from_secs(now),
        expires_at: until,
        interval: Duration::from_secs(5),
        last_poll_at: None,
    }
}

fn calls_left(held: &fixture::Held, left: Option<u64>) {
    let mut kept = held
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    kept.calls_left = left;
}

#[test]
fn a_store_that_does_not_answer_is_a_503_on_the_way_back_from_consent() {
    let (issuer, held) = issuer_over("page-store-down-consent", false);
    let target =
        "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code";
    runtime().block_on(async {
        let store = issuer.server.store();
        let app = client("app", "https://app.example/cb");
        store.put_client(app).await.expect("client");
        let start = issuer.authorize("GET", target, &bare_request()).await;
        let jar = field(&start, "set-cookie").and_then(|jar| jar.split(';').next());
        let jar = request_with(&[("cookie", jar.expect("the start cookie"))], Vec::new());
        let back = format!("{target}&busbar_consent={}", "d".repeat(64));
        calls_left(&held, Some(0));
        let down = issuer.authorize("GET", &back, &jar).await;
        assert_eq!(down.status, 503, "{}", down.body);
        assert!(field(&down, "location").is_none(), "asked again");
    });
}

#[test]
fn a_store_failure_is_never_said_to_be_a_missing_device_request() {
    // The store fails after a different number of calls each time, until the answer is kept.
    let mut kept = false;
    for left in 0..64 {
        let (issuer, held) = issuer_over(&format!("page-store-down-device-{left}"), false);
        let answer = runtime().block_on(async {
            let grant = device_grant("BCDFGHJK");
            let store = issuer.server.store();
            store.put_device_grant(grant).await.expect("kept");
            let target = format!("{OPERATOR_DEVICE_PATH}?user_code=BCDFGHJK");
            let screen = operator(&issuer, "GET", &target, &[], String::new()).await;
            let (cookie, csrf) = form_of(&screen);
            let body = format!("user_code=BCDFGHJK&csrf_token={csrf}&action=approve");
            let fields = [("origin", ADMIN), ("cookie", cookie.as_str())];
            calls_left(&held, Some(left));
            operator(&issuer, "POST", OPERATOR_DEVICE_PATH, &fields, body).await
        });
        if answer.status == 200 {
            kept = true;
            break;
        }
        assert_eq!(answer.status, 503, "after {left} calls: {}", answer.body);
    }
    assert!(kept, "a store that answers keeps the approval");
}

#[test]
fn a_token_of_a_client_no_longer_configured_is_refused_from_the_first_request() {
    use oauth_as::client_assertion::AssertionKeys;
    use oauth_as::jwt::{EcCurve, Jwk, JwsAlg};

    let (issuer, _held) = issuer_over("page-removed-client", false);
    runtime().block_on(async {
        let store = issuer.server.store();
        // Only `issuer.clients` writes such a client, and this issuer lists none.
        let mut removed = client("client-dpop", "https://app.example/cb");
        removed.auth = ClientAuth::ConfidentialAssertion {
            keys: AssertionKeys::PublicKeys {
                alg: JwsAlg::Es256,
                keys: vec![Jwk::Ec {
                    crv: EcCurve::P256,
                    x: "A".repeat(43),
                    y: "A".repeat(43),
                    kid: None,
                }],
            },
        };
        store.put_client(removed).await.expect("client");
        let token = held_token("at-removed", None);
        assert!(store.put_token(token).await.expect("kept").is_applied());
        assert!(
            matches!(issuer.verify("at-removed").await, Ok(None)),
            "a removed client's token is not admitted"
        );
    });
}

#[test]
fn the_metadata_says_a_client_id_may_be_a_document_url_while_one_can_be_fetched() {
    for fapi2 in [false, true] {
        let (mut issuer, _held) = issuer_over(&format!("page-metadata-{fapi2}"), fapi2);
        let published = |issuer: &Issuer| {
            let request = bare_request();
            let answer = issuer.answer("GET", METADATA_PATH, &request);
            let opened = runtime().block_on(answer.expect("the metadata path"));
            assert_eq!(opened.status, 200, "{}", opened.body);
            let document = busbar_plugin_sdk::json::parse_value(opened.body.as_bytes());
            assert!(document.is_ok(), "{}", opened.body);
            opened
                .body
                .contains(r#""client_id_metadata_document_supported":true"#)
        };
        assert!(!published(&issuer), "nothing can fetch one");
        issuer.egress = Some((parts::transport(), Arc::default()));
        assert!(published(&issuer));
    }
}
