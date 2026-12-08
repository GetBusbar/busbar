// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The authorization server's public endpoints as the NATIVE data listener serves them: a core
//! route declared `RouteAuth::None` is completed public (`CompletingPhysicalRequest::complete_public`)
//! and answered from the request the listener captured (`ChargedRequestSnapshot`), projected back to
//! HTTP by `HttpProjection::from_snapshot` with the snapshot's own body. Each request here is made
//! exactly that way and handed to what the mounted route runs (`routes::forward`: the issuer's
//! `handle`). Registration (RFC 7591), a client ID metadata document client (CIMD) and the token
//! endpoint are served; PKCE, the exact redirect and the registration ceiling still refuse.

use std::sync::Arc;

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_kernel::inbound::http_projection::HttpProjection;
use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission, RequestLease};
use oauth_as::client::ClientId;

use crate::config::OauthAsCfg;

const ISSUER: &str = "https://as.example.com";
const SCOPE: &str = "read";
const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CIMD_CLIENT_ID: &str = "https://client.example/oauth-client";

async fn issuer() -> crate::testkit::Serving {
    assert_eq!(ISSUER, crate::testkit::PUBLIC_URL);
    let config = OauthAsCfg {
        default_grant: vec![SCOPE.into()],
        ..Default::default()
    };
    crate::testkit::Serving::over(Some(&config), crate::testkit::memory_store().await).await
}

/// One request as the native listener holds it: captured whole under a data lease, then projected
/// back to HTTP with the snapshot's own body (`PhysicalPublicExecution::http_response`). The lease
/// is returned with it: the snapshot's bytes are charged to it for the request's life.
fn native(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (RequestLease, http::Request<axum::body::Body>) {
    native_from("192.0.2.7:50000", method, path, query, headers, body)
}

/// [`native`] from the socket peer `peer`.
fn native_from(
    peer: &str,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (RequestLease, http::Request<axum::body::Body>) {
    let budget = ProcessAdmission::with_limits(4, 1 << 20, 0);
    let lease = budget
        .try_enter(AdmissionClass::Data)
        .expect("a data lease under an empty budget");
    let fields: Vec<(&str, &[u8])> = headers
        .iter()
        .map(|(name, value)| (*name, value.as_bytes()))
        .collect();
    let snapshot = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method,
            path,
            query: query.unwrap_or_default(),
            query_present: query.is_some(),
            authority: "as.example.com",
            headers: fields.iter().copied(),
            peer,
            tls_peer_cert: &[],
            body,
            now_s: 0,
        },
        &lease,
    )
    .expect("the request is captured");
    let request = HttpProjection::from_snapshot(Arc::clone(&snapshot))
        .expect("the snapshot projects")
        .into_request(axum::body::Body::from(snapshot.body_bytes()));
    (lease, request)
}

/// What the mounted route answers the native request: the issuer's own `handle`, as `forward` runs it.
async fn served(
    issuer: &crate::issuer::Issuer,
    (lease, request): (RequestLease, http::Request<axum::body::Body>),
) -> (u16, json::Value) {
    let response = issuer.handle(request).await;
    drop(lease);
    let status = response.status().as_u16();
    let bytes = response.into_body().into_bytes();
    let value = json::parse_value(&bytes).unwrap_or_default();
    (status, value)
}

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
        .into_bytes()
}

/// A code for `client_id` approved by the operator, with PKCE S256 over [`VERIFIER`].
async fn approved_code(issuer: &crate::issuer::Issuer, client_id: &str) -> String {
    let request = oauth_as::authorization::AuthorizationRequest::from_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let validated = issuer
        .server()
        .validate_authorization_request(&request)
        .await
        .expect("the request validates");
    issuer
        .server()
        .issue_authorization_code(oauth_as::server::UserApproval::granted(
            &validated,
            "busbar-operator",
        ))
        .await
        .expect("the approved request mints a code")
        .code
}

/// The token endpoint, over the native projection, for an authorization code.
async fn exchange(
    issuer: &crate::issuer::Issuer,
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    verifier: Option<&str>,
) -> (u16, json::Value) {
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("code", code),
        ("redirect_uri", redirect_uri),
    ];
    if let Some(verifier) = verifier {
        pairs.push(("code_verifier", verifier));
    }
    let body = form(&pairs);
    served(
        issuer,
        native(
            "POST",
            issuer.identity().token_path(),
            None,
            &[("content-type", "application/x-www-form-urlencoded")],
            &body,
        ),
    )
    .await
}

async fn register(issuer: &crate::issuer::Issuer, document: &json::Value) -> (u16, json::Value) {
    let body = document.to_string();
    served(
        issuer,
        native(
            "POST",
            issuer.identity().register_path(),
            None,
            &[("content-type", "application/json")],
            body.as_bytes(),
        ),
    )
    .await
}

#[tokio::test]
async fn native_oauth_as_serves_metadata_registration_and_the_token_endpoint() {
    crate::testkit::install_test_seam();
    let issuer = issuer().await;

    let (status, metadata) = served(
        &issuer,
        native("GET", issuer.identity().metadata_path(), None, &[], b""),
    )
    .await;
    assert_eq!(status, 200, "RFC 8414 metadata is served: {metadata}");
    assert_eq!(metadata["issuer"], ISSUER);
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        json::json!(["S256"]),
        "OAuth 2.1 s4.1.1: PKCE S256 is the one method advertised"
    );
    assert!(
        metadata["registration_endpoint"].is_str(),
        "RFC 7591 registration is advertised: {metadata}"
    );

    let (status, registered) = register(
        &issuer,
        &json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "client_name": "a client",
        }),
    )
    .await;
    assert_eq!(status, 201, "a registration is admitted: {registered}");
    let client_id = registered["client_id"]
        .as_str()
        .expect("the registration answers its client_id")
        .to_string();

    let code = approved_code(&issuer, &client_id).await;
    let (status, token) = exchange(&issuer, &client_id, &code, REDIRECT_URI, Some(VERIFIER)).await;
    assert_eq!(
        status, 200,
        "the code exchanges at the token endpoint: {token}"
    );
    let access = token["access_token"]
        .as_str()
        .expect("the token response carries an access token");
    let live = issuer
        .server()
        .introspect(access)
        .await
        .expect("introspection answers")
        .expect("the token just minted is live");
    assert_eq!(live.client_id.as_str(), client_id);
}

#[tokio::test]
async fn native_oauth_as_admits_a_metadata_document_client_at_the_token_endpoint() {
    crate::testkit::install_test_seam();
    let issuer = issuer().await;
    issuer
        .server()
        .store()
        .set_fetcher(Arc::new(DocumentHost(json::json!({
            "client_id": CIMD_CLIENT_ID,
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "client_name": "a client",
            "scope": SCOPE,
        }))));
    let code = approved_code(&issuer, CIMD_CLIENT_ID).await;
    let (status, token) =
        exchange(&issuer, CIMD_CLIENT_ID, &code, REDIRECT_URI, Some(VERIFIER)).await;
    assert_eq!(
        status, 200,
        "the metadata document client exchanges its code: {token}"
    );
    let live = issuer
        .server()
        .introspect(token["access_token"].as_str().expect("an access token"))
        .await
        .expect("introspection answers")
        .expect("the token just minted is live");
    assert_eq!(
        live.client_id,
        ClientId::new(CIMD_CLIENT_ID),
        "the document's URL is the client's identity, verbatim"
    );
}

#[tokio::test]
async fn native_oauth_as_still_refuses_what_oauth_2_1_refuses() {
    crate::testkit::install_test_seam();
    let issuer = issuer().await;
    let (status, registered) = register(
        &issuer,
        &json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
            "client_name": "a client",
        }),
    )
    .await;
    assert_eq!(status, 201, "{registered}");
    let client_id = registered["client_id"]
        .as_str()
        .expect("client_id")
        .to_string();

    // OAuth 2.1 s4.1.3: a code issued with a challenge is never exchanged without its verifier.
    let code = approved_code(&issuer, &client_id).await;
    let (status, refused) = exchange(&issuer, &client_id, &code, REDIRECT_URI, None).await;
    assert_eq!(status, 400, "no code_verifier: {refused}");
    let code = approved_code(&issuer, &client_id).await;
    let (status, refused) = exchange(
        &issuer,
        &client_id,
        &code,
        REDIRECT_URI,
        Some("a-verifier-that-is-not-the-one-the-challenge-was-made-from-at-all"),
    )
    .await;
    assert_eq!(status, 400, "a wrong code_verifier: {refused}");

    // OAuth 2.1 s4.1.3: the redirect_uri is the one the code was issued for, compared exactly.
    let code = approved_code(&issuer, &client_id).await;
    let (status, refused) = exchange(
        &issuer,
        &client_id,
        &code,
        "http://127.0.0.1:9999/cb/",
        Some(VERIFIER),
    )
    .await;
    assert_eq!(
        status, 400,
        "a redirect_uri that is not the exact one: {refused}"
    );

    // The registration ceiling: a self-registered client may ask for no scope beyond default_grant.
    let (status, refused) = register(
        &issuer,
        &json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code"],
            "client_name": "a client",
            "scope": "read admin",
        }),
    )
    .await;
    assert_eq!(
        status, 400,
        "a scope over the ceiling is refused: {refused}"
    );
}

/// #359 SEC-L7: registration is budgeted per source. One anonymous caller spending every
/// registration it is allowed this minute must leave a caller at another address registering;
/// one process-wide budget let any caller lock every legitimate client out of registration.
#[tokio::test]
async fn one_source_spending_its_registration_budget_leaves_another_source_registering() {
    crate::testkit::install_test_seam();
    let issuer = issuer().await;
    let body = json::json!({
        "redirect_uris": [REDIRECT_URI],
        "token_endpoint_auth_method": "none",
        "response_types": ["code"],
        "grant_types": ["authorization_code"],
        "client_name": "a client",
    })
    .to_string();
    let register_from = |peer: &'static str| {
        let issuer = &issuer;
        let body = body.as_bytes();
        async move {
            served(
                issuer,
                native_from(
                    peer,
                    "POST",
                    issuer.identity().register_path(),
                    None,
                    &[("content-type", "application/json")],
                    body,
                ),
            )
            .await
        }
    };

    let mut admitted = 0_u32;
    loop {
        let (status, answer) = register_from("198.51.100.9:40000").await;
        if status != 201 {
            assert!(admitted > 0, "the first registration was refused: {answer}");
            break;
        }
        admitted += 1;
        assert!(
            admitted <= 1000,
            "one source registered 1000 clients without a refusal"
        );
    }

    let (status, answer) = register_from("203.0.113.4:40000").await;
    assert_eq!(
        status, 201,
        "after one source spent its budget ({admitted} registrations), a registration from \
         another source was refused: {answer}"
    );
}

struct DocumentHost(json::Value);

impl crate::cimd::CimdFetch for DocumentHost {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            if url == CIMD_CLIENT_ID {
                Ok(json::to_vec(&self.0).expect("the document serialises"))
            } else {
                Err(format!("no document at `{url}`"))
            }
        })
    }
}

/// The registrations one window admits from the callers busbar cannot tell apart: 60 are admitted,
/// the 61st in the same window is refused.
#[test]
fn registrations_per_window_holds_at_its_boundary() {
    assert_eq!(super::REGISTRATIONS_PER_WINDOW, 60);
    assert_eq!(
        oauth_as::rate_limit::DEFAULT_CLIENT_REGISTRATION_CAPACITY,
        60
    );
    loop {
        let registrations = Arc::new(super::Registrations::default());
        let throttle = super::serve::Throttle {
            limiter: Arc::default(),
            registrations: Arc::clone(&registrations),
        };
        let admitted = || {
            matches!(
                oauth_as::RateLimiter::check(&throttle, oauth_as::Attempt::ClientRegistration),
                oauth_as::RateLimitDecision::Allow
            )
        };
        let index = |r: &super::Registrations| {
            r.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .index
        };
        let first = admitted();
        let window = index(&registrations);
        let mut count = usize::from(first);
        for _ in 1..60 {
            count += usize::from(admitted());
        }
        let sixty_first = admitted();
        if index(&registrations) != window {
            // The window turned while the 61 were asked: ask again inside one window.
            continue;
        }
        assert_eq!(count, 60, "60 registrations are admitted in one window");
        assert!(!sixty_first, "the 61st in the same window is refused");
        break;
    }
}

thread_local! {
    /// The monotonic reading (nanoseconds) the registration budget takes on this thread, when a test
    /// sets one; unset, it reads the node's monotonic clock.
    pub(super) static REGISTRATION_NOW_NS: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// LIM-REGISTRATION_WINDOW: the registration budget's window is the library's `DEFAULT_WINDOW`
/// (60 s). A window spent to its 60 refuses one nanosecond before it ends and admits again at
/// exactly 60 s after it opened.
#[test]
fn the_registration_window_turns_at_exactly_the_librarys_default_window() {
    let window_ns = u64::try_from(oauth_as::rate_limit::DEFAULT_WINDOW.as_nanos())
        .expect("the window fits a u64 of nanoseconds");
    assert_eq!(window_ns, 60_000_000_000, "the library's window is 60 s");
    let registrations = Arc::new(super::Registrations::default());
    let throttle = super::serve::Throttle {
        limiter: Arc::default(),
        registrations: Arc::clone(&registrations),
    };
    let admitted_at = |now_ns: u64| {
        REGISTRATION_NOW_NS.with(|now| now.set(Some(now_ns)));
        matches!(
            oauth_as::RateLimiter::check(&throttle, oauth_as::Attempt::ClientRegistration),
            oauth_as::RateLimitDecision::Allow
        )
    };
    // One window past the first: it opens at 7 windows.
    let opens = 7 * window_ns;
    for n in 1..=60 {
        assert!(
            admitted_at(opens),
            "registration {n} of the window is admitted"
        );
    }
    assert!(!admitted_at(opens), "the 61st in the window is refused");
    assert!(
        !admitted_at(opens + window_ns - 1),
        "one nanosecond before the window ends it is the same window: refused"
    );
    assert!(
        admitted_at(opens + window_ns),
        "at exactly the window's length after it opened a new window admits"
    );
    REGISTRATION_NOW_NS.with(|now| now.set(None));
}
