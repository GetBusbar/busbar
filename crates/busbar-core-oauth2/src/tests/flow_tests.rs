// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::atomic::Ordering;
use std::sync::Arc;

use busbar_contract::json;
use oauth_as::client::{Client, ClientAuth, ClientId};
use oauth_as::grant::GrantType;
use oauth_as::scope::ScopeSet;

use crate::config::OauthAsCfg;

const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

const SCOPE: &str = "read";
const CLIENT_ID: &str = "flow-test-client";

/// One stored cookie: the three attributes that decide whether it is sent, and the value.
#[derive(Clone, Debug)]
struct Cookie {
    name: String,
    value: String,
    path: String,
    secure: bool,
}

/// A cookie store that applies RFC 6265 §5.1.4 and refuses to guess.
///
/// Deliberately hand-written and deliberately small. A general-purpose jar would be a dependency,
/// and — more to the point — this file's whole claim is that the cookie reaches the paths that read
/// it, so the code deciding that has to be visible in the test rather than three crates away.
#[derive(Default)]
pub(crate) struct Jar {
    cookies: Vec<Cookie>,
    /// `true` when the connection this jar is used over is a secure one. `Secure` cookies are
    /// stored only when it is (RFC 6265bis §5.5), which is what makes a `Secure` attribute on a
    /// plain-HTTP deployment show up here as a missing cookie rather than as nothing at all.
    secure_connection: bool,
}

impl Jar {
    pub(crate) fn new(secure_connection: bool) -> Self {
        Self {
            cookies: Vec::new(),
            secure_connection,
        }
    }

    pub(crate) fn store(&mut self, set_cookie: &str, request_path: &str) {
        let mut parts = set_cookie.split(';');
        let (name, value) = parts
            .next()
            .and_then(|nv| nv.split_once('='))
            .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
            .expect("a Set-Cookie header has a name=value pair");
        let mut path: Option<String> = None;
        let mut secure = false;
        let mut max_age: Option<i64> = None;
        for attr in parts {
            let (k, v) = match attr.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => (attr.trim(), ""),
            };
            match k.to_ascii_lowercase().as_str() {
                "path" => path = Some(v.to_string()),
                "secure" => secure = true,
                "max-age" => max_age = v.parse().ok(),
                _ => {}
            }
        }

        let path = match path {
            Some(p) if p.starts_with('/') => p,
            _ => default_path(request_path),
        };
        self.cookies.retain(|c| !(c.name == name && c.path == path));
        if max_age == Some(0) {
            return;
        }
        if secure && !self.secure_connection {
            return;
        }
        self.cookies.push(Cookie {
            name,
            value,
            path,
            secure,
        });
    }

    pub(crate) fn header_for(&self, request_path: &str) -> Option<String> {
        let sent: Vec<String> = self
            .cookies
            .iter()
            .filter(|c| path_matches(request_path, &c.path))
            .filter(|c| self.secure_connection || !c.secure)
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        (!sent.is_empty()).then(|| sent.join("; "))
    }
}

fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => request_path[..i].to_string(),
    }
}

fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || request_path[cookie_path.len()..].starts_with('/')
}

#[test]
fn the_jar_refuses_to_send_a_cookie_to_a_sibling_path() {
    let mut jar = Jar::new(false);
    jar.store("s=abc; Path=/consent; HttpOnly", "/consent");
    assert_eq!(jar.header_for("/consent").as_deref(), Some("s=abc"));
    assert_eq!(
        jar.header_for("/consent/sub").as_deref(),
        Some("s=abc"),
        "path-match is a prefix match at a `/` boundary"
    );
    assert_eq!(
        jar.header_for("/authorize"),
        None,
        "`/consent` and `/authorize` are SIBLINGS: a cookie scoped to one is never sent to the other"
    );
    assert_eq!(
        jar.header_for("/consentious"),
        None,
        "a prefix that does not end at a `/` boundary is not a path-match"
    );

    let mut jar = Jar::new(false);
    jar.store("s=one; Path=/authorize", "/authorize");
    jar.store("s=two; Path=/consent", "/consent");
    assert_eq!(jar.header_for("/authorize").as_deref(), Some("s=one"));
    assert_eq!(jar.header_for("/consent").as_deref(), Some("s=two"));
    assert_eq!(jar.header_for("/token"), None);
    assert_eq!(jar.header_for("/"), None);

    let mut jar = Jar::new(false);
    jar.store("s=abc; Path=/consent; Secure", "/consent");
    assert_eq!(jar.header_for("/consent"), None);
    let mut jar = Jar::new(true);
    jar.store("s=abc; Path=/consent; Secure", "/consent");
    assert_eq!(jar.header_for("/consent").as_deref(), Some("s=abc"));

    let mut jar = Jar::new(false);
    jar.store("s=abc; Path=/consent", "/consent");
    jar.store("s=; Path=/consent; Max-Age=0", "/consent");
    assert_eq!(jar.header_for("/consent"), None);
}

#[test]
fn the_start_cookie_carries_exactly_the_attributes_it_should() {
    use crate::config::{AsIdentity, OPERATOR_CONSENT_PATH, OPERATOR_DEVICE_PATH};
    use crate::consent::start_cookie;

    for (public_url, secure_expected) in [
        ("https://as.example.com", true),
        ("http://127.0.0.1:8080", false),
        ("https://gw.example.com", true),
        ("http://localhost:8080", false),
    ] {
        let id = AsIdentity::from_cfg(&OauthAsCfg::default(), public_url).expect("valid issuer");
        let cookie = start_cookie(&id, "deadbeef").expect("a representable cookie");
        let c = cookie.to_str().expect("a visible-ASCII cookie");

        let mut jar = Jar::new(secure_expected);
        jar.store(c, id.authorize_path());
        assert!(
            jar.header_for(id.authorize_path()).is_some(),
            "the approval resolver reads this cookie at {}: {c}",
            id.authorize_path()
        );
        for elsewhere in [
            id.token_path(),
            id.jwks_path(),
            id.metadata_path(),
            "/v1/resource/items",
            "/",
            OPERATOR_CONSENT_PATH,
            OPERATOR_DEVICE_PATH,
        ] {
            assert_eq!(
                jar.header_for(elsewhere),
                None,
                "{elsewhere} must never see the start cookie (loopback origins share host-only \
                 cookies across ports, so the admin pages are kept apart by path): {c}"
            );
        }

        assert!(c.contains("; HttpOnly"), "script must not read it: {c}");
        assert!(
            c.contains("; SameSite=Lax"),
            "Strict would withhold the cookie on the cross-site top-level navigations that start \
             and finish this flow: {c}"
        );
        assert_eq!(
            c.contains("; Secure"),
            secure_expected,
            "`Secure` follows the issuer's scheme ({public_url}): {c}"
        );
        assert!(
            c.contains(&format!(
                "; Max-Age={}",
                crate::consent::SESSION_TTL.as_secs()
            )),
            "the cookie's lifetime is the SESSION's lifetime, from the same constant: {c}"
        );
        assert!(
            !c.contains("Path=/;") && !c.ends_with("Path=/"),
            "`Path=/` is the widening this scoping exists to avoid: {c}"
        );
    }
}

async fn register_defaulting_to(issuer: &crate::issuer::Issuer, client_id: &str, default: &[&str]) {
    let scopes = ScopeSet::from_tokens(default.iter().copied()).expect("scope");
    issuer
        .server()
        .register_client(Client {
            client_id: ClientId::new(client_id),
            auth: ClientAuth::Public,
            grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            redirect_uris: vec![REDIRECT_URI.to_string()],
            allowed_scopes: scopes.clone(),
            default_scopes: scopes,
            name: None,
            registration: None,
        })
        .await
        .expect("register client");
}

#[tokio::test]
async fn a_metadata_document_client_naming_no_scope_is_shown_the_default_it_is_granted() {
    let issuer = owner_issuer().await;
    issuer
        .server()
        .store()
        .set_fetcher(Arc::new(StubDocumentHost(json::json!({
            "client_id":CIMD_CLIENT_ID,"redirect_uris":[REDIRECT_URI],
            "token_endpoint_auth_method":"none","client_name":"a client",
        }))));
    let shown = issuer
        .granted_scope(CIMD_CLIENT_ID, None)
        .await
        .expect("the actual owner resolves the consent grant");
    let token = approved_token(&issuer, CIMD_CLIENT_ID).await;
    let record = issuer
        .server()
        .introspect(&token.access_token)
        .await
        .expect("introspection must not fail")
        .expect("the freshly minted token must be live");
    let granted = record.scope.to_string();
    assert_eq!(granted, SCOPE, "the operator's default_grant is granted");
    assert_eq!(
        shown.to_string(),
        granted,
        "the consent grant resolver must name the scope the approval grants"
    );
}

#[tokio::test]
async fn a_failed_default_scope_lookup_refuses_consent_and_recovers() {
    let fault = Arc::new(crate::testkit::MemoryBackend::default());
    let issuer =
        owner_issuer_with_store(crate::testkit::memory_store_on(fault.clone()).await).await;
    register_defaulting_to(&issuer, CLIENT_ID, &[SCOPE]).await;
    fault.fail_client_read.store(true, Ordering::SeqCst);
    assert!(
        issuer.granted_scope(CLIENT_ID, None).await.is_err(),
        "an unresolved grant cannot be approved"
    );
    let shown = issuer
        .granted_scope(CLIENT_ID, None)
        .await
        .expect("the lookup recovers");
    let token = approved_token(&issuer, CLIENT_ID).await;
    let record = issuer
        .server()
        .introspect(&token.access_token)
        .await
        .unwrap()
        .unwrap();
    let granted = record.scope.to_string();
    assert_eq!(
        granted, SCOPE,
        "the recovered request grants its registered default"
    );
    assert_eq!(
        shown.to_string(),
        granted,
        "the recovered consent resolver names the grant"
    );
    const EMPTY: &str = "flow-test-shared-empty-default";
    register_defaulting_to(&issuer, EMPTY, &[]).await;
    let shown = issuer.granted_scope(EMPTY, None).await.unwrap();
    let token = approved_token(&issuer, EMPTY).await;
    let record = issuer
        .server()
        .introspect(&token.access_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        record.scope.to_string(),
        "",
        "a successfully resolved empty default remains valid"
    );
    assert_eq!(shown.to_string(), "");
}

const CIMD_CLIENT_ID: &str = "https://client.example/oauth-client";

struct StubDocumentHost(json::Value);

impl crate::cimd::CimdFetch for StubDocumentHost {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            if url == CIMD_CLIENT_ID {
                Ok(json::to_vec(&self.0).expect("the stub document serialises"))
            } else {
                Err(format!("no document at `{url}`"))
            }
        })
    }
}

#[tokio::test]
async fn a_client_id_metadata_document_admits_a_client_end_to_end() {
    let issuer = owner_issuer().await;
    issuer
        .server()
        .store()
        .set_fetcher(Arc::new(StubDocumentHost(json::json!({
            "client_id":CIMD_CLIENT_ID,"redirect_uris":[REDIRECT_URI],
            "token_endpoint_auth_method":"none","client_name":"a client","scope":SCOPE,
        }))));
    let token = approved_token(&issuer, CIMD_CLIENT_ID).await;
    let record = issuer
        .server()
        .introspect(&token.access_token)
        .await
        .expect("introspection must not fail")
        .expect("the freshly minted token must be live");
    assert_eq!(
        record.client_id.as_str(),
        CIMD_CLIENT_ID,
        "the URL is the client's identity, verbatim"
    );
    assert_eq!(record.scope.to_string(), SCOPE);
}

async fn owner_issuer() -> crate::testkit::Serving {
    owner_issuer_with_store(crate::testkit::memory_store().await).await
}

async fn owner_issuer_with_store(
    store: Arc<busbar_kernel::persistence::facade::CoreStore>,
) -> crate::testkit::Serving {
    let config = OauthAsCfg {
        default_grant: vec![SCOPE.into()],
        ..Default::default()
    };
    crate::testkit::Serving::over(Some(&config), store).await
}

async fn approved_token(
    issuer: &crate::issuer::Issuer,
    client_id: &str,
) -> oauth_as::token::TokenResponse {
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
        .expect("request validates");
    let code = issuer
        .server()
        .issue_authorization_code(oauth_as::server::UserApproval::granted(
            &validated,
            "busbar-operator",
        ))
        .await
        .expect("the approved owner request mints a code");
    issuer
        .server()
        .token(oauth_as::server::TokenRequest::AuthorizationCode {
            client_id: ClientId::new(client_id),
            client_secret: None,
            code: code.code,
            redirect_uri: Some(REDIRECT_URI.into()),
            code_verifier: Some(VERIFIER.into()),
        })
        .await
        .expect("the approved code exchanges")
}

#[tokio::test]
async fn an_unencodable_login_redirect_fails_closed_rather_than_proceeding() {
    use http_body_util::BodyExt as _;
    let response = crate::consent::login_redirect(
        "http://bad\rhost/oauth/consent",
        "/defect2/authorize?response_type=code&client_id=flow-test-client",
        &"a".repeat(64),
    );
    let status = response.status().as_u16();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    let body = String::from_utf8(bytes.to_vec()).expect("response text");
    assert_eq!(status,502,
        "an unencodable login redirect must fail closed with a 502, not proceed as though the resource owner had answered: got {status} {body}");
}

#[tokio::test]
async fn issued_code_tokens_retain_their_live_private_records_for_each_default_scope() {
    let config = OauthAsCfg {
        default_grant: vec!["read".into(), "write".into()],
        ..Default::default()
    };
    let issuer =
        crate::testkit::Serving::over(Some(&config), crate::testkit::memory_store().await).await;
    for (index, default) in ["read", "read write", ""].into_iter().enumerate() {
        let client_id = format!("owner-record-{index}");
        let scope = ScopeSet::parse(default).expect("scope");
        issuer
            .server()
            .register_client(Client {
                client_id: ClientId::new(&client_id),
                auth: ClientAuth::Public,
                grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
                redirect_uris: vec![REDIRECT_URI.into()],
                allowed_scopes: scope.clone(),
                default_scopes: scope,
                name: None,
                registration: None,
            })
            .await
            .expect("the real owner storage registers the client");
        let request = oauth_as::authorization::AuthorizationRequest::from_pairs([
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ]);
        let validated = issuer
            .server()
            .validate_authorization_request(&request)
            .await
            .expect("request validates");
        let code = issuer
            .server()
            .issue_authorization_code(oauth_as::server::UserApproval::granted(
                &validated,
                "busbar-operator",
            ))
            .await
            .expect("the approved owner request mints a code");
        let token = issuer
            .server()
            .token(oauth_as::server::TokenRequest::AuthorizationCode {
                client_id: ClientId::new(&client_id),
                client_secret: None,
                code: code.code,
                redirect_uri: Some(REDIRECT_URI.into()),
                code_verifier: Some(VERIFIER.into()),
            })
            .await
            .expect("the approved code exchanges");
        let record = issuer
            .server()
            .introspect(&token.access_token)
            .await
            .expect("introspection must not fail")
            .expect("the freshly minted token must be live");
        assert_eq!(record.client_id.as_str(), client_id);
        assert_eq!(record.subject.as_deref(), Some("busbar-operator"));
        assert_eq!(record.scope.to_string(), default);
    }
}

/// The FAPI 2.0 posture's issuer (PAR required) with [`CLIENT_ID`] registered.
async fn fapi2_issuer() -> crate::testkit::Serving {
    let config = OauthAsCfg {
        default_grant: vec![SCOPE.into()],
        fapi2: true,
        ..Default::default()
    };
    let issuer =
        crate::testkit::Serving::over(Some(&config), crate::testkit::memory_store().await).await;
    register_defaulting_to(&issuer, CLIENT_ID, &[SCOPE]).await;
    issuer
}

/// RFC 6749 s4.1.2.1, which RFC 9126 s4 defers to: `refused` is an error redirect back to the
/// validated [`REDIRECT_URI`] carrying `code`, `state` and `iss`, never a page.
fn assert_redirected_to_the_client(
    refused: Result<
        oauth_as::authorization::ValidatedAuthorizationRequest,
        oauth_as::authorization::AuthorizationError,
    >,
    code: &str,
) {
    match refused {
        Err(oauth_as::authorization::AuthorizationError::Redirect(r)) => {
            assert_eq!(r.redirect_uri, REDIRECT_URI, "{r:?}");
            assert_eq!(r.error.error.as_str(), code, "{r:?}");
            assert_eq!(r.state.as_deref(), Some("s1"), "{r:?}");
            assert!(!r.iss.is_empty(), "{r:?}");
        }
        other => panic!("a refusal to a validated client is a redirect to it, got {other:?}"),
    }
}

/// Under the PAR-only policy a query request from a known client naming its registered redirect
/// URI is refused BACK TO THE CLIENT; with a redirect URI it never registered it stays a direct
/// refusal (never an open redirect).
#[tokio::test]
async fn a_query_request_under_the_par_only_policy_is_refused_to_the_client() {
    let issuer = fapi2_issuer().await;
    let query = |redirect_uri: &'static str| {
        oauth_as::authorization::AuthorizationRequest::from_pairs([
            ("response_type", "code"),
            ("client_id", CLIENT_ID),
            ("redirect_uri", redirect_uri),
            ("scope", SCOPE),
            ("state", "s1"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
    };
    assert_redirected_to_the_client(
        issuer
            .server()
            .validate_authorization_request(&query(REDIRECT_URI))
            .await,
        "invalid_request",
    );
    let stray = issuer
        .server()
        .validate_authorization_request(&query("https://attacker.example/cb"))
        .await;
    assert!(
        matches!(
            stray,
            Err(oauth_as::authorization::AuthorizationError::Direct(_))
        ),
        "an unregistered redirect URI is never redirected to: {stray:?}"
    );
}

/// A used `request_uri` is no pending request (so the consent gate offers no second consent
/// screen for it), and presenting it again is refused BACK TO THE CLIENT that pushed it as
/// `invalid_request_uri` (RFC 9126 s4, s7.3).
#[tokio::test]
async fn a_used_request_uri_is_not_pending_and_its_replay_is_refused_to_the_client() {
    use oauth_as::store::Storage as _;
    let issuer = fapi2_issuer().await;
    let handle = "urn:ietf:params:oauth:request_uri:flow-replay";
    let mut record = oauth_as::par::PushedAuthorizationRequest::new(
        handle,
        ClientId::new(CLIENT_ID),
        std::time::SystemTime::now() + std::time::Duration::from_secs(60),
    );
    record.pushed_at = std::time::SystemTime::now();
    record.response_type = Some("code".into());
    record.redirect_uri = Some(REDIRECT_URI.into());
    record.scope = Some(SCOPE.into());
    record.state = Some("s1".into());
    record.code_challenge = Some(CHALLENGE.into());
    record.code_challenge_method = Some("S256".into());
    let stored = issuer
        .server()
        .store()
        .put_pushed_authorization_request(record)
        .await
        .expect("the store takes the pushed request");
    assert!(
        matches!(stored, oauth_as::store::WriteOutcome::Applied),
        "the pushed request is stored"
    );
    assert!(
        issuer.pushed(handle).await.is_some(),
        "a pushed request is pending until it is used"
    );

    issuer
        .server()
        .validate_pushed_authorization_request(CLIENT_ID, handle)
        .await
        .expect("the pushed request validates once");
    assert!(
        issuer.pushed(handle).await.is_none(),
        "a used request_uri is no pending request: no second consent screen"
    );

    for _ in 0..2 {
        assert_redirected_to_the_client(
            issuer
                .server()
                .validate_pushed_authorization_request(CLIENT_ID, handle)
                .await,
            "invalid_request_uri",
        );
        assert!(issuer.pushed(handle).await.is_none());
    }
}
