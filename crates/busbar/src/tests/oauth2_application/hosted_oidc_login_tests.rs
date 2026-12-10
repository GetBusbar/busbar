// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hosted browser login through the pinned OIDC product image (`busbar-auth-oidc`, the MIN-3 image
//! `busbar-ci-checks test-libs` drops in as `BUSBAR_TEST_AUTH_OIDC_CDYLIB`), booted as the binary boots it
//! (`native_admin`: `min3_boot` opens every identity provider and binds its hosted-login door
//! before the generation serves).
//!
//! The identity provider is a mock served here over TLS: discovery, a key set, and a token endpoint
//! that answers what the test arranged for each authorization code (an ES256 `id_token` naming the
//! client as its audience and a given nonce, or a 503 with `Retry-After`) and records the
//! `code_verifier` it was sent. The browser is the test: it reads the chooser, follows the begin
//! redirect only as far as its `Location`, and comes back to `/auth/token` with the `state` and a
//! code, as the provider would send it.
//!
//! What it proves: the button is served; the begin redirect carries the plugin's PKCE challenge
//! (S256), core's state and core's nonce; the plugin's sealed STATE comes back to it at the
//! callback (the verifier the token endpoint receives hashes to the challenge of the begin); the
//! verified subject gets its key page; an `id_token` bound to another nonce is refused with no key;
//! a provider outage is the provider-unavailable page with the provider's own delay; and a
//! document 1.5.5 accepted, upgraded by the boot's own step 1, boots whole and signs in.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use busbar_contract::crypto::ecdsa_p256;
use busbar_contract::json::{json, JsonValueTrait as _};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The identity provider's name under `identity-providers:` (the button, `?method=`).
const METHOD: &str = "corp";
/// The OAuth client Busbar is at the mock provider.
const CLIENT_ID: &str = "busbar-hosted-login";
/// The client secret the deployment references from a file; the mock compares it, never prints it.
const CLIENT_SECRET: &str = "oidc-e2e-client-secret";
/// The provider's subject for the signed-in user.
const SUBJECT: &str = "alice";
/// The group the `id_token` names, bound to a self-serve group in `auth.role_bindings`.
const ROLE: &str = "eng";
/// The key id of the mock provider's one signing key.
const KID: &str = "mock-idp-es256";
/// The login cookie the hosted flow sets at begin and reads at the callback.
const LOGIN_COOKIE: &str = "__Host-busbar_login";

/// What the mock token endpoint answers for one authorization code.
#[derive(Clone)]
enum TokenAnswer {
    /// A signed `id_token` carrying this nonce.
    IdToken { nonce: String },
    /// `503 Service Unavailable` with `Retry-After: <secs>`.
    Unavailable { retry_after: u64 },
}

/// One token request the mock received, as the test checks it.
#[derive(Clone, Debug, Default)]
struct TokenRequest {
    grant_type: String,
    redirect_uri: String,
    client_id: String,
    /// Whether the request carried the configured client secret (never the value itself).
    client_secret_matches: bool,
    code_verifier: String,
}

/// The mock identity provider: its origin (the issuer), its one ES256 key, the answer arranged for
/// each code, and every token request it received, by code.
struct MockIdp {
    issuer: String,
    key: ecdsa_p256::KeyPair,
    answers: Mutex<HashMap<String, TokenAnswer>>,
    received: Mutex<HashMap<String, TokenRequest>>,
}

impl MockIdp {
    fn arrange(&self, code: &str, answer: TokenAnswer) {
        self.answers
            .lock()
            .expect("the mock's answers")
            .insert(code.to_owned(), answer);
    }

    fn received(&self, code: &str) -> Option<TokenRequest> {
        self.received
            .lock()
            .expect("the mock's requests")
            .get(code)
            .cloned()
    }

    fn discovery(&self) -> String {
        let issuer = &self.issuer;
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "code_challenge_methods_supported": ["S256"],
        })
        .to_string()
    }

    fn jwks(&self) -> String {
        let point = self.key.public_key();
        json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "x": B64.encode(&point[1..33]),
                "y": B64.encode(&point[33..65]),
                "kid": KID,
                "alg": "ES256",
                "use": "sig",
            }],
        })
        .to_string()
    }

    /// An ES256 `id_token` for [`SUBJECT`], issued by this provider to [`CLIENT_ID`], bound to
    /// `nonce`.
    fn id_token(&self, nonce: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is past the epoch")
            .as_secs();
        let header = B64.encode(json!({"alg": "ES256", "typ": "JWT", "kid": KID}).to_string());
        let claims = B64.encode(
            json!({
                "iss": self.issuer,
                "sub": SUBJECT,
                "aud": CLIENT_ID,
                "iat": now,
                "exp": now + 300,
                "nonce": nonce,
                "groups": [ROLE],
                "name": "Alice Example",
            })
            .to_string(),
        );
        let input = format!("{header}.{claims}");
        let signature = self
            .key
            .sign_fixed(input.as_bytes())
            .expect("the mock provider signs its id_token");
        format!("{input}.{}", B64.encode(signature))
    }

    /// `POST /token`: record the request, then answer what the test arranged for its code (an
    /// unknown code is `invalid_grant`, as a provider answers one it never issued).
    fn token(&self, body: &[u8]) -> axum::response::Response {
        use axum::http::{header, StatusCode};
        use axum::response::IntoResponse as _;
        let form: HashMap<String, String> = url::form_urlencoded::parse(body)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let field = |name: &str| form.get(name).cloned().unwrap_or_default();
        let code = field("code");
        self.received.lock().expect("the mock's requests").insert(
            code.clone(),
            TokenRequest {
                grant_type: field("grant_type"),
                redirect_uri: field("redirect_uri"),
                client_id: field("client_id"),
                client_secret_matches: form.get("client_secret").map(String::as_str)
                    == Some(CLIENT_SECRET),
                code_verifier: field("code_verifier"),
            },
        );
        let answer = self
            .answers
            .lock()
            .expect("the mock's answers")
            .get(&code)
            .cloned();
        match answer {
            Some(TokenAnswer::IdToken { nonce }) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                json!({
                    "access_token": "mock-access-token",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "id_token": self.id_token(&nonce),
                })
                .to_string(),
            )
                .into_response(),
            Some(TokenAnswer::Unavailable { retry_after }) => (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, retry_after.to_string())],
                "the mock provider is down",
            )
                .into_response(),
            None => (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json")],
                json!({"error": "invalid_grant"}).to_string(),
            )
                .into_response(),
        }
    }
}

/// Serve the mock provider over TLS (the OAuth suites' test identity, for `127.0.0.1`) on its own
/// runtime thread, as the boot's verifier reads its key set before the deployment serves.
fn serve_mock_idp() -> Arc<MockIdp> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the mock provider's socket");
    listener
        .set_nonblocking(true)
        .expect("nonblocking mock provider socket");
    let issuer = format!(
        "https://{}",
        listener.local_addr().expect("the mock provider's address")
    );
    let pkcs8 = ecdsa_p256::generate_pkcs8().expect("generate the mock provider's P-256 key");
    let idp = Arc::new(MockIdp {
        issuer,
        key: ecdsa_p256::from_pkcs8(&pkcs8).expect("load the mock provider's key"),
        answers: Mutex::default(),
        received: Mutex::default(),
    });
    let json_answer = |body: String| {
        (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            body,
        )
    };
    let (discovery, jwks, token) = (Arc::clone(&idp), Arc::clone(&idp), Arc::clone(&idp));
    let router = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            axum::routing::get(move || {
                let body = discovery.discovery();
                async move { json_answer(body) }
            }),
        )
        .route(
            "/jwks",
            axum::routing::get(move || {
                let body = jwks.jwks();
                async move { json_answer(body) }
            }),
        )
        .route(
            "/token",
            axum::routing::post(move |body: axum::body::Bytes| {
                let answer = token.token(&body);
                async move { answer }
            }),
        );
    super::serve_boot_router(listener, router);
    idp
}

/// The deployment, booted as the binary boots it, with `identity-providers.corp` over the pinned
/// OIDC image and its `browser_login` block; `public_url` is the loopback data listener the test
/// reaches, so the provider's redirect back is `<public_url>/auth/token`.
struct Hosted {
    /// The data listener's origin (`public_url`).
    base: String,
    /// The admin listener's origin, where the operator reads what a sign-in provisioned.
    admin: String,
    _served: crate::distribution::rig::native_admin::ServedAdmin,
}

/// What a hosted deployment's document names, staged before the document is written: the actual
/// Store and the pinned OIDC image (a signed archive) in one plugin directory, the fixture
/// publisher's trust of both, the bound operator credential, the signing key and the client
/// secret files, and the two loopback listeners.
struct Staged {
    store_module: String,
    directory: std::path::PathBuf,
    store_settings: busbar_contract::json::Value,
    /// The OIDC image's module word.
    oidc_module: String,
    trusted: busbar_kernel::config::PluginsCfg,
    /// The operator credential's provider word, bound by the start stage.
    operator: &'static str,
    operator_token: std::path::PathBuf,
    signing_key: std::path::PathBuf,
    client_secret: std::path::PathBuf,
    listen: String,
    admin_listen: String,
    /// The data listener's origin, the deployment's `public_url`.
    base: String,
}

fn stage(tag: &str) -> Staged {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (store_module, directory, store_settings) = crate::distribution::rig::actual_store(tag);
    crate::dist_root_install::install();
    let oidc = super::plugins::token_verifier_cdylib_path()
        .expect("build the pinned auth-oidc product cdylib before running OAuth application tests");
    let manifest =
        super::plugins::native_manifest("auth", &oidc, super::plugins::FIXTURE_PUBLISHER);
    let oidc_module = manifest.name.clone();
    let archive = super::plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(&oidc).expect("the actual auth library reads"),
    );
    std::fs::write(directory.join("auth-product.tar.gz"), archive)
        .expect("stage the actual auth archive");
    let trusted = super::plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&trusted);
    let operator_token = directory.join("operator-token");
    std::fs::write(&operator_token, super::NATIVE_OPERATOR).expect("write the operator input");
    let signing_key = directory.join("signing-key");
    std::fs::write(&signing_key, hex::encode([0x47u8; 32])).expect("write the signing input");
    let client_secret = directory.join("oidc-client-secret");
    std::fs::write(&client_secret, CLIENT_SECRET).expect("write the client secret input");
    let (listen, admin_listen) = super::loopback_addresses();
    let base = format!("http://{listen}");
    Staged {
        store_module,
        directory,
        store_settings,
        oidc_module,
        trusted,
        operator,
        operator_token,
        signing_key,
        client_secret,
        listen,
        admin_listen,
        base,
    }
}

/// Boot `document` whole over `staged`'s plugins, at the listeners it configures, as the binary
/// boots it (`native_admin`): from its configuration file, as `main` boots it. A sign-in's self
/// mint provisions the user's personal group by building a fresh generation over that file
/// (8df037790e, T193), so a deployment with no file issues no key. The file states the very
/// document served, with the plaintext test listener's acceptance the fixture gives the served
/// configuration (as `auth_dpop_tests` writes it).
async fn boot(staged: &Staged, mut document: busbar_contract::json::Value) -> Hosted {
    if document.get("listen_insecure_transport").is_none() {
        document["listen_insecure_transport"] =
            json!({ "accept": ["plaintext"], "reason": "test fixture data listener" });
    }
    let config_path = staged.directory.join("config.json");
    let providers_path = staged.directory.join("providers.json");
    std::fs::write(
        &config_path,
        busbar_contract::json::to_string(&document).expect("the document serializes"),
    )
    .expect("write the configuration file");
    std::fs::write(&providers_path, b"{}").expect("write the providers file");
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, staged.trusted.clone())
            .at_configured_binds()
            .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    Hosted {
        base: staged.base.clone(),
        admin: format!("http://{}", staged.admin_listen),
        _served: served,
    }
}

async fn serve_hosted(idp: &MockIdp) -> Hosted {
    let staged = stage("oauth-hosted-oidc");
    let issuer = &idp.issuer;
    let operator = staged.operator;
    let mut document = json!({
        "listen": staged.listen,
        "admin_listen": staged.admin_listen,
        "public_url": staged.base,
        "providers": {},
        "store": { "module": staged.store_module, "settings": staged.store_settings },
        "plugins": super::plugins::config_document(&staged.trusted),
        "advanced": {},
        "outbound": { "block_private_addresses": false },
        "auth": {
            "chain": ["keys"],
            "admin_auth": [operator],
            "signing_key": { "file": staged.signing_key },
            "key_ttl": "1h",
            "role_bindings": {},
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "identity-providers": {},
    });
    // The provider's group is bound to the self-serve group `team`.
    let mut binding = json!({});
    binding[ROLE] = json!({ "group": "team" });
    document["auth"]["role_bindings"][METHOD] = binding;
    // The OIDC image with its `browser_login` block: the client secret is a file reference core
    // binds, and the provider's TLS is trusted through the OAuth suites' test CA.
    document["identity-providers"][METHOD] = json!({
        "module": staged.oidc_module,
        "browser_login": {},
        "settings": {
            "issuer": issuer,
            "audience": CLIENT_ID,
            "client_id": CLIENT_ID,
            "client_secret": { "file": staged.client_secret },
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_url": format!("{issuer}/jwks"),
            "ca_cert_pem": super::tls_identity().1,
        },
    });
    document["identity-providers"][operator] = json!({
        "module": operator,
        "settings": { "sha256": super::plugins::operator_sha256_of(&staged.operator_token) },
    });
    boot(&staged, document).await
}

/// The `name=value` of the login cookie a response sets, as the browser sends it back.
fn login_cookie(response: &busbar_core_connector::test_support::https::Response) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .find(|pair| {
            pair.strip_prefix(LOGIN_COOKIE)
                .and_then(|rest| rest.strip_prefix('='))
                .is_some_and(|value| !value.is_empty())
        })
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("the begin sets the {LOGIN_COOKIE} cookie"))
}

/// One begun login: the authorize URL's parameters and the cookie the begin set.
struct Begun {
    params: HashMap<String, String>,
    cookie: String,
}

impl Begun {
    fn param(&self, name: &str) -> &str {
        self.params
            .get(name)
            .unwrap_or_else(|| panic!("the authorize URL carries `{name}`: {:?}", self.params))
    }
}

/// `GET /auth/token?method=corp`: a 302 to the mock provider's authorize endpoint, setting the
/// login cookie.
async fn begin(hosted: &Hosted, idp: &MockIdp) -> Begun {
    let response = super::client()
        .get(format!("{}/auth/token?method={METHOD}", hosted.base))
        .send()
        .await
        .expect("the begin answers");
    let status = response.status();
    let location = response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let cookie = (status == 302).then(|| login_cookie(&response));
    let body = response.text().await.unwrap_or_default();
    assert_eq!(status, 302, "the begin redirects to the provider: {body}");
    let location = location.expect("the begin's redirect names a Location");
    assert!(
        location.starts_with(&format!("{}/authorize?", idp.issuer)),
        "the begin sends the browser to the configured provider's authorize endpoint: {location}"
    );
    let authorize = url::Url::parse(&location).expect("the Location is an absolute URL");
    let params: HashMap<String, String> = authorize
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert!(
        !params.contains_key("client_secret"),
        "the authorize URL never carries the client secret"
    );
    Begun {
        params,
        cookie: cookie.expect("the begin set the login cookie"),
    }
}

/// The provider's redirect back: `GET /auth/token?code=..&state=..` with the login cookie.
async fn callback(
    hosted: &Hosted,
    begun: &Begun,
    code: &str,
) -> busbar_core_connector::test_support::https::Response {
    super::client()
        .get(format!("{}/auth/token", hosted.base))
        .query(&[("code", code), ("state", begun.param("state"))])
        .header("cookie", begun.cookie.clone())
        .send()
        .await
        .expect("the callback answers")
}

/// The login cookie's MACed payload (`base64url(JSON) "." tag`), decoded: what anyone holding
/// the browser's cookie can read.
fn cookie_payload(cookie: &str) -> String {
    let value = cookie
        .strip_prefix(LOGIN_COOKIE)
        .and_then(|rest| rest.strip_prefix('='))
        .expect("the login cookie's name=value");
    let payload = value.split('.').next().unwrap_or_default();
    String::from_utf8_lossy(
        &B64.decode(payload)
            .expect("the cookie payload is base64url"),
    )
    .into_owned()
}

/// The identity id the OIDC image names [`SUBJECT`] by: `oidc-v2:` ‖ base64url(issuer) ‖ `:` ‖ sub.
fn principal_id(issuer: &str) -> String {
    format!("oidc-v2:{}:{SUBJECT}", B64.encode(issuer.as_bytes()))
}

#[tokio::test]
async fn oidc_image_signs_in_through_the_hosted_login() {
    let idp = serve_mock_idp();
    let hosted = serve_hosted(&idp).await;

    // (1) The deployment boots with `browser_login` on the OIDC image and its chooser lists the
    // provider's button.
    let chooser = super::client()
        .get(format!("{}/auth/token", hosted.base))
        .send()
        .await
        .expect("the chooser answers");
    assert_eq!(chooser.status(), 200);
    let chooser = chooser.text().await.expect("the chooser's body");
    assert!(
        chooser.contains(&format!("href=\"/auth/token?method={METHOD}\"")),
        "the chooser lists the '{METHOD}' button: {chooser}"
    );
    assert_eq!(
        chooser.matches("class=\"provider\"").count(),
        1,
        "exactly one hosted-login button (the operator credential is no button): {chooser}"
    );

    // (2) Begin: a 302 to the provider's authorize endpoint with the authorization-code request,
    // core's state and nonce, and the plugin's PKCE challenge.
    let signed_in = begin(&hosted, &idp).await;
    assert_eq!(signed_in.param("response_type"), "code");
    assert_eq!(signed_in.param("client_id"), CLIENT_ID);
    assert_eq!(
        signed_in.param("redirect_uri"),
        format!("{}/auth/token", hosted.base),
        "the provider sends the browser back to this deployment's own public URL"
    );
    assert!(
        signed_in.param("scope").split(' ').any(|s| s == "openid"),
        "an OIDC login asks for `openid`: {:?}",
        signed_in.params
    );
    assert_eq!(signed_in.param("code_challenge_method"), "S256");
    let challenge = signed_in.param("code_challenge").to_owned();
    let (state, nonce) = (
        signed_in.param("state").to_owned(),
        signed_in.param("nonce").to_owned(),
    );
    assert!(
        !challenge.is_empty() && !state.is_empty() && !nonce.is_empty() && state != nonce,
        "a challenge, a state and a distinct nonce: {:?}",
        signed_in.params
    );

    // (3) The callback: the token endpoint receives the verifier of this login's challenge (the
    // plugin's STATE, sealed by core, came back to it), and the verified subject gets its key.
    idp.arrange(
        "code-signed-in",
        TokenAnswer::IdToken {
            nonce: nonce.clone(),
        },
    );
    let response = callback(&hosted, &signed_in, "code-signed-in").await;
    let status = response.status();
    let no_store = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let page = response.text().await.expect("the key page's body");
    assert_eq!(status, 200, "the callback signs the user in: {page}");
    assert_eq!(
        no_store.as_deref(),
        Some("no-store"),
        "the key page is never cached"
    );
    assert!(
        page.contains("You're in") && page.contains("id=\"key\""),
        "the callback renders the key page: {page}"
    );
    let subject = principal_id(&idp.issuer);
    assert!(
        page.contains(&format!(
            "Signed in as <span class=\"mono\">{subject}</span>"
        )),
        "the key page names the id_token's subject ({subject}): {page}"
    );
    // PLG-WEB-oidc ("Developers self-serve a budgeted key via SSO"): the sign-in provisioned the
    // subject's own leaf group, stamped with `team`'s child_default budget (500 a month), and the
    // key it issued is that leaf's: the operator reads both on the admin listener.
    let leaf = format!("user:{subject}");
    let (status, group) = operator_read(&hosted, &format!("/api/v1/admin/groups/{leaf}")).await;
    assert_eq!(
        status, 200,
        "the signed-in subject's leaf group exists: {group}"
    );
    assert!(
        group.contains("\"metric\":\"budget\",\"amount\":500,\"per\":\"month\""),
        "the leaf carries team's child_default budget, 500 a month: {group}"
    );
    let (status, keys) = operator_read(&hosted, "/api/v1/admin/keys").await;
    assert_eq!(status, 200, "the operator lists the keys: {keys}");
    assert!(
        keys.contains(&format!("\"group\":\"{leaf}\"")),
        "the key the sign-in issued is bound to the budgeted leaf {leaf}: {keys}"
    );
    let exchanged = idp
        .received("code-signed-in")
        .expect("the plugin exchanged the code at the token endpoint");
    assert_eq!(exchanged.grant_type, "authorization_code");
    assert_eq!(exchanged.client_id, CLIENT_ID);
    assert_eq!(
        exchanged.redirect_uri,
        format!("{}/auth/token", hosted.base),
        "the exchange names the redirect URI of the begin"
    );
    assert!(
        exchanged.client_secret_matches,
        "the exchange carries the client secret the deployment references"
    );
    assert_eq!(
        B64.encode(busbar_contract::crypto::sha256(
            exchanged.code_verifier.as_bytes()
        )),
        challenge,
        "the verifier the token endpoint received is the one whose S256 the begin sent: the \
         plugin's sealed STATE round-tripped"
    );
    assert!(
        !cookie_payload(&signed_in.cookie).contains(&exchanged.code_verifier),
        "the login cookie never holds the plugin's PKCE verifier in the clear"
    );

    // (4) An id_token bound to another nonce: the security check fails and no key is issued.
    let other_nonce = begin(&hosted, &idp).await;
    idp.arrange(
        "code-other-nonce",
        TokenAnswer::IdToken {
            nonce: format!("not-{}", other_nonce.param("nonce")),
        },
    );
    let response = callback(&hosted, &other_nonce, "code-other-nonce").await;
    let status = response.status();
    let page = response.text().await.expect("the refusal page's body");
    assert_eq!(status, 400, "a nonce mismatch is refused: {page}");
    assert!(
        page.contains("Sign-in couldn&#39;t be verified"),
        "the refusal says the sign-in couldn't be verified: {page}"
    );
    assert!(
        !page.contains("id=\"key\"") && !page.contains("You're in"),
        "no key for an id_token bound to another login: {page}"
    );
    assert!(
        idp.received("code-other-nonce").is_some(),
        "the refusal is the plugin's nonce check on the provider's answer"
    );

    // (5) The provider's token endpoint is down (503, Retry-After: 30): the provider-unavailable
    // page, with the provider's delay.
    let outage = begin(&hosted, &idp).await;
    idp.arrange("code-outage", TokenAnswer::Unavailable { retry_after: 30 });
    let response = callback(&hosted, &outage, "code-outage").await;
    let status = response.status();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let page = response.text().await.expect("the outage page's body");
    assert_eq!(status, 503, "a provider outage is retryable: {page}");
    assert_eq!(
        retry_after.as_deref(),
        Some("30"),
        "the outage page carries the provider's Retry-After"
    );
    assert!(
        page.contains("Couldn&#39;t reach your provider") && !page.contains("id=\"key\""),
        "the provider-unavailable page, with no key: {page}"
    );
}

/// v1.5.5's config grammar and boot rules, vendored beside the migrator's corpus tests: what 1.5.5
/// accepted of a document.
#[path = "../../../../busbar-migrate/tests/v155/mod.rs"]
mod v155;

/// 1.5.5's built-in operator credential module (`ADMIN_TOKENS_MODULE`), the one module 1.5.5 took
/// a `token:` on.
const ADMIN_TOKENS_1_5_5: &str = "admin-tokens";

/// A YAML scalar holding `text` exactly: its JSON string, which YAML reads as the same
/// double-quoted scalar (a PEM's line breaks included).
fn scalar(text: &str) -> String {
    json!(text).to_string()
}

/// [`scalar`] of a path.
fn path_scalar(path: &std::path::Path) -> String {
    scalar(&path.display().to_string())
}

/// The config.yaml of a 1.5.5 hosted-login deployment over the OIDC image, at `staged`'s listeners
/// and files, its provider the mock at `issuer`, written only with keys 1.5.5 read
/// ([`v155::refusals`] holds it to that): the top-level `public_url:` 1.5.5 required beside a
/// `browser_login` and built the provider's redirect from; the login client under
/// `browser_login` (1.5.5's `BrowserLoginCfg`); the provider's endpoints and its TLS trust
/// (`ca_cert_pem`) in the settings 1.5.5's OIDC plugin read (busbar-auth-oidc v1.0.6
/// `OidcConfig`); the operator token as 1.5.5's `token:` reference; the self-serve group the
/// provider's role is bound to; the actual Store; and `plugins.enabled`, which 1.5.5 required for
/// a plugin Store and a plugin provider. `providers:` and `models:` are empty: 1.5.5 required both.
fn source_1_5_5(staged: &Staged, issuer: &str) -> String {
    let operator = scalar(staged.operator);
    format!(
        "listen: {listen}\n\
         admin_listen: {admin_listen}\n\
         public_url: {base}\n\
         identity-providers:\n  \
           {operator}: {{ module: {operator}, token: {{ file: {operator_token} }} }}\n  \
           {METHOD}:\n    \
             module: {module}\n    \
             settings: {{ issuer: {issuer_scalar}, audience: {CLIENT_ID}, \
                          authorization_endpoint: {authorize}, token_endpoint: {token}, \
                          jwks_url: {jwks}, ca_cert_pem: {ca} }}\n    \
             browser_login: {{ client_id: {CLIENT_ID}, client_secret: {{ file: {client_secret} }} }}\n\
         auth:\n  \
           chain: [keys]\n  \
           admin_auth: [{operator}]\n  \
           signing_key: {{ file: {signing_key} }}\n  \
           key_ttl: 1h\n  \
           role_bindings:\n    \
             {METHOD}:\n      \
               {ROLE}: {{ group: team }}\n\
         groups:\n  \
           team: {{}}\n\
         providers: {{}}\n\
         models: {{}}\n\
         store: {{ module: {store_module}, settings: {store_settings} }}\n\
         plugins: {{ enabled: true, dir: {dir} }}\n",
        listen = scalar(&staged.listen),
        admin_listen = scalar(&staged.admin_listen),
        base = scalar(&staged.base),
        operator_token = path_scalar(&staged.operator_token),
        module = scalar(&staged.oidc_module),
        issuer_scalar = scalar(issuer),
        authorize = scalar(&format!("{issuer}/authorize")),
        token = scalar(&format!("{issuer}/token")),
        jwks = scalar(&format!("{issuer}/jwks")),
        ca = scalar(super::tls_identity().1),
        client_secret = path_scalar(&staged.client_secret),
        signing_key = path_scalar(&staged.signing_key),
        store_module = scalar(&staged.store_module),
        store_settings = staged.store_settings,
        dir = path_scalar(&staged.directory),
    )
}

/// The secret instances step 5 resolves a 1.5.5 operator `token:` through, opened as
/// `--validate` opens them before its digest (`cli::validate_read`): the `judged` upgrade (the
/// operator in its settings shape) read under the boot's rules, with the staged plugins' trust
/// (the same plumbing the boot below adds), its Store-bootstrap projection, and
/// [`ValidateOpened::open`](crate::root::min3_boot::ValidateOpened::open) over the admitted images.
/// The kernel's secret axis resolves through them while the answer lives.
async fn offline_secrets(staged: &Staged, judged: &str) -> crate::root::min3_boot::ValidateOpened {
    let mut document: busbar_contract::json::Value =
        busbar_contract::yaml::from_str(judged).expect("the judged upgrade parses");
    document["plugins"] = super::plugins::config_document(&staged.trusted);
    let directory = super::plugins::scratch("oauth-hosted-oidc-1-5-5-judged");
    let config = directory.join("config.json");
    std::fs::write(
        &config,
        busbar_contract::json::to_string(&document).expect("the judged upgrade serializes"),
    )
    .expect("write the judged upgrade");
    let providers = directory.join("providers.json");
    std::fs::write(&providers, b"{}").expect("write the providers file");
    let process = crate::root::boot::images::process().expect("the process's loader resources");
    let loaded = busbar_kernel::load_config_from_disk_judged(
        &config,
        Some(&providers),
        true,
        busbar_kernel::config::EnvSubst::Lenient,
        &crate::root::boot_app::ConfigRules {
            process: Arc::clone(&process),
        },
    )
    .unwrap_or_else(|refusal| panic!("the judged upgrade loads: {refusal}"));
    let images = crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&loaded.deploy.plugins),
    )
    .unwrap_or_else(|refusal| panic!("the judged upgrade's images prepare: {}", refusal.0));
    let base = crate::root::boot_app::store_bootstrap(&loaded.deploy)
        .unwrap_or_else(|errors| panic!("the Store bootstrap resolves: {}", errors.join("\n")));
    let guard = crate::root::connector::dest_judge(&base).guard().clone();
    crate::root::min3_boot::ValidateOpened::open(&process, images.images.clone(), &base, guard)
        .await
        .unwrap_or_else(|refusal| panic!("the offline secret instances open: {refusal}"))
}

/// FINISH-g4 round 5: a 1.5.5 hosted-login deployment upgrades, boots and signs in. The document
/// is one 1.5.5 accepted ([`source_1_5_5`], held to 1.5.5's grammar and boot rules); the boot's
/// own step 1 plans it (`root::migrate::step1`: `busbar_migrate::plan` over the linked images'
/// facts) and the document booted is the one the boot's write writes (the operator token's digest
/// in place of its reference), whole, with only the test plumbing named below added. The
/// upgrade carries 1.5.5's top-level `public_url:` as written, keeps the `browser_login` block
/// (MIGRATOR-AT-BOOT, P155-04) and moves the login client into the provider's settings; the
/// provider's sign-in then issues the key.
#[tokio::test]
async fn a_1_5_5_hosted_login_document_upgrades_boots_whole_and_signs_in() {
    const CHILD: &str = "BUSBAR_HOSTED_OIDC_1_5_5_DOCUMENT_CHILD_3C42";
    const WITNESS: &str = "actual root case \
                           a_1_5_5_hosted_login_document_upgrades_boots_whole_and_signs_in \
                           completed";
    isolated!(CHILD, WITNESS);
    let idp = serve_mock_idp();
    let staged = stage("oauth-hosted-oidc-1-5-5");
    assert_eq!(
        staged.operator, ADMIN_TOKENS_1_5_5,
        "the operator credential answers to 1.5.5's built-in word, so the 1.5.5 document names it \
         as 1.5.5 did"
    );

    // The 1.5.5 document, and 1.5.5's judgement of it.
    let source = source_1_5_5(&staged, &idp.issuer);
    let refusals = v155::refusals(&source, &[staged.oidc_module.as_str()]);
    let unparsed = refusals
        .iter()
        .any(|refusal| refusal.starts_with(v155::UNPARSED));
    assert!(
        refusals.is_empty(),
        "1.5.5 accepts the 1.5.5 document (unparsed: {unparsed}):\n{}\n---\n{source}",
        refusals.join("\n")
    );

    // The boot's own upgrade of it, as its write writes it.
    let directory = super::plugins::scratch("oauth-hosted-oidc-1-5-5-config");
    std::fs::write(directory.join("providers.yaml"), "{}\n").expect("the 1.5.5 catalog");
    let config = directory.join("config.yaml");
    std::fs::write(&config, &source).expect("the 1.5.5 config.yaml");
    // No listener probe: the deployment binds its own listeners when it boots.
    let no_probe = |_: &str| -> Result<Vec<String>, String> { Ok(Vec::new()) };
    let mut plan = crate::root::migrate::step1(&config, false, false, &no_probe)
        .unwrap_or_else(|refusal| panic!("the 1.5.5 hosted login upgrades: {refusal}"))
        .expect("an unstamped 1.5.5 config is planned");
    // Step 5's digest in production order (`--validate`'s `cli::validate_read`, the converting
    // boot's 2a): the held document judges the operator in the settings shape the write gives it,
    // the offline secret instances open over it, and only then is the 1.5.5 `token:` resolved.
    plan.hold_judged_operator_tokens()
        .unwrap_or_else(|refusal| panic!("the 1.5.5 operator definition is judged: {refusal}"));
    let judged = plan
        .held(&config)
        .expect("the plan holds config.yaml")
        .to_owned();
    let resolving = offline_secrets(&staged, &judged).await;
    // A reference resolves synchronously onto this runtime, so the digest runs off its thread.
    let (plan, digested) = tokio::task::spawn_blocking(move || {
        let digested = plan.planned_with_operator_digest();
        (plan, digested)
    })
    .await
    .expect("the digest runs");
    drop(resolving);
    let written = digested
        .unwrap_or_else(|refusal| panic!("the 1.5.5 operator token resolves: {refusal}"))
        .unwrap_or_else(|| plan.planned().to_owned());
    let mut migrated: busbar_contract::json::Value =
        busbar_contract::yaml::from_str(&written).expect("the upgraded document parses");
    assert_eq!(
        migrated["public_url"].as_str(),
        Some(staged.base.as_str()),
        "the upgrade carries 1.5.5's public_url as written:\n{written}"
    );
    assert_eq!(
        migrated["identity-providers"][METHOD]["browser_login"],
        json!({}),
        "the browser_login block is kept, its client moved out:\n{written}"
    );
    assert_eq!(
        migrated["identity-providers"][METHOD]["settings"]["client_id"].as_str(),
        Some(CLIENT_ID),
        "the login client is the provider's setting:\n{written}"
    );
    assert_eq!(
        migrated["identity-providers"][METHOD]["settings"]["client_secret"],
        json!({ "file": staged.client_secret }),
        "the client secret moves as the reference 1.5.5 wrote:\n{written}"
    );
    assert_eq!(
        migrated["identity-providers"][staged.operator]["settings"]["sha256"].as_str(),
        Some(super::plugins::operator_sha256_of(&staged.operator_token).as_str()),
        "the operator token is written as its digest:\n{written}"
    );

    // Test plumbing, added to the upgraded document only where 1.5.5 had no word for it:
    // - `plugins`, replaced whole by the fixture publisher's trust of the staged archives
    //   (`trust.publishers[].plugins` and `.keys`, `allow_untrusted`, the archives' `fetch` pins).
    //   1.5.5's trust grammar (`publishers: [{name, public_key}]`, `allow_unsigned`,
    //   `allow_third_party`) cannot say which plugins a publisher signs, and the upgrade refuses a
    //   publisher without that scope, so the 1.5.5 document turns the subsystem on and names the
    //   directory only.
    // - `outbound.block_private_addresses: false`: the mock provider listens on loopback, and
    //   1.5.5 had no `outbound:` block (its OIDC plugin dialed the provider itself).
    migrated["plugins"] = super::plugins::config_document(&staged.trusted);
    if migrated.get("outbound").is_none() {
        migrated["outbound"] = json!({});
    }
    migrated["outbound"]["block_private_addresses"] = json!(false);
    let hosted = boot(&staged, migrated).await;

    let signed_in = begin(&hosted, &idp).await;
    assert_eq!(
        signed_in.param("redirect_uri"),
        format!("{}/auth/token", hosted.base),
        "the provider sends the browser back to the carried public_url"
    );
    idp.arrange(
        "code-migrated",
        TokenAnswer::IdToken {
            nonce: signed_in.param("nonce").to_owned(),
        },
    );
    let response = callback(&hosted, &signed_in, "code-migrated").await;
    let status = response.status();
    let page = response.text().await.expect("the key page's body");
    assert_eq!(
        status, 200,
        "the upgraded deployment signs the user in: {page}"
    );
    assert!(
        page.contains("You're in") && page.contains("id=\"key\""),
        "the upgraded deployment renders the key page: {page}"
    );
    let exchanged = idp
        .received("code-migrated")
        .expect("the plugin exchanged the code");
    assert!(
        exchanged.client_secret_matches,
        "the exchange carries the client secret the 1.5.5 browser_login referenced"
    );
    println!("{WITNESS}");
}

/// 2B-features 19:02 J3: an ISSUER-ONLY 1.5.5 hosted-login document (no authorization endpoint
/// among its provider's settings; 1.5.5 found it by discovery), upgraded by the boot's own step 1,
/// boots WHOLE: that login alone is left unserved (it has no origin core may send a browser to,
/// BUSBAR-3177), and a sign-in begun on it answers 404 naming that published code, never a bare
/// 404 a user or operator cannot look up.
#[tokio::test]
async fn an_issuer_only_1_5_5_hosted_login_document_boots_whole_with_its_login_unserved() {
    const CHILD: &str = "BUSBAR_HOSTED_OIDC_1_5_5_ISSUER_ONLY_CHILD_7D19";
    const WITNESS: &str = "actual root case \
                           an_issuer_only_1_5_5_hosted_login_document_boots_whole_with_its_login_unserved \
                           completed";
    isolated!(CHILD, WITNESS);
    let idp = serve_mock_idp();
    let staged = stage("oauth-hosted-oidc-1-5-5-issuer-only");

    // The 1.5.5 document with its provider's authorization endpoint left out, and 1.5.5's
    // judgement of it.
    let full = source_1_5_5(&staged, &idp.issuer);
    let named = format!(
        "authorization_endpoint: {}, ",
        scalar(&format!("{}/authorize", idp.issuer))
    );
    assert!(
        full.contains(&named),
        "the 1.5.5 document names its authorization endpoint once: {full}"
    );
    let source = full.replace(&named, "");
    let refusals = v155::refusals(&source, &[staged.oidc_module.as_str()]);
    assert!(
        refusals.is_empty(),
        "1.5.5 accepts the issuer-only document:\n{}\n---\n{source}",
        refusals.join("\n")
    );

    // The boot's own upgrade of it, as its write writes it.
    let directory = super::plugins::scratch("oauth-hosted-oidc-1-5-5-issuer-only-config");
    std::fs::write(directory.join("providers.yaml"), "{}\n").expect("the 1.5.5 catalog");
    let config = directory.join("config.yaml");
    std::fs::write(&config, &source).expect("the 1.5.5 config.yaml");
    let no_probe = |_: &str| -> Result<Vec<String>, String> { Ok(Vec::new()) };
    let mut plan = crate::root::migrate::step1(&config, false, false, &no_probe)
        .unwrap_or_else(|refusal| panic!("the issuer-only 1.5.5 hosted login upgrades: {refusal}"))
        .expect("an unstamped 1.5.5 config is planned");
    // Step 5's digest in production order, as the 1.5.5 document's upgrade above runs it: the
    // operator judged in its settings shape, the offline secret instances opened over the held
    // document, and only then the 1.5.5 `token:` resolved, off this runtime's thread.
    plan.hold_judged_operator_tokens()
        .unwrap_or_else(|refusal| panic!("the 1.5.5 operator definition is judged: {refusal}"));
    let judged = plan
        .held(&config)
        .expect("the plan holds config.yaml")
        .to_owned();
    let resolving = offline_secrets(&staged, &judged).await;
    let (plan, digested) = tokio::task::spawn_blocking(move || {
        let digested = plan.planned_with_operator_digest();
        (plan, digested)
    })
    .await
    .expect("the digest runs");
    drop(resolving);
    let written = digested
        .unwrap_or_else(|refusal| panic!("the 1.5.5 operator token resolves: {refusal}"))
        .unwrap_or_else(|| plan.planned().to_owned());
    let mut migrated: busbar_contract::json::Value =
        busbar_contract::yaml::from_str(&written).expect("the upgraded document parses");

    // The same test plumbing as the 1.5.5 document's boot above, and nothing else.
    migrated["plugins"] = super::plugins::config_document(&staged.trusted);
    if migrated.get("outbound").is_none() {
        migrated["outbound"] = json!({});
    }
    migrated["outbound"]["block_private_addresses"] = json!(false);
    let hosted = boot(&staged, migrated).await;

    let response = super::client()
        .get(format!("{}/auth/token?method={METHOD}", hosted.base))
        .send()
        .await
        .expect("the begin answers");
    let status = response.status();
    let page = response.text().await.unwrap_or_default();
    assert_eq!(
        status, 404,
        "the unserved login's begin is not found: {page}"
    );
    assert!(
        page.contains("BUSBAR-3177"),
        "the unserved login's begin names its published code: {page}"
    );
    println!("{WITNESS}");
}

/// An operator `GET` of `path` on `hosted`'s admin listener: its status and its body with every
/// whitespace run removed (so a figure reads the same however the answer is laid out).
async fn operator_read(hosted: &Hosted, path: &str) -> (u16, String) {
    let response = reqwest::Client::new()
        .get(format!("{}{path}", hosted.admin))
        .bearer_auth(super::NATIVE_OPERATOR)
        .send()
        .await
        .expect("the admin listener answers");
    let status = response.status().as_u16();
    let body = response.text().await.expect("the admin answer's body");
    (status, body.split_whitespace().collect::<String>())
}
