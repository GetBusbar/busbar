// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::browser::{answer_consent, encode_component, location, path_of, query_param, send, Jar};
use base64::Engine as _;
use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_core_oauth2::config::OauthAsCfg;

const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SCOPE: &str = "read";
/// The operator credential the deployment's admin chain admits (1.6 has no open admin posture): the
/// operator's browser presents it to the consent page on the admin listener.
const OPERATOR: &str = super::NATIVE_OPERATOR;

async fn serve() -> (String, super::NativeIssuer) {
    serve_with_scopes(&[SCOPE]).await
}

/// The issuer and its protected resource, booted as the binary boots them: the consent page is
/// an admin page the native admin listener judges with the operator credential (D135). Returns
/// the issuer's origin and the deployment, held for as long as the test runs.
async fn serve_with_scopes(scopes: &[&str]) -> (String, super::NativeIssuer) {
    let config = OauthAsCfg {
        default_grant: scopes.iter().map(|scope| (*scope).into()).collect(),
        ..Default::default()
    };
    let issuer = super::serve_native_issuer("oauth-code-flow", &config).await;
    (issuer.origin.clone(), issuer)
}

async fn register_client(origin: &str) -> String {
    register_client_with_scope(origin, SCOPE).await
}

async fn register_client_with_scope(origin: &str, scope: &str) -> String {
    let response = super::client().post(format!("{origin}/register")).json(&json::json!({
        "redirect_uris":[REDIRECT_URI],"token_endpoint_auth_method":"none",
        "response_types":["code"],"grant_types":["authorization_code","refresh_token"],"scope":scope,"client_name":"Flow Test",
    })).send().await.expect("register actual public client");
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, 201, "the public client registers: {body}");
    json::parse_value(body.as_bytes()).unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The claims of `access`, once the deployment's protected resource has admitted it: on the native
/// data path a token this deployment's issuer minted is admitted by core alone, at a route bound
/// to the audience it names (`native_keys::admit_issued`; no chain instance is handed it), so the
/// freshly minted token is presented there, as `fapi2_tests::resource` presents one.
///
/// A token that grants a scope is served (200). A token whose grant is empty is verified and
/// holds no grant: its scopes bind no role under `role_bindings.issuer`, so the resource answers
/// the verified caller's 403, never the unverified caller's 401 (`native_data::governed_key`,
/// owner rule 42).
pub(super) async fn verified_claims(issuer: &super::NativeIssuer, access: &str) -> json::Value {
    let response = super::client()
        .post(format!("{}/mcp", issuer.base))
        .json(super::RESOURCE_REQUEST)
        .header("authorization", format!("Bearer {access}"))
        .send()
        .await
        .expect("the protected resource answers");
    let status = response.status().as_u16();
    let body = response.text().await.expect("the resource answer reads");
    let encoded = access.split('.').nth(1).expect("actual JWT claims");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .unwrap();
    let claims = json::parse_value(&bytes).expect("verified claims JSON");
    let grants_nothing = claims["scope"].as_str().unwrap_or("").trim().is_empty();
    let expected = if grants_nothing { 403 } else { 200 };
    assert_eq!(
        status, expected,
        "the protected resource admits the freshly minted token (a verified token granting \
         no scope is the verified caller's 403): {body}"
    );
    claims
}

#[tokio::test]
async fn the_authorization_code_flow_mints_and_exchanges_a_code() {
    let (origin, app) = serve().await;
    let client_id = register_client(&origin).await;
    let client = super::client();

    let mut jar = Jar::operator(true, OPERATOR);

    let authorize = format!(
        "{origin}/authorize?response_type=code&client_id={client_id}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&state=s1&scope={SCOPE}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"
    );

    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(status, 302, "authorize must redirect to consent: {body}");
    let consent = location(&headers, &origin);
    assert!(
        consent.starts_with("http://127.0.0.1:") && path_of(&consent) == "/oauth/consent",
        "the redirect must name this deployment's consent screen, on its admin listener: {consent}"
    );

    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
    assert_eq!(status, 200, "the consent screen must render: {body}");
    let set_cookie = headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("ASCII").to_string())
        .collect::<Vec<_>>();
    assert!(
        !set_cookie.is_empty(),
        "the consent screen must open a session"
    );

    assert!(
        jar.header_for("/oauth/consent").is_some(),
        "the consent POST reads the form cookie; Set-Cookie was {set_cookie:?}"
    );
    assert!(
        jar.header_for("/authorize").is_some(),
        "`/authorize` is where the approval resolver reads the start cookie the authorization \
         endpoint set: a cookie the browser will not send here cannot mint a code. Set-Cookie was \
         {set_cookie:?}"
    );

    let (status, headers, body) =
        answer_consent(&client, &mut jar, &consent, &body, "approve").await;
    assert_eq!(status, 302, "an approval must redirect back: {body}");
    let back = location(&headers, &origin);
    assert!(
        path_of(&back) == "/authorize",
        "the approval hands the browser back to the authorization endpoint: {back}"
    );

    let (status, headers, body) = send(&client, &mut jar, reqwest::Method::GET, &back, None).await;
    assert_eq!(status, 302, "the approved request must redirect: {body}");
    let redirect = location(&headers, &origin);
    assert!(
        redirect.starts_with(REDIRECT_URI),
        "an approved request goes to the CLIENT's redirect URI, not back to the consent screen. \
         Got: {redirect}"
    );
    let code = query_param(&redirect, "code").unwrap_or_else(|| {
        panic!("the approved authorization request must carry a code: {redirect}")
    });
    assert!(!code.is_empty(), "an empty code is not a code");
    assert_eq!(
        query_param(&redirect, "state").as_deref(),
        Some("s1"),
        "RFC 6749 §4.1.2: the client's `state` is returned verbatim"
    );

    let (status, _headers, body) = send(
        &client,
        &mut jar,
        reqwest::Method::POST,
        &format!("{origin}/token"),
        Some(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    assert_eq!(status, 200, "the code must be exchangeable: {body}");
    let token: json::Value = json::parse_value(body.as_bytes()).expect("a token response is JSON");
    let access = token["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access_token: {body}"))
        .to_string();

    let record = verified_claims(&app, &access).await;
    assert_eq!(record["client_id"].as_str(), Some(client_id.as_str()));
    assert_eq!(
        record["sub"].as_str(),
        Some("busbar-operator"),
        "the code was minted for the operator, who is this plane's only resource owner"
    );
    assert_eq!(record["scope"].as_str(), Some(SCOPE));

    assert_eq!(
        busbar_kernel::auth::audience::inspect_bearer(&access, &origin),
        busbar_kernel::auth::audience::Binding::Bound,
        "the access token must carry this deployment's audience"
    );

    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(status, 302, "{body}");
    assert_eq!(
        path_of(&location(&headers, &origin)),
        "/oauth/consent",
        "a spent approval must not authorise a second request"
    );
}

async fn mint_access_token(origin: &str, client_id: &str) -> String {
    let client = super::client();
    let mut jar = Jar::operator(true, OPERATOR);

    let authorize = format!(
        "{origin}/authorize?response_type=code&client_id={}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&state=s1&scope={SCOPE}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256",
        encode_component(client_id)
    );

    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(status, 302, "authorize must redirect to consent: {body}");
    let consent = location(&headers, origin);

    let (status, _headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
    assert_eq!(status, 200, "the consent screen must render: {body}");

    let (status, headers, body) =
        answer_consent(&client, &mut jar, &consent, &body, "approve").await;
    assert_eq!(status, 302, "an approval must redirect back: {body}");
    let back = location(&headers, origin);

    let (status, headers, body) = send(&client, &mut jar, reqwest::Method::GET, &back, None).await;
    assert_eq!(status, 302, "the approved request must redirect: {body}");
    let redirect = location(&headers, origin);
    assert!(
        redirect.starts_with(REDIRECT_URI),
        "an approved request goes to the client's redirect URI: {redirect}"
    );
    let code = query_param(&redirect, "code")
        .unwrap_or_else(|| panic!("the approved request must carry a code: {redirect}"));

    let (status, _headers, body) = send(
        &client,
        &mut jar,
        reqwest::Method::POST,
        &format!("{origin}/token"),
        Some(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    assert_eq!(status, 200, "the code must be exchangeable: {body}");
    let token: json::Value = json::parse_value(body.as_bytes()).expect("a token response is JSON");
    token["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access_token: {body}"))
        .to_string()
}

#[tokio::test]
async fn dynamic_client_registration_admits_a_client_end_to_end() {
    let (origin, app) = serve().await;

    let resp = super::client()
        .post(format!("{origin}/register"))
        .json(&json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "client_name": "an agent",
            "scope": SCOPE,
        }))
        .send()
        .await
        .expect("register");
    assert_eq!(
        resp.status(),
        201,
        "RFC 7591 §3.2.1: a registration is 201 Created; the endpoint mounts with the plane, \
         unconditionally"
    );
    let registration: json::Value = super::read_json(resp).await;
    let client_id = registration["client_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no client_id in {registration}"))
        .to_string();

    let access = mint_access_token(&origin, &client_id).await;
    let record = verified_claims(&app, &access).await;
    assert_eq!(record["client_id"].as_str(), Some(client_id.as_str()));
    assert_eq!(record["scope"].as_str(), Some(SCOPE));
}

fn requesting(page: &str) -> String {
    page.split_once("<p>Requesting: <code>")
        .and_then(|(_, rest)| rest.split_once("</code>"))
        .map(|(scope, _)| scope.to_string())
        .unwrap_or_else(|| panic!("the screen names what it is asking for: {page}"))
}

async fn shown_and_granted(
    origin: &str,
    app: &super::NativeIssuer,
    client_id: &str,
    scope_param: &str,
) -> (String, String) {
    let client = super::client();
    let mut jar = Jar::operator(true, OPERATOR);
    let authorize = format!(
        "{origin}/authorize?response_type=code&client_id={}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&state=s1{scope_param}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256",
        encode_component(client_id)
    );
    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(status, 302, "authorize must redirect to consent: {body}");
    let consent = location(&headers, origin);
    let (status, _headers, page) =
        send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
    assert_eq!(status, 200, "the consent screen must render: {page}");
    let shown = requesting(&page);

    let (status, headers, body) =
        answer_consent(&client, &mut jar, &consent, &page, "approve").await;
    assert_eq!(status, 302, "an approval must redirect back: {body}");
    let back = location(&headers, origin);
    let (status, headers, body) = send(&client, &mut jar, reqwest::Method::GET, &back, None).await;
    assert_eq!(status, 302, "the approved request must redirect: {body}");
    let redirect = location(&headers, origin);
    let code = query_param(&redirect, "code")
        .unwrap_or_else(|| panic!("the approved request must carry a code: {redirect}"));
    let (status, _headers, body) = send(
        &client,
        &mut jar,
        reqwest::Method::POST,
        &format!("{origin}/token"),
        Some(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    assert_eq!(status, 200, "the code must be exchangeable: {body}");
    let token: json::Value = json::parse_value(body.as_bytes()).expect("a token response is JSON");
    let access = token["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access_token: {body}"));
    let record = verified_claims(app, access).await;
    (shown, record["scope"].as_str().unwrap_or("").to_owned())
}

#[tokio::test]
async fn a_request_naming_no_scope_is_shown_the_default_it_is_granted() {
    let (origin, app) = serve_with_scopes(&["read", "write"]).await;
    let defaulted = register_client_with_scope(&origin, "read write").await;
    let (shown, granted) = shown_and_granted(&origin, &app, &defaulted, "").await;
    assert_eq!(granted, "read write", "the registered default is granted");
    assert_eq!(
        shown, granted,
        "the consent screen must name the scope the approval grants"
    );
}

#[tokio::test]
async fn the_consent_screen_names_a_requested_scope_and_an_empty_grant() {
    let (origin, app) = serve().await;
    let client_id = register_client(&origin).await;
    let (shown, granted) = shown_and_granted(&origin, &app, &client_id, "&scope=read").await;
    assert_eq!((shown.as_str(), granted.as_str()), (SCOPE, SCOPE));

    let empty = register_client_with_scope(&origin, "").await;
    let (shown, granted) = shown_and_granted(&origin, &app, &empty, "").await;
    assert_eq!(granted, "", "an empty default grants nothing");
    assert_eq!(shown, "no scopes", "and the screen says so");
}

async fn public_client_code(origin: &str, client_id: &str) -> String {
    public_client_code_with(origin, client_id, "").await
}

/// A code for `client_id`, its authorization request carrying `extra` (already encoded, `&`-led).
async fn public_client_code_with(origin: &str, client_id: &str, extra: &str) -> String {
    let client = super::client();
    let mut jar = Jar::operator(true, OPERATOR);
    let authorize = format!(
        "{origin}/authorize?response_type=code&client_id={client_id}&redirect_uri={}&scope={SCOPE}&code_challenge={CHALLENGE}&code_challenge_method=S256{extra}",
        encode_component(REDIRECT_URI),
    );
    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(status, 302, "{body}");
    let consent = location(&headers, origin);
    let (status, _, page) = send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
    assert_eq!(status, 200, "{page}");
    // The consent screen is an admin page on the admin listener (D135): the answer is posted
    // there, with the screen's form token, as the operator's browser posts it.
    let (status, headers, body) =
        answer_consent(&client, &mut jar, &consent, &page, "approve").await;
    assert_eq!(status, 302, "{body}");
    let back = location(&headers, origin);
    let (status, headers, body) = send(&client, &mut jar, reqwest::Method::GET, &back, None).await;
    assert_eq!(status, 302, "{body}");
    let redirect = location(&headers, origin);
    assert!(redirect.starts_with(REDIRECT_URI), "{redirect}");
    query_param(&redirect, "code").expect("approved authorization code")
}

#[tokio::test]
async fn the_default_profile_binds_public_codes_to_client_redirect_and_pkce() {
    use busbar_contract::json::JsonValueTrait as _;

    let (origin, _issuer) = serve().await;
    let owner = register_client(&origin).await;
    let other = register_client(&origin).await;
    for (case, verifier, redirect, client_id, expected) in [
        (
            "wrong verifier",
            Some("a-verifier-that-does-not-hash-to-the-challenge-at-all-00"),
            REDIRECT_URI,
            owner.as_str(),
            "invalid_grant",
        ),
        (
            "missing verifier",
            None,
            REDIRECT_URI,
            owner.as_str(),
            "invalid_grant",
        ),
        (
            "wrong redirect",
            Some(VERIFIER),
            "http://127.0.0.1:9999/other",
            owner.as_str(),
            "invalid_grant",
        ),
        (
            "another registered client",
            Some(VERIFIER),
            REDIRECT_URI,
            other.as_str(),
            "invalid_grant",
        ),
    ] {
        let code = public_client_code(&origin, &owner).await;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id),
            ("redirect_uri", redirect),
        ];
        if let Some(verifier) = verifier {
            form.push(("code_verifier", verifier));
        }
        let response = super::client()
            .post(format!("{origin}/token"))
            .form(&form)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body = response.text().await.unwrap();
        assert_eq!(status, 400, "{case}: {body}");
        let value = busbar_contract::json::parse_value(body.as_bytes()).unwrap();
        assert_eq!(value["error"].as_str(), Some(expected), "{case}: {body}");
    }
}

#[tokio::test]
async fn default_profile_code_reuse_revokes_the_previously_admitted_token() {
    use busbar_contract::json::JsonValueTrait as _;

    let (origin, issuer) = serve().await;
    let client_id = register_client(&origin).await;
    let code = public_client_code(&origin, &client_id).await;
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", client_id.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", VERIFIER),
    ];
    let client = super::client();
    let first = client
        .post(format!("{origin}/token"))
        .form(&form)
        .send()
        .await
        .unwrap();
    let status = first.status();
    let body = first.text().await.unwrap();
    assert_eq!(status, 200, "{body}");
    let token = busbar_contract::json::parse_value(body.as_bytes()).unwrap();
    let access = token["access_token"].as_str().expect("access token");
    // The protected resource the token is issued for: POST /mcp on the data listener, the route
    // bound to the token's audience. A token this deployment's issuer minted is admitted only
    // there (`native_keys::admit_issued`): `/stats` is a core route bound to no audience, and the
    // issuer's TLS front serves the App's bare router, which admits no data request the native
    // chain did not (BA-F-9), so either answers 401 whatever the token.
    let resource = format!("{}/mcp", issuer.base);
    let present = || {
        client
            .post(&resource)
            .json(super::RESOURCE_REQUEST)
            .bearer_auth(access)
            .send()
    };
    assert_eq!(
        present().await.unwrap().status(),
        200,
        "the first redemption's token is admitted"
    );
    let replay = client
        .post(format!("{origin}/token"))
        .form(&form)
        .send()
        .await
        .unwrap();
    let status = replay.status();
    let body = replay.text().await.unwrap();
    assert_eq!(status, 400, "{body}");
    let error = busbar_contract::json::parse_value(body.as_bytes()).unwrap();
    assert_eq!(error["error"].as_str(), Some("invalid_grant"), "{body}");
    assert_eq!(
        present().await.unwrap().status(),
        401,
        "the token the reused code minted is revoked at the resource"
    );
}

/// RFC 7591 against the default ceiling, on the wire: with no `issuer.default_grant` written the
/// ceiling is EMPTY, so a registration that names any scope is refused `invalid_client_metadata`
/// (refused, never narrowed), while one naming no scope registers and its tokens grant nothing.
#[tokio::test]
async fn with_an_empty_default_grant_a_registration_naming_a_scope_is_refused() {
    let (origin, app) = serve_with_scopes(&[]).await;
    let response = super::client()
        .post(format!("{origin}/register"))
        .json(&json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "client_name": "an agent",
            "scope": SCOPE,
        }))
        .send()
        .await
        .expect("register");
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(
        status, 400,
        "RFC 7591 s3.2.2: a scope past the empty ceiling is refused: {body}"
    );
    let error = json::parse_value(body.as_bytes()).expect("a registration error is JSON");
    assert_eq!(
        error["error"].as_str(),
        Some("invalid_client_metadata"),
        "{body}"
    );

    let response = super::client()
        .post(format!("{origin}/register"))
        .json(&json::json!({
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
            "response_types": ["code"],
            "grant_types": ["authorization_code", "refresh_token"],
            "client_name": "an agent",
        }))
        .send()
        .await
        .expect("register");
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(
        status, 201,
        "a registration naming no scope is admitted: {body}"
    );
    let client_id = json::parse_value(body.as_bytes()).unwrap()["client_id"]
        .as_str()
        .expect("client_id")
        .to_owned();
    let (shown, granted) = shown_and_granted(&origin, &app, &client_id, "").await;
    assert_eq!(granted, "", "an empty ceiling grants nothing");
    assert_eq!(shown, "no scopes", "and the consent screen says so");
}

/// The plain posture's refresh grant (OAuth 2.1 s4.3, RFC 9700 s4.14.2): a public client's refresh
/// token mints a new access token the protected resource admits, the refresh token is ROTATED, and
/// presenting the spent one again is reuse: refused, and the rotated one dies with it.
#[tokio::test]
async fn a_refresh_token_is_rotated_and_its_reuse_revokes_the_family() {
    let (origin, issuer) = serve().await;
    let client_id = register_client(&origin).await;
    let code = public_client_code(&origin, &client_id).await;
    let client = super::client();
    let token = |form: Vec<(&'static str, String)>| {
        let client = client.clone();
        let url = format!("{origin}/token");
        async move {
            let response = client.post(url).form(&form).send().await.unwrap();
            let status = response.status().as_u16();
            let body = response.text().await.unwrap();
            let value = json::parse_value(body.as_bytes()).unwrap_or_default();
            (status, value, body)
        }
    };
    let (status, first, body) = token(vec![
        ("grant_type", "authorization_code".into()),
        ("code", code),
        ("client_id", client_id.clone()),
        ("redirect_uri", REDIRECT_URI.into()),
        ("code_verifier", VERIFIER.into()),
    ])
    .await;
    assert_eq!(status, 200, "{body}");
    let spent = first["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("a public client holding refresh_token gets one: {body}"))
        .to_owned();
    let refresh = |refresh_token: String| {
        vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", refresh_token),
            ("client_id", client_id.clone()),
        ]
    };

    let (status, second, body) = token(refresh(spent.clone())).await;
    assert_eq!(status, 200, "the refresh token is redeemable: {body}");
    let access = second["access_token"].as_str().expect("access_token");
    let record = verified_claims(&issuer, access).await;
    assert_eq!(record["scope"].as_str(), Some(SCOPE));
    assert_eq!(
        busbar_kernel::auth::audience::inspect_bearer(access, &origin),
        busbar_kernel::auth::audience::Binding::Bound,
        "a refreshed token carries the same audience"
    );
    let rotated = second["refresh_token"]
        .as_str()
        .expect("a rotated refresh token")
        .to_owned();
    assert_ne!(
        rotated, spent,
        "OAuth 2.1 s4.3.1: a public client's refresh token rotates"
    );

    let (status, reused, body) = token(refresh(spent)).await;
    assert_eq!(status, 400, "a spent refresh token is refused: {body}");
    assert_eq!(reused["error"].as_str(), Some("invalid_grant"), "{body}");
    let (status, _, body) = token(refresh(rotated)).await;
    assert_eq!(
        status, 400,
        "RFC 9700 s4.14.2: reuse revokes the family, the rotated token too: {body}"
    );
}

/// The /mcp audience binding (RFC 8707): a grant made for the /mcp resource is redeemed only for
/// it (another resource is `invalid_target`), and the token names that resource exactly, so the /mcp route (bound to
/// it) admits the token.
#[tokio::test]
async fn a_token_is_minted_only_for_the_protected_mcp_resource() {
    let (origin, issuer) = serve().await;
    let client_id = register_client(&origin).await;
    let exchange = |code: String, resource: String| {
        let client_id = client_id.clone();
        let url = format!("{origin}/token");
        async move {
            let response = super::client()
                .post(url)
                .form(&[
                    ("grant_type", "authorization_code".to_owned()),
                    ("code", code),
                    ("client_id", client_id),
                    ("redirect_uri", REDIRECT_URI.to_owned()),
                    ("code_verifier", VERIFIER.to_owned()),
                    ("resource", resource),
                ])
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body = response.text().await.unwrap();
            (status, body)
        }
    };

    let named = format!("&resource={}", encode_component(&origin));
    let code = public_client_code_with(&origin, &client_id, &named).await;
    let (status, body) = exchange(code, "https://elsewhere.example/mcp".to_owned()).await;
    assert_eq!(
        status, 400,
        "a resource this deployment does not protect: {body}"
    );
    let error = json::parse_value(body.as_bytes()).unwrap();
    assert_eq!(error["error"].as_str(), Some("invalid_target"), "{body}");

    let code = public_client_code_with(&origin, &client_id, &named).await;
    let (status, body) = exchange(code, origin.clone()).await;
    assert_eq!(status, 200, "the protected resource itself: {body}");
    let token = json::parse_value(body.as_bytes()).unwrap();
    let access = token["access_token"].as_str().expect("access_token");
    assert_eq!(
        busbar_kernel::auth::audience::inspect_bearer(access, &origin),
        busbar_kernel::auth::audience::Binding::Bound,
        "the token names exactly the /mcp route's audience"
    );
    verified_claims(&issuer, access).await;
}
