// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::browser::{answer_consent, location, query_param, send, Jar};
use crate::distribution::rig::native_admin::ServedAdmin;
use busbar_contract::json::JsonValueTrait as _;
use busbar_core_oauth2::config::OauthAsCfg;

const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
const OFFSITE_REDIRECT_URI: &str = "https://client.example/cb";
const SCOPE: &str = "read";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The operator's credential: the approval pages are admin pages, so the operator's browser
/// presents it to the admin listener (the native admin chain defaults to the operator credential).
pub(super) const OPERATOR: &str = "oauth-consent-route-operator";

pub(super) async fn serve(scopes: &[&str]) -> (String, ServedAdmin) {
    let (origin, _admin, served) = serve_at(scopes).await;
    (origin, served)
}

/// The deployment on its two native listeners, as the binary serves it: `(data origin, admin
/// origin, served)`. A deployment boots once per process; every case runs alone in its process.
pub(super) async fn serve_at(scopes: &[&str]) -> (String, String, ServedAdmin) {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (store_module, directory, store_settings) =
        crate::distribution::rig::actual_store("oauth-consent");
    // The root's registrations, its OAuth owner among them, as main makes them.
    crate::dist_root_install::install();
    let trusted = || crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&trusted());
    let credential = directory.join("operator-token");
    std::fs::write(&credential, OPERATOR).expect("write the operator input");
    // The deployment's signing input: core's at-rest key derives from it, and the issuer seals the
    // signing key it generates under that key (it never keeps a private key in the clear).
    let signing_key = directory.join("signing-key");
    std::fs::write(&signing_key, hex::encode([0x46u8; 32])).expect("write the signing input");
    let loopback = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind a loopback probe")
            .local_addr()
            .expect("the probe's address")
            .to_string()
    };
    let (listen, admin_listen) = (loopback(), loopback());
    let origin = format!("http://{listen}");
    let oauth = OauthAsCfg {
        default_grant: scopes.iter().map(|scope| (*scope).into()).collect(),
        ..Default::default()
    };
    let mut document = serde_json::json!({
        "listen": listen,
        "admin_listen": admin_listen,
        "providers": {},
        "public_url": origin,
        "issuer": oauth.authoring(&busbar_kernel::seal::acquire()),
        // The protected resource the issuer issues for (its audience); with none it issues nothing.
        "tools": { "format": 2, "canonical_uri": origin },
        "store": { "module": store_module, "settings": store_settings },
        "plugins": crate::root::test_plugins::config_document(&trusted()),
        // The deliberate public posture on the data listener: the anonymous caller, bound to a key (an
        // anonymous caller with no key is the one 401 on every path, so an unknown path would never
        // reach its 404).
        "auth": {
            "chain": ["anonymous"],
            "role_bindings": { "anonymous": { "*": { "allowed_pools": ["*"] } } },
            "admin_auth": [operator],
            "signing_key": { "file": signing_key },
        },
        "identity-providers": {},
        "advanced": {},
    });
    document["identity-providers"][operator] = serde_json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&credential) },
    });
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, trusted())
            .at_configured_binds(),
    )
    .await;
    assert_eq!(
        served.data_addr.to_string(),
        listen,
        "the deployment is reached at the address it binds"
    );
    (origin, format!("http://{admin_listen}"), served)
}

pub(super) async fn register_client(origin: &str, redirect: &str, scopes: &str) -> String {
    let response = reqwest::Client::new()
        .post(format!("{origin}/register"))
        .json(&busbar_contract::json::json!({
            "redirect_uris":[redirect], "token_endpoint_auth_method":"none",
            "response_types":["code"], "grant_types":["authorization_code","refresh_token"],
            "scope":scopes,
        }))
        .send()
        .await
        .expect("register real public client");
    let status = response.status();
    let body = response.text().await.expect("registration body");
    assert_eq!(status, 201, "the real registration succeeds: {body}");
    busbar_contract::json::parse_value(body.as_bytes()).expect("registration JSON")["client_id"]
        .as_str()
        .expect("registered client id")
        .to_owned()
}

#[tokio::test]
async fn a_multi_scope_or_default_scope_request_is_approved_on_its_first_consent() {
    let (origin, _app) = serve(&["read", "write"]).await;
    let multi = register_client(&origin, REDIRECT_URI, "read write").await;
    let client = super::Client::plain();

    for scope in ["&scope=write%20read", "&scope=read%20read%20write", ""] {
        let mut jar = Jar::operator(false, OPERATOR);
        let authorize = format!(
            "{origin}/authorize?response_type=code&client_id={multi}\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&state=s1{scope}\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let (status, headers, body) =
            send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
        assert_eq!(
            status, 302,
            "{scope:?}: authorize must redirect to consent: {body}"
        );
        let consent = location(&headers, &origin);
        let (status, _headers, page) =
            send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
        assert_eq!(
            status, 200,
            "{scope:?}: the consent screen must render: {page}"
        );
        let (status, headers, body) =
            answer_consent(&client, &mut jar, &consent, &page, "approve").await;
        assert_eq!(
            status, 302,
            "{scope:?}: an approval must redirect back: {body}"
        );
        let back = location(&headers, &origin);
        let (status, headers, body) =
            send(&client, &mut jar, reqwest::Method::GET, &back, None).await;
        assert_eq!(status, 302, "{scope:?}: {body}");
        let redirect = location(&headers, &origin);
        assert!(
            redirect.starts_with(REDIRECT_URI),
            "{scope:?}: an approved request goes to the client's redirect URI on its FIRST \
             approval, not back to the consent screen. Got: {redirect}"
        );
        assert!(
            query_param(&redirect, "code").is_some_and(|c| !c.is_empty()),
            "{scope:?}: the approved request carries a code: {redirect}"
        );
    }
}

#[tokio::test]
async fn the_consent_screen_names_the_client_and_the_redirect_host() {
    let (origin, _app) = serve(&[SCOPE]).await;
    let offsite_client_id = register_client(&origin, OFFSITE_REDIRECT_URI, SCOPE).await;
    let client = super::Client::plain();
    let mut jar = Jar::operator(false, OPERATOR);

    let authorize = format!(
        "{origin}/authorize?response_type=code&client_id={offsite_client_id}\
         &redirect_uri=https%3A%2F%2Fclient.example%2Fcb&state=s1&scope={SCOPE}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(status, 302, "authorize must redirect to consent: {body}");
    let consent = location(&headers, &origin);
    let (status, _headers, page) =
        send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
    assert_eq!(status, 200, "the consent screen must render: {page}");

    assert!(
        page.contains(offsite_client_id.as_str()),
        "the screen must NAME the client asking for authorization: {page}"
    );
    assert!(
        page.contains(SCOPE),
        "the screen must name the scopes being requested: {page}"
    );

    let visible = strip_hidden_return(&page);
    assert!(
        visible.contains("client.example"),
        "the consent screen must name the HOST the approval sends the credential to \
         (client.example, from redirect_uri {OFFSITE_REDIRECT_URI}) somewhere the operator can READ \
         it. Without it, an operator approving \"{offsite_client_id} for scope {SCOPE}\" cannot tell \
         a legitimate registration from one pointing at an attacker's callback. Visible page, with \
         the hidden `return` field removed:\n{visible}"
    );
}

fn strip_hidden_return(page: &str) -> String {
    let marker = "name=return value=\"";
    let Some(start) = page.find(marker) else {
        return page.to_string();
    };
    let after = start + marker.len();
    let Some(end) = page[after..].find('"') else {
        return page.to_string();
    };
    format!("{}{}", &page[..after], &page[after + end..])
}

#[tokio::test]
async fn an_unauthenticated_visitor_is_never_shown_the_consent_screen() {
    let (origin, _app) = serve(&[SCOPE]).await;
    let client_id = register_client(&origin, REDIRECT_URI, SCOPE).await;
    let client = super::Client::plain();
    let mut jar = Jar::new(false);

    let authorize = format!(
        "{origin}/authorize?response_type=code&client_id={client_id}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&state=s1&scope={SCOPE}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, headers, body) =
        send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(
        status, 302,
        "the authorization endpoint must answer with a redirect, not with a page describing the \
         request: {body}"
    );
    assert!(
        !body.contains(client_id.as_str()),
        "the redirect away from /authorize must not itself carry a body naming the client: {body}"
    );

    let consent = location(&headers, &origin);
    let (status, _headers, page) =
        send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
    assert!(
        status == 401 || status == 403,
        "the consent screen is `RouteAuth::Admin`: an anonymous visitor must be refused, got \
         {status}: {page}"
    );
    assert!(
        !page.contains(client_id.as_str()),
        "an anonymous visitor must NOT be told which client is asking — that page is the phishing \
         surface: {page}"
    );
}

#[tokio::test]
async fn a_return_target_a_browser_reads_as_off_site_is_refused_on_approve_and_deny() {
    let (origin, _app) = serve(&[SCOPE]).await;
    let client_id = register_client(&origin, REDIRECT_URI, SCOPE).await;
    let client = super::Client::plain();
    let mut jar = Jar::operator(false, OPERATOR);
    let authorize = format!(
        "{origin}/authorize?response_type=code&client_id={client_id}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&state=s1&scope={SCOPE}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (_, headers, _) = send(&client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    let consent = location(&headers, &origin);
    let (status, _, body) = send(&client, &mut jar, reqwest::Method::GET, &consent, None).await;
    assert_eq!(
        status, 200,
        "the consent screen renders and opens its form: {body}"
    );
    assert!(
        jar.header_for("/oauth/consent").is_some(),
        "the form cookie is live"
    );
    let admin = super::browser::origin_of(&consent);
    let reference = query_param(&consent, "ref").expect("the starting browser");
    let token = super::browser::csrf_of(&body);

    for answer in ["approve", "deny"] {
        for bypass in ["/\t/evil.example", "/\n/evil.example", "/\\evil.example"] {
            let (status, headers, _) = send(
                &client,
                &mut jar,
                reqwest::Method::POST,
                &format!("{admin}/oauth/consent"),
                Some(&[
                    ("return", bypass),
                    ("ref", reference.as_str()),
                    ("csrf_token", token.as_str()),
                    ("answer", answer),
                ]),
            )
            .await;
            assert_eq!(
                status, 400,
                "{answer} with return {bypass:?} must be refused"
            );
            assert!(
                headers.get(reqwest::header::LOCATION).is_none(),
                "{answer} with return {bypass:?} redirected the browser"
            );
        }
    }

    let (status, _, _) = send(
        &client,
        &mut jar,
        reqwest::Method::GET,
        &format!("{admin}/oauth/consent?return=%2F%09%2Fevil.example&ref={reference}"),
        None,
    )
    .await;
    assert_eq!(
        status, 400,
        "the consent screen renders for an off-site return target"
    );
}
