// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hosted login through a native `kind: auth` image, end to end on the deployment booted as the
//! binary boots it (`rig::native_admin`: the composition root opens every identity provider and
//! binds its hosted-login door before the generation serves), each case in a process of its own:
//! the browser's `/auth/token` pages driven over HTTP against the two reference login images of the
//! SDK test kit (`crates/busbar-plugin-test/tests/fixtures/ref_login.rs`, built by
//! `busbar-ci-checks test-libs`: `BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB` and
//! `BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB`). Each image writes one line per judging call under
//! its `capture_to` directory, so every refusal below also proves whether the plugin was called.
//!
//! Redirect (FINISH-g4-plugin-login P4, P5, P6, P7, P11, money): the 302 carries core's state and
//! nonce and the login cookie holds no plugin STATE in the clear; the callback signs alice in and
//! shows her key once; a replayed cookie, a foreign state and a wrong nonce are each refused 400
//! (the first two without a plugin call); an identity with no role binding is given no key; a
//! plugin that answers an authorization URL off its declared origin is refused 502, audited.
//! Credential (P9, P11): core's form asks for a username and a password; the right pair signs in;
//! a wrong one is declined 401; the 4th failure inside the window is 429 with Retry-After and no
//! plugin call; the audit rows carry neither password.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use reqwest::header;

use busbar_contract::json;
use busbar_contract::json::JsonContainerTrait as _;

use crate::distribution::rig::native_admin;
use crate::root::test_plugins as plugins;

/// The deployment's public origin: the identity provider is told `<PUBLIC_URL>/auth/token`.
const PUBLIC_URL: &str = "https://busbar.example.com";
/// The login cookie core sets at BEGIN.
const LOGIN_COOKIE: &str = "__Host-busbar_login";
/// Where the redirect image sends the browser.
const AUTHORIZE: &str = "https://idp.test/authorize";
/// The redirect image's STATE prefix: it never appears in the login cookie (core seals the STATE).
const STATE_PREFIX: &str = "fx1:";
/// Call records the images write under `capture_to`.
const COMPLETE_CALLS: &str = "complete.calls";
const CREDENTIAL_CALLS: &str = "credential.calls";
/// The redirect method granted a key, the redirect method whose subject holds no role, and the
/// credential method.
const FX: &str = "fx";
const STRANGER: &str = "fx-stranger";
/// A redirect method whose plugin answers an authorization URL off the origin its settings declare
/// (a faulty or compromised plugin).
const ROGUE: &str = "fx-rogue";
/// Where the rogue plugin sends the browser.
const ELSEWHERE: &str = "https://evil.test/authorize";
const CRED: &str = "fxcred";
/// The operator credential every natively booted deployment binds (1.6.0 always needs one).
const OPERATOR_SECRET: &str = "hosted-login-e2e-operator";

/// A fresh scratch directory under `parent`.
fn dir(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    std::fs::create_dir_all(&dir).expect("create the capture directory");
    dir
}

/// How many times the image wrote `file` under `dir`: the plugin calls of that step so far.
fn calls(dir: &Path, file: &str) -> usize {
    std::fs::read_to_string(dir.join(file)).map_or(0, |text| text.lines().count())
}

/// The deployment, booted as the binary boots it (`rig::native_admin`: `min3_boot` opens every
/// identity provider and binds its hosted-login door before the generation serves; a kernel-only
/// build binds nothing and every begin would answer 404). The image `variable` names is staged
/// beside the actual Store and the operator credential; `providers` (name, settings) are each a
/// provider over it with the `browser_login` button; a signing key keys the login cookie, the
/// sealed STATE and the limiter; and role bindings grant the `eng` role of every provider a
/// self-serve key in group `team`. `edit` amends the document before it boots. Requests reach the
/// data listener's own native listener, which records each request's socket peer (the limiter's
/// source).
async fn serve(
    tag: &str,
    variable: &str,
    providers: &[(&str, json::Value)],
    edit: impl FnOnce(&mut json::Value),
) -> (String, native_admin::ServedAdmin) {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (store_module, directory, store_settings) = crate::distribution::rig::actual_store(tag);
    // Staged before the start stage runs (`bind_operator`), so the image answers its module word.
    let module = plugins::stage_dropped_in(&directory, "auth", variable);
    let trusted = || plugins::trusted_config(&directory);
    let operator = native_admin::bind_operator(&trusted());
    let operator_token = directory.join("operator-token");
    std::fs::write(&operator_token, OPERATOR_SECRET).expect("write the operator input");
    let signing_key = directory.join("signing-key");
    std::fs::write(&signing_key, hex::encode([0x46u8; 32])).expect("write the signing input");
    let mut document = json::json!({
        "providers": {},
        "public_url": PUBLIC_URL,
        "store": { "module": store_module, "settings": store_settings },
        "identity-providers": {},
        "auth": {
            "chain": [],
            "admin_auth": [operator],
            "signing_key": { "file": signing_key },
            "role_bindings": {},
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "advanced": {},
    });
    for (name, settings) in providers {
        document["identity-providers"][*name] =
            json::json!({ "module": module, "settings": settings, "browser_login": {} });
        document["auth"]["role_bindings"][*name] = json::json!({ "eng": { "group": "team" } });
    }
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": plugins::operator_sha256_of(&operator_token) },
    });
    edit(&mut document);
    // The deployment boots from its configuration file, as `main` boots it: a hosted sign-in's
    // key mint provisions the user's personal group by building a fresh generation over that file
    // (8df037790e, T193), so a deployment with no file issues no key. The file states the very
    // document served: its plugin policy, the plaintext data listener's acceptance the fixture
    // gives the served configuration, and the `anonymous` data chain the fixture serves for an
    // empty one (as `auth_dpop_tests` writes its file).
    document["plugins"] = plugins::trusted_config_document(&directory);
    document["listen_insecure_transport"] =
        json::json!({ "accept": ["plaintext"], "reason": "test fixture data listener" });
    if document["auth"]["chain"]
        .as_array()
        .is_some_and(|chain| chain.is_empty())
    {
        document["auth"]["chain"] = json::json!(["anonymous"]);
    }
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_string(&document).expect("the document serializes"),
    )
    .expect("write the configuration file");
    std::fs::write(&providers_path, b"{}").expect("write the providers file");
    let served = Box::pin(native_admin::serve(
        native_admin::AdminServing::new(document, trusted())
            .config_paths(Some(config_path), Some(providers_path)),
    ))
    .await;
    (format!("http://{}", served.data_addr), served)
}

/// The browser: no redirect followed (each hop is asserted); the login cookie is carried by hand,
/// as the browser's jar would carry it back to this origin.
fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("the browser client")
}

/// The login cookie `response` sets (a non-empty value), if any.
fn login_cookie(response: &reqwest::Response) -> Option<String> {
    let prefix = format!("{LOGIN_COOKIE}=");
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.strip_prefix(&prefix))
        .map(|v| v.split(';').next().unwrap_or("").to_owned())
        .find(|v| !v.is_empty())
}

/// The `name` parameter of an unencoded query.
fn param(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// One redirect login begun at `method`: the cookie, and the state and nonce the plugin was handed
/// (read back from the authorize URL core sent the browser to).
struct Begun {
    cookie: String,
    state: String,
    nonce: String,
}

async fn begin_redirect(client: &reqwest::Client, base: &str, method: &str) -> Begun {
    let response = client
        .get(format!("{base}/auth/token?method={method}"))
        .send()
        .await
        .expect("GET /auth/token?method");
    assert_eq!(
        response.status(),
        302,
        "a bound redirect method sends the browser to its identity provider"
    );
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("the 302 carries a Location")
        .to_owned();
    let query = location
        .strip_prefix(&format!("{AUTHORIZE}?"))
        .unwrap_or_else(|| panic!("the browser goes to the plugin's authorize URL: {location}"));
    let state = param(query, "state").expect("the authorize URL carries core's state");
    let nonce = param(query, "nonce").expect("the authorize URL carries core's nonce");
    assert!(
        state.len() >= 32 && nonce.len() >= 32 && state != nonce,
        "core mints a distinct random state and nonce: {location}"
    );
    let cookie = login_cookie(&response).expect("BEGIN sets __Host-busbar_login");
    // P7: the cookie's payload never holds the plugin's STATE in the clear.
    let payload = cookie.split_once('.').expect("payload.mac").0;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("the cookie payload is base64url");
    assert!(
        !String::from_utf8_lossy(&payload).contains(STATE_PREFIX),
        "the login cookie carries the plugin STATE sealed, never as the plugin answered it"
    );
    Begun {
        cookie,
        state,
        nonce,
    }
}

/// The browser's return to `/auth/token?<query>` with the login cookie: status and page.
async fn callback(
    client: &reqwest::Client,
    base: &str,
    cookie: &str,
    query: &str,
) -> (u16, String) {
    let response = client
        .get(format!("{base}/auth/token?{query}"))
        .header(header::COOKIE, format!("{LOGIN_COOKIE}={cookie}"))
        .send()
        .await
        .expect("the callback");
    let status = response.status().as_u16();
    (status, response.text().await.expect("the callback page"))
}

/// Every `auth.login*` audit row written so far, published.
async fn login_rows() -> Vec<busbar_kernel::audit_ring::AuditEntry> {
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("native audit publication");
    busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES, None, None)
        .into_iter()
        .filter(|row| row.action.starts_with("auth.login"))
        .collect()
}

/// Whether some row of `rows` is `action` on one of `resources`.
fn has_row(
    rows: &[busbar_kernel::audit_ring::AuditEntry],
    action: &str,
    resources: &[&str],
) -> bool {
    rows.iter()
        .any(|row| row.action == action && resources.contains(&row.resource.as_str()))
}

/// The page of an issued key: alice's, shown once, never cached.
fn assert_key_page(status: u16, page: &str, what: &str) {
    assert_eq!(status, 200, "{what}: the key page answers 200: {page}");
    assert!(
        page.contains("You're in")
            && page.contains("Signed in as <span class=\"mono\">alice</span>"),
        "{what}: the key page names alice: {page}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_login_signs_in_once_and_refuses_replay_foreign_state_and_wrong_nonce() {
    const CHILD: &str = "BUSBAR_HOSTED_LOGIN_E2E_REDIRECT_CHILD_5B19";
    const WITNESS: &str = "actual root case \
                           redirect_login_signs_in_once_and_refuses_replay_foreign_state_and_wrong_nonce \
                           completed";
    isolated!(CHILD, WITNESS);
    let scratch = plugins::scratch("hosted-login-e2e-redirect");
    let fx_calls = dir(&scratch, "fx");
    let stranger_calls = dir(&scratch, "stranger");
    let rogue_calls = dir(&scratch, "rogue");
    let (base, served) = serve(
        "hosted-login-e2e-redirect",
        "BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB",
        &[
            (
                FX,
                json::json!({
                    "subject": "alice", "group": "eng", "capture_to": fx_calls,
                    "authorize_url": AUTHORIZE,
                }),
            ),
            (
                STRANGER,
                json::json!({
                    "subject": "bob", "capture_to": stranger_calls, "authorize_url": AUTHORIZE,
                }),
            ),
            (
                ROGUE,
                json::json!({
                    "subject": "eve", "capture_to": rogue_calls,
                    "authorize_url": AUTHORIZE, "answer_url": ELSEWHERE,
                }),
            ),
        ],
        |_| {},
    )
    .await;
    let client = browser();

    // (1) BEGIN: 302 to the identity provider with core's state and nonce, and the login cookie.
    let first = begin_redirect(&client, &base, FX).await;
    assert_eq!(
        calls(&fx_calls, COMPLETE_CALLS),
        0,
        "BEGIN completes nothing"
    );

    // (2) The callback with that state and the code bound to that nonce signs alice in.
    let good = format!("code=ok.{}&state={}", first.nonce, first.state);
    let (status, page) = callback(&client, &base, &first.cookie, &good).await;
    assert_key_page(status, &page, "the first callback");
    assert_eq!(
        calls(&fx_calls, COMPLETE_CALLS),
        1,
        "the plugin judged the callback once"
    );
    let rows = login_rows().await;
    assert!(
        has_row(&rows, "auth.login_succeeded", &["login:fx"]),
        "a redirect sign-in is audited auth.login_succeeded on login:fx: {rows:?}"
    );
    // Design-review condition (3): the key it was shown is audited as minted, without the key.
    let minted: Vec<_> = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES, None, None)
        .into_iter()
        .filter(|row| row.action == "self_serve.mint")
        .collect();
    assert!(
        minted.iter().any(|row| row.outcome == "applied"
            && row.principal == "alice"
            && row.resource == "subject:alice"),
        "the issued key is audited self_serve.mint / applied on subject:alice: {minted:?}"
    );

    // (3) The same cookie and query again: the login state is spent, the plugin is not called.
    let (status, page) = callback(&client, &base, &first.cookie, &good).await;
    assert_eq!(status, 400, "a replayed callback is refused: {page}");
    assert!(
        page.contains("Sign-in session expired"),
        "a replayed callback says the session expired: {page}"
    );
    assert!(!page.contains("You're in"), "a replay is shown no key");
    assert_eq!(
        calls(&fx_calls, COMPLETE_CALLS),
        1,
        "a replayed cookie never reaches the plugin"
    );

    // (4) A fresh login whose callback carries another state: refused before the plugin.
    let second = begin_redirect(&client, &base, FX).await;
    let foreign = format!("code=ok.{}&state={}", second.nonce, first.state);
    let (status, page) = callback(&client, &base, &second.cookie, &foreign).await;
    assert_eq!(
        status, 400,
        "a callback for another state is refused: {page}"
    );
    assert!(
        page.contains("Sign-in couldn&#39;t be verified"),
        "a foreign state fails the security check: {page}"
    );
    assert_eq!(
        calls(&fx_calls, COMPLETE_CALLS),
        1,
        "a foreign state never reaches the plugin"
    );

    // (5) A code bound to another nonce: the plugin refuses SECURITY_CHECK, and no key is issued.
    let third = begin_redirect(&client, &base, FX).await;
    let wrong_nonce = format!("code=ok.wrong-nonce&state={}", third.state);
    let (status, page) = callback(&client, &base, &third.cookie, &wrong_nonce).await;
    assert_eq!(status, 400, "a code for another nonce is refused: {page}");
    assert!(
        page.contains("Sign-in couldn&#39;t be verified"),
        "a wrong nonce fails the security check: {page}"
    );
    assert!(!page.contains("You're in"), "a wrong nonce is shown no key");
    assert_eq!(
        calls(&fx_calls, COMPLETE_CALLS),
        2,
        "the plugin judged the wrong nonce itself"
    );
    let rows = login_rows().await;
    assert!(
        has_row(&rows, "auth.login_failed", &["login:fx"]),
        "a refused redirect completion is audited auth.login_failed on login:fx: {rows:?}"
    );

    // (6) A verified identity with no role binding gets no key.
    let stranger = begin_redirect(&client, &base, STRANGER).await;
    let ok = format!("code=ok.{}&state={}", stranger.nonce, stranger.state);
    let (status, page) = callback(&client, &base, &stranger.cookie, &ok).await;
    assert_eq!(
        status, 403,
        "an unbound identity is forbidden a key: {page}"
    );
    assert!(
        page.contains("No access yet") && !page.contains("You're in"),
        "an unbound identity is told it has no access yet: {page}"
    );
    assert_eq!(calls(&stranger_calls, COMPLETE_CALLS), 1);

    // (7) Design-review condition (1): a plugin that answers an authorization URL off the origin its
    // settings declare sends the browser nowhere: 502, no login cookie, and the refusal is audited.
    let response = client
        .get(format!("{base}/auth/token?method={ROGUE}"))
        .send()
        .await
        .expect("GET /auth/token?method");
    assert_eq!(
        response.status(),
        502,
        "an authorization URL on an undeclared origin is refused"
    );
    assert!(
        response.headers().get(header::LOCATION).is_none(),
        "the browser is sent nowhere"
    );
    assert!(
        login_cookie(&response).is_none(),
        "a refused begin sets no login cookie"
    );
    let rows = login_rows().await;
    assert!(
        has_row(&rows, "auth.login_failed", &["login:fx-rogue"]),
        "a refused redirect begin is audited auth.login_failed on login:fx-rogue: {rows:?}"
    );
    assert!(
        rows.iter().all(|row| !json::to_string(row)
            .expect("an audit row serializes")
            .contains("evil.test")),
        "the audit row carries no URL the plugin answered"
    );

    // P11: no login audit row carries a state, a nonce or a code.
    let rows = login_rows().await;
    for begun in [&first, &second, &third, &stranger] {
        for secret in [&begun.state, &begun.nonce] {
            assert!(
                rows.iter().all(|row| !json::to_string(row)
                    .expect("an audit row serializes")
                    .contains(secret.as_str())),
                "no login audit row carries a login's state or nonce"
            );
        }
    }
    served.stop().await;
    println!("{WITNESS}");
}

/// One credential login begun at [`CRED`]: the cookie and the form's state field.
async fn begin_credential(client: &reqwest::Client, base: &str) -> (String, String, String) {
    let response = client
        .get(format!("{base}/auth/token?method={CRED}"))
        .send()
        .await
        .expect("GET /auth/token?method");
    let cookie = login_cookie(&response);
    let status = response.status().as_u16();
    let page = response.text().await.expect("the form page");
    assert_eq!(
        status, 200,
        "a bound credential method shows its form: {page}"
    );
    let cookie = cookie.expect("the form sets __Host-busbar_login");
    let state = page
        .split_once("name=\"__state\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(state, _)| state.to_owned())
        .expect("the form carries the login's state");
    (cookie, state, page)
}

/// Submit `username` / `password` on a freshly begun form: status, Retry-After and page.
async fn submit(
    client: &reqwest::Client,
    base: &str,
    username: &str,
    password: &str,
) -> (u16, Option<String>, String) {
    let (cookie, state, _) = begin_credential(client, base).await;
    let response = client
        .post(format!("{base}/auth/token"))
        .header(header::COOKIE, format!("{LOGIN_COOKIE}={cookie}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "__state={state}&username={username}&password={password}"
        ))
        .send()
        .await
        .expect("POST /auth/token");
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (
        status,
        retry_after,
        response.text().await.expect("the answer page"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_login_signs_in_declines_and_throttles_without_a_plugin_call() {
    const CHILD: &str = "BUSBAR_HOSTED_LOGIN_E2E_CREDENTIAL_CHILD_7E02";
    const WITNESS: &str = "actual root case \
                           credential_login_signs_in_declines_and_throttles_without_a_plugin_call \
                           completed";
    isolated!(CHILD, WITNESS);
    let scratch = plugins::scratch("hosted-login-e2e-credential");
    let cred_calls = dir(&scratch, "cred");
    let (base, served) = serve(
        "hosted-login-e2e-credential",
        "BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB",
        &[(CRED, json::json!({ "capture_to": cred_calls }))],
        |_| {},
    )
    .await;
    let client = browser();

    // (7) Core's form: a username and a password; the right pair is alice's key.
    let (_, _, form) = begin_credential(&client, &base).await;
    assert!(
        form.contains("name=\"username\"")
            && form.contains("name=\"password\"")
            && form.contains("type=\"password\""),
        "the credential form asks for a username and a password: {form}"
    );
    assert_eq!(
        calls(&cred_calls, CREDENTIAL_CALLS),
        0,
        "showing the form calls no plugin"
    );
    let (status, _, page) = submit(&client, &base, "alice", "right").await;
    assert_key_page(status, &page, "the right credential");
    assert_eq!(calls(&cred_calls, CREDENTIAL_CALLS), 1);

    // (8) Three wrong passwords are declined by the plugin; the fourth inside the window is
    // throttled by core without a plugin call.
    for attempt in 1..=3 {
        let (status, _, page) = submit(&client, &base, "alice", "wrong").await;
        assert_eq!(status, 401, "wrong attempt {attempt} is declined: {page}");
        assert!(
            page.contains("Sign-in was declined") && !page.contains("You're in"),
            "wrong attempt {attempt} is declined with no key: {page}"
        );
        assert_eq!(calls(&cred_calls, CREDENTIAL_CALLS), 1 + attempt);
    }
    let (status, retry_after, page) = submit(&client, &base, "alice", "wrong").await;
    assert_eq!(
        status, 429,
        "the 4th failure in the window is throttled: {page}"
    );
    assert!(
        retry_after.is_some_and(|s| s.parse::<u64>().is_ok_and(|s| s > 0)),
        "a throttled sign-in states Retry-After in seconds"
    );
    assert_eq!(
        calls(&cred_calls, CREDENTIAL_CALLS),
        4,
        "a throttled attempt never reaches the plugin"
    );

    let rows = login_rows().await;
    let resources = [CRED, "login:fxcred"];
    assert!(
        has_row(&rows, "auth.login_succeeded", &resources),
        "the credential sign-in is audited: {rows:?}"
    );
    assert!(
        has_row(&rows, "auth.login_failed", &resources),
        "a declined credential is audited auth.login_failed: {rows:?}"
    );
    for row in rows
        .iter()
        .filter(|row| resources.contains(&row.resource.as_str()))
    {
        let text = json::to_string(row).expect("an audit row serializes");
        assert!(
            !text.contains("wrong") && !text.contains("right"),
            "no login audit row carries a password: {text}"
        );
    }
    served.stop().await;
    println!("{WITNESS}");
}

/// The directory a hosted credential login names over plaintext `ldap://`, on loopback: no host is exempt.
const PLAIN_DIRECTORY: &str = "ldap://127.0.0.1:389";

/// FINISH-g4 (13:51 point 8): plaintext `ldap://` refusal is core's. A hosted credential login
/// (`browser_login`) whose image states its directory as a TLS_NONE endpoint in `check`, as
/// busbar-auth-ldap states plain `ldap://`, is refused at boot with BUSBAR-3160 naming the
/// instance, the directory and the line that accepts it (docs/plugins.md, "LDAP signs in through a
/// credential form"); the plugin is never asked for a form.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosted_ldap_login_over_plaintext_is_refused_at_boot_with_busbar_3160() {
    const CHILD: &str = "BUSBAR_HOSTED_LOGIN_E2E_LDAP_PLAINTEXT_CHILD_3160";
    const WITNESS: &str = "actual root case \
                           a_hosted_ldap_login_over_plaintext_is_refused_at_boot_with_busbar_3160 \
                           completed";
    isolated!(CHILD, WITNESS);
    let scratch = plugins::scratch("hosted-login-e2e-ldap-plaintext");
    let cred_calls = dir(&scratch, "cred");
    let booted = super::hosted_provider_tests::panic_of(Box::pin(serve(
        "hosted-login-e2e-ldap-plaintext",
        "BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB",
        &[(
            CRED,
            json::json!({ "capture_to": cred_calls, "url": PLAIN_DIRECTORY }),
        )],
        |_| {},
    )))
    .await;
    let Err(refusal) = booted else {
        panic!("a hosted credential login over plaintext ldap:// booted with no acceptance");
    };
    // The quotes of the printed acceptance may arrive escaped (the boot's panic carries the
    // refusal's Debug form), so the line is matched up to its reason.
    assert!(
        refusal.contains("BUSBAR-3160: ")
            && refusal.contains(&format!("{CRED} (module "))
            && refusal.contains("would connect to 127.0.0.1:389 without TLS (tcp, plaintext)")
            && refusal.contains("insecure_transport: { accept: plaintext, reason: "),
        "the boot is refused under BUSBAR-3160 naming the instance, the directory and the acceptance: {refusal}"
    );
    assert_eq!(calls(&cred_calls, CREDENTIAL_CALLS), 0, "no plugin call");
    println!("{WITNESS}");
}

/// The other half of the same rule: the instance block's
/// `insecure_transport: { accept: plaintext, reason }` admits the plaintext directory, and the
/// hosted credential login binds and signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosted_ldap_login_over_plaintext_boots_under_insecure_transport() {
    const CHILD: &str = "BUSBAR_HOSTED_LOGIN_E2E_LDAP_ACCEPTED_CHILD_3160";
    const WITNESS: &str = "actual root case \
                           a_hosted_ldap_login_over_plaintext_boots_under_insecure_transport \
                           completed";
    isolated!(CHILD, WITNESS);
    let scratch = plugins::scratch("hosted-login-e2e-ldap-accepted");
    let cred_calls = dir(&scratch, "cred");
    let (base, served) = serve(
        "hosted-login-e2e-ldap-accepted",
        "BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB",
        &[(
            CRED,
            json::json!({ "capture_to": cred_calls, "url": PLAIN_DIRECTORY }),
        )],
        |document| {
            document["identity-providers"][CRED]["insecure_transport"] = json::json!({
                "accept": "plaintext",
                "reason": "test directory on loopback",
            });
        },
    )
    .await;
    let client = browser();
    let (_, _, form) = begin_credential(&client, &base).await;
    assert!(
        form.contains("name=\"username\"") && form.contains("name=\"password\""),
        "the accepted plaintext directory's credential form is offered: {form}"
    );
    let (status, _, page) = submit(&client, &base, "alice", "right").await;
    assert_key_page(
        status,
        &page,
        "the right credential over the accepted directory",
    );
    assert_eq!(calls(&cred_calls, CREDENTIAL_CALLS), 1);
    served.stop().await;
    println!("{WITNESS}");
}

/// Design-review condition (5): every anonymous redirect BEGIN calls the plugin under one of the
/// node's few offload permits, so one source may begin at most
/// `auth.login_limits.per_source.max_submissions_per_minute` sign-ins a minute; the next is 429
/// with Retry-After, sends the browser nowhere and sets no login cookie. The source is the socket
/// peer the data listener recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_redirect_begins_from_one_source_is_throttled_before_the_plugin() {
    const CHILD: &str = "BUSBAR_HOSTED_LOGIN_E2E_BEGIN_FLOOD_CHILD_C3A8";
    const WITNESS: &str = "actual root case \
                           a_flood_of_redirect_begins_from_one_source_is_throttled_before_the_plugin \
                           completed";
    isolated!(CHILD, WITNESS);
    let scratch = plugins::scratch("hosted-login-e2e-begin-flood");
    let fx_calls = dir(&scratch, "fx");
    let (base, served) = serve(
        "hosted-login-e2e-begin-flood",
        "BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB",
        &[(
            FX,
            json::json!({
                "subject": "alice", "group": "eng", "capture_to": fx_calls,
                "authorize_url": AUTHORIZE,
            }),
        )],
        |document| {
            document["auth"]["login_limits"] =
                json::json!({ "per_source": { "max_submissions_per_minute": 2 } });
        },
    )
    .await;
    let client = browser();
    for _ in 0..2 {
        begin_redirect(&client, &base, FX).await;
    }
    let response = client
        .get(format!("{base}/auth/token?method={FX}"))
        .send()
        .await
        .expect("GET /auth/token?method");
    assert_eq!(
        response.status(),
        429,
        "the third begin in the minute is throttled"
    );
    assert!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.parse::<u64>().is_ok_and(|s| s > 0)),
        "a throttled begin states Retry-After in seconds"
    );
    assert!(
        response.headers().get(header::LOCATION).is_none(),
        "a throttled begin sends the browser nowhere"
    );
    assert!(
        login_cookie(&response).is_none(),
        "a throttled begin sets no login cookie"
    );
    served.stop().await;
    println!("{WITNESS}");
}
