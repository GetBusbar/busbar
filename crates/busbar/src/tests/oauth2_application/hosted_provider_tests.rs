// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hosted login over the native `kind: auth` image (MIN-3): the kernel serves no native hosted
//! login, so a `browser_login:` ask on that image is refused at boot and a verifier-only provider
//! is no login method. The login pages, cookie and callback rules themselves are proven where they
//! live, in `busbar-core-oauth2` (`tests/hosted_login_tests.rs`).

use super::{application_with_auth_plugin, issuer, plugins, try_application_with_auth_plugin};
use busbar_contract::json::{self, JsonValueTrait as _};

/// The deployment document: each `(name, button)` is a provider over the pinned OIDC image; a
/// button carries the empty `browser_login` block that asks for hosted login.
fn deployment(methods: &[(&str, bool)], library: &std::path::Path) -> serde_json::Value {
    let module = crate::root::test_plugins::native_image(library).name;
    let secrets = plugins::scratch(&format!(
        "oauth-hosted-provider-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let secret = secrets.join("client-secret");
    std::fs::write(&secret, "oauth-hosted-test-client-secret")
        .expect("write confidential-client input");
    let settings = issuer::settings("oauth-hosted");
    let mut definitions = serde_json::Map::new();
    for (name, button) in methods {
        let mut provider = serde_json::json!({"module":module,"settings":settings});
        if *button {
            // KR-I9: the login client's credentials are the instance's settings; the empty
            // `browser_login` block is the button.
            provider["settings"]["client_id"] = serde_json::json!("oauth-hosted");
            provider["settings"]["client_secret"] = serde_json::json!({"file": secret});
            provider["browser_login"] = serde_json::json!({});
        }
        definitions.insert((*name).into(), provider);
    }
    serde_json::json!({
        "providers":{},"public_url":"https://busbar.example.com",
        "identity-providers":definitions,"auth":{"chain":[]},
        "advanced":{},
    })
}

async fn hosted(methods: &[(&str, bool)]) -> (String, tokio::task::JoinHandle<()>) {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let library =
        plugins::token_verifier_cdylib_path().expect("build the actual pinned OIDC plugin");
    let app = application_with_auth_plugin(deployment(methods, &library), &library).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = busbar_kernel::build_router(app);
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{address}"), handle)
}

/// The refusal the product build gives a deployment that asks the native image for hosted login.
async fn refused(methods: &[(&str, bool)]) -> String {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let library =
        plugins::token_verifier_cdylib_path().expect("build the actual pinned OIDC plugin");
    match try_application_with_auth_plugin(deployment(methods, &library), &library).await {
        Ok(_) => panic!("a native image's browser_login ask built with no hosted login served"),
        Err(refusal) => refusal,
    }
}

async fn page(base: &str) -> String {
    let response = reqwest::get(format!("{base}/auth/token")).await.unwrap();
    assert_eq!(response.status(), 200);
    response.text().await.unwrap()
}

#[tokio::test]
async fn chooser_renders_0_1_n_buttons() {
    const CASE: &str = "BUSBAR_HOSTED_CHOOSER_CASE";
    let case = std::env::var(CASE).ok();
    if case.is_none() {
        let module = module_path!()
            .split_once("::")
            .expect("mounted test module")
            .1;
        let test = format!("{module}::chooser_renders_0_1_n_buttons");
        for case in ["0", "1", "n"] {
            let output =
                std::process::Command::new(std::env::current_exe().expect("test executable"))
                    .args([test.as_str(), "--exact", "--nocapture", "--test-threads=1"])
                    .env(CASE, case)
                    .output()
                    .expect("run one independent hosted deployment in its own product process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success()
                    && stdout.contains("running 1 test")
                    && stdout.contains(&format!("test {test} ..."))
                    && stdout.contains("1 passed; 0 failed; 0 ignored"),
                "chooser case {case} failed or did not run once:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return;
    }
    match case.as_deref().expect("child case") {
        "0" => {
            let (base0, h0) = hosted(&[]).await;
            let body0 = page(&base0).await;
            assert_eq!(body0.matches("class=\"provider\"").count(), 0);
            assert!(body0.contains("No browser login"));

            h0.abort();
        }
        "1" => {
            let refusal = refused(&[("microsoft", true)]).await;
            assert!(
                refusal.contains(
                    "identity-providers.microsoft.browser_login: hosted login is not served for \
                     the native `kind: auth` image '"
                ) && refusal
                    .contains("'; remove `browser_login` to use 'microsoft' as a verifier only"),
                "the one browser_login method is refused, not served as a button: {refusal}"
            );
        }
        "n" => {
            let refusal = refused(&[
                ("microsoft", true),
                ("second-sso", true),
                ("headless-only", false),
            ])
            .await;
            assert!(
                refusal.contains("hosted login is not served for the native `kind: auth` image")
                    && !refusal.contains("headless-only"),
                "a browser_login ask is refused and the verifier-only method is no ask: {refusal}"
            );
        }
        other => panic!("unknown hosted chooser case: {other}"),
    }
}

#[tokio::test]
async fn gui_off_method_still_works_via_post() {
    let (base, handle) = hosted(&[("headless-only", false)]).await;
    let client = reqwest::Client::new();

    let r = client
        .post(format!("{base}/auth/token"))
        .send()
        .await
        .unwrap();
    assert_ne!(r.status().as_u16(), 404, "POST /auth/token must exist");
    assert_ne!(r.status().as_u16(), 405, "POST /auth/token must be allowed");
    handle.abort();
}

#[tokio::test]
async fn api_json_path_stays_json_not_html() {
    let (base, handle) = hosted(&[("microsoft", false)]).await;
    let client = reqwest::Client::new();
    let r = client
        .post(format!("{base}/auth/token"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        401,
        "unauthenticated API exchange ⇒ 401"
    );
    let ctype = r
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        ctype.contains("application/json"),
        "the API path returns JSON, not text/html: {ctype}"
    );
    let body = r.text().await.unwrap();
    assert!(
        !body.contains("<!doctype") && !body.contains("class=\"backlink\""),
        "the API path must NOT return the styled HTML error card: {body}"
    );
    let json: json::Value = json::parse_value(body.as_bytes()).expect("API error is JSON");
    let error = json.get("error");
    assert_eq!(
        error
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_str()),
        Some("authentication_required"),
        "the API keeps the {{\"error\":{{\"code\",\"message\"}}}} envelope: {body}"
    );
    assert_eq!(
        error
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str()),
        Some("authentication required"),
        "the API keeps the {{\"error\":{{\"code\",\"message\"}}}} envelope: {body}"
    );
    handle.abort();
}
