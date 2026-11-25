// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hosted login over the native `kind: auth` image (FINISH-g4-plugin-login B): a provider with a
//! `browser_login:` block is a button whose door the composition root binds to the generation's
//! own opened instance before the generation serves. An image that declares no login (no
//! `M_LOGIN` with `FB_LOGIN_REDIRECT` or `FB_LOGIN_CREDENTIAL`) cannot serve it: that generation
//! is refused, at boot (the boot exits with the text) and on a reload (the serving generation
//! stays). A verifier-only provider is no login method and no button. The login pages, cookie and
//! callback rules themselves are proven where they live, in `busbar-core-oauth2`
//! (`tests/hosted_login_tests.rs`). The native image is the neutral fixture verifier
//! (`crate::distribution::fixture_verifier`), which states no login: the refusal is core's.
//!
//! The binding is the root's, so every refusal case boots the whole deployment in the production
//! order (`rig::native_admin`), each in a process of its own; the kernel-only application build
//! (no root, nothing bound) serves the verifier-only chooser and POST cases.

use std::sync::Arc;

use super::{application_with_auth_plugin, try_application_with_auth_plugin};
use crate::distribution::fixture_verifier;
use crate::distribution::rig::native_admin;
use busbar_contract::json::{self, JsonValueTrait as _};

/// The operator credential every natively booted deployment binds (1.6.0 always needs one).
const OPERATOR_SECRET: &str = "hosted-provider-operator";

/// The deployment document: each `(name, button)` is a provider over the fixture verifier image; a
/// button carries the empty `browser_login` block that asks for hosted login, which needs the
/// signing key the document names.
fn deployment(methods: &[(&str, bool)], library: &std::path::Path) -> serde_json::Value {
    let module = crate::root::test_plugins::native_image(library).name;
    let signing_key =
        crate::root::test_plugins::scratch("hosted-provider-kernel").join("signing-key");
    std::fs::write(&signing_key, hex::encode([0x5a_u8; 32])).expect("write the signing input");
    let settings = fixture_verifier::settings("oauth-hosted");
    let mut definitions = serde_json::Map::new();
    for (name, button) in methods {
        let mut provider = serde_json::json!({"module":module,"settings":settings});
        if *button {
            // The empty `browser_login` block is the button.
            provider["browser_login"] = serde_json::json!({});
        }
        definitions.insert((*name).into(), provider);
    }
    serde_json::json!({
        "providers":{},"public_url":"https://busbar.example.com",
        "identity-providers":definitions,
        "auth":{"chain":[],"signing_key":{"file":signing_key}},
        "advanced":{},
    })
}

async fn hosted(methods: &[(&str, bool)]) -> (String, tokio::task::JoinHandle<()>) {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let library = fixture_verifier::cdylib_path();
    let app = application_with_auth_plugin(deployment(methods, &library), &library).await;
    serve_app(app).await
}

async fn serve_app(app: Arc<busbar_kernel::state::App>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = busbar_kernel::build_router(app);
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{address}"), handle)
}

/// The whole deployment as the product boots it: the actual Store, the operator credential, and
/// each `(name, button)` provider over the fixture verifier image staged beside them (a button is
/// the empty `browser_login` block), under an `https` public URL hosted login accepts.
fn native_serving(tag: &str, methods: &[(&str, bool)]) -> native_admin::AdminServing {
    let (module, directory, settings) = crate::distribution::rig::actual_store(tag);
    // Staged before the start stage runs (`bind_operator`), so the image answers its module word.
    let verifier = fixture_verifier::install(&directory);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([0x5a_u8; 32])).expect("write the signing input");
    std::fs::write(&operator_token, OPERATOR_SECRET).expect("write the operator input");
    let operator =
        native_admin::bind_operator(&crate::root::test_plugins::trusted_config(&directory));
    let mut document = json::json!({
        "providers": {},
        "public_url": "https://busbar.example.com",
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    for (name, button) in methods {
        let mut provider = json::json!({
            "module": verifier,
            "settings": fixture_verifier::settings("oauth-hosted"),
        });
        if *button {
            provider["browser_login"] = json::json!({});
        }
        document["identity-providers"][*name] = provider;
    }
    native_admin::AdminServing::new(
        document,
        crate::root::test_plugins::trusted_config(&directory),
    )
}

/// `future`'s output, or the message it panicked with. The serving fixture `expect`s every boot
/// and reload step, so a generation the product refuses surfaces as that step's panic, whose
/// message carries the refusal text.
pub(super) async fn panic_of<F: std::future::Future + Unpin>(
    mut future: F,
) -> Result<F::Output, String> {
    std::future::poll_fn(move |cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::future::Future::poll(std::pin::Pin::new(&mut future), cx)
        })) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(output)) => std::task::Poll::Ready(Ok(output)),
            Err(payload) => std::task::Poll::Ready(Err(payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|text| (*text).to_owned())
                })
                .unwrap_or_default())),
        }
    })
    .await
}

/// The refusal the product boot gives a deployment whose `browser_login` the image cannot serve.
async fn boot_refusal(tag: &str, methods: &[(&str, bool)]) -> String {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    match panic_of(Box::pin(native_admin::serve(native_serving(tag, methods)))).await {
        Ok(_served) => panic!(
            "a browser_login on an image that declares no login booted (an unbound button) \
             instead of refusing the generation"
        ),
        Err(refusal) => refusal,
    }
}

/// The text a `browser_login` on the fixture verifier image is refused with, for provider `name`.
fn assert_declares_no_login(refusal: &str, name: &str) {
    assert!(
        refusal.contains(&format!(
            "identity-providers.{name}.browser_login: the `kind: auth` image '"
        )) && refusal.contains(&format!(
            "' declares no login (M_LOGIN with FB_LOGIN_REDIRECT or FB_LOGIN_CREDENTIAL); remove \
             `browser_login` to use '{name}' as a verifier only"
        )),
        "the browser_login of '{name}' is refused because its image declares no login: {refusal}"
    );
    assert!(
        !refusal.contains("hosted login is not served"),
        "hosted login over a native image is served now; the refusal names the missing login: \
         {refusal}"
    );
}

async fn page(base: &str) -> String {
    let response = reqwest::get(format!("{base}/auth/token")).await.unwrap();
    assert_eq!(response.status(), 200);
    response.text().await.unwrap()
}

/// The chooser of a deployment with no login method: no button, and the no-login notice.
fn assert_no_button(body: &str) {
    assert_eq!(body.matches("class=\"provider\"").count(), 0, "{body}");
    assert!(body.contains("No browser login"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
            if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&stdout) {
                continue;
            }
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
            assert_no_button(&page(&base0).await);
            h0.abort();
        }
        "1" => {
            // The fixture verifier states no login: its one browser_login refuses the boot.
            let refusal = boot_refusal("hosted-chooser-1", &[("corp-sso", true)]).await;
            assert_declares_no_login(&refusal, "corp-sso");
        }
        "n" => {
            let refusal = boot_refusal(
                "hosted-chooser-n",
                &[
                    ("corp-sso", true),
                    ("second-sso", true),
                    ("headless-only", false),
                ],
            )
            .await;
            assert!(
                ["corp-sso", "second-sso"]
                    .iter()
                    .any(|name| refusal.contains(&format!(
                        "identity-providers.{name}.browser_login: the `kind: auth` image '"
                    )))
                    && refusal.contains("' declares no login (M_LOGIN with")
                    && !refusal.contains("hosted login is not served")
                    && !refusal.contains("headless-only"),
                "a browser_login the image cannot serve refuses the boot and the verifier-only \
                 method is no ask: {refusal}"
            );
        }
        other => panic!("unknown hosted chooser case: {other}"),
    }
}

/// A verifier-only provider booted natively is no login method: the chooser has no button and a
/// `?method=` begin for it answers 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verifier_only_provider_is_no_method_and_no_button() {
    const CHILD: &str = "BUSBAR_HOSTED_VERIFIER_ONLY_CHILD_3D7A";
    const WITNESS: &str =
        "actual root case a_verifier_only_provider_is_no_method_and_no_button completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let served = Box::pin(native_admin::serve(native_serving(
        "hosted-verifier-only",
        &[("corp-sso", false)],
    )))
    .await;
    let base = format!("http://{}", served.data_addr);
    assert_no_button(&page(&base).await);
    let begin = reqwest::get(format!("{base}/auth/token?method=corp-sso"))
        .await
        .unwrap();
    assert_eq!(
        begin.status().as_u16(),
        404,
        "a verifier-only provider has no hosted login to begin"
    );
    served.stop().await;
    println!("{WITNESS}");
}

/// A reload that adds a `browser_login` the image cannot serve is refused with the boot's text,
/// and the serving generation stays published and keeps answering the chooser.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_adding_an_unservable_browser_login_keeps_the_old_generation() {
    const CHILD: &str = "BUSBAR_HOSTED_RELOAD_REFUSED_CHILD_9C41";
    const WITNESS: &str = "actual root case \
                           a_reload_adding_an_unservable_browser_login_keeps_the_old_generation \
                           completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let served = Box::pin(native_admin::serve(native_serving(
        "hosted-reload-refused",
        &[("corp-sso", false)],
    )))
    .await;
    let base = format!("http://{}", served.data_addr);
    assert_no_button(&page(&base).await);
    let before = served.current();

    let reload = panic_of(Box::pin(served.publish_document(
        |document| {
            document["identity-providers"]["corp-sso"]["browser_login"] = json::json!({});
        },
        |_| {},
    )))
    .await;
    let refusal = match reload {
        Ok(_published) => panic!(
            "a reload adding a browser_login the image cannot serve published a generation \
             (an unbound button) instead of being refused"
        ),
        Err(refusal) => refusal,
    };
    assert_declares_no_login(&refusal, "corp-sso");
    assert!(
        Arc::ptr_eq(&before, &served.current()),
        "the refused reload leaves the serving generation published"
    );
    assert_no_button(&page(&base).await);
    served.stop().await;
    println!("{WITNESS}");
}

/// Without the root nothing binds a button: the kernel-only build of a `browser_login` deployment
/// keeps the method unbound, so the chooser hides it and a begin answers 404 (fail closed).
#[tokio::test]
async fn an_unbound_button_is_hidden_and_never_begins() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let library = fixture_verifier::cdylib_path();
    let app =
        try_application_with_auth_plugin(deployment(&[("corp-sso", true)], &library), &library)
            .await
            .expect("the kernel build makes the button; only the root binds or refuses it");
    let (base, handle) = serve_app(app).await;
    assert_no_button(&page(&base).await);
    let begin = reqwest::get(format!("{base}/auth/token?method=corp-sso"))
        .await
        .unwrap();
    assert_eq!(
        begin.status().as_u16(),
        404,
        "an unbound button has no door to begin through"
    );
    handle.abort();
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
    let (base, handle) = hosted(&[("corp-sso", false)]).await;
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
        error.and_then(|e| e.get("code")).and_then(|c| c.as_str()),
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
