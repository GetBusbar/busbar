// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use super::{application, application_with_document};
use busbar_contract::json::JsonValueTrait as _;

async fn keys_application() -> Arc<busbar_kernel::state::App> {
    crate::dist_root_install::install();
    let directory = super::plugins::scratch(&format!(
        "oauth-hosted-secrets-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([0x71_u8; 32])).expect("write test signing input");
    std::fs::write(&operator_token, "oauth-hosted-route-operator")
        .expect("write test operator input");
    let operator = crate::root::test_plugins::bind_operator();
    let mut document = serde_json::json!({
        "providers": {},
        "public_url": "https://busbar.example.com",
        "auth": {
            "chain": ["keys"],
            "admin_auth": [operator],
            "signing_key": {"file": signing_key},
        },
    });
    document["identity-providers"] = serde_json::json!({});
    document["identity-providers"][operator] = serde_json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    application_with_document(document).await
}

async fn serve(app: Arc<busbar_kernel::state::App>) -> (String, tokio::task::JoinHandle<()>) {
    let router = busbar_kernel::build_router(app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn auth_token_bypasses_middleware_exact_match() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));

    let app = keys_application().await;
    let (base, handle) = serve(app).await;
    let client = reqwest::Client::new();

    let g = client
        .get(format!("{base}/auth/token"))
        .send()
        .await
        .unwrap();
    assert_ne!(
        g.status().as_u16(),
        401,
        "GET /auth/token must bypass the chain"
    );
    assert!(g.status().is_success(), "chooser renders 200");

    let p = client
        .post(format!("{base}/auth/token"))
        .send()
        .await
        .unwrap();
    assert_ne!(p.status().as_u16(), 404);
    assert_ne!(p.status().as_u16(), 405);

    let h = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert!(h.status().is_success() || h.status().as_u16() == 503);

    let m = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(m.status().as_u16(), 401, "/metrics must still be gated");

    let x = client
        .get(format!("{base}/auth/tokenx"))
        .send()
        .await
        .unwrap();
    assert_ne!(
        x.status().as_u16(),
        200,
        "no /auth prefix over-match onto the login page"
    );
    handle.abort();
}

#[tokio::test]
async fn auth_token_absent_from_admin_router() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_7A3E91D40C58";
    const WITNESS: &str = "actual root case auth_token_absent_from_admin_router completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    // Register through the composition root's Once, shared with the native serving fixture.
    // The hosted login must be present, and its issuer seam must be installed exactly once.
    crate::dist_root_install::install();

    let (module, directory, settings) =
        crate::distribution::rig::actual_store("auth_token_absent_from_admin_router-actual-store");
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([0x58_u8; 32])).expect("write the signing input");
    std::fs::write(&operator_token, "oauth-hosted-route-operator")
        .expect("write the operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = busbar_contract::json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = busbar_contract::json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // Served through the native listeners: an admin request is admitted by the native admin
    // authority first, so the checks below run past admission (D139, D278).
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let client = reqwest::Client::new();

    // The physical admin listener refuses every non-admin path 401 before routing (D278), so no
    // admitted 404 exists. Absence is proven instead: the same operator bearer is admitted on a
    // served admin path, and /auth/token answers byte-for-byte what an unknown path answers.
    let control = client
        .get(format!("http://{}/api/v1/admin/info", served.addr))
        .bearer_auth("oauth-hosted-route-operator")
        .send()
        .await
        .unwrap();
    assert_ne!(
        control.status().as_u16(),
        401,
        "the operator bearer is admitted on a served admin path (control)"
    );
    let admin_hit = client
        .get(format!("http://{}/auth/token", served.addr))
        .bearer_auth("oauth-hosted-route-operator")
        .send()
        .await
        .unwrap();
    let unknown = client
        .get(format!("http://{}/auth/tokenz", served.addr))
        .bearer_auth("oauth-hosted-route-operator")
        .send()
        .await
        .unwrap();
    let admin_status = admin_hit.status().as_u16();
    assert_eq!(admin_status, 401, "the admin listener refuses /auth/token");
    assert_eq!(unknown.status().as_u16(), admin_status);
    assert_eq!(
        admin_hit.bytes().await.unwrap(),
        unknown.bytes().await.unwrap(),
        "/auth/token is data-plane only; the admin listener answers it as an unknown path"
    );
    let data_hit = client
        .get(format!("http://{}/auth/token", served.data_addr))
        .send()
        .await
        .unwrap();
    assert!(
        data_hit.status().is_success(),
        "the data router DOES serve /auth/token (control)"
    );
    served.handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn auth_token_bypass_does_not_apply_on_the_admin_router() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let app = keys_application().await;
    let (_data, admin, _handle) =
        busbar_kernel::build_split_routers_with_limits(app, 1 << 20, 0, false);

    let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let ah = tokio::spawn(async move { axum::serve(admin_listener, admin).await.unwrap() });
    let client = reqwest::Client::new();

    let hit = client
        .get(format!("http://{admin_addr}/auth/token"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        hit.status().as_u16(),
        401,
        "the /auth/token bypass belongs to the DATA router that mounts it; on the admin router the \
         path is unmounted and unauthenticated, so the auth chain must answer it"
    );

    let health = client
        .get(format!("http://{admin_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_ne!(
        health.status().as_u16(),
        401,
        "/healthz is declared open on the admin router and must stay open (this app has no lanes, \
         so the probe itself answers 503 — what matters is that auth did not answer it)"
    );
    ah.abort();
}

#[tokio::test]
async fn core_route_bypass_is_exact_in_path_and_method() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let app = keys_application().await;
    let (base, handle) = serve(app).await;
    let client = reqwest::Client::new();

    for (method, path) in [
        (reqwest::Method::GET, "/healthz"),
        (reqwest::Method::HEAD, "/healthz"),
        (reqwest::Method::GET, "/auth/token"),
    ] {
        let r = client
            .request(method.clone(), format!("{base}{path}"))
            .send()
            .await
            .unwrap();
        assert_ne!(
            r.status().as_u16(),
            401,
            "{method} {path} is declared open and must bypass the chain"
        );
    }

    let p = client
        .post(format!("{base}/auth/token"))
        .send()
        .await
        .unwrap();
    assert!(
        p.status().as_u16() != 404 && p.status().as_u16() != 405,
        "POST /auth/token is declared open and must reach its handler, which runs the chain itself"
    );

    for (method, path) in [
        (reqwest::Method::PUT, "/auth/token"),
        (reqwest::Method::DELETE, "/auth/token"),
        (reqwest::Method::PUT, "/healthz"),
        (reqwest::Method::GET, "/auth"),
        (reqwest::Method::GET, "/auth/"),
        (reqwest::Method::GET, "/auth/token/"),
        (reqwest::Method::GET, "/auth/tokenx"),
        (reqwest::Method::GET, "/healthz/"),
        (reqwest::Method::GET, "/healthzx"),
        (reqwest::Method::GET, "/HEALTHZ"),
        (reqwest::Method::GET, "/AUTH/TOKEN"),
        (reqwest::Method::GET, "/.well-known"),
        // The exact GET on the metadata path is the issuer's own route, served under a
        // `public_url` (OAUTH-CORE S2); only its near misses take the normal bar.
        (
            reqwest::Method::POST,
            "/.well-known/oauth-authorization-server",
        ),
        (
            reqwest::Method::GET,
            "/.well-known/oauth-authorization-server/",
        ),
        (
            reqwest::Method::GET,
            "/.well-known/oauth-authorization-serverx",
        ),
        (reqwest::Method::GET, "/oauth"),
        (reqwest::Method::GET, "/oauth/authorize"),
        (reqwest::Method::POST, "/oauth/token"),
    ] {
        let r = client
            .request(method.clone(), format!("{base}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            401,
            "{method} {path} is a near miss on a declared-open route and must take the normal bar"
        );
    }
    handle.abort();
}

fn golden_cell(name: &str) -> busbar_contract::json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/shadow-oracle/golden/1.5.5/cells")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("the 1.5.5 golden cell");
    busbar_contract::json::parse_value(text.as_bytes()).expect("golden json")
}

/// The 1.6 golden of the hosted sign-in page (owner ruling HOSTED-LOGIN-1.6-GOLDEN, 2026-11-24): the
/// 1.5.5 page with the copy fallback that no longer leaves the key in the page (2fa8c4a8c4). It is
/// byte-pinned so the page cannot drift; a change to it is a new golden, made on purpose. Built
/// from the 1.5.5 cell's body with only the `busbar-login.html` head replaced, and 12148 bytes as CI
/// served it.
const HOSTED_LOGIN_1_6_GOLDEN: &str = include_str!("golden/1.6.0/auth-token__GET-none.html");

/// The page with its one `<script>` element cut out: the markup, styles and form a browser shows.
fn without_script(page: &str) -> String {
    assert_eq!(
        page.matches("<script").count(),
        1,
        "the page carries one script"
    );
    let start = page.find("<script>").expect("the script opens");
    let end = page.find("</script>").expect("the script closes") + "</script>".len();
    format!("{}{}", &page[..start], &page[end..])
}

/// The text of the page's one `<script>` element.
fn script_of(page: &str) -> &str {
    let start = page.find("<script>").expect("the script opens") + "<script>".len();
    let end = page.find("</script>").expect("the script closes");
    &page[start..end]
}

/// The first `{ ... }` block of `text`, braces balanced (the copy helpers carry no brace in a
/// string or comment).
fn balanced_block(text: &str) -> &str {
    let open = text.find('{').expect("the block opens");
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
            _ => {}
        }
    }
    panic!("the block closes");
}

/// The body of the script function `name`.
fn function_body<'a>(script: &'a str, name: &str) -> &'a str {
    let head = format!("function {name}(");
    let at = script
        .find(&head)
        .unwrap_or_else(|| panic!("{name} is defined"));
    balanced_block(&script[at..])
}

#[tokio::test]
async fn the_hosted_login_page_serves_its_1_6_golden_bytes() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let golden_1_5_5 = golden_cell("http.crosscut__auth-token__GET-none.json");
    let app = application(None, None).await;
    let (base, handle) = serve(app).await;
    let client = reqwest::Client::new();
    let got = client
        .get(format!("{base}/auth/token"))
        .send()
        .await
        .unwrap();
    // Status and the headers a client acts on are still 1.5.5's.
    assert_eq!(
        u64::from(got.status().as_u16()),
        golden_1_5_5["status"].as_u64().unwrap()
    );
    for name in ["cache-control", "content-type"] {
        assert_eq!(
            got.headers().get(name).and_then(|v| v.to_str().ok()),
            golden_1_5_5["headers"][name].as_str(),
            "the {name} header is 1.5.5's"
        );
    }
    let length = HOSTED_LOGIN_1_6_GOLDEN.len().to_string();
    assert_eq!(
        got.headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some(length.as_str()),
        "the content-length is the 1.6 golden's"
    );
    let page = got.text().await.unwrap();
    assert_eq!(
        page, HOSTED_LOGIN_1_6_GOLDEN,
        "the page is the 1.6 golden, byte for byte"
    );
    // The 1.6 golden departs from 1.5.5 only inside its script: markup, styles and form are 1.5.5's.
    let page_1_5_5 = golden_1_5_5["body"]["text"].as_str().unwrap();
    assert_ne!(
        page, page_1_5_5,
        "the 1.5.5 byte pin is retired, not still served"
    );
    assert_eq!(
        without_script(&page),
        without_script(page_1_5_5),
        "outside its script the page is 1.5.5's"
    );

    let signed_out = client
        .get(format!("{base}/auth/token?logout=1"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_ne!(signed_out, HOSTED_LOGIN_1_6_GOLDEN);
    handle.abort();
}

/// The removed textarea stays removed: the copy script leaves no element holding the key in the
/// page on any path. Paths: the async Clipboard API (no element), its rejection and its absence
/// (both reach the fallback), and inside the fallback a copy that succeeds, one execCommand reports
/// as failed, and one that throws at any step after the element is created. Every page of the
/// hosted flow (chooser, credential form, key page, error pages, signed out) opens with the same
/// head, so the script checked on the served chooser and signed-out pages is the key page's script.
#[tokio::test]
async fn no_credential_stays_in_the_hosted_page_on_any_copy_path() {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let app = application(None, None).await;
    let (base, handle) = serve(app).await;
    let client = reqwest::Client::new();
    let mut pages = Vec::new();
    for path in ["/auth/token", "/auth/token?logout=1"] {
        let got = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(
            got.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "{path} is never cached"
        );
        pages.push((path, got.text().await.unwrap()));
    }
    pages.push(("1.6 golden", HOSTED_LOGIN_1_6_GOLDEN.to_owned()));

    for (path, page) in &pages {
        assert_eq!(
            script_of(page),
            script_of(HOSTED_LOGIN_1_6_GOLDEN),
            "{path} carries the one hosted copy script"
        );
        // These pages show no key at all: no copy source, no key slot, no form field holding one.
        for needle in ["data-copy=", "id=\"key\"", "<textarea", "api_key:"] {
            assert!(
                !page.contains(needle),
                "{path} carries no credential ({needle})"
            );
        }
    }

    let script = script_of(HOSTED_LOGIN_1_6_GOLDEN);
    // Nothing in the script stores, sends, logs or rewrites the key it copies.
    for forbidden in [
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "document.cookie",
        "document.write",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "fetch(",
        "XMLHttpRequest",
        "sendBeacon",
        "postMessage",
        "console.",
        "location",
        "history.",
        "window.name",
    ] {
        assert!(
            !script.contains(forbidden),
            "the copy script never touches {forbidden}"
        );
    }
    // The only element the script ever makes is the fallback's textarea.
    assert_eq!(script.matches("createElement(").count(), 1);
    assert_eq!(script.matches("appendChild(").count(), 1);

    // bbCopy itself puts nothing into the page: the label it swaps is a fixed word.
    let copy = function_body(script, "bbCopy");
    assert!(!copy.contains("createElement(") && !copy.contains("appendChild("));
    assert!(!copy.contains("textContent = text") && !copy.contains(".value"));

    // The fallback: the element is created, filled and attached inside `try`, and a `finally`
    // detaches it whether the copy succeeded, was refused or threw; `done()` runs only after.
    let fallback = function_body(script, "bbCopyFallback");
    let try_at = fallback
        .find("try {")
        .expect("the fallback copies inside try");
    let finally_at = fallback
        .find("finally {")
        .expect("the fallback always detaches the element in finally");
    let in_try = &fallback[try_at..finally_at];
    for step in [
        "createElement('textarea')",
        "ta.value = text",
        "appendChild(ta)",
        "execCommand('copy')",
    ] {
        assert!(in_try.contains(step), "{step} runs inside try");
        assert!(
            !fallback[..try_at].contains(step) && !fallback[finally_at..].contains(step),
            "{step} runs only inside try"
        );
    }
    assert!(
        !in_try.contains("removeChild("),
        "removal is not left to the success path"
    );
    let finally_block = balanced_block(&fallback[finally_at..]);
    assert!(
        finally_block.contains("removeChild(ta)"),
        "finally detaches the element"
    );
    assert!(
        !in_try.contains("done()"),
        "done() never runs while the element is attached"
    );
    let after_finally =
        &fallback[finally_at + fallback[finally_at..].find('{').unwrap() + finally_block.len()..];
    assert!(
        after_finally.contains("if (copied) done()"),
        "done() reports a copy only when execCommand made one"
    );
    handle.abort();
}
