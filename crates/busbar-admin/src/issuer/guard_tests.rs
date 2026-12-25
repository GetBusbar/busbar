// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The refusals of the issuer's guards: whose form an approval comes from, who may register, and where it dials.

use std::sync::Arc;

use busbar_engine::pipeline::{Door as _, Opened};
use oauth_as::device::DeviceGrantState;
use oauth_as::store::Storage as _;

use super::page_tests::{client, consent_page, device_grant, form_of, operator, ADMIN};
use super::shared_tests::{encoded, field, issuer_over, parts, request_with, runtime};
use super::{policy, Issuer, CONSENT_PATH, OPERATOR_DEVICE_PATH};

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

#[test]
fn only_https_loopback_http_and_reverse_domain_schemes_are_safe_redirects() {
    for safe in [
        "https://app.example/cb",
        "http://127.0.0.1:9999/cb",
        "http://[::1]/cb",
        "com.example.app:/cb",
    ] {
        assert!(policy::safe_redirect(safe), "{safe}");
    }
    for unsafe_uri in [
        "http://app.example/cb",
        "http://localhost.evil.example/cb",
        "https://app.example@evil.example/cb",
        "javascript:alert(1)",
        "data:text/html,x",
        "myapp:/cb",
        "com..app:/cb",
        "/cb",
        "",
    ] {
        assert!(!policy::safe_redirect(unsafe_uri), "{unsafe_uri}");
    }
}

#[test]
fn localhost_loopback_redirect_uris_are_allowed_for_local_clients() {
    for safe in [
        "http://localhost/callback",
        "http://localhost:53682/callback",
        "http://LOCALHOST:8080/cb",
    ] {
        assert!(policy::safe_redirect(safe), "{safe}");
    }
    assert!(!policy::safe_redirect("http://localhost.evil.example/cb"));
}

#[test]
fn a_name_drawn_like_this_deployments_is_an_impersonation() {
    for name in [
        "busbar",
        "The BUSBAR console",
        "b\u{03c5}sb\u{0430}r",
        "bus\u{200b}bar",
        "b\u{fa}sbar",
    ] {
        assert!(policy::impersonates(name), "{name}");
    }
    for name in ["Bus Bar Tickets", "Claude", ""] {
        assert!(!policy::impersonates(name), "{name}");
    }
}

#[test]
fn a_consent_form_is_taken_once_and_only_from_its_own_page() {
    let (issuer, _held) = issuer_over("page-consent-guards", false);
    let back = "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";
    runtime().block_on(async {
        let store = issuer.server.store();
        let app = client("app", "https://app.example/cb");
        store.put_client(app).await.expect("client");
        let (cookie, csrf) = form_of(&consent_page(&issuer, back).await);
        let submit = |fields: Vec<(&'static str, String)>, csrf: String| {
            let issuer = &issuer;
            async move {
                let body = format!(
                    "return={}&ref={}&csrf_token={csrf}&answer=approve",
                    encoded(back),
                    "a".repeat(64)
                );
                let fields: Vec<(&str, &str)> =
                    fields.iter().map(|(n, v)| (*n, v.as_str())).collect();
                operator(issuer, "POST", CONSENT_PATH, &fields, body).await
            }
        };
        let origin = |origin: &str| ("origin", origin.to_owned());
        let jar = ("cookie", cookie);
        let site = |site: &str| ("sec-fetch-site", site.to_owned());
        for refused in [
            submit(
                vec![origin("https://evil.example"), jar.clone()],
                csrf.clone(),
            )
            .await,
            submit(vec![jar.clone()], csrf.clone()).await,
            submit(
                vec![site("cross-site"), origin(ADMIN), jar.clone()],
                csrf.clone(),
            )
            .await,
            submit(vec![origin(ADMIN), jar.clone()], "b".repeat(64)).await,
            submit(vec![origin(ADMIN), jar.clone()], String::new()).await,
            submit(vec![origin(ADMIN)], csrf.clone()).await,
        ] {
            assert_eq!(refused.status, 403, "{}", refused.body);
            assert!(field(&refused, "location").is_none());
        }
        // None of them spent the form: it is taken once from its own page, and never again.
        let taken = submit(vec![origin(ADMIN), jar.clone()], csrf.clone()).await;
        assert_eq!(taken.status, 302, "{}", taken.body);
        let again = submit(vec![origin(ADMIN), jar], csrf).await;
        assert_eq!(again.status, 403, "{}", again.body);
    });
}

/// Opens the approval form of `code` and posts `action` from `origin`, with `csrf` in place of the form's own.
async fn answer_device(
    issuer: &Issuer,
    code: &str,
    (action, origin, csrf): (&str, &str, Option<&str>),
) -> Opened {
    let target = format!("{OPERATOR_DEVICE_PATH}?user_code={code}");
    let screen = operator(issuer, "GET", &target, &[], String::new()).await;
    assert_eq!(screen.status, 200, "{}", screen.body);
    let (cookie, own) = form_of(&screen);
    let csrf = csrf.unwrap_or(&own);
    let body = format!("user_code={code}&csrf_token={csrf}&action={action}");
    let fields = [("origin", origin), ("cookie", cookie.as_str())];
    operator(issuer, "POST", OPERATOR_DEVICE_PATH, &fields, body).await
}

#[test]
fn a_device_code_is_approved_or_denied_only_from_its_own_page() {
    let (issuer, _held) = issuer_over("page-device", false);
    runtime().block_on(async {
        let store = issuer.server.store();
        let state = |code: &'static str| async move {
            let grant = store.get_device_grant(&format!("device-{code}")).await;
            grant.expect("read").expect("the grant").state
        };
        for code in ["BCDFGHJK", "LMNPQRST"] {
            let kept = store.put_device_grant(device_grant(code)).await;
            kept.expect("kept");
        }
        let forged = "c".repeat(64);
        for refused in [
            ("approve", "https://evil.example", None),
            ("approve", ADMIN, Some(forged.as_str())),
            ("approve", ADMIN, Some("")),
        ] {
            let answer = answer_device(&issuer, "BCDFGHJK", refused).await;
            assert_eq!(answer.status, 403, "{}", answer.body);
            assert_eq!(state("BCDFGHJK").await, DeviceGrantState::Pending);
        }
        let approved = answer_device(&issuer, "BCDFGHJK", ("approve", ADMIN, None)).await;
        assert_eq!(approved.status, 200, "{}", approved.body);
        assert!(matches!(
            state("BCDFGHJK").await,
            DeviceGrantState::Approved { subject } if subject == "busbar-operator"
        ));
        let denied = answer_device(&issuer, "LMNPQRST", ("deny", ADMIN, None)).await;
        assert_eq!(denied.status, 200, "{}", denied.body);
        assert_eq!(state("LMNPQRST").await, DeviceGrantState::Denied);
    });
}

async fn register(issuer: &Issuer, peer: Option<std::net::IpAddr>, metadata: &str) -> u16 {
    let mut request = request_with(
        &[("content-type", "application/json")],
        metadata.as_bytes().to_vec(),
    );
    request.peer = peer;
    let answer = issuer.answer("POST", "/register", &request);
    answer.expect("the registration path").await.status
}

const APP: &str =
    r#"{"redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"none"}"#;

#[test]
fn one_source_registers_ten_clients_a_window_and_no_other_source_pays_for_it() {
    let (issuer, _held) = issuer_over("page-register-limit", false);
    runtime().block_on(async {
        // A window may turn over in the middle of one run, never in the middle of both.
        let mut limited = false;
        for n in 1..=2 {
            let peer = Some(std::net::IpAddr::from([203, 0, 113, n]));
            assert_eq!(register(&issuer, peer, APP).await, 201);
            let mut last = 201;
            for _ in 0..10 {
                last = register(&issuer, peer, APP).await;
            }
            limited |= last != 201;
        }
        assert!(
            limited,
            "the eleventh registration of one source is refused"
        );
        let other = Some(std::net::IpAddr::from([198, 51, 100, 7]));
        assert_eq!(register(&issuer, other, APP).await, 201);
    });
}

#[test]
fn registration_refuses_unsafe_redirects_and_names_that_pass_for_this_deployment() {
    let (issuer, _held) = issuer_over("page-register-policy", false);
    runtime().block_on(async {
        assert_eq!(register(&issuer, None, APP).await, 201);
        for uri in [
            "javascript:alert(1)",
            "http://evil.example/cb",
            "https://claude.ai@evil.example/cb",
            "myapp:/cb",
        ] {
            let metadata = APP.replace("https://app.example/cb", uri);
            assert_ne!(register(&issuer, None, &metadata).await, 201, "{uri}");
        }
        for name in ["Busbar", "B\u{03c5}sb\u{0430}r sign-in", "bus\u{200b}bar"] {
            let metadata = APP.replacen('{', &format!("{{\"client_name\":\"{name}\","), 1);
            assert_ne!(register(&issuer, None, &metadata).await, 201, "{name}");
        }
    });
}

#[test]
fn a_metadata_url_on_a_private_address_is_never_dialled() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port();
    let (mut issuer, _held) = issuer_over("page-private-document", false);
    issuer.egress = Some((parts::transport(), Arc::default()));
    runtime().block_on(async {
        for host in ["127.0.0.1", "[::ffff:127.0.0.1]"] {
            let url = format!("https://{host}:{port}/client.json");
            let body = format!("grant_type=refresh_token&client_id={}", encoded(&url));
            let request = request_with(&[FORM], body.into_bytes());
            let answer = issuer.answer("POST", "/token", &request);
            let opened = answer.expect("the token path").await;
            assert_eq!(opened.status, 401, "{}", opened.body);
            assert!(opened.body.contains("invalid_client"), "{}", opened.body);
        }
    });
    let dialled = listener.accept();
    assert!(
        dialled.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
        "the private address was dialled"
    );
}
