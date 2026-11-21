// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::application;
use busbar_core_oauth2::config::OauthAsCfg;
use std::sync::Arc;

const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
const SCOPE: &str = "read";

async fn serve() -> (String, Arc<busbar_kernel::state::App>) {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("address"));
    let config = OauthAsCfg {
        default_grant: vec![SCOPE.into()],
        ..Default::default()
    };
    let deployment = super::AsDeployment {
        public_url: &origin,
        block: &config,
    };
    let app = application(Some(deployment), None).await;
    let router = busbar_kernel::build_router(Arc::clone(&app));
    // The production listener stamps each request with its socket peer, which is what a registration
    // is charged to; a bare `axum::serve` stamps none, and every caller would share one budget.
    let router = router.layer(axum::middleware::from_fn(stamp_peer));
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    (origin, app)
}

async fn stamp_peer(
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    request
        .extensions_mut()
        .insert(busbar_kernel::auth::login_limits::ClientAddr(peer));
    next.run(request).await
}

/// The status and body of a registration.
async fn register(origin: &str, body: &str) -> (u16, String) {
    let response = reqwest::Client::new()
        .post(format!("{origin}/register"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("register");
    (
        response.status().as_u16(),
        response.text().await.expect("registration body"),
    )
}

fn registration(name: &str) -> String {
    busbar_contract::json::json!({
        "redirect_uris": [REDIRECT_URI],
        "token_endpoint_auth_method": "none",
        "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"],
        "client_name": name,
        "scope": SCOPE,
    })
    .to_string()
}

#[tokio::test]
async fn refused_registrations_do_not_close_registration_for_everyone() {
    let (origin, _app) = serve().await;
    for i in 0..10 {
        let (status, body) = register(&origin, &registration(&format!("busbar {i}"))).await;
        assert_ne!(
            status, 201,
            "a name impersonating the deployment is refused: {body}"
        );
    }
    for _ in 0..10 {
        let (status, body) = register(&origin, "{ not a registration").await;
        assert_ne!(status, 201, "a body that does not parse is refused: {body}");
    }
    let (status, body) = register(&origin, &registration("an agent")).await;
    assert_eq!(
        status, 201,
        "a legitimate registration is admitted after another caller's refusals: {body}"
    );
}

#[tokio::test]
async fn admitted_registrations_keep_the_ceiling() {
    let (origin, _app) = serve().await;
    for i in 0..10 {
        let (status, body) = register(&origin, &registration(&format!("agent {i}"))).await;
        assert_eq!(
            status, 201,
            "registration {i} is inside the per-source ceiling: {body}"
        );
    }
    assert_ne!(
        register(&origin, &registration("one too many")).await.0,
        201,
        "the eleventh registration in a minute from one source is refused"
    );
}
