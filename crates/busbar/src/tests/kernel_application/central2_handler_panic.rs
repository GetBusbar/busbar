// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use crate::native_listener_fixture::with_native_fixture_keyed_mounting;
use crate::root::test_plugins as plugins;
use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::route::{RouteAuth, RouteMethod};

/// A panicking handler on the real native data listener fails its own request with the kernel's
/// 500 and nothing else: the listener keeps serving, the administrative surface's panic boundary
/// answers the same way, each panic is logged once, and a wrong method on a served path from an
/// ungranted key is answered as an unknown path (404, no existence leak).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panicking_handler_fails_only_its_own_request() {
    async fn boom() -> &'static str {
        panic!("deliberate handler panic (request-panic boundary test)")
    }
    async fn fine() -> &'static str {
        "fine"
    }
    let mounts: Vec<crate::root::serve::CoreMount> = vec![
        (
            "/v1/chat/completions".into(),
            RouteMethod::Post,
            RouteAuth::None,
            axum::routing::any(boom),
        ),
        (
            "/still-serving".into(),
            RouteMethod::Get,
            RouteAuth::None,
            axum::routing::any(fine),
        ),
        (
            "/door/x".into(),
            RouteMethod::Post,
            RouteAuth::None,
            axum::routing::any(fine),
        ),
    ];
    with_native_fixture_keyed_mounting(mounts, exercise).await;
}

async fn exercise(fixture: crate::native_listener_fixture::NativeFixture) {
    let captured = plugins::scratch("central2-handler-log").join("panic.log");
    let log = std::fs::File::create(&captured).unwrap();
    tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || log.try_clone().unwrap())
        .try_init()
        .expect("the test's own process captures its log");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (addr, server) = fixture.spawn(async move {
        let _ = stopped.await;
    });
    let (_, admin, handle) = busbar_kernel::build_split_routers_serving(
        fixture.app.load(),
        Vec::new(),
        1 << 20,
        0,
        false,
    );
    let admin = admin
        .layer(axum::middleware::from_fn(
            |req: axum::extract::Request, next: axum::middleware::Next| async move {
                assert_ne!(
                    req.headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer boom"),
                    "deliberate administrative request panic"
                );
                next.run(req).await
            },
        ))
        .layer(busbar_kernel::router::CatchPanicLayer::new(handle));
    let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let admin_server =
        tokio::spawn(async move { axum::serve(admin_listener, admin).await.unwrap() });
    let client = reqwest::Client::new();

    let r = client
        .post(format!("http://{addr}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .expect("a panicking handler must still produce a RESPONSE, not a torn-down connection");
    assert_eq!(r.status().as_u16(), 500, "the one request fails with 500");
    let ct = r
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        ct.starts_with("application/json"),
        "content-type was `{ct}`"
    );
    let v: json::Value =
        json::parse_value(&r.bytes().await.unwrap()).expect("the 500 body is JSON");
    assert_eq!(
        v["error"]["type"], "api_error",
        "the kernel's standard dialect-native error body, got {v}"
    );

    for _ in 0..3 {
        let ok = client
            .get(format!("http://{addr}/still-serving"))
            .send()
            .await
            .expect("the listener keeps serving after a request panicked");
        assert_eq!(ok.status().as_u16(), 200);
        assert_eq!(ok.text().await.unwrap(), "fine");
    }
    let response = client
        .get(format!("http://{admin_addr}/api/v1/admin/keys"))
        .bearer_auth("boom")
        .send()
        .await
        .expect("the administrative panic answers");
    assert_eq!(response.status().as_u16(), 500);
    assert!(response.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    let envelope: json::Value = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(envelope["error"]["code"], "internal");
    let next = client
        .get(format!("http://{admin_addr}/api/v1/admin/keys"))
        .bearer_auth("not-boom")
        .send()
        .await
        .unwrap();
    assert_ne!(next.status().as_u16(), 500);
    let health = client
        .get(format!("http://{admin_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_ne!(health.status().as_u16(), 500);
    let logged = std::fs::read_to_string(captured).unwrap();
    for path in ["/v1/chat/completions", "/api/v1/admin/keys"] {
        assert_eq!(
            logged
                .lines()
                .filter(|line| line.contains("a request handler panicked") && line.contains(path))
                .count(),
            1,
            "{logged}"
        );
    }

    // A wrong method on a served path, from a caller whose key holds no grant: the key reaches
    // nothing, so the listener answers as for a path that does not exist (404, no `Allow`), never
    // telling it which methods the path accepts (auth before route, fail closed: no existence leak).
    let key = fixture.mint("door", &[]).await;
    let response = client
        .get(format!("http://{addr}/door/x?q=1"))
        .bearer_auth(key)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
    assert_eq!(
        response.headers().get("allow"),
        None,
        "an ungranted caller is not told what the path accepts"
    );
    admin_server.abort();
    drop(client);
    stop.send(()).expect("signal the listener to stop");
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("the listener stops once told to")
        .expect("the listener task joins");
}
