// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUG-NEEDS r47 (CC-40) on the served native admin listener: the admitted scrape route an export
//! instance declares on the operator plane answers the admin text `/metrics` and `/metrics/hooks`
//! behind core's admin route.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::abi::mechanism::endpoint::{EndpointRequest, EndpointResponse};
use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use busbar_contract::route::{Route, RouteAuth, RouteMethod};
use busbar_kernel::plugin_routes::{build_route_table, PluginHttpDispatch, RouteDecl, RouteKind};

const PATHS: [&str; 2] = ["/metrics", "/metrics/hooks"];

/// The admitted scrape sink: answers its own exposition and keeps what it was asked.
#[derive(Default)]
struct ScrapeSink {
    calls: AtomicUsize,
    headers: Mutex<Vec<(String, String)>>,
}

impl PluginHttpDispatch for ScrapeSink {
    fn handle_http(&self, request: &EndpointRequest) -> EndpointResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.headers.lock().unwrap() = request.headers.clone();
        EndpointResponse {
            status: 200,
            headers: vec![(
                "content-type".into(),
                "text/plain; version=0.0.4; charset=utf-8".into(),
            )],
            body: exposition(&request.path),
        }
    }
}

fn exposition(path: &str) -> Vec<u8> {
    format!("sink_scrape{{path=\"{path}\"}} 1\n").into_bytes()
}

fn scrape_table(
    auth: RouteAuth,
    sink: &Arc<ScrapeSink>,
) -> busbar_kernel::plugin_routes::PluginRouteTable {
    build_route_table(
        PATHS
            .iter()
            .map(|path| RouteDecl {
                owner: "metrics".into(),
                source_instance: "metrics".into(),
                dispatch_available: true,
                kind: RouteKind::Export,
                route: Route {
                    path: (*path).into(),
                    method: RouteMethod::Get,
                    auth,
                },
                scrape: true,
                persistent: false,
                dispatch: sink.clone(),
            })
            .collect(),
    )
    .unwrap()
}

/// Admission is core's admin route, unchanged: a missing or invalid credential is refused before
/// the sink is reached, and the sink sees the caller's `Accept` and never the admin credential.
/// The JSON form stays core's; a scrape route declared for the data listener never takes the admin
/// path.
#[tokio::test]
async fn the_admitted_scrape_route_answers_the_served_admin_text_scrape() {
    const CHILD: &str = "BUSBAR_ADMIN_METRICS_SCRAPE_ROUTE_CHILD";
    const WITNESS: &str =
        "actual root case the_admitted_scrape_route_answers_the_served_admin_text_scrape completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("admin-metrics-scrape-route-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([5u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let served = prepared.serve(app).await;
    let addr = served.addr;
    let client = reqwest::Client::new();
    let ask = |path: &str, token: Option<&str>, accept: &str| {
        let mut request = client
            .get(format!("http://{addr}{path}"))
            .header("accept", accept);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        request.send()
    };

    let sink = Arc::new(ScrapeSink::default());
    let mut candidate = (*served.current()).clone();
    candidate.plugin_routes = Arc::new(scrape_table(RouteAuth::Admin, &sink));
    served.handle().swap(Arc::new(candidate)).await;

    for path in PATHS {
        for accept in ["text/plain", "application/openmetrics-text"] {
            let answer = ask(path, Some("admintok"), accept).await.unwrap();
            assert_eq!(answer.status().as_u16(), 200, "{path} {accept}");
            assert_eq!(
                answer.bytes().await.unwrap().to_vec(),
                exposition(path),
                "the admitted scrape route answers the text scrape of {path} ({accept})"
            );
            assert_eq!(
                *sink.headers.lock().unwrap(),
                [("accept".to_owned(), accept.to_owned())],
                "the sink sees the caller's Accept and never the admin credential"
            );
        }
        let before = sink.calls.load(Ordering::SeqCst);
        let answer = ask(path, Some("admintok"), "application/json")
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), 200, "{path} json");
        let doc = json::parse_value(&answer.bytes().await.unwrap()).unwrap();
        assert!(
            doc["families"].as_array().is_some(),
            "the JSON form stays core's: {doc}"
        );
        for token in [None, Some("invalid-admin-token")] {
            let answer = ask(path, token, "text/plain").await.unwrap();
            assert_eq!(
                answer.status().as_u16(),
                401,
                "{path}: the admin chain first"
            );
            assert!(
                !String::from_utf8_lossy(&answer.bytes().await.unwrap()).contains("sink_scrape")
            );
        }
        assert_eq!(
            sink.calls.load(Ordering::SeqCst),
            before,
            "{path}: the JSON form and a refused caller never reach the sink"
        );
    }

    for auth in [RouteAuth::None, RouteAuth::Key] {
        let other = Arc::new(ScrapeSink::default());
        let mut candidate = (*served.current()).clone();
        candidate.plugin_routes = Arc::new(scrape_table(auth, &other));
        served.handle().swap(Arc::new(candidate)).await;
        let answer = ask("/metrics", Some("admintok"), "text/plain")
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), 200);
        assert!(!String::from_utf8_lossy(&answer.bytes().await.unwrap()).contains("sink_scrape"));
        assert_eq!(
            other.calls.load(Ordering::SeqCst),
            0,
            "a data-listener scrape route never takes the admin path"
        );
    }
    served.stop().await;
    println!("{WITNESS}");
}
