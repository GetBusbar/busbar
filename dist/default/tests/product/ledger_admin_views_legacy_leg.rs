// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use std::net::SocketAddr;

use busbar_contract::json::{self, JsonValueTrait};

use crate::root::test_plugins as plugins;

/// The served product: the actual root over the actual Store, its admin surface on the native admin
/// listener (the surface that judges the operator credential), as `busbar` serves it.
async fn served() -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    crate::distribution::rig::native_admin::Kept,
) {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "legacy-ledger-admin-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let document = json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    crate::distribution::rig::actual_root(document, &directory, &module).await
}

const LEDGER_PATHS: &[&str] = &[
    "/api/v1/admin/ledger/totals",
    "/api/v1/admin/ledger/checkpoints",
    "/api/v1/admin/ledger/reconciliation",
    "/api/v1/admin/ledger/migration",
];

const A_PATH_THAT_DOES_NOT_EXIST: &str = "/api/v1/admin/nope";

/// One response, reduced to the three things the oracle compares.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    content_type: Option<String>,
    body: String,
}

async fn ask(addr: SocketAddr, path: &str) -> Answer {
    let response = crate::root::test_plugins::operator_client()
        .get(format!("http://{addr}{path}"))
        .send()
        .await
        .expect("the surface answers");
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let body = response.text().await.expect("a body");
    Answer {
        status,
        content_type,
        body,
    }
}

#[tokio::test]
async fn the_legacy_admin_surface_has_never_heard_of_a_ledger_path() {
    let (addr, serving, _kept) = served().await;

    let unknown = ask(addr, A_PATH_THAT_DOES_NOT_EXIST).await;
    assert_eq!(
        unknown.status, 404,
        "the control is not the unknown-path answer this test compares against"
    );

    for path in LEDGER_PATHS {
        assert_eq!(
            ask(addr, path).await,
            unknown,
            "{path} does not answer the way an unknown admin path answers"
        );
    }

    let known = ask(addr, "/api/v1/admin/info").await;
    assert_ne!(
        known.status, 404,
        "the surface answered 404 to an operation it has always had"
    );

    serving.abort();
}

#[tokio::test]
async fn the_served_document_describes_the_ledger_views_as_the_loops() {
    let (addr, serving, _kept) = served().await;

    let served = ask(addr, "/api/v1/admin/openapi.json").await;
    assert_eq!(served.status, 200, "the surface serves its document");
    let document = json::parse_value(served.body.as_bytes()).expect("the served document is JSON");
    let paths = document["paths"].as_object().expect("it declares paths");

    for path in LEDGER_PATHS {
        let op = &paths
            .get(path)
            .unwrap_or_else(|| panic!("{path} is a served verb and in no document"))["get"];
        assert_eq!(
            op["x-busbar-since"], "1.6.0",
            "{path} is answered by the administrative loop and the document must say so"
        );
        assert_eq!(op["x-busbar-required-scope"], "read-only");
    }

    assert!(
        paths.contains_key(&"/api/v1/admin/usage"),
        "the served document is not the administrative document"
    );

    serving.abort();
}
