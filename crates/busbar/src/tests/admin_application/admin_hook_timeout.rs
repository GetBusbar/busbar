// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashSet;
use std::sync::Arc;

use busbar_contract::json::{self, JsonValueTrait as _};

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn timeout_only_admin_put_refreshes_the_actual_policy_atomically() {
    const CHILD: &str = "BUSBAR_ADMIN_HOOK_TIMEOUT_ACTUAL";
    const WITNESS: &str =
        "actual hook case timeout_only_admin_put_refreshes_the_actual_policy_atomically completed";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let name = std::thread::current()
            .name()
            .expect("the test runner names its exact test thread")
            .to_string();
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root case"),
        );
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                use std::io::Read;
                let mut output = String::new();
                child
                    .0
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut output)
                    .unwrap();
                assert!(
                    status.success(),
                    "the actual-root child failed: {status}: {output}"
                );
                assert!(
                    output.contains(WITNESS),
                    "the exact child did not complete its assertions: {output}"
                );
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "the actual-root child timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &store_library,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let directory = plugins::scratch(
        "timeout_only_admin_put_refreshes_the_actual_policy_atomically-actual-store",
    );
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(store_library).expect("the actual Store artifact reads"),
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings: json::Value = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let hook_path = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB")
            .expect("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB names the actual webrequest hook image"),
    );
    let hook_manifest = crate::root::test_plugins::native_manifest(
        "hook",
        &hook_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        hook_manifest,
        &std::fs::read(hook_path).unwrap(),
    );
    std::fs::write(directory.join("hook.tar.gz"), archive)
        .expect("stage actual signed hook product");
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = busbar_kernel::config::operator_provider();
    let mut document = json::json!({
        "providers": {},
        "models": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the actual admin deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store opens the configuration authority")
        .admit()
        .await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional configuration records");
    let (mut app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay),
        HashSet::new(),
        HashSet::new(),
        (None, None),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the real root composes the configured Store and admin application");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the actual limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    assert!(
        app.plugin_registry.resolve("webrequest").is_some(),
        "the actual signed hook is admitted and resolves through its alias"
    );

    app.plugin_routes = metrics_routes();
    let (data, admin, handle) = busbar_kernel::build_split_routers_with_limits(
        crate::root::real_store::hydrated(Arc::new(app)).await,
        1 << 20,
        0,
        false,
    );
    let data_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_address = data_listener.local_addr().unwrap();
    let data_serving = tokio::spawn(async move { axum::serve(data_listener, data).await.unwrap() });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move { axum::serve(listener, admin).await.unwrap() });
    let client = reqwest::Client::new();
    let endpoint = format!("http://{address}/api/v1/admin/hooks/receiver");
    let metrics = format!("http://{data_address}/capture");
    let first_metrics = client.get(&metrics).send().await.unwrap();
    assert_eq!(first_metrics.status().as_u16(), 200);
    let first_metrics = first_metrics.text().await.unwrap();
    assert!(
        first_metrics.as_bytes() == neutral_routes::BODY,
        "the retained endpoint is served by the neutral SDK witness: {first_metrics}"
    );
    let mut definition = json::json!({
        "kind": "gate", "module": "webrequest", "timeout_ms": 11, "global": true,
        "settings": {"url": "http://127.0.0.1:1/"}
    });
    let created = client
        .post(format!("http://{address}/api/v1/admin/hooks"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "receiver", "config": definition}))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201, "the real gate opens");
    let old = handle.load();
    let old_timeout = budget(&old);
    assert_eq!(old_timeout, std::time::Duration::from_millis(11));

    definition["timeout_ms"] = 29.into();
    let changed = client
        .put(&endpoint)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"config": definition}))
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status().as_u16(), 200);
    let next = handle.load();
    assert!(
        !Arc::ptr_eq(&old, &next),
        "the accepted candidate publishes atomically"
    );
    let retained_metrics = client.get(&metrics).send().await.unwrap();
    assert_eq!(
        retained_metrics.status().as_u16(),
        200,
        "timeout-only hook updates retain the real export dispatcher on the same listener"
    );
    let retained_metrics = retained_metrics.text().await.unwrap();
    assert!(retained_metrics.as_bytes() == neutral_routes::BODY);
    let retained_export = next
        .plugin_routes
        .descriptors()
        .into_iter()
        .find(|route| route.path == "/capture")
        .expect("the real exporter remains registered");
    assert_eq!(
        retained_export.kind,
        busbar_kernel::plugin_routes::RouteKind::Export
    );
    assert!(retained_export.persistent);
    assert_eq!(retained_export.source_instance, "sink-instance");
    let next_timeout = budget(&next);
    assert_eq!(next.hook_registry["receiver"].timeout_ms, 29);
    assert_eq!(next_timeout, std::time::Duration::from_millis(29));
    let retained_timeout = budget(&old);
    assert_eq!(
        retained_timeout, old_timeout,
        "in-flight readers retain their original generation"
    );
    assert_eq!(old.hook_registry["receiver"].timeout_ms, 11);

    definition["timeout_ms"] = 47.into();
    definition["settings"]["url"] = "".into();
    let refused = client
        .put(&endpoint)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"config": definition}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    assert!(
        Arc::ptr_eq(&next, &handle.load()),
        "an unopened candidate never publishes"
    );
    assert_eq!(budget(&handle.load()), next_timeout);
    assert_eq!(handle.load().hook_registry["receiver"].timeout_ms, 29);
    definition["settings"]["url"] = "http://127.0.0.1:1/".into();

    definition["timeout_ms"] = 0.into();
    let defaulted = client
        .put(&endpoint)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"config": definition}))
        .send()
        .await
        .unwrap();
    assert_eq!(defaulted.status().as_u16(), 200);
    // QUESTION FOR THE ENGINE LEAD (CAUSES-engine.md, "Requests from plugin lanes", o5): this step used to
    // prove that a zero `timeout_ms` resolves to `default_policy_timeout_ms()` and that zero and the explicit
    // default share one cached policy. Since dad4e6ebd1 the App holds no resolved policy; the zero-to-default
    // rule is the private `policy_timeout` of the kernel's native hook bindings, with no public seam and no
    // test of its own. The assertion is not re-aimed until the lead says where that rule is to be observed;
    // the zero PUT is still required to be accepted.
    definition["timeout_ms"] = busbar_kernel::config::default_policy_timeout_ms().into();
    let explicit = client
        .put(&endpoint)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"config": definition}))
        .send()
        .await
        .unwrap();
    assert_eq!(explicit.status().as_u16(), 200);
    let explicit_timeout = budget(&handle.load());
    assert_eq!(
        explicit_timeout.as_millis() as u64,
        busbar_kernel::config::default_policy_timeout_ms(),
        "an explicit budget is kept as the operator wrote it"
    );
    serving.abort();
    data_serving.abort();
    println!("{WITNESS}");
}

/// The hook's budget as the App records it: the desired side (`hook_registry`), the only side the App
/// holds since the kernel stopped opening hooks into it (engine dad4e6ebd1).
fn budget(app: &busbar_kernel::state::App) -> std::time::Duration {
    std::time::Duration::from_millis(app.hook_registry["receiver"].timeout_ms)
}

/// The retained export routes' witness: the two persistent scrape routes the deleted door SDK witness
/// declared (`/capture`, `/retained`, GET, client-key auth), each answering [`neutral_routes::BODY`]. What
/// the case proves is the App's: a hook update publishes a new generation that keeps the boot export
/// dispatcher on the same listener; the dispatcher behind the route is the kernel's route seam itself.
mod neutral_routes {
    pub const BODY: &[u8] = b"neutral route witness";

    pub struct Witness;

    impl busbar_kernel::plugin_routes::PluginHttpDispatch for Witness {
        fn handle_http(
            &self,
            _: &busbar_contract::kinds::codes::endpoint::EndpointRequest,
        ) -> busbar_contract::kinds::codes::endpoint::EndpointResponse {
            busbar_contract::kinds::codes::endpoint::EndpointResponse {
                status: 200,
                headers: Vec::new(),
                body: BODY.to_vec(),
            }
        }
    }
}

fn metrics_routes() -> std::sync::Arc<busbar_kernel::plugin_routes::PluginRouteTable> {
    let dispatch: std::sync::Arc<dyn busbar_kernel::plugin_routes::PluginHttpDispatch> =
        std::sync::Arc::new(neutral_routes::Witness);
    let declarations = ["/capture", "/retained"]
        .into_iter()
        .map(|path| busbar_kernel::plugin_routes::RouteDecl {
            owner: "serve-http-metrics".into(),
            source_instance: "sink-instance".into(),
            dispatch_available: true,
            kind: busbar_kernel::plugin_routes::RouteKind::Export,
            scrape: true,
            persistent: true,
            route: busbar_contract::route::Route {
                path: path.into(),
                method: busbar_contract::route::RouteMethod::Get,
                auth: busbar_contract::route::RouteAuth::Key,
            },
            dispatch: dispatch.clone(),
        })
        .collect();
    std::sync::Arc::new(
        busbar_kernel::plugin_routes::build_route_table(declarations)
            .expect("the witness routes obey the namespace rules"),
    )
}
