// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn server_timing_header_absent_by_default_present_when_enabled() {
    busbar_kernel::snapshot::init_with(std::time::Duration::from_secs(3600));
    let client = reqwest::Client::new();

    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("router-headers");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured product Store exposes actual calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("the native rate-card Store binds");
    };
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the configured product Store boots its rate-card history");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let (router, _handle) =
        busbar_kernel::router::build_router_with_limits(app, 1 << 20, 1024, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let r = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert!(
        r.headers().get("server-timing").is_none(),
        "Server-Timing must be ABSENT by default (advanced.response_headers.server_timing defaults \
         false): {:?}",
        r.headers().get("server-timing")
    );
    server.abort();

    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("router-headers");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured product Store exposes actual calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("the native rate-card Store binds");
    }
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the configured product Store boots its rate-card history");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let (router, _handle) =
        busbar_kernel::router::build_router_with_limits(app, 1 << 20, 1024, true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let r = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    let st = r
        .headers()
        .get("server-timing")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    server.abort();
    let st = st.expect("Server-Timing must be PRESENT when server_timing_enabled == true");
    let dur = st
        .strip_prefix("busbar;dur=")
        .unwrap_or_else(|| panic!("unexpected Server-Timing shape: {st}"));
    assert!(
        dur.split_once('.').is_some_and(|(_, frac)| frac.len() == 3),
        "dur is milliseconds at microsecond precision: {st}"
    );
    let dur: f64 = dur
        .parse()
        .unwrap_or_else(|_| panic!("dur is a number of milliseconds: {st}"));
    // /healthz dispatches no upstream call: its dur is its whole (non-zero, finite) processing time.
    assert!(
        dur > 0.0 && dur < 60_000.0,
        "a request with no upstream call reports its full processing time: {st}"
    );
}

/// PIN (DES-NATIVE-HOOKS-PARITY r3 §C): Busbar names no routing policy or member in a response
/// header; the emitter and its config key are deleted.
#[tokio::test]
async fn no_response_carries_x_busbar_route_headers() {
    busbar_kernel::snapshot::init_with(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("router-headers");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured product Store exposes actual calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("the native rate-card Store binds");
    };
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the configured product Store boots its rate-card history");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let (router, _handle) =
        busbar_kernel::router::build_router_with_limits(app, 1 << 20, 1024, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let r = reqwest::Client::new()
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert!(
        r.headers().get("x-busbar-route-policy").is_none(),
        "no response carries x-busbar-route-policy"
    );
    assert!(
        r.headers().get("x-busbar-route-target").is_none(),
        "no response carries x-busbar-route-target"
    );
    server.abort();
}

/// The header names a served `GET /healthz` carries over a listener built as the product builds it, with the
/// router's `server_timing` toggle as given, sorted.
async fn served_header_names(server_timing: bool) -> Vec<String> {
    busbar_kernel::snapshot::init_with(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("router-headers");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the actual product builds the deployment");
    limits.stage_boot();
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured product Store exposes actual calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("the native rate-card Store binds");
    }
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the configured product Store boots its rate-card history");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let (router, _handle) = busbar_kernel::router::build_router_with_limits(
        Arc::new(app),
        1 << 20,
        1024,
        server_timing,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let response = reqwest::Client::new()
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    let mut names: Vec<String> = response
        .headers()
        .keys()
        .map(|name| name.as_str().to_owned())
        .collect();
    server.abort();
    names.sort();
    names
}

/// docs/observability.md "Response headers": every header Busbar injects that reveals the gateway is an opt-in
/// toggle under `telemetry.response_headers`, default off. A served response with the default settings carries no
/// gateway-naming header: no `Server-Timing`, nothing under `x-busbar-`, no header name containing "busbar".
/// (One product build per process: the toggled case is its own test.)
#[tokio::test]
async fn a_served_response_carries_no_gateway_revealing_header_by_default() {
    let names = served_header_names(false).await;
    for name in &names {
        assert!(
            name != "server-timing" && !name.starts_with("x-busbar-") && !name.contains("busbar"),
            "a default response reveals the gateway through `{name}`: {names:?}"
        );
    }
}

/// docs/observability.md "Response headers": with `server_timing` on, a served response carries `Server-Timing`,
/// still no `x-busbar-route-*` (route_policy stays off), and no other header name that reveals the gateway.
#[tokio::test]
async fn a_served_response_carries_server_timing_only_when_its_toggle_is_on() {
    let names = served_header_names(true).await;
    assert!(
        names.iter().any(|name| name == "server-timing"),
        "server_timing on adds Server-Timing: {names:?}"
    );
    for name in names.iter().filter(|name| *name != "server-timing") {
        assert!(
            !name.starts_with("x-busbar-") && !name.contains("busbar"),
            "with only server_timing on, the response reveals the gateway through `{name}`: {names:?}"
        );
    }
}
