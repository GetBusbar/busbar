// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn a_door_route_installed_at_construction_is_answered_ahead_of_the_fallback() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("installed-door-route");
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
    .expect("the actual product builds the door deployment");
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

    const DOOR: &str = "/door-route-test/call";
    let route = busbar_kernel::plane_routes::PlaneRouteSpec {
        path: DOOR.to_string(),
        method: busbar_contract::route::RouteMethod::Post,
        auth: busbar_contract::route::RouteAuth::None,
        handler: Arc::new(|ctx: busbar_kernel::plane_routes::PlaneReqCtx| {
            Box::pin(async move {
                let body = format!("door {} {}", ctx.path, String::from_utf8_lossy(&ctx.body));
                axum::response::Response::new(axum::body::Body::from(body))
            })
        }),
    };
    let router = busbar_kernel::build_split_routers_serving(
        app,
        vec![route],
        busbar_kernel_egress::upstream::max_translate_body_bytes(),
        busbar_kernel::config::DEFAULT_MAX_INBOUND_CONCURRENT,
        busbar_kernel::config::DEFAULT_RESPONSE_HEADERS_SERVER_TIMING,
    )
    .0;
    // A listener admits each request and hands its lease down as an extension; this plain axum
    // server has no listener, so one admission layer does what the listener does.
    let budget = busbar_kernel::limits::process_admission::ProcessAdmission::new(
        busbar_kernel::config::DEFAULT_MAX_INBOUND_CONCURRENT,
    );
    let router = router.layer(axum::middleware::from_fn(
        move |mut request: axum::extract::Request, next: axum::middleware::Next| {
            let lease =
                budget.try_enter(busbar_kernel::limits::process_admission::AdmissionClass::Data);
            async move {
                let lease = lease.expect("the test gateway has room for its one request");
                request.extensions_mut().insert(lease);
                next.run(request).await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let response = reqwest::Client::new()
        .post(format!("http://{addr}{DOOR}"))
        .body("piece")
        .send()
        .await
        .unwrap();
    let code = response.status().as_u16();
    let body = response.text().await.unwrap();
    server.abort();
    assert_eq!(code, 200, "the installed door route answers: {body}");
    assert_eq!(body, format!("door {DOOR} piece"));
}
