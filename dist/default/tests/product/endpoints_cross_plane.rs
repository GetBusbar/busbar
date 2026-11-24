// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
mod linked {
    use busbar_kernel::plane_driver::registry::PlaneDecl;
    pub(super) fn install() {
        crate::dist_root_install::install();
    }
    pub(super) fn planes() -> &'static [&'static PlaneDecl] {
        install();
        busbar_kernel::plane_driver::registry::plane_decls()
    }
    pub(super) fn fallback() -> &'static PlaneDecl {
        planes()
            .iter()
            .copied()
            .find(|decl| decl.fallback)
            .expect("the actual distribution declares its fallback")
    }
}

use crate::root::test_plugins as plugins;
use axum::extract::Extension;
use busbar_contract::json::{self, json, JsonValueTrait, Value};
use busbar_contract::records::{ScopeRef, VirtualKey};
use busbar_kernel::endpoints::{catalog_names, stats};
use busbar_kernel::governance::GovCtx;
use busbar_kernel::state::{App, CurrentApp};
use busbar_kernel::store::now;
use std::sync::Arc;

fn register_planes() {
    linked::install();
}

fn vkey(allowed_pools: &[&str]) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: "k-test".to_string(),
        generation_hash: "deadbeef".to_string(),
        name: "test".to_string(),
        allowed_scopes: (!allowed_pools.is_empty()).then(|| {
            allowed_pools
                .iter()
                .map(|s| ScopeRef::of("pool", *s))
                .collect()
        }),
        enabled: true,
        created_at: 1_700_000_000,
        group: None,
        labels: Default::default(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    })
}

/// Boots `document` in the production order, as the native listener fixture does: the linked
/// images' prepared read (their grammar and provider planes, so the config carries the provider
/// catalogs the llm plane's models and pools are served from), the admitted Store, the serving
/// preparation of every configured instance, then the boot App over that Store. `plugins` is the
/// policy the document states and the Store is admitted under.
async fn build_product(
    mut document: serde_json::Value,
    plugins: busbar_kernel::config::PluginsCfg,
) -> (
    App,
    Option<busbar_kernel::GovCredentialRotation>,
    busbar_kernel::InstalledLimits,
    impl Sized,
) {
    document["plugins"] =
        serde_json::to_value(crate::root::test_plugins::config_document(&plugins))
            .expect("the plugin policy serializes");
    // Every 1.6 deployment states its admin credential (BUSBAR-3115): the first-party operator
    // credential, bound as the production boot binds it and named in `auth.admin_auth` with its
    // 1.6 settings, as the native listener fixture states it.
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    let operator = busbar_kernel::test_hooks::operator::PROVIDER;
    document["identity-providers"][operator] = serde_json::json!({
        "module": operator,
        "settings": { "sha256": busbar_kernel::test_hooks::operator::SETTINGS_SHA256 },
    });
    document["auth"]["admin_auth"] = serde_json::json!([operator]);
    let process =
        crate::root::min3_boot::fixture::resources().expect("the test process's resources");
    let images = crate::root::boot::images::fixture(process, &plugins)
        .expect("the fixture's admitted images supply its grammar");
    // The document is typed under the read that holds the admitted images, as the boot types it:
    // only that attached read retains the resolved provider catalogs the App's lane and pool
    // tables are built from (a merely bound grammar retains none: no lanes, no pools).
    let read = Arc::new(
        images
            .prepared_read(&busbar_kernel::config::grammar::PhaseOneIn::of(&plugins))
            .expect("the admitted images' prepared read"),
    );
    let mut deploy = busbar_kernel::config::deploy_from_yaml_str(
        &serde_json::to_string(&document).expect("the deployment serializes"),
        read.grammar(),
    )
    .expect("the product deployment parses");
    read.attach(&mut deploy)
        .expect("the read attaches to the document parsed under it");
    let protocol = crate::distribution::config_validation_application::proto_a();
    let defs = std::collections::HashMap::from([(
        "fixture".to_string(),
        busbar_contract::yaml::from_str(&format!(
            "protocol: {protocol}\nbase_url: https://api.fixture.example.com\nerror_map:\n  \"400\": client_error\n"
        ))
        .expect("provider definition"),
    )]);
    let provider_planes = crate::root::min3_provider_plan::descriptors(&images)
        .expect("the admitted planes describe their providers");
    // RootCfg is not Clone: each owner takes its own resolution of the one document.
    let resolve = || {
        let resolved =
            busbar_kernel::config::resolve_with_provider_planes(&deploy, &defs, &provider_planes)
                .expect("the product deployment resolves");
        (
            crate::root::test_plugins::plaintext_listeners(resolved.config),
            resolved.catalogs,
        )
    };
    let (cfg, catalogs) = resolve();
    let guard = crate::root::connector::dest_judge(&cfg).guard().clone();
    // The boot's own I/O executor (`process_io.handle()` in `main.rs`), not the test's runtime:
    // the Store's work runs on it, so it neither waits on the one thread of a current-thread test
    // runtime nor ends with the test that first built the shared topology App. These tests drive
    // no listener, so the process node's terminal book is not rebound here.
    crate::root::connector::install_io_reactor();
    let (bootstrap, startup) = crate::root::min3_boot::prepare_bootstrap(
        crate::root::connector::io_reactor(),
        process,
        images.clone(),
        &cfg,
        guard.clone(),
        None,
    )
    .await
    .expect("admit the signed application Store")
    .expect("the configured Store is an admitted MIN-3 image");
    let serving =
        crate::root::min3_boot::prepare_serving(bootstrap, process, images, &cfg, &catalogs, guard)
            .await
            .expect("prepare every configured instance of the deployment");
    let core = startup.store().expect("S6 retained the admitted Store");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) =
        busbar_kernel::appbuild::build_boot_app(busbar_kernel::appbuild::BootBuild {
            cfg: resolve().0,
            judged: None,
            plugins_cfg: plugins,
            overlay_path: None,
            base_hook_names: Default::default(),
            base_group_names: Default::default(),
            config_paths: (None, None),
            rules: &rules,
            boot_store: core,
            secret_resolver: serving.resolver(),
            narrator: Some(&serving.narration()),
        })
        .await
        .expect("the actual product builds the door deployment");
    (app, rotate, limits, (startup, serving))
}

async fn topology_app() -> Arc<App> {
    static APP: tokio::sync::OnceCell<Arc<App>> = tokio::sync::OnceCell::const_new();
    APP.get_or_init(build_topology_app).await.clone()
}

async fn build_topology_app() -> Arc<App> {
    register_planes();
    let yaml = r#"providers:
  fixture: {api_key: none}
pools:
  models:
    model-a0: {provider: fixture}
    model-a1: {provider: fixture}
    model-b: {provider: fixture}
  pool-a: {members: [model-a0, model-a1]}
  pool-b: {members: [model-b]}
"#;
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
        "endpoints_cross_plane-{}",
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
    let mut document: serde_json::Value = busbar_contract::yaml::from_str(yaml)
        .expect("the concrete product deployment is valid YAML");
    document["store"] = serde_json::json!({"module": module, "settings": settings});
    document["auth"] = serde_json::json!({"chain": []});
    document["advanced"] = serde_json::json!({});
    let plugin_config = plugins::trusted_config(&directory);
    let (app, rotate, limits, booted) = build_product(document, plugin_config).await;
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, "configured-store")
        .await
        .expect("the actual configured Store binds boot rate history before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    // The cached App serves for the whole process: its Store owners live as long.
    Box::leak(Box::new(booted));
    Arc::new(app)
}

async fn stats_json(app: Arc<App>, gov: GovCtx) -> Value {
    let resp = stats(CurrentApp(app), Extension(gov)).await;
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("collect /stats body");
    json::parse_value(&bytes).expect("/stats body is JSON")
}

#[tokio::test]
async fn test_stats_restricted_key_sees_only_its_pools_and_lanes() {
    let app = topology_app().await;
    let gov = GovCtx {
        key: Some(vkey(&["pool-a"])),
    };
    let body = stats_json(app, gov).await;

    let pools = body["pools"].as_object().expect("pools object");
    assert!(
        pools.contains_key(&"pool-a"),
        "allowed pool must be visible"
    );
    assert!(
        !pools.contains_key(&"pool-b"),
        "a pool the key cannot target must be hidden; got {pools:?}"
    );

    let lane_models: Vec<&str> = body["lanes"]
        .as_array()
        .expect("lanes array")
        .iter()
        .map(|l| l["model"].as_str().expect("lane model"))
        .collect();
    assert!(
        lane_models.contains(&"model-a0") && lane_models.contains(&"model-a1"),
        "lanes reachable via the visible pool must be reported; got {lane_models:?}"
    );
    assert!(
        !lane_models.contains(&"model-b"),
        "a lane private to a hidden pool must NOT leak in the lane list; got {lane_models:?}"
    );
}

#[tokio::test]
async fn test_stats_empty_allowed_pools_sees_full_topology() {
    let app = topology_app().await;
    let gov = GovCtx {
        key: Some(vkey(&[])),
    };
    let body = stats_json(app, gov).await;

    // Key access is deny by default (ARCH-DECISIONS 7, `plane_grants::grant`): a key that states
    // no grant reaches no pool and no lane, so /stats shows it none of the topology. The full
    // topology is the keyless view (`test_stats_no_key_sees_full_topology`).
    let pools = body["pools"].as_object().expect("pools object");
    assert_eq!(
        pools.len(),
        0,
        "a key with no grant sees no pool; got {pools:?}"
    );

    let lanes = body["lanes"].as_array().expect("lanes array");
    assert_eq!(
        lanes.len(),
        0,
        "a key with no grant sees no lane; got {lanes:?}"
    );
}

#[tokio::test]
async fn test_stats_no_key_sees_full_topology() {
    let app = topology_app().await;
    let body = stats_json(app, GovCtx::default()).await;

    let pools = body["pools"].as_object().expect("pools object");
    assert!(pools.contains_key(&"pool-a") && pools.contains_key(&"pool-b"));
    assert_eq!(body["lanes"].as_array().expect("lanes array").len(), 3);
}

#[tokio::test]
async fn test_stats_reports_at_capacity_when_lane_saturated() {
    register_planes();
    let yaml = r#"providers:
  fixture: {api_key: none}
pools:
  models:
    bounded: {provider: fixture, max_concurrent: 1}
    unbounded: {provider: fixture}
  p: {members: [bounded, unbounded]}
"#;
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
        "endpoints_cross_plane-{}",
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
    let mut document: serde_json::Value = busbar_contract::yaml::from_str(yaml)
        .expect("the concrete product deployment is valid YAML");
    document["store"] = serde_json::json!({"module": module, "settings": settings});
    document["auth"] = serde_json::json!({"chain": []});
    document["advanced"] = serde_json::json!({});
    let plugin_config = plugins::trusted_config(&directory);
    let (app, rotate, limits, _booted) = build_product(document, plugin_config).await;
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, "configured-store")
        .await
        .expect("the actual configured Store binds boot rate history before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);

    let lane_index = app
        .engine_tables_view()
        .member_index("bounded")
        .expect("configured model");
    let sem = app
        .store
        .lane_semaphore(lane_index)
        .expect("actual lane semaphore");

    let body = stats_json(app.clone(), GovCtx::default()).await;
    let lane = |b: &Value, model: &str| -> Value {
        b["lanes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["model"] == model)
            .cloned()
            .unwrap_or_else(|| panic!("lane {model} missing from /stats"))
    };
    let bounded = lane(&body, "bounded");
    assert_eq!(
        bounded["available"],
        json!(1),
        "idle bounded lane: 1 permit free"
    );
    assert_eq!(bounded["at_capacity"], json!(false));

    assert_eq!(bounded["availability"], json!("available"));
    assert_eq!(bounded["recovery_hint_ms"], Value::new());
    assert_eq!(bounded["breaker_state"], json!("closed"));
    let unbounded = lane(&body, "unbounded");
    assert_eq!(unbounded["available"], json!("unbounded"));
    assert_eq!(unbounded["at_capacity"], json!(false));
    assert_eq!(unbounded["availability"], json!("available"));

    let _held = sem
        .clone()
        .try_acquire_owned()
        .expect("hold the bounded lane's only permit");
    let body = stats_json(app, GovCtx::default()).await;
    let bounded = lane(&body, "bounded");
    assert_eq!(
        bounded["available"],
        json!(0),
        "a saturated bounded lane reports 0 available permits"
    );
    assert_eq!(
        bounded["at_capacity"],
        json!(true),
        "a saturated bounded lane must be flagged at_capacity in /stats"
    );

    assert_eq!(
        bounded["availability"],
        json!("at_capacity"),
        "a saturated lane's availability must classify at_capacity"
    );
    assert_eq!(
        bounded["recovery_hint_ms"],
        json!(2000),
        "at-capacity recovery hint floors at the shipped 2s, never a deceptive 1"
    );
    assert_eq!(bounded["breaker_state"], json!("closed"));
}

#[tokio::test]
async fn test_stats_limit_is_numeric_alias_of_max_concurrent() {
    register_planes();
    let yaml = r#"providers:
  fixture: {api_key: none}
pools:
  models:
    bounded: {provider: fixture, max_concurrent: 3}
    unbounded: {provider: fixture}
  p: {members: [bounded, unbounded]}
"#;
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
        "endpoints_cross_plane-{}",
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
    let mut document: serde_json::Value = busbar_contract::yaml::from_str(yaml)
        .expect("the concrete product deployment is valid YAML");
    document["store"] = serde_json::json!({"module": module, "settings": settings});
    document["auth"] = serde_json::json!({"chain": []});
    document["advanced"] = serde_json::json!({});
    let plugin_config = plugins::trusted_config(&directory);
    let (app, rotate, limits, _booted) = build_product(document, plugin_config).await;
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, "configured-store")
        .await
        .expect("the actual configured Store binds boot rate history before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);

    let body = stats_json(app, GovCtx::default()).await;
    let lane = |model: &str| -> Value {
        body["lanes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["model"] == model)
            .cloned()
            .unwrap_or_else(|| panic!("lane {model} missing from /stats"))
    };

    // 1.6 lanes report the cap as `max_concurrent` only: the 1.5 `limit` alias is gone
    // (docs/migration-1.6.md, docs/operations.md "/stats returns, per lane").
    let bounded = lane("bounded");
    assert_eq!(
        bounded["max_concurrent"],
        json!(3),
        "bounded lane: configured cap"
    );
    assert_eq!(
        bounded.get("limit"),
        None,
        "bounded lane: the removed `limit` alias is not reported"
    );

    let unbounded = lane("unbounded");
    assert!(
        unbounded["max_concurrent"].is_u64(),
        "unbounded lane: max_concurrent must be numeric, never null; got {}",
        unbounded["max_concurrent"]
    );
    assert_eq!(
        unbounded["max_concurrent"],
        json!(tokio::sync::Semaphore::MAX_PERMITS),
        "unbounded lane: max_concurrent is the semaphore's max permit count"
    );
    assert_eq!(
        unbounded.get("limit"),
        None,
        "unbounded lane: the removed `limit` alias is not reported"
    );
}

#[tokio::test]
async fn test_stats_surfaces_open_and_at_capacity_independently() {
    register_planes();
    let yaml = r#"providers:
  fixture: {api_key: none}
pools:
  models:
    wedged: {provider: fixture, max_concurrent: 1}
  p: {members: [wedged]}
"#;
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
        "endpoints_cross_plane-{}",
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
    let mut document: serde_json::Value = busbar_contract::yaml::from_str(yaml)
        .expect("the concrete product deployment is valid YAML");
    document["store"] = serde_json::json!({"module": module, "settings": settings});
    document["auth"] = serde_json::json!({"chain": []});
    document["advanced"] = serde_json::json!({});
    let plugin_config = plugins::trusted_config(&directory);
    let (app, rotate, limits, _booted) = build_product(document, plugin_config).await;
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, "configured-store")
        .await
        .expect("the actual configured Store binds boot rate history before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);

    let lane_index = app
        .engine_tables_view()
        .member_index("wedged")
        .expect("configured model");
    let sem = app
        .store
        .lane_semaphore(lane_index)
        .expect("actual lane semaphore");

    let t = now();
    app.store.force_open_in("p", lane_index, t + 60);
    let _held = sem
        .clone()
        .try_acquire_owned()
        .expect("hold the only permit");

    let body = stats_json(app, GovCtx::default()).await;
    let lane = body["lanes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["model"] == "wedged")
        .cloned()
        .expect("wedged lane present");

    assert_eq!(
        lane["breaker_state"],
        json!("open"),
        "the Open breaker must be visible so operators see why recovery never fires; got {lane}"
    );
    assert_eq!(lane["at_capacity"], json!(true), "capacity axis: saturated");
    assert_eq!(lane["available"], json!(0), "0 free permits");

    assert_eq!(
        lane["availability"],
        json!("breaker_open"),
        "availability classifies breaker-open (breaker-first); got {lane}"
    );
}

async fn models_ids(app: Arc<App>, gov: GovCtx) -> Vec<String> {
    catalog_names(
        &app,
        &gov,
        &busbar_kernel::plane_driver::dispatch::LaneQualifier::parse(linked::fallback().key)
            .unwrap(),
    )
}

#[tokio::test]
async fn test_v1_models_lists_pools_and_models() {
    let app = topology_app().await;
    let ids = models_ids(app, GovCtx::default()).await;
    assert_eq!(
        ids,
        ["pool-a", "pool-b", "model-a0", "model-a1", "model-b"],
        "pools then models, each sorted"
    );
}

#[tokio::test]
async fn test_v1_models_restricted_key_sees_only_reachable_names() {
    let app = topology_app().await;
    let gov = GovCtx {
        key: Some(vkey(&["pool-a"])),
    };
    let ids = models_ids(app, gov).await;
    // A name is listed exactly when admission would approve the key's call of it (COMPLIANCE L2):
    // a pool grant routes its members but does not make them callable by their own names.
    assert_eq!(
        ids,
        ["pool-a"],
        "hidden pool and its private lane must not leak, nor a member the key cannot call by \
         name; got {ids:?}"
    );
}

#[tokio::test]
async fn test_v1_models_empty_allowed_pools_sees_all() {
    let app = topology_app().await;
    let gov = GovCtx {
        key: Some(vkey(&[])),
    };
    let ids = models_ids(app, gov).await;
    // Deny by default (ARCH-DECISIONS 7): a name is listed exactly when admission would approve
    // the key's call of it, and a key that states no grant is approved for none.
    assert_eq!(
        ids,
        Vec::<String>::new(),
        "a key with no grant is listed no name"
    );
}

const LISTING_KIND: &str = "listing_door_entry";

async fn with_listing_door(
    key: &'static str,
    section: &'static str,
    names: &'static [&'static str],
) -> Arc<App> {
    use busbar_contract::plane_calls::{DoorFacing, PlaneRegistration};
    use busbar_kernel::plane_driver::door::{fold, DoorSection, DoorSlot};
    let reg = PlaneRegistration {
        key,
        section,
        owns: Vec::new(),
        consumes: Vec::new(),
        requires: Vec::new(),
        secret_refs: Vec::new(),
        admin_routes: Vec::new(),
        admin_openapi: None,
        stream_content_types: Vec::new(),
        label: "Listing",
        subject_noun: "entry",
        admin_noun: "entry",
        audit_kind: "listing_entry",
        signing: None,
        protocols: Vec::new(),
        protocol_flags: Vec::new(),
        scope_kinds: vec![LISTING_KIND],
        billable_classes: Vec::new(),
        class_parents: Vec::new(),
        fee_units: Vec::new(),
        record_kinds: Vec::new(),
        trust_keys: Vec::new(),
        caller_credential_refusal: None,
        fallback: false,
        provider_keys: None,
        validate: Arc::new(|_: &[u8]| Ok(())),
        facing: Arc::new(
            move |_: &[u8],
                  _: &[u8],
                  _: Option<&str>,
                  _: &[busbar_contract::plane_calls::ProtocolFacts]| {
                Ok(DoorFacing {
                    listed: names.iter().map(|n| (*n).to_string()).collect(),
                    ..DoorFacing::default()
                })
            },
        ),
    };
    let facing = (reg.facing)(b"", b"", None, &[]).expect("faces");
    let decl = fold(reg).expect("the listing door folds");
    let mut app = topology_app().await;
    Arc::make_mut(&mut app).plane_slots.insert(
        decl.key,
        Arc::new(DoorSlot {
            section: DoorSection::new(decl.door, section, busbar_contract::yaml::Value::Null),
            facing,
            opened: true,
            refused_ms: 0,
        }),
    );
    app
}

#[tokio::test]
async fn test_v1_models_appends_its_own_plane_generations_listed_names() {
    let app = with_listing_door(
        linked::fallback().key,
        "v1_models_listing",
        &["listed-b", "pool-a", "listed-a"],
    )
    .await;
    assert_eq!(
        models_ids(Arc::clone(&app), GovCtx::default()).await,
        ["pool-a", "pool-b", "model-a0", "model-a1", "model-b", "listed-b", "listed-a"],
        "this plane's listed names follow its own tables, once each"
    );
    let pools_only = GovCtx {
        key: Some(vkey(&["pool-a"])),
    };
    assert_eq!(
        models_ids(Arc::clone(&app), pools_only).await,
        ["pool-a"],
        "a key granting only pools sees no listed name"
    );
    let mut granted = (*vkey(&["pool-a"])).clone();
    granted
        .allowed_scopes
        .as_mut()
        .expect("a restricted key")
        .push(ScopeRef {
            kind: LISTING_KIND.to_string(),
            value: "listed-a".to_string(),
        });
    let granted = GovCtx {
        key: Some(Arc::new(granted)),
    };
    assert_eq!(
        models_ids(app, granted).await,
        ["pool-a", "listed-a"],
        "a grant of the plane's scope kind names what it sees"
    );
}

#[tokio::test]
async fn test_v1_models_bytes_unchanged_when_no_plane_lists_a_name() {
    let quiet = with_listing_door("v1-models-quiet", "v1_models_quiet", &[]).await;
    for gov in [
        GovCtx::default(),
        GovCtx {
            key: Some(vkey(&["pool-a"])),
        },
    ] {
        assert_eq!(
            catalog_names(
                &quiet,
                &gov,
                &busbar_kernel::plane_driver::dispatch::LaneQualifier::parse(
                    linked::fallback().key
                )
                .unwrap()
            ),
            catalog_names(
                topology_app().await.as_ref(),
                &gov,
                &busbar_kernel::plane_driver::dispatch::LaneQualifier::parse(
                    linked::fallback().key
                )
                .unwrap()
            ),
            "a plane listing nothing moves no name"
        );
    }
}

fn opening_door() -> &'static busbar_kernel::plane_driver::registry::PlaneDecl {
    busbar_kernel::plane_driver::door::fold(busbar_contract::plane_calls::PlaneRegistration {
        key: "healthz-lanes-door",
        section: "healthz_lanes_door",
        owns: Vec::new(),
        consumes: Vec::new(),
        requires: Vec::new(),
        secret_refs: Vec::new(),
        admin_routes: Vec::new(),
        admin_openapi: None,
        stream_content_types: Vec::new(),
        label: "Door",
        subject_noun: "door member",
        admin_noun: "member",
        audit_kind: "door_member",
        signing: None,
        protocols: Vec::new(),
        protocol_flags: Vec::new(),
        scope_kinds: Vec::new(),
        billable_classes: Vec::new(),
        class_parents: Vec::new(),
        fee_units: Vec::new(),
        record_kinds: Vec::new(),
        trust_keys: Vec::new(),
        caller_credential_refusal: None,
        fallback: false,
        provider_keys: None,
        validate: Arc::new(|_: &[u8]| Ok(())),
        facing: Arc::new(
            |_: &[u8],
             _: &[u8],
             _: Option<&str>,
             _: &[busbar_contract::plane_calls::ProtocolFacts]| {
                Ok(busbar_contract::plane_calls::DoorFacing::default())
            },
        ),
    })
    .expect("folds")
}

/// A loopback provider that refuses every call with 401. Core reads a 401 as the destination's
/// hard fault (`WireFault::Hard`): the one call that reaches a member trips every cell of that
/// member hard-down (`BreakerUnit::hard_down_all`) in the seat's retained breaker, the production
/// path by which an upstream goes down.
fn refusing_upstream() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the refusing upstream");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                if crate::test_common::upstream::read_request(&mut conn).is_some() {
                    crate::test_common::upstream::respond(
                        &mut conn,
                        401,
                        &r#"{"error":{"message":"invalid api key"}}"#,
                    );
                }
            });
        }
    });
    port
}

/// One anonymous OpenAI chat call naming `model` over the native listener at `addr`: its status
/// and body.
async fn chat(addr: std::net::SocketAddr, model: &str) -> (u16, String) {
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"model":"{model}","messages":[{{"role":"user","content":"ping"}}]}}"#
        ))
        .send()
        .await
        .expect("the native listener answers the chat call");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("the chat answer reads"))
}

/// `/healthz` judges the model lanes the booted seats walk (`endpoints::seats_usable`), through
/// each seat's own breaker: the product is booted to the end as `main` boots it (the shared native
/// listener fixture: `min3_boot::finish`, then `assemble_routes` installing the seats), and its
/// only upstream goes down through the real egress (a 401 trips the member hard-down in every
/// cell). An opened plane beside the lanes never makes a node with every lane down ready.
#[tokio::test]
async fn healthz_with_model_lanes_every_cell_open_stays_unready_beside_an_opened_plane() {
    use crate::native_listener_fixture::{
        plane_card, retired, with_native_fixture, Deployment, MODEL, POOL,
    };
    register_planes();
    let door = opening_door();
    let section = busbar_kernel::plane_driver::door::DoorSection::new(
        door.door,
        door.config_section,
        busbar_contract::yaml::from_str("member: {url: 'https://m'}").unwrap(),
    );
    let section_defs = section.as_defs();
    let slot = (door.build)(
        door,
        &busbar_kernel::plane_driver::registry::BuildCtx {
            endpoint_slot: None,
            plane_defs: &section_defs,
            public_url: None,
            prior: None,
            providers: None,
        },
    )
    .expect("the configured door builds its generation's slot");
    assert!(
        busbar_kernel::plane_driver::door::opened(slot.as_ref()),
        "the door opened"
    );
    let port = refusing_upstream();
    // The llm plane's one model on the refusing upstream, served alone and through the pool; the
    // anonymous caller may call both, so every lane the seat walks can be reached.
    let deployment = Deployment {
        card: plane_card(),
        sections: format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ \
             allowed_pools: [{POOL}, {MODEL}] }}\nproviders:\n  upstream:\n    api_key: none\n\
             {pools}:\n  models:\n    {MODEL}:\n      provider: upstream\n  insecure_transport: \
             {{ accept: plaintext, reason: \"loopback refusing upstream\" }}\n  {POOL}:\n    \
             members:\n      - {{ model: {MODEL} }}\n",
            // The llm plane's own root term (its D_ROOT_TERM), spelled by the test.
            pools = "pools",
        ),
        catalog: format!(
            "upstream:\n  protocol: openai\n  base_url: \"http://127.0.0.1:{port}\"\n  \
             error_map: {{}}\n"
        ),
    };
    with_native_fixture(deployment, |fixture| async move {
        let healthz = |app: Arc<App>| async move {
            let resp = busbar_kernel::endpoints::healthz(CurrentApp(app)).await;
            let status = resp.status().as_u16();
            let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
            (status, body.to_vec())
        };
        // The booted App, the opened door's slot beside its seats.
        let beside_the_door = |mut app: Arc<App>| {
            let state = Arc::make_mut(&mut app);
            state.plane_slots.insert(door.key, Arc::clone(&slot));
            state
                .plane_sections
                .get_or_insert_with(Default::default)
                .insert(door.config_section);
            app
        };
        assert!(
            !fixture.app.load().port_seats.is_empty(),
            "the finished boot installs the configured plane's seat"
        );
        assert_eq!(
            healthz(beside_the_door(fixture.app.load())).await,
            (200, b"ok".to_vec()),
            "a ready lane answers ready"
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(crate::recv_shutdown(shutdown_rx));
        for name in [POOL, MODEL] {
            let (status, body) = chat(addr, name).await;
            assert_ne!(status, 200, "the refusing upstream serves no call: {body}");
        }
        retired(&fixture.node).await;

        assert_eq!(
            healthz(beside_the_door(fixture.app.load())).await,
            (503, b"no usable lanes".to_vec()),
            "with model lanes, every cell Open is unready whatever else opened"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(std::time::Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
