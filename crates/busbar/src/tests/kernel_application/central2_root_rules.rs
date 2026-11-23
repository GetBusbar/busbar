// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use crate::root::test_plugins as plugins;
use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;
#[tokio::test]
async fn boot_builds_a_pool_of_nine_unbounded_lanes_without_overflowing_its_banner() {
    const CHILD: &str = "BUSBAR_CENTRAL2_UNBOUNDED_CHILD";
    const WITNESS: &str = "actual root nine unbounded lanes completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("central2-nine-unbounded-lanes");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let dialect = crate::dist_root_install::llm_dialects()
        .into_iter()
        .next()
        .expect("the actual distribution declares a provider dialect");
    let provider_defs = serde_json::from_value(serde_json::json!({
        "acme": {"protocol": dialect, "base_url": "https://api.example.com"}
    }))
    .expect("the actual provider catalog entry parses");
    // Nine models with no `max_concurrent` (the ordinary omitted concurrency limit) and one pool
    // over all of them, written in the llm plane's `pools:` block.
    let members: Vec<_> = (0..9).map(|index| format!("unbounded-{index}")).collect();
    let mut models = serde_json::Map::new();
    for name in &members {
        let model = serde_json::json!({"provider":"acme"});
        let block =
            busbar_contract::yaml::to_value(serde_json::json!({ "models": { "m": model } }))
                .expect("the block is YAML");
        let decl = busbar_kernel::config::member_sets::MemberSetDecl {
            instance: "llm",
            root_term: "pools",
            member_paths: &["/models/*"],
            set_paths: &["/*"],
            scope_kinds: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        };
        let read =
            busbar_kernel::config::member_sets::read_members(&block, &decl, &|_: &str| false)
                .expect("the one member reader reads it")
                .remove("m")
                .expect("the member is read");
        assert_eq!(
            read.max_concurrent, None,
            "the ordinary omitted concurrency limit"
        );
        models.insert(name.clone(), model);
    }
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let deploy = crate::distribution::config_validation_application::boot_read_under(serde_json::json!({
        "providers": {"acme": {"protocol": dialect, "base_url": "https://api.example.com", "api_key": "none"}},
        "pools": {"models": models, "wide": {"members": members}},
        "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &plugin_config)
    .expect("the product deployment parses");
    let cfg = busbar_kernel::config::resolve(&deploy, &provider_defs)
        .expect("the product deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) =
        crate::root::real_store::build_boot_generation(cfg, plugin_config, &rules)
            .await
            .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    let calls = app
        .governance
        .as_ref()
        .expect("actual governance")
        .core_store_handle()
        .expect("actual Store calls");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(calls, 107)
            .expect("the native rate-card Store binds");
    };
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the actual card history boots");
    limits
        .keep()
        .await
        .expect("the booted actual rates and limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    assert_eq!(app.engine_tables_view().lane_count(), 9);
    assert_eq!(app.engine_tables_view().member_set_members("wide").len(), 9);
    println!("{WITNESS}");
}
