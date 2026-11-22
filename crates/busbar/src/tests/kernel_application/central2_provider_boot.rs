// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use crate::root::test_plugins as plugins;
use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;
#[tokio::test]
async fn boot_refuses_a_provider_api_key_that_does_not_resolve() {
    const CHILD: &str = "BUSBAR_CENTRAL2_PROVIDER_CHILD";
    const WITNESS: &str = "actual root provider boot assertion completed";
    isolated!(CHILD, WITNESS, witness = "usage");

    const SENTINEL: &str = "sk-sentinel-must-never-be-printed";
    let set_var = format!("BUSBAR_TEST_PROVIDER_KEY_SET_{}", std::process::id());
    let unset_var = format!("BUSBAR_TEST_PROVIDER_KEY_UNSET_{}", std::process::id());
    std::env::set_var(&set_var, SENTINEL);
    std::env::remove_var(&unset_var);

    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("central2-provider-boot");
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
        "acme": {"protocol": dialect, "base_url": "https://api.example.com"},
        "resolves": {"protocol": dialect, "base_url": "https://api.example.com"}
    }))
    .expect("the actual provider catalog entry parses");
    // Two models, one per provider, in the llm plane's `pools:` block.
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let deploy = crate::distribution::config_validation_application::boot_read_under(serde_json::json!({
        "providers": {
            "acme": {"protocol": dialect, "base_url": "https://api.example.com", "api_key": "none"},
            "resolves": {"protocol": dialect, "base_url": "https://api.example.com", "api_key": "none"}
        },
        "pools": {"models": {
            "m-unset": model_for_provider("acme"),
            "m-set": model_for_provider("resolves")
        }},
        "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &plugin_config)
    .expect("the product deployment parses");
    let mut cfg = busbar_kernel::config::resolve(&deploy, &provider_defs)
        .expect("the product deployment resolves");
    cfg.providers.get_mut("acme").unwrap().api_key =
        crate::distribution::config_validation_application::source_fill(&unset_var);
    let mut resolving = cfg
        .providers
        .get("acme")
        .cloned()
        .expect("fixture provider");
    resolving.api_key = crate::distribution::config_validation_application::source_fill(&set_var);
    cfg.providers.insert("resolves".to_string(), resolving);

    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let result = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(cfg),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await;
    let err = result
        .err()
        .expect("an api_key that does not resolve must refuse boot, not degrade to an empty key");
    assert!(
        err.contains("acme"),
        "the refusal names the provider: {err}"
    );
    assert!(
        err.contains(&format!("env:{unset_var}")),
        "the refusal names the reference: {err}"
    );
    assert!(
        err.contains("api_key: none"),
        "and points at the keyless declaration for an upstream that takes no credential: {err}"
    );
    assert!(
        !err.contains(SENTINEL),
        "a resolved credential value must never appear in a boot diagnostic"
    );

    std::env::remove_var(&set_var);
    println!("{WITNESS}");
}
#[tokio::test]
async fn boot_starts_a_keyless_lane_declared_none() {
    const CHILD: &str = "BUSBAR_CENTRAL2_PROVIDER_CHILD";
    const WITNESS: &str = "actual root provider boot assertion completed";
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
    let directory = plugins::scratch("central2-provider-boot");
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
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let deploy = crate::distribution::config_validation_application::boot_read_under(serde_json::json!({
        "providers": {"acme": {"protocol": dialect, "base_url": "https://api.example.com", "api_key": "none"}},
        "pools": {"models": {"m0": model_for_provider("acme")}},
        "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &plugin_config)
    .expect("the product deployment parses");
    let cfg = busbar_kernel::config::resolve(&deploy, &provider_defs)
        .expect("the product deployment resolves");

    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let result = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(cfg),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await;
    let (app, rotate, limits) = result.expect("`api_key: none` starts the lane");
    limits.stage_boot();
    if !crate::root::kernel::ROOT_CARD.keeps_store() {
        crate::root::kernel::ROOT_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .unwrap()
                    .core_store_handle()
                    .expect("actual Store calls"),
                109,
            )
            .expect("the native rate-card Store binds");
    };
    crate::root::kernel::ROOT_CARD
        .boot_in_store(None)
        .await
        .expect("actual rate history boots");
    limits.keep().await.expect("actual rates and limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }

    println!("{WITNESS}");
}
/// One model of the llm plane's `pools.models`, served through `provider` with one lane slot.
fn model_for_provider(provider: &str) -> serde_json::Value {
    serde_json::json!({"provider": provider, "max_concurrent": 1})
}
