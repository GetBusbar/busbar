// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel as kernel;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn the_actual_builder_wires_the_snapshot_ownership_fields() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "snapshot-fields-{}",
        kernel::door::op_id().counter()
    ));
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
    let deploy = kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "public_url": "https://assembly.example",
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules =
        Arc::new(crate::root::door_steps::Rules::default()) as Arc<dyn kernel::appbuild::RootRules>;
    let (app, rotate, limits, reader) =
        crate::root::real_store::build_app_reading(config, plugin_config, (None, None), &rules)
            .await
            .expect("the actual product builds the host deployment");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
            crate::root::kernel::ROOT_RATE_CARD
                .keep_in_store(
                    app.governance
                        .as_ref()
                        .expect("the actual deployment configured governance")
                        .core_store_handle()
                        .expect("the configured Store exposes its rate-history slots"),
                    141,
                )
                .expect("the native rate-card Store binds");
        };
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the configured Store boots its initial rate history");
    }
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    // The fixture wraps the caller's rules in a reader that carries the secret view: the App
    // holds exactly that reader, and the reader applies exactly the caller's rules.
    let given: Arc<dyn kernel::appbuild::RootRules> = reader.clone();
    assert!(Arc::ptr_eq(&app.root_rules, &given));
    assert!(Arc::ptr_eq(reader.policy(), &rules));
    assert_eq!(app.public_url.as_deref(), Some("https://assembly.example"));
    assert_eq!(
        app.config_version, 0,
        "the normally built boot snapshot has version zero"
    );
    let governance = app
        .governance
        .as_ref()
        .expect("the actual Store owns governance");
    assert!(Arc::ptr_eq(&app.amendments, governance.amendments()));
    let counter = app.request_id_counter.clone();
    let journal = app.amendments.clone();
    let cloned = app.clone();
    assert!(Arc::ptr_eq(&cloned.request_id_counter, &counter));
    assert!(Arc::ptr_eq(&cloned.amendments, &journal));
    let before = counter.load(Ordering::Relaxed);
    assert_eq!(cloned.next_request_id(), before);
    assert_eq!(counter.load(Ordering::Relaxed), before.wrapping_add(1));
}
