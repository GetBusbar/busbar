// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel::governance::NewKeySpec;
use std::sync::Arc;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_1_5_2_keys_arm_resolves_the_vkey() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("auth-keys-resolution");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    // A `keys` chain mints only through an admin credential: the operator with its `settings`.
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        crate::root::test_plugins::with_operator(serde_json::json!({
            "providers": {},
            "auth": { "chain": ["keys"], "signing_key": { "file": signing } },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        })),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("actual native Store opens")
        .admit()
        .await;
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the actual product builds the session deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    // The keys arm is a member of the native data chain (BA-F-9), as root installs it.
    let app = super::auth_admit_tests::with_data_chain(app, &["keys"]).await;
    let gov = app
        .governance
        .as_ref()
        .expect("the real store supplies governance");
    let (key, secret) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "ce".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            1_000_000_000,
        )
        .await
        .unwrap();
    let (principal, context) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        busbar_kernel::auth::admit::admit_session(
            Arc::clone(&app),
            super::auth_admit_tests::lease(),
            Some(busbar_contract::secure::SecureString::from(
                secret.expose(&busbar_kernel::seal::lend()).as_str(),
            )),
            None,
        ),
    )
    .await
    .expect("actual session admission is bounded")
    .expect("the keys arm admits the minted key");
    assert_eq!(principal.actor_id(), key.id);
    assert_eq!(
        context
            .key()
            .expect("the keys arm must resolve the vkey")
            .id,
        key.id
    );
}
