// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel::appbuild::AcceptAll;
use busbar_kernel::config::overlay::{persist_root_async as persist_root, RootSettings};
use std::sync::Arc;

#[tokio::test]
async fn base_store_bootstrap_and_effective_build_share_the_same_opened_store() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("config-recovery");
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
    let mut plugin_config = plugin_config;
    let digest = plugins::sha256(&std::fs::read(directory.join("store.tar.gz")).unwrap());
    plugin_config.fetch = vec![busbar_kernel::config::PluginFetch::Url(
        busbar_kernel::config::UrlFetch {
            url: "https://plugins.invalid/store.tar.gz".into(),
            sha256: Some(digest),
        },
    )];
    let cfg = config;
    let rules: std::sync::Arc<dyn busbar_kernel::appbuild::RootRules> =
        std::sync::Arc::new(AcceptAll);
    let crate::root::min3_boot::fixture::Admitted {
        core: opened,
        rules,
    } = crate::root::min3_boot::fixture::open(&cfg, &plugin_config, rules)
        .await
        .unwrap()
        .admit()
        .await;
    let calls = opened.clone();
    let backend = busbar_kernel::config::overlay::OverlayStore::from_core(calls.clone()).unwrap();
    persist_root(
        Some(&backend),
        &RootSettings {
            admin_require_mtls: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let first = rules
        .secret_resolver(&cfg, &plugin_config)
        .await
        .expect("the bootstrap fixture retains its opened S5 resolver");
    let second = rules
        .secret_resolver(&cfg, &plugin_config)
        .await
        .expect("a later read uses the already opened S5 resolver");
    assert!(
        Arc::ptr_eq(&first, &second),
        "the fixture must not reopen secret instances between Store and App construction"
    );
    let (app, _, _limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(cfg),
        plugin_config,
        Some(backend),
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(opened),
        false,
    )
    .await
    .unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &app.governance.unwrap().core_store_handle().unwrap(),
        &calls
    ));
}

#[tokio::test]
async fn a_cross_node_sibling_update_and_intervening_get_cannot_authorize_a_stale_app_commit() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("config-recovery");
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
    let mut plugin_config = plugin_config;
    let digest = plugins::sha256(&std::fs::read(directory.join("store.tar.gz")).unwrap());
    plugin_config.fetch = vec![busbar_kernel::config::PluginFetch::Url(
        busbar_kernel::config::UrlFetch {
            url: "https://plugins.invalid/store.tar.gz".into(),
            sha256: Some(digest),
        },
    )];
    let rules: Arc<dyn busbar_kernel::appbuild::RootRules> =
        Arc::new(crate::root::door_steps::Rules::default());
    let crate::root::min3_boot::fixture::Admitted {
        core: opened,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules)
        .await
        .unwrap()
        .admit()
        .await;
    let calls = opened.clone();
    let backend = busbar_kernel::config::overlay::OverlayStore::from_core(calls.clone()).unwrap();
    persist_root(Some(&backend), &RootSettings::default())
        .await
        .unwrap();
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(backend.clone()),
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(opened),
        false,
    )
    .await
    .unwrap();
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds the boot rate history before activation");
    limits.keep().await.expect("the actual limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(Arc::new(app)));
    let before = handle.load();
    let other = busbar_kernel::config::overlay::OverlayStore::from_core(calls).unwrap();
    busbar_kernel::config::overlay::persist_groups_async(
        Some(&other),
        &std::collections::BTreeMap::from([("remote_security_team".into(), Default::default())]),
        None,
        None,
        &Default::default(),
    )
    .await
    .unwrap();

    assert!(backend
        .read_required_async()
        .await
        .unwrap()
        .unwrap()
        .groups
        .contains_key("remote_security_team"));
    assert!(backend.read_bytes_async().await.unwrap().is_some());
    let next = std::sync::Arc::new(
        busbar_kernel::governance::group_provision::build_with_group(
            &before,
            "local_candidate",
            Default::default(),
        )
        .unwrap(),
    );
    let persist = busbar_kernel::governance::group_provision::persist_provisioned_group_async(
        next.clone(),
        "local_candidate".into(),
        "test".into(),
    );
    let refused: Result<(), busbar_kernel::config::transaction::TxnError> =
        busbar_kernel::config::transaction::config_transaction(&handle, move |_| {
            Ok(busbar_kernel::config::transaction::Outcome::commit_async(
                next,
                persist,
                (),
            ))
        })
        .await;
    assert!(refused.is_err());
    assert!(std::sync::Arc::ptr_eq(&handle.load(), &before));
    let stored = backend.read_required_async().await.unwrap().unwrap();
    assert!(stored.groups.contains_key("remote_security_team"));
    assert!(!stored.groups.contains_key("local_candidate"));
}

#[tokio::test]
async fn bootstrap_opens_the_anchor_before_requiring_modules_whose_pins_it_must_recover() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("config-recovery");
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
    let mut plugin_config = plugin_config;
    let digest = plugins::sha256(&std::fs::read(directory.join("store.tar.gz")).unwrap());
    plugin_config.fetch = vec![busbar_kernel::config::PluginFetch::Url(
        busbar_kernel::config::UrlFetch {
            url: "https://plugins.invalid/store.tar.gz".into(),
            sha256: Some(digest),
        },
    )];
    let mut cfg = config;
    cfg.hooks.insert(
        "pinned_hook".into(),
        serde_json::from_value(
            serde_json::json!({"kind":"tap","module":"hook-resolved-after-overlay-pins"}),
        )
        .unwrap(),
    );
    let rules = Arc::new(AcceptAll) as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Fixture {
        backend: opened,
        rules: _rules,
        owners: _owners,
    } = crate::root::min3_boot::fixture::open(&cfg, &plugin_config, rules)
        .await
        .unwrap();
    let opened = crate::root::real_store::core_over(opened).await;
    assert_ne!(opened.info().dataset.0, [0; 16]);
    assert!(
        busbar_kernel::config_validate::check(
            &cfg,
            busbar_kernel::config_validate::Check {
                plugins: &plugin_config,
                unset_env_vars: &[],
                root: &|_| Ok(()),
                fetch: None,
                resolve_builtins: false,
                secret_axis: busbar_kernel::config::secret::live_axis(),
            }
        )
        .is_err(),
        "the complete generation still refuses a module that recovery did not make loadable"
    );
}

#[tokio::test]
async fn root_recovery_can_run_before_hydration_without_changing_standalone_builds() {
    use busbar_contract::records::{UsageLedger, VirtualKey};
    use std::sync::Arc;

    for recover_first in [false, true] {
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("config-recovery");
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
        let mut plugin_config = plugin_config;
        let digest = plugins::sha256(&std::fs::read(directory.join("store.tar.gz")).unwrap());
        plugin_config.fetch = vec![busbar_kernel::config::PluginFetch::Url(
            busbar_kernel::config::UrlFetch {
                url: "https://plugins.invalid/store.tar.gz".into(),
                sha256: Some(digest),
            },
        )];
        let cfg = config;
        let rules: Arc<dyn busbar_kernel::appbuild::RootRules> = Arc::new(AcceptAll);
        let crate::root::min3_boot::fixture::Admitted {
            core: opened,
            rules,
        } = crate::root::min3_boot::fixture::open(&cfg, &plugin_config, rules)
            .await
            .unwrap()
            .admit()
            .await;
        let records = Arc::clone(&opened);
        let id = "vk_recovery_boot_order";
        records
            .identity()
            .put_key(&VirtualKey {
                id: id.into(),
                name: "recovery boot ordering".into(),
                generation_hash: format!("binding:{id}:public-generation"),
                enabled: true,
                ..Default::default()
            })
            .await
            .unwrap();
        records
            .ledger()
            .put_usage(
                id,
                0,
                &UsageLedger {
                    requests: 7,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let (app, _, _limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
            crate::root::test_plugins::plaintext_listeners(cfg),
            plugin_config,
            None,
            Default::default(),
            Default::default(),
            (None, None),
            None,
            &rules,
            Some(opened),
            recover_first,
        )
        .await
        .unwrap();
        records
            .ledger()
            .put_usage(
                id,
                0,
                &UsageLedger {
                    requests: 11,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let gov = app.governance.as_ref().unwrap();
        let now = busbar_kernel::store::now();
        assert_eq!(
            gov.usage_for_async(&app.cost, id, now)
                .await
                .unwrap()
                .unwrap()
                .requests,
            if recover_first { 11 } else { 7 },
            "only the explicit recovery boot postpones its initial Store snapshot"
        );
        if recover_first {
            gov.hydrate_node_budgets(&app.cost, 9_001, now)
                .await
                .unwrap();
            records
                .ledger()
                .put_usage(
                    id,
                    0,
                    &UsageLedger {
                        requests: 13,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                gov.usage_for_async(&app.cost, id, now)
                    .await
                    .unwrap()
                    .unwrap()
                    .requests,
                11,
                "the recovery boot explicitly installs the fresh snapshot before serving"
            );
        }
    }
}

/// BUSBAR-8017, end to end through the real boot (docs/errors/1.6/BUSBAR-8017.md): a durable Store
/// that already holds virtual keys, booted with an `auth.chain` that does not name the `keys`
/// verifier, announces once at ERROR with the code and the key count that those keys are inert. The
/// same Store holding the same key, booted with `keys` in the chain, announces nothing.
#[tokio::test]
async fn a_durable_store_with_keys_booted_without_the_keys_verifier_announces_busbar_8017() {
    use busbar_contract::records::VirtualKey;

    for keys_in_chain in [false, true] {
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::fixture_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("inert-durable-keys-8017");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::fixture_store_settings(&directory);
        let signing = directory.join("signing-key");
        std::fs::write(&signing, hex::encode([9u8; 32])).expect("write the signing key");
        crate::root::test_plugins::bind_operator();
        let mut auth = crate::root::test_plugins::operator_auth();
        if keys_in_chain {
            auth["chain"] = busbar_contract::json::json!(["keys"]);
            auth["signing_key"] = busbar_contract::json::json!({ "file": signing });
        }
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            serde_json::json!({
                "providers": {},
                "auth": auth,
                "identity-providers": crate::root::test_plugins::operator_identity_providers(),
                "store": { "module": module, "settings": settings },
                "advanced": {  },
            }),
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the product deployment parses");
        let cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the product deployment resolves");
        let plugin_config = crate::root::test_plugins::trusted_config(&directory);
        let rules: Arc<dyn busbar_kernel::appbuild::RootRules> = Arc::new(AcceptAll);
        let crate::root::min3_boot::fixture::Admitted {
            core: opened,
            rules,
        } = crate::root::min3_boot::fixture::open(&cfg, &plugin_config, rules)
            .await
            .unwrap()
            .admit()
            .await;
        assert_ne!(
            opened.info().durability,
            busbar_contract::persistence::Durability::Ephemeral,
            "the neutral durable fixture Store"
        );
        // The Store already holds a key when the node boots, as after a restart.
        let id = "vk_inert_durable_key";
        opened
            .identity()
            .put_key(&VirtualKey {
                id: id.into(),
                name: "inert durable key".into(),
                generation_hash: format!("binding:{id}:public-generation"),
                enabled: true,
                ..Default::default()
            })
            .await
            .unwrap();

        let (guard, captured) = crate::root::test_plugins::capture_logs();
        let built = busbar_kernel::appbuild::build_app_from_config_with_store(
            crate::root::test_plugins::plaintext_listeners(cfg),
            plugin_config,
            None,
            Default::default(),
            Default::default(),
            (None, None),
            None,
            &rules,
            Some(opened),
            false,
        )
        .await;
        drop(guard);
        let (app, _, _limits) = built.expect("the node boots: 8017 announces, it never refuses");
        assert!(
            app.governance.is_some(),
            "the durable Store's governance is open"
        );
        let logged = crate::root::test_plugins::captured_text(&captured);
        let announced: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("diag=BUSBAR-8017"))
            .collect();
        if keys_in_chain {
            assert!(
                announced.is_empty(),
                "with `keys` in the chain the keys gate traffic: nothing announced: {announced:?}"
            );
        } else {
            assert_eq!(
                announced.len(),
                1,
                "inert keys are announced exactly once at boot: {logged}"
            );
            let line = announced[0];
            assert!(
                line.contains("ERROR"),
                "announced at ERROR, not warn: {line}"
            );
            assert!(
                line.contains("1 key(s)") && line.contains("INERT") && line.contains("`keys`"),
                "the announcement names the key count, the inert state and the fix: {line}"
            );
        }
    }
}
