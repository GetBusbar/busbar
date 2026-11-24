// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel::config::GroupCfg;
use std::collections::BTreeMap;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn boot_group_updates_and_self_mint_all_refuse_bucket_identity_collisions() {
    use busbar_kernel::governance::group_provision::{build_with_group, plan_mint_group};
    use std::sync::Arc;

    // A limit's `pool:` scope key is a word an admitted plane declares (core spells no scope kind):
    // the linked planes are published, as the boot publishes them, before any group is read.
    crate::dist_root_install::install();
    let groups: BTreeMap<String, GroupCfg> = busbar_contract::yaml::from_str(
        r#"
a:
  limits: [{ requests: 2, per: day, pool: 'x@day' }]
parent:
  child_default:
    limits: [{ budget: 4, per: day }]
"#,
    )
    .unwrap();
    let conflicting: GroupCfg =
        busbar_contract::yaml::from_str("limits: [{ budget: 4, per: day }]").unwrap();
    let library_path = crate::root::test_plugins::fixture_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("config-groups-collision");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::fixture_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let deploy = crate::distribution::config_validation_application::boot_read_under(
        serde_json::json!({
            "listen": "127.0.0.1:0",
            "providers": {"p": {"api_key": "none"}},
            "pools": {"models": {"m": {"provider": "p"}}, "x@day": {"members": ["m"]}},
            "auth": crate::root::test_plugins::operator_auth(),
            "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {},
        }),
        &plugin_config,
    )
    .expect("the group collision deployment parses");
    let definitions = std::collections::HashMap::from([(
        "p".to_string(),
        busbar_contract::yaml::from_str("protocol: openai\nbase_url: http://127.0.0.1:1\n")
            .expect("the actual provider catalog"),
    )]);
    let config = busbar_kernel::config::resolve(&deploy, &definitions)
        .expect("the group collision deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) =
        crate::root::real_store::build_boot_generation(config, plugin_config, &rules)
            .await
            .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the actual deployment configured governance")
                    .core_store_handle()
                    .expect("the configured Store exposes its rate-history slots"),
                132,
            )
            .expect("the native rate-card Store binds");
    };
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the configured Store boots its initial rate history");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let mut app = (*app).clone();
    app.groups_registry = groups.clone();
    app.cost = Arc::new(app.cost.with_groups(&groups));
    let current = Arc::new(app);
    let id = "group:a@day#pool:x@day";
    match build_with_group(&current, "a@day#pool:x", conflicting.clone()) {
        Err(busbar_kernel::config::transaction::TxnError::Validation(why)) => {
            assert!(why.contains(id), "{why}")
        }
        _ => panic!("an admin group candidate must refuse the shared bucket"),
    }
    match plan_mint_group(&current, "a@day#pool:x", Some("parent"), "fixture") {
        Err(busbar_kernel::config::transaction::TxnError::Validation(why)) => {
            assert!(why.contains(id), "{why}")
        }
        _ => panic!("self-mint must refuse the shared bucket before provisioning"),
    }
    assert!(!current.groups_registry.contains_key("a@day#pool:x"));

    let mut cfg = busbar_kernel::config::resolve(&deploy, &definitions)
        .expect("the boot validation deployment resolves");
    cfg.groups = groups;
    cfg.groups.insert("a@day#pool:x".into(), conflicting);
    let errors = busbar_kernel::config_validate::validate(&cfg)
        .expect_err("boot must refuse the shared bucket");
    assert!(errors.iter().any(|why| why.contains(id)), "{errors:?}");
}
