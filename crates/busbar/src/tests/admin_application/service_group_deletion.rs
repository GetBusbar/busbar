// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::{self, JsonValueTrait};
use busbar_kernel::config::groups::{LimitMetric, LimitWindow};
use busbar_kernel::config::{GroupCfg, LimitCfg};
use std::collections::BTreeMap;
use std::sync::Arc;

fn budget(cents: u64, per: LimitWindow) -> LimitCfg {
    LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Budget,
        amount: cents,
        per: Some(per),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

#[tokio::test]
async fn build_without_group_removes_leaf() {
    let groups = BTreeMap::from([
        (
            "team".to_string(),
            GroupCfg {
                limits: vec![budget(20_000, LimitWindow::Month)],
                ..Default::default()
            },
        ),
        (
            "user:bob".to_string(),
            GroupCfg {
                parent: Some("team".into()),
                limits: vec![budget(3_000, LimitWindow::Month)],
                ..Default::default()
            },
        ),
    ]);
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
        "admin-service-group-delete-{}",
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
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "listen": "127.0.0.1:0",
        "providers": {},
        "groups": groups,
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    document["plugins"] = serde_json::to_value(crate::root::test_plugins::trusted_config_document(
        &directory,
    ))
    .unwrap();
    // The disk base holds no groups: the tree under test lives in the overlay persisted below.
    let mut disk = document.clone();
    disk["groups"] = serde_json::json!({});
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, serde_json::to_string(&disk).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path))
        .without_overlay(),
    )
    .await;
    let calls = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap();
    let backend = busbar_kernel::config::overlay::OverlayStore::from_core(calls.clone()).unwrap();
    busbar_kernel::config::overlay::persist_groups_async(
        Some(&backend),
        &app.groups_registry,
        None,
        None,
        &app.base_group_names,
    )
    .await
    .unwrap();
    app.overlay_path = Some(backend);
    let served = prepared.serve(app).await;
    let handle = std::sync::Arc::clone(served.handle());
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let response = client
        .delete(format!("http://{addr}/api/v1/admin/groups/user:bob"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(status, 204, "the leaf deletion answered: {body}");
    let next = handle.load();
    assert!(!next.groups_registry.contains_key("user:bob"));
    assert!(next.cost.group_named("user:bob").is_none());
    assert!(next.cost.group_named("team").is_some());
    server.abort();
}

#[tokio::test]
async fn build_without_group_conflict_when_still_a_parent() {
    let groups = BTreeMap::from([
        (
            "team".to_string(),
            GroupCfg {
                limits: vec![budget(20_000, LimitWindow::Month)],
                ..Default::default()
            },
        ),
        (
            "user:bob".to_string(),
            GroupCfg {
                parent: Some("team".into()),
                limits: vec![budget(3_000, LimitWindow::Month)],
                ..Default::default()
            },
        ),
    ]);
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
        "admin-service-group-delete-{}",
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
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "groups": groups,
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay(),
    )
    .await;
    let calls = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap();
    let backend = busbar_kernel::config::overlay::OverlayStore::from_core(calls.clone()).unwrap();
    busbar_kernel::config::overlay::persist_groups_async(
        Some(&backend),
        &app.groups_registry,
        None,
        None,
        &app.base_group_names,
    )
    .await
    .unwrap();
    app.overlay_path = Some(backend);
    let served = prepared.serve(app).await;
    let handle = std::sync::Arc::clone(served.handle());
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let response = client
        .delete(format!("http://{addr}/api/v1/admin/groups/team"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 409);
    let error = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "conflict");
    assert!(
        error["error"]["message"].as_str().unwrap().contains("team"),
        "{error}"
    );
    assert_eq!(
        handle.load().config_version,
        0,
        "a refused deletion keeps the generation"
    );
    server.abort();
}

#[tokio::test]
async fn build_without_group_not_found() {
    let groups = BTreeMap::from([(
        "team".to_string(),
        GroupCfg {
            limits: vec![budget(20_000, LimitWindow::Month)],
            ..Default::default()
        },
    )]);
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
        "admin-service-group-delete-{}",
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
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "groups": groups,
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay(),
    )
    .await;
    let calls = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap();
    let backend = busbar_kernel::config::overlay::OverlayStore::from_core(calls.clone()).unwrap();
    busbar_kernel::config::overlay::persist_groups_async(
        Some(&backend),
        &app.groups_registry,
        None,
        None,
        &app.base_group_names,
    )
    .await
    .unwrap();
    app.overlay_path = Some(backend);
    let served = prepared.serve(app).await;
    let handle = std::sync::Arc::clone(served.handle());
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let response = client
        .delete(format!("http://{addr}/api/v1/admin/groups/ghost"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
    let error = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "not_found");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ghost"),
        "{error}"
    );
    assert_eq!(
        handle.load().config_version,
        0,
        "a refused deletion keeps the generation"
    );
    server.abort();
}

#[tokio::test]
async fn build_without_group_conflict_when_keys_still_bound() {
    let groups = BTreeMap::from([(
        "team".to_string(),
        GroupCfg {
            limits: vec![budget(20_000, LimitWindow::Month)],
            ..Default::default()
        },
    )]);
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
        "admin-service-group-delete-{}",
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
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "groups": groups,
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay(),
    )
    .await;
    let calls = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap();
    let backend = busbar_kernel::config::overlay::OverlayStore::from_core(calls.clone()).unwrap();
    busbar_kernel::config::overlay::persist_groups_async(
        Some(&backend),
        &app.groups_registry,
        None,
        None,
        &app.base_group_names,
    )
    .await
    .unwrap();
    app.overlay_path = Some(backend);
    calls
        .identity()
        .put_key(&busbar_contract::records::VirtualKey {
            id: "vk_bound".into(),
            generation_hash: "h:vk_bound".into(),
            name: "bound".into(),
            enabled: true,
            group: Some("team".into()),
            revision: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    let bound = app
        .governance
        .as_ref()
        .unwrap()
        .all_keys_async()
        .await
        .unwrap()
        .into_iter()
        .filter(|key| key.group.as_deref() == Some("team"))
        .count();
    assert_eq!(bound, 1, "one key is bound to `team`");
    let served = prepared.serve(app).await;
    let handle = std::sync::Arc::clone(served.handle());
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let response = client
        .delete(format!("http://{addr}/api/v1/admin/groups/team"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 409);
    let error = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "conflict");
    assert!(
        error["error"]["message"].as_str().unwrap().contains("team"),
        "{error}"
    );
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("bound"),
        "{error}"
    );
    assert_eq!(
        handle.load().config_version,
        0,
        "a refused deletion keeps the generation"
    );
    server.abort();
}
