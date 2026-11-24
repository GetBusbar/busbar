// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use base64::Engine as _;
use busbar_contract::json::{self, JsonValueTrait};

fn trust_document(config: &busbar_kernel::config::PluginsCfg) -> serde_json::Value {
    let publishers: Vec<_> = config.trust.publishers.iter().map(|publisher| {
        serde_json::json!({"name": publisher.name, "plugins": publisher.plugins, "keys": publisher.keys.iter().map(|key| serde_json::json!({"public_key": key.public_key, "revoked": key.revoked})).collect::<Vec<_>>()})
    }).collect();
    serde_json::json!({
        "publishers": publishers,
        "allow_untrusted": config.trust.allow_untrusted,
    })
}

#[tokio::test]
async fn rollback_refuses_the_anchor_below_its_operator_bootstrap_floor_before_any_pin_is_returned()
{
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::fixture_store_library();
    let store = crate::root::test_plugins::native_image(&library_path);
    let module = store.name;
    let module_version = store.version;
    let mut manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    manifest.version = module_version.clone();
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-service-bootstrap-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest.clone(),
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), &archive)
        .expect("stage the actual store archive");
    let settings =
        serde_json::json!({"path":directory.join("bootstrap.store"), "lock_wait_ms":2000});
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
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay(),
    )
    .await;
    let target_name = module.clone();
    let target_version = module_version.clone();
    let major: u64 = target_version.split('.').next().unwrap().parse().unwrap();
    let base_floor = format!("{}.0.0", major.checked_add(1).unwrap());
    assert!(
        busbar_contract::plugin::valid_semver(&target_version),
        "the actual target states its version"
    );
    let publisher_key = plugins::key(68);
    let publisher_hex = hex::encode(publisher_key.verifying_key().to_bytes());
    app.plugins_cfg
        .trust
        .publishers
        .push(busbar_kernel::config::PluginPublisher {
            name: "acme".into(),
            plugins: vec![target_name.clone()],
            keys: vec![busbar_kernel::config::PluginPublisherKey {
                public_key: publisher_hex.clone(),
                revoked: false,
            }],
        });
    app.plugins_cfg
        .min_versions
        .insert(target_name.clone(), target_version.clone());
    manifest.publisher = "acme".into();
    let target = plugins::signed(&publisher_key, manifest, &library);
    if target_name == module {
        std::fs::remove_file(directory.join("store.tar.gz")).unwrap();
    }
    std::fs::write(directory.join("target.tar.gz"), &target).unwrap();
    let mut fetch = vec![
        serde_json::json!({"url":"https://plugins.example/target.tar.gz", "sha256":busbar_contract::redacted::sha256_hex(&target)}),
    ];
    if directory.join("store.tar.gz").exists() {
        fetch.push(serde_json::json!({"url":"https://plugins.example/store.tar.gz", "sha256":busbar_contract::redacted::sha256_hex(&archive)}));
    }
    document["plugins"] = serde_json::json!({
        "enabled":true, "dir":directory,
        "trust":trust_document(&app.plugins_cfg),
        "min_versions":{(target_name.clone()):base_floor}, "fetch":fetch
    });
    let config_path = directory.join("config.yaml");
    let providers_path = directory.join("providers.yaml");
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(
            &busbar_contract::json::to_yaml(
                &crate::distribution::rig::native_admin::exact_document(&document),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(&providers_path, "{}\n").unwrap();
    app.config_path = Some(config_path);
    app.providers_path = Some(providers_path);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let calls = app
        .governance
        .as_ref()
        .expect("actual governance")
        .core_store_handle()
        .expect("actual Store calls");
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(calls)
        .expect("the actual Store opens its overlay");
    app.overlay_path = Some(overlay.clone());
    let served = prepared.serve(app).await;
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap();
    let prior = overlay
        .read_required_async()
        .await
        .unwrap()
        .map(|doc| doc.plugin_versions);
    let response = client
        .post(format!("http://{addr}/api/v1/admin/plugins/rollback"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"file":"target.tar.gz"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 409);
    let error = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    let message = error["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("bootstrap dependency")
            && message.contains("base config.yaml")
            && message.contains(&target_name),
        "{error}"
    );
    assert_eq!(
        overlay
            .read_required_async()
            .await
            .unwrap()
            .map(|doc| doc.plugin_versions),
        prior,
        "a refused bootstrap rollback returns no new target pin"
    );

    server.abort();
}

#[tokio::test]
async fn safe_anchor_and_nonanchor_rollbacks_preserve_the_existing_pin_merge() {
    const CHILD: &str = "BUSBAR_SAFE_BOOTSTRAP_ROLLBACK_CASE";
    const WITNESS: &str = "actual safe bootstrap rollback completed";
    let case = std::env::var(CHILD).ok();
    if case.is_none() {
        for case in ["anchor", "nonanchor"] {
            let name = std::thread::current()
                .name()
                .expect("the exact test name")
                .to_string();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, case)
                .output()
                .expect("the isolated actual-root rollback starts");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "{case} rollback failed: {stdout}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                stdout.contains(WITNESS)
                    || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&stdout),
                "the exact {case} child must execute its assertions: {stdout}"
            );
        }
        return;
    }
    for anchor_target in [case.as_deref() == Some("anchor")] {
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::fixture_store_library();
        let store = crate::root::test_plugins::native_image(&library_path);
        let module = store.name;
        let module_version = store.version;
        let mut manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        manifest.version = module_version.clone();
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch(&format!(
            "admin-service-bootstrap-{}",
            busbar_kernel::door::op_id().counter()
        ));
        // The rollback target, staged before boot: plugins are fixed for the life of the process,
        // so the deployment boots under the very plugins block its rollback is judged by.
        let (target_name, target_version, target_library, target_manifest) = if anchor_target {
            (
                module.clone(),
                module_version.clone(),
                library.clone(),
                manifest.clone(),
            )
        } else {
            // The nonanchor target is the fixture Store body under its second, distinct identity.
            let target_path = crate::root::test_plugins::fixture_store_second_library();
            // The native manifest completes only when the image's stamp states a Store.
            let manifest =
                crate::root::test_plugins::native_manifest("store", &target_path, "acme");
            assert_ne!(
                manifest.name, module,
                "anchor and nonanchor are distinct Store plugins"
            );
            (
                manifest.name.clone(),
                manifest.version.clone(),
                std::fs::read(target_path).unwrap(),
                manifest,
            )
        };
        assert!(
            busbar_contract::plugin::valid_semver(&target_version),
            "the actual target states its version"
        );
        let mut target_manifest = target_manifest;
        target_manifest.publisher = "acme".into();
        let publisher_key = plugins::key(68);
        let publisher_hex = hex::encode(publisher_key.verifying_key().to_bytes());
        let target = plugins::signed(&publisher_key, target_manifest, &target_library);
        // The anchor target is the configured Store itself, published by acme: it is the one
        // archive of its name. The nonanchor target sits beside the configured Store's archive.
        if !anchor_target {
            let archive = plugins::signed(
                &crate::dist_root_install::release_key(),
                manifest.clone(),
                &library,
            );
            std::fs::write(directory.join("store.tar.gz"), &archive)
                .expect("stage the actual store archive");
        }
        std::fs::write(directory.join("target.tar.gz"), &target).unwrap();
        // The final plugins block: every staged archive pinned, acme trusted for the target alone,
        // the target's floor at its own version.
        let mut plugins_cfg = crate::root::test_plugins::trusted_config(&directory);
        for publisher in &mut plugins_cfg.trust.publishers {
            publisher.plugins.retain(|name| *name != target_name);
        }
        // A publisher vouching for nothing is not a valid trust entry (the anchor case stages no
        // fixture-published archive).
        plugins_cfg
            .trust
            .publishers
            .retain(|publisher| !publisher.plugins.is_empty());
        plugins_cfg
            .trust
            .publishers
            .push(busbar_kernel::config::PluginPublisher {
                name: "acme".into(),
                plugins: vec![target_name.clone()],
                keys: vec![busbar_kernel::config::PluginPublisherKey {
                    public_key: publisher_hex.clone(),
                    revoked: false,
                }],
            });
        plugins_cfg
            .min_versions
            .insert(target_name.clone(), target_version.clone());
        let settings =
            serde_json::json!({"path":directory.join("bootstrap.store"), "lock_wait_ms":2000});
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let operator_token = directory.join("operator-token");
        let signing_key = directory.join("signing-key");
        std::fs::write(&operator_token, "admintok").unwrap();
        std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
        let operator = crate::distribution::rig::native_admin::bind_operator(&plugins_cfg);
        let mut document = busbar_contract::json::to_value(&serde_json::json!({
            "providers": {},
            "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
            "groups": {},
            "auth": { "chain": ["keys"], "admin_auth": [operator], "signing_key": {"file": signing_key} },
            "identity-providers": {},
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }))
        .unwrap();
        document["identity-providers"][operator] = busbar_contract::json::to_value(&serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }})).unwrap();
        document["plugins"] = crate::root::test_plugins::config_document(&plugins_cfg);
        let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
            crate::distribution::rig::native_admin::AdminServing::new(
                document.clone(),
                plugins_cfg,
            )
            .without_overlay(),
        )
        .await;
        // The configuration file holds the document the deployment booted from.
        let config_path = directory.join("config.yaml");
        let providers_path = directory.join("providers.yaml");
        std::fs::write(
            &config_path,
            busbar_contract::yaml::to_string(
                &busbar_contract::json::to_yaml(
                    &crate::distribution::rig::native_admin::exact_document(&document),
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        std::fs::write(&providers_path, "{}\n").unwrap();
        app.config_path = Some(config_path);
        app.providers_path = Some(providers_path);
        busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
        let calls = app
            .governance
            .as_ref()
            .expect("actual governance")
            .core_store_handle()
            .expect("actual Store calls");
        let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(calls)
            .expect("the actual Store opens its overlay");
        app.overlay_path = Some(overlay.clone());
        let prior = std::collections::BTreeMap::from([("prior-plugin".into(), "3.0.0".into())]);
        busbar_kernel::config::overlay::try_persist_plugin_versions_async(Some(&overlay), &prior)
            .await
            .expect("the prior pin persists in the real Store");
        let served = prepared.serve(app).await;
        let (addr, server, _book) = served.into_parts();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap();
        let response = client
            .post(format!("http://{addr}/api/v1/admin/plugins/rollback"))
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"file":"target.tar.gz"}))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let view = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(status, 200, "safe anchor/nonanchor rollback: {view}");
        assert_eq!(view["name"], target_name);
        let persisted = overlay
            .read_required_async()
            .await
            .unwrap()
            .expect("the actual Store has the persisted pin merge");
        assert_eq!(persisted.plugin_versions[&target_name], target_version);
        assert_eq!(persisted.plugin_versions["prior-plugin"], "3.0.0");
        server.abort();
    }
    println!("{WITNESS}");
}

#[tokio::test]
async fn an_upload_cannot_replace_the_anchor_with_a_target_only_the_running_pin_admits() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::fixture_store_library();
    let store = crate::root::test_plugins::native_image(&library_path);
    let module = store.name;
    let module_version = store.version;
    let mut manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    manifest.version = module_version.clone();
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-service-bootstrap-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest.clone(),
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), &archive)
        .expect("stage the actual store archive");
    let settings =
        serde_json::json!({"path":directory.join("bootstrap.store"), "lock_wait_ms":2000});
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
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay(),
    )
    .await;
    let target_name = module.clone();
    let target_version = module_version.clone();
    let major: u64 = target_version.split('.').next().unwrap().parse().unwrap();
    let base_floor = format!("{}.0.0", major.checked_add(1).unwrap());
    assert!(
        busbar_contract::plugin::valid_semver(&target_version),
        "the actual target states its version"
    );
    let publisher_key = plugins::key(68);
    let publisher_hex = hex::encode(publisher_key.verifying_key().to_bytes());
    app.plugins_cfg
        .trust
        .publishers
        .push(busbar_kernel::config::PluginPublisher {
            name: "acme".into(),
            plugins: vec![target_name.clone()],
            keys: vec![busbar_kernel::config::PluginPublisherKey {
                public_key: publisher_hex.clone(),
                revoked: false,
            }],
        });
    app.plugins_cfg
        .min_versions
        .insert(target_name.clone(), target_version.clone());
    manifest.publisher = "acme".into();
    let target = plugins::signed(&publisher_key, manifest, &library);
    if target_name == module {
        std::fs::remove_file(directory.join("store.tar.gz")).unwrap();
    }
    std::fs::write(directory.join("target.tar.gz"), &target).unwrap();
    let mut fetch = vec![
        serde_json::json!({"url":"https://plugins.example/target.tar.gz", "sha256":busbar_contract::redacted::sha256_hex(&target)}),
    ];
    if directory.join("store.tar.gz").exists() {
        fetch.push(serde_json::json!({"url":"https://plugins.example/store.tar.gz", "sha256":busbar_contract::redacted::sha256_hex(&archive)}));
    }
    document["plugins"] = serde_json::json!({
        "enabled":true, "dir":directory,
        "trust":trust_document(&app.plugins_cfg),
        "min_versions":{(target_name.clone()):base_floor}, "fetch":fetch
    });
    let config_path = directory.join("config.yaml");
    let providers_path = directory.join("providers.yaml");
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(
            &busbar_contract::json::to_yaml(
                &crate::distribution::rig::native_admin::exact_document(&document),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(&providers_path, "{}\n").unwrap();
    app.config_path = Some(config_path);
    app.providers_path = Some(providers_path);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let calls = app
        .governance
        .as_ref()
        .expect("actual governance")
        .core_store_handle()
        .expect("actual Store calls");
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(calls)
        .expect("the actual Store opens its overlay");
    app.overlay_path = Some(overlay.clone());
    let original = archive;
    assert_ne!(
        original, target,
        "the attempted replacement differs from the installed signed archive"
    );
    std::fs::write(directory.join("target.tar.gz"), &original).unwrap();
    let served = prepared.serve(app).await;
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap();
    let response = client.post(format!("http://{addr}/api/v1/admin/plugins")).header("authorization", "Bearer admintok").json(&json::json!({"file":"target.tar.gz", "tarball_b64":base64::engine::general_purpose::STANDARD.encode(&target)})).send().await.unwrap();
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    assert_eq!(status, 409, "{}", String::from_utf8_lossy(&body));
    let error = json::parse_value(&body).unwrap();
    let message = error["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("bootstrap dependency") && message.contains("install"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(directory.join("target.tar.gz")).unwrap(),
        original,
        "the actual installed archive is unchanged"
    );

    server.abort();
}
