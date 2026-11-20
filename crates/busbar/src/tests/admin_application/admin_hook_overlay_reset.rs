// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashSet;
use std::sync::Arc;

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_admin_v1_overlay_reset_hooks_reverts_to_base() {
    const CHILD: &str = "BUSBAR_ADMIN_HOOK_4B0B6F140698";
    const WITNESS: &str =
        "actual hook case test_admin_v1_overlay_reset_hooks_reverts_to_base completed";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let name = std::thread::current()
            .name()
            .expect("the test runner names its exact test thread")
            .to_string();
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root case"),
        );
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                use std::io::Read;
                let mut output = String::new();
                child
                    .0
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut output)
                    .unwrap();
                assert!(
                    status.success(),
                    "the actual-root child failed: {status}: {output}"
                );
                assert!(
                    output.contains(WITNESS),
                    "the exact child did not complete its assertions: {output}"
                );
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "the actual-root child timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &store_library,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let directory =
        plugins::scratch("test_admin_v1_overlay_reset_hooks_reverts_to_base-actual-store");
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(store_library).expect("the actual Store artifact reads"),
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings: json::Value = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let hook_path = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB")
            .expect("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB names the actual webrequest hook image"),
    );
    let hook_manifest = crate::root::test_plugins::native_manifest(
        "hook",
        &hook_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        hook_manifest,
        &std::fs::read(hook_path).unwrap(),
    );
    std::fs::write(directory.join("hook.tar.gz"), archive)
        .expect("stage actual signed hook product");
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::root::test_plugins::bind_operator();
    let mut document = json::json!({
        "providers": {},
        "models": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    let dir = directory.clone();
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential")
        .expect("write actual provider input");
    let protocol = crate::dist_root_install::provider_dialects()
        .into_iter()
        .next()
        .expect("a linked provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["models"] = json::json!({"m0":{"provider":"test-provider","max_concurrent":4}});
    document["pools"] = json::json!({"p":{"members":[{"model":"m0"}]}});
    document["groups"] = json::json!({"team":{"limits":[{"budget":20000,"per":"month"}]}});
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(&providers_path, json::to_vec_pretty(&definitions).unwrap()).unwrap();
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual admin deployment parses");
    // The provider's dialect is admitted by the plane images this fixture's plugins admit, read as
    // boot reads them (the configuration is resolved against its admitted provider planes).
    let images = crate::root::boot::images::fixture(
        crate::root::min3_boot::fixture::resources().expect("the test process's resources"),
        &crate::root::test_plugins::trusted_config(&directory),
    )
    .expect("the fixture's admitted images");
    let provider_planes = crate::root::min3_provider_plan::descriptors(&images)
        .expect("the admitted planes describe their providers");
    let config = busbar_kernel::config::resolve_with_provider_planes(
        &deploy,
        &definitions,
        &provider_planes,
    )
    .expect("the actual admin deployment resolves")
    .config;
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store opens the configuration authority")
        .admit()
        .await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional configuration records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay.clone()),
        HashSet::new(),
        HashSet::new(),
        (Some(config_path.clone()), Some(providers_path.clone())),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the real root composes the configured Store and admin application");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the actual limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    assert!(
        app.plugin_registry.resolve("webrequest").is_some(),
        "the actual signed hook is admitted and resolves through its alias"
    );
    let app = Arc::new(app);
    busbar_kernel::admin::seam::record_boot(&app);
    busbar_kernel::boot::hydrate_all(&app)
        .await
        .expect("the actual root hydrates audit storage before admin mutations");
    let router = busbar_kernel::build_router(app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let created = admin(client.post(format!("http://{addr}/api/v1/admin/hooks")))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "name": "runtime_gate",
                "config": {"kind": "gate", "module": "webrequest", "settings": {"url":"http://127.0.0.1:1/"}, "global": true}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201, "{:?}", created.text().await);
    assert!(
        busbar_kernel::config::overlay::read_async(&overlay)
            .await
            .expect("overlay written")
            .hooks
            .contains_key("runtime_gate"),
        "runtime hook in the overlay before the reset"
    );

    let reset = admin(client.delete(format!("http://{addr}/api/v1/admin/overlay/hooks")))
        .send()
        .await
        .unwrap();
    assert_eq!(reset.status().as_u16(), 200, "{:?}", reset.text().await);
    assert_eq!(reset.json::<json::Value>().await.unwrap()["reset"], "hooks");

    let hooks: json::Value = admin(client.get(format!("http://{addr}/api/v1/admin/hooks")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        hooks["items"].as_array().unwrap().is_empty(),
        "the runtime hook is discarded, base hooks restored: {hooks}"
    );
    let doc = busbar_kernel::config::overlay::read_async(&overlay)
        .await
        .expect("overlay present");
    assert!(
        doc.hooks.is_empty() && doc.global_hooks.is_empty() && doc.deleted.is_empty(),
        "the overlay hooks section is cleared"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    handle.abort();
    let _ = handle.await;
    println!("{WITNESS}");
}
