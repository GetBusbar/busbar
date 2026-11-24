// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_admin_v1_put_hook_replaces_live_with_guards() {
    const CHILD: &str = "BUSBAR_ADMIN_HOOK_CBC1E5D09CB7";
    const WITNESS: &str =
        "actual hook case test_admin_v1_put_hook_replaces_live_with_guards completed";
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
                    output.contains(WITNESS)
                        || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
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
        plugins::scratch("test_admin_v1_put_hook_replaces_live_with_guards-actual-store");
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
        &std::fs::read(&hook_path).unwrap(),
    );
    std::fs::write(directory.join("hook.tar.gz"), archive)
        .expect("stage actual signed hook product");
    // The replacement is a second dropped-in hook of an image of its own (the SDK test kit's
    // replacement hook, `scripts/test-libs.sh` `test_replacement_hook`): two archives of one image
    // are one plugin claimed twice, which the loader refuses, so a module swap needs a distinct image.
    let replacement_path = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB")
            .expect("BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB names the replacement hook image"),
    );
    let replacement_manifest = crate::root::test_plugins::native_manifest(
        "hook",
        &replacement_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let replacement_module = replacement_manifest.alias.clone();
    let replacement_archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        replacement_manifest,
        &std::fs::read(&replacement_path).expect("the replacement library reads"),
    );
    std::fs::write(directory.join("replacement.tar.gz"), replacement_archive)
        .expect("stage the signed replacement hook");
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    // The start stage the operator binds through reads this same block.
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    // Persist the loopback listener and explicit data caller as well: hook candidates read
    // this document afresh, before the serving fixture can supply either boot default.
    let mut document = json::json!({
        "listen": "127.0.0.1:0",
        "providers": {},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    // A hook write builds a fresh configuration generation over the deployment's config files (a
    // native root refuses a copy of the serving App), so the deployment is backed by them.
    // The disk document must also name the data chain the boot uses: the serving fixture's
    // empty-chain normalization changes only its in-memory document, not this reload source.
    document["plugins"] = crate::root::test_plugins::config_document(&plugin_config);
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    assert!(
        app.plugin_registry.resolve("webrequest").is_some(),
        "the actual signed hook is admitted and resolves through its alias"
    );
    let replacement = app
        .plugin_registry
        .resolve(&replacement_module)
        .expect("the signed replacement hook is required");
    assert!(
        !replacement.linked,
        "the replacement must be the signed dropped product"
    );
    assert_eq!(replacement.kind, "hook");
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |req: reqwest::RequestBuilder| {
        req.header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    };

    let missing = admin(client.put(format!("http://{addr}/api/v1/admin/hooks/nope")))
        .body(json::json!({"config": {"kind": "tap", "module": "webrequest", "settings": {"url":"https://127.0.0.1:1/"}}}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 404);

    let created = admin(client.post(format!("http://{addr}/api/v1/admin/hooks")))
        .body(
            json::json!({
                "name": "rep",
                "config": {"kind": "tap", "module": "webrequest", "settings": {"url":"https://127.0.0.1:1/"}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let status = created.status().as_u16();
    let body = created.text().await.unwrap();
    assert_eq!(status, 201, "the hook registers: {body}");
    let replaced = admin(client.put(format!("http://{addr}/api/v1/admin/hooks/rep")))
        // The replacement dials nothing: its settings name no destination and accept no transport.
        .body(
            json::json!({"config": {"kind": "tap", "module": replacement_module, "settings": {}}})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let status = replaced.status().as_u16();
    let body = replaced.text().await.unwrap();
    assert_eq!(status, 200, "the live hook's module is replaced: {body}");
    let got: json::Value = admin(client.get(format!("http://{addr}/api/v1/admin/hooks/rep")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        got["transport"].to_string().contains(&replacement_module),
        "the replacement is live: {got}"
    );

    let escalate = admin(client.put(format!("http://{addr}/api/v1/admin/hooks/rep")))
        .body(
            json::json!({"config": {"kind": "gate", "module": "webrequest", "settings": {"url":"https://127.0.0.1:1/"}, "prompt": "rw"}})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(escalate.status().as_u16(), 409, "grants are immutable");

    let stale = admin(client.put(format!("http://{addr}/api/v1/admin/hooks/rep")))
        .header("if-match", "\"0\"")
        .body(
            json::json!({
                "config": {"kind": "tap", "module": "webrequest", "settings": {"url":"https://127.0.0.1:1/"}},
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409, "stale If-Match conflicts");

    let live = admin(client.get(format!("http://{addr}/api/v1/admin/hooks/rep")))
        .send()
        .await
        .unwrap();
    let etag = live
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("config-plane reads emit the ETag")
        .to_string();
    let fresh = admin(client.put(format!("http://{addr}/api/v1/admin/hooks/rep")))
        .header("if-match", etag)
        .body(
            json::json!({
                "config": {"kind": "tap", "module": "webrequest", "settings": {"url":"https://127.0.0.1:1/"}},
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(fresh.status().as_u16(), 200, "current If-Match applies");
    assert!(
        fresh.headers().get(reqwest::header::ETAG).is_some(),
        "the mutation response carries the NEW ETag for chaining"
    );

    handle.abort();
    handle.abort();
    let _ = handle.await;
    println!("{WITNESS}");
}
