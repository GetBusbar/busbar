// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_admin_v1_hook_settings_patch_commit_on_ack_and_schema() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_F1310C31";
    const WITNESS: &str =
        "actual hook case test_admin_v1_hook_settings_patch_commit_on_ack_and_schema completed";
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
        plugins::scratch("test_admin_v1_hook_settings_patch_commit_on_ack_and_schema-actual-store");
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
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
    // A hook write builds a fresh generation over the files the busbar started from.
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    assert!(
        app.plugin_registry.resolve("webrequest").is_some(),
        "the actual signed hook is admitted and resolves through its alias"
    );
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |req: reqwest::RequestBuilder| {
        req.header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    };

    // The admin hook wire carries no plaintext acceptance. Use a TLS destination for both
    // generations; this settings/schema case never invokes the hook's receiver.
    let created = admin(client.post(format!("http://{addr}/api/v1/admin/hooks")))
        .body(
            json::json!({
                "name": "cfg-hook",
                "config": {"kind": "gate", "module": "webrequest", "settings": {"url": "https://127.0.0.1:1/"}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let created_status = created.status().as_u16();
    assert_eq!(
        created_status,
        201,
        "hook register answered: {:?}",
        created.text().await
    );

    // No configure push precedes the PATCH: the kernel no longer opens a hook into the App or pushes a
    // configuration to it (engine dad4e6ebd1: hook status answers the desired side only, the native
    // bindings are the only hook path), so the settings commit is the PATCH itself.
    //
    // A settings bag in the 1.x shape (`timeout_ms` inside `settings`) is not canonical: the image's open
    // converts it to core's `limits.timeout_ms`, which only a converting (first-boot) open may answer, so an
    // admin PATCH of it is refused and commits nothing. In 1.6 `timeout_ms` is the hook instance's own key.
    let legacy = admin(client.patch(format!(
        "http://{addr}/api/v1/admin/hooks/cfg-hook/settings"
    )))
    .body(json::json!({"settings": {"url": "https://127.0.0.1:1/", "timeout_ms": 40}}).to_string())
    .send()
    .await
    .unwrap();
    assert_eq!(legacy.status().as_u16(), 400, "{:?}", legacy.text().await);
    let patched = admin(client.patch(format!(
        "http://{addr}/api/v1/admin/hooks/cfg-hook/settings"
    )))
    .body(json::json!({"settings": {"url": "https://127.0.0.1:2/"}}).to_string())
    .send()
    .await
    .unwrap();
    assert_eq!(patched.status().as_u16(), 200, "{:?}", patched.text().await);
    let got: json::Value = admin(client.get(format!("http://{addr}/api/v1/admin/hooks/cfg-hook")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(
        got["settings_keys"],
        json::json!(["url"]),
        "committed settings visible as KEY NAMES: {got}"
    );
    assert!(
        got.get("settings").is_none(),
        "the raw settings bag must never be on this wire: {got}"
    );

    let generation = patched.headers()[reqwest::header::ETAG].clone();
    for path in [
        "/hooks/cfg-hook/status",
        "/hooks?include=health%2Cstatus",
    ] {
        let live = admin(client.get(format!("http://{addr}/api/v1/admin{path}")))
            .header(reqwest::header::IF_NONE_MATCH, generation.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(live.status().as_u16(), 200, "{path}");
        assert!(live.headers()[reqwest::header::ETAG]
            .to_str()
            .unwrap()
            .starts_with("W/"));
    }

    let schema: json::Value =
        admin(client.get(format!("http://{addr}/api/v1/admin/hooks/cfg-hook/schema")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert_eq!(
        schema["schema"]["properties"]["timeout_ms"]["type"],
        json::json!(["integer", "null"]),
        "describe schema extracted, single nest: {schema}"
    );
    let timeout = &schema["schema"]["properties"]["timeout_ms"];
    assert_eq!(timeout["minimum"], 0);
    assert_eq!(timeout["maximum"], json::json!(u64::MAX));
    assert_eq!(timeout["x-busbar-integer-token"], "unsigned");

    handle.abort();
    println!("{WITNESS}");
}
