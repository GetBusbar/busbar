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
        let mut stdout = child.0.stdout.take().unwrap();
        let output = std::thread::spawn(move || {
            use std::io::Read as _;
            let mut output = String::new();
            stdout.read_to_string(&mut output).map(|_| output)
        });
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                let output = output.join().unwrap().unwrap();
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
    // The data chain is the deliberate anonymous posture (an empty chain is refused: nobody could be
    // admitted); admin requests are judged by `admin_auth` alone. The document written to disk states
    // it too, so the candidate the hook create builds reads the very document that serves.
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    // The admin hook wire takes no `insecure_transport` (a plaintext acceptance is the base file's
    // alone), so the hook is served over TLS and the base file trusts that far end's private CA.
    let hook_far_end = crate::test_common::upstream::Responder::start_tls(Default::default());
    document["outbound"] = json::json!({"tls": {"destinations": [{
        "match": "127.0.0.1",
        "trust_anchors": [hook_far_end.ca_pem.clone().expect("the far end serves TLS")],
    }]}});
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    // The fixture listeners serve plaintext deliberately; the document states that acceptance, so the
    // generation the hook create builds is judged as the serving one was (BUSBAR-3172 otherwise).
    let plaintext = json::json!({ "accept": ["plaintext"], "reason": "test fixture listener" });
    document["listen_insecure_transport"] = plaintext.clone();
    document["admin_listen_insecure_transport"] = plaintext;
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    let dir = directory.clone();
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential")
        .expect("write actual provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the distribution declares its actual linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    document["groups"] = json::json!({"team":{"limits":[{"budget":20000,"per":"month"}]}});
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(&providers_path, json::to_vec_pretty(&definitions).unwrap()).unwrap();
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path.clone()), Some(providers_path.clone())),
    )
    .await;
    assert!(
        app.plugin_registry.resolve("webrequest").is_some(),
        "the actual signed hook is admitted and resolves through its alias"
    );
    let served = prepared.serve(app).await;
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let created = admin(client.post(format!("http://{addr}/api/v1/admin/hooks")))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "name": "runtime_gate",
                "config": {"kind": "gate", "module": "webrequest", "settings": {"url": hook_far_end.url()}, "global": true}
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
