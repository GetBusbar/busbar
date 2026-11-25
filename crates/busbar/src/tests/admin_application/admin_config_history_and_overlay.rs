// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

use crate::root::test_plugins as plugins;

/// The isolated child's first panic, read from its stderr while it runs and handed over once
/// the stream ends, as `<file>:<line>:<column>: <message>` so a failure summary that keeps only
/// the head of the parent's message still shows where the child stopped and why.
fn child_panic(stderr: std::process::ChildStderr) -> std::sync::mpsc::Receiver<String> {
    let (sent, panic) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut bytes = Vec::new();
        let read = std::io::BufReader::new(stderr).read_to_end(&mut bytes);
        let text = String::from_utf8_lossy(&bytes);
        let found = match text.split_once("panicked at ") {
            Some((_, after)) => match after.split_once(":\n") {
                Some((place, message)) => {
                    let file = place.rsplit('/').next().unwrap_or(place);
                    format!("{file}: {message}")
                }
                None => after.to_string(),
            },
            None => format!("no panic on the child's stderr ({read:?})"),
        };
        let _ = sent.send(found);
    });
    panic
}

fn child_stdout(
    stdout: std::process::ChildStdout,
) -> std::sync::mpsc::Receiver<std::io::Result<String>> {
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut text = String::new();
        let result = std::io::BufReader::new(stdout)
            .read_to_string(&mut text)
            .map(|_| text);
        let _ = sent.send(result);
    });
    received
}

#[tokio::test]
async fn test_admin_v1_config_versions_rollback_and_diff() {
    const CHILD: &str = "BUSBAR_ADMIN_HOOK_B9423EB3E455";
    const WITNESS: &str =
        "actual hook case test_admin_v1_config_versions_rollback_and_diff completed";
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
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root case"),
        );
        let panic = child_panic(child.0.stderr.take().unwrap());
        let stdout = child_stdout(child.0.stdout.take().unwrap());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                let output = stdout
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("the child's stdout closed")
                    .expect("read the child's stdout");
                assert!(
                    status.success(),
                    "{} (the actual-root child failed: {status}): {output}",
                    panic
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap_or_else(|_| "the child's stderr stayed open".to_string())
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
        plugins::scratch("test_admin_v1_config_versions_rollback_and_diff-actual-store");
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
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "auth": { "chain": ["keys"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    // Q4-RELOAD-CRED c3: what config.yaml holds on disk, for the rollback below to re-read.
    let on_disk = document.clone();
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

    let admin = |req: reqwest::RequestBuilder| req.header("authorization", "Bearer admintok");

    let body = json::json!({
        "name": "rbk",
        "config": {"kind": "tap", "module": "webrequest", "settings": {"url": hook_far_end.url()}}
    });
    let created = admin(client.post(format!("http://{addr}/api/v1/admin/hooks")))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201, "{:?}", created.text().await);
    let deleted = admin(client.delete(format!("http://{addr}/api/v1/admin/hooks/rbk")))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status().as_u16(), 204);

    let versions: json::Value =
        admin(client.get(format!("http://{addr}/api/v1/admin/config/versions")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let list = versions["items"].as_array().unwrap();
    assert_eq!(list.len(), 3, "boot + register + delete: {versions}");
    assert_eq!(list[0]["version"], 2);
    assert!(list[0]["summary"]
        .as_str()
        .unwrap()
        .contains("hook.delete hook:rbk"));
    assert_eq!(list[0]["principal"], "admin");

    let diff: json::Value = admin(client.get(format!(
        "http://{addr}/api/v1/admin/config/diff?from=1&to=2"
    )))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(diff["hooks"]["removed"][0], "rbk", "{diff}");

    let rb = admin(client.post(format!("http://{addr}/api/v1/admin/config/rollback")))
        .header("content-type", "application/json")
        .body(json::json!({"version": 1}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(rb.status().as_u16(), 200);
    let rb_body: json::Value = rb.json().await.unwrap();
    assert_eq!(rb_body["restored_version"], 1);
    assert_eq!(rb_body["config_version"], 3);
    let restored = admin(client.get(format!("http://{addr}/api/v1/admin/hooks/rbk")))
        .send()
        .await
        .unwrap();
    assert_eq!(
        restored.status().as_u16(),
        200,
        "the rolled-back hook is live again"
    );

    let missing = admin(client.post(format!("http://{addr}/api/v1/admin/config/rollback")))
        .header("content-type", "application/json")
        .body(json::json!({"version": 999}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 404);
    let stale = admin(client.post(format!("http://{addr}/api/v1/admin/config/rollback")))
        .header("content-type", "application/json")
        .header("if-match", "\"0\"")
        .body(json::json!({"version": 1}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409);

    // Q4-RELOAD-CRED c3 (2A-sec): a config rollback restores a retained version's hook surface
    // over the files ON DISK (busbar-core-admin service.rs:1087-1088 build_with_registry ->
    // read_disk_generation + LoadedConfig::disk_candidate, appbuild.rs:230-237), so it takes the
    // operator credential from config.yaml as it is now, never from the restored version: with
    // config.yaml's digest rotated, the rollback applies the rotated credential, the old token is
    // refused and the new one admitted.
    let mut rotated = on_disk;
    rotated["identity-providers"][operator]["settings"]["sha256"] =
        json::json!(crate::root::test_plugins::sha256(b"admintok-rotated"));
    std::fs::write(
        directory.join("config.json"),
        json::to_vec_pretty(&rotated).unwrap(),
    )
    .unwrap();
    let rolled = admin(client.post(format!("http://{addr}/api/v1/admin/config/rollback")))
        .header("content-type", "application/json")
        .body(json::json!({"version": 1}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(rolled.status().as_u16(), 200, "{:?}", rolled.text().await);
    let old = admin(client.get(format!("http://{addr}/api/v1/admin/config/versions")))
        .send()
        .await
        .unwrap();
    assert_eq!(
        old.status().as_u16(),
        401,
        "after the rollback re-read config.yaml, the old operator token is refused"
    );
    let new = client
        .get(format!("http://{addr}/api/v1/admin/config/versions"))
        .header("authorization", "Bearer admintok-rotated")
        .send()
        .await
        .unwrap();
    assert_eq!(
        new.status().as_u16(),
        200,
        "the rollback took the operator credential from config.yaml on disk"
    );

    handle.abort();
    handle.abort();
    let _ = handle.await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_plane_golden_path() {
    const CHILD: &str = "BUSBAR_ADMIN_HOOK_70BC17A1025F";
    const WITNESS: &str = "actual hook case test_admin_v1_config_plane_golden_path completed";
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
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root case"),
        );
        let panic = child_panic(child.0.stderr.take().unwrap());
        let stdout = child_stdout(child.0.stdout.take().unwrap());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                let output = stdout
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("the child's stdout closed")
                    .expect("read the child's stdout");
                assert!(
                    status.success(),
                    "{} (the actual-root child failed: {status}): {output}",
                    panic
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap_or_else(|_| "the child's stderr stayed open".to_string())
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
    let directory = plugins::scratch("test_admin_v1_config_plane_golden_path-actual-store");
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
    std::fs::write(&operator_token, "t").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "auth": { "chain": ["keys"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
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
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let c = reqwest::Client::new();

    let base = format!("http://{addr}");
    let get = |p: String| {
        let (c, url) = (c.clone(), format!("{base}{p}"));
        async move {
            c.get(url)
                .header("authorization", "Bearer t")
                .send()
                .await
                .unwrap()
                .json::<json::Value>()
                .await
                .unwrap()
        }
    };
    let name = "golden_gate";

    assert_eq!(
        get("/api/v1/admin/hooks".into()).await["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(get("/api/v1/admin/config".into()).await["version"], 0);
    assert_eq!(
        get("/api/v1/admin/kinds/core/instances/durability".into()).await["state"],
        json::json!({"store": {"persistence": true}}),
        "whether API config changes survive restart is the core/durability state"
    );

    let created = c
        .post(format!("{base}/api/v1/admin/hooks"))
        .header("authorization", "Bearer t")
        .header("content-type", "application/json")
        .body(
            json::json!({"name": name, "config":
                    {"kind": "gate", "module": "webrequest", "settings": {"url": hook_far_end.url()}, "global": true}})
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201, "{:?}", created.text().await);

    assert!(get("/api/v1/admin/hooks".into()).await["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["name"] == name));
    assert_eq!(get("/api/v1/admin/config".into()).await["version"], 1);
    assert!(busbar_kernel::config::overlay::read_async(&overlay)
        .await
        .unwrap()
        .hooks
        .contains_key(name));

    assert!(
        get(format!("/api/v1/admin/audit?resource=hook:{name}")).await["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "hook.register" && e["outcome"] == "applied")
    );

    let deleted = c
        .delete(format!("{base}/api/v1/admin/hooks/{name}"))
        .header("authorization", "Bearer t")
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status().as_u16(), 204);

    assert_eq!(
        get("/api/v1/admin/hooks".into()).await["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(get("/api/v1/admin/config".into()).await["version"], 2);
    assert!(!busbar_kernel::config::overlay::read_async(&overlay)
        .await
        .unwrap()
        .hooks
        .contains_key(name));

    handle.abort();
    handle.abort();
    let _ = handle.await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_apply_preserves_the_persisted_overlay() {
    const CHILD: &str = "BUSBAR_ADMIN_HOOK_80FBB97DE21B";
    const WITNESS: &str =
        "actual hook case test_admin_v1_config_apply_preserves_the_persisted_overlay completed";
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
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root case"),
        );
        let panic = child_panic(child.0.stderr.take().unwrap());
        let stdout = child_stdout(child.0.stdout.take().unwrap());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                let output = stdout
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("the child's stdout closed")
                    .expect("read the child's stdout");
                assert!(
                    status.success(),
                    "{} (the actual-root child failed: {status}): {output}",
                    panic
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap_or_else(|_| "the child's stderr stayed open".to_string())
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
        plugins::scratch("test_admin_v1_config_apply_preserves_the_persisted_overlay-actual-store");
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
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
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
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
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
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let create_group = |name: &'static str| {
        let c = client.clone();
        async move {
            let response = c
                .post(format!("http://{addr}/api/v1/admin/groups"))
                .header("authorization", "Bearer admintok")
                .header("content-type", "application/json")
                .body(
                    json::json!({
                        "name": name,
                        "config": {"limits": [{"requests": 10, "per": "minute"}]}
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            // The status and body lead the message: CI keeps only its head.
            assert!(status == 201, "{status} {body} (group {name})");
        }
    };
    create_group("api_team").await;

    let applied = client
        .post(format!("http://{addr}/api/v1/admin/config/apply"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"config": {"providers": {}, "listen_insecure_transport": document["listen_insecure_transport"], "auth": document["auth"], "identity-providers": document["identity-providers"], "store": {"module": module, "settings": settings}, "plugins": crate::root::test_plugins::config_document(&crate::root::test_plugins::trusted_config(&directory))}}).to_string())
        .send()
        .await
        .unwrap();
    let st = applied.status().as_u16();
    let body = applied.text().await.unwrap_or_default();
    assert!(st == 200, "{st} {body} (the apply itself succeeds)");

    let got = client
        .get(format!("http://{addr}/api/v1/admin/groups/api_team"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        got.status().as_u16(),
        200,
        "an API-created group survives an apply that does not name it"
    );

    create_group("second_team").await;
    let doc = busbar_kernel::config::overlay::read_async(&overlay)
        .await
        .expect("overlay still readable");
    assert!(
        doc.groups.contains_key("api_team"),
        "the next group write must not erase the earlier one from the overlay"
    );
    assert!(
        doc.groups.contains_key("second_team"),
        "and records the new one"
    );

    handle.abort();
    handle.abort();
    let _ = handle.await;
    println!("{WITNESS}");
}
