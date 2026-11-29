// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The discovered instance edit uses the actual config router and configured CoreStore.

use axum::http::StatusCode;
use serde_json::{json, Value};

async fn describe(fixture: &super::config_document_patch::EphemeralAdmin) -> Value {
    let response = crate::root::test_plugins::operator_client()
        .get(format!(
            "http://{}/api/v1/admin/kinds/store/instances/store",
            fixture.addr
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

fn edit(action: &Value, value: u64) -> String {
    json!({"instance_edit": {
        "kind":"store", "id":"store", "target_revision":action["target_revision"],
        "edit":{"set":{"lock_wait_ms":value},"remove":[]}
    }})
    .to_string()
}

#[tokio::test]
async fn instance_settings_survives_a_cold_store_reopen() {
    const CHILD: &str = "BUSBAR_INSTANCE_SETTINGS_RESTART_CHILD";
    const DIRECTORY: &str = "BUSBAR_INSTANCE_SETTINGS_RESTART_DIRECTORY";
    const WITNESS: &str = "durable Store instance setting cold reopen completed";
    let Ok(phase) = std::env::var(CHILD) else {
        struct Directory(std::path::PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let directory = Directory(crate::root::test_plugins::scratch(
            "instance-settings-restart",
        ));
        let name = std::thread::current().name().unwrap().to_owned();
        for phase in ["first", "restart"] {
            let mut process = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CHILD, phase)
                    .env(DIRECTORY, &directory.0)
                    .env_remove("BUSBAR_WORKER_THREADS")
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .expect("start the isolated persistent setting phase"),
            );
            let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
            loop {
                if let Some(status) = process.0.try_wait().unwrap() {
                    use std::io::Read;
                    let mut output = String::new();
                    process
                        .0
                        .stdout
                        .take()
                        .unwrap()
                        .read_to_string(&mut output)
                        .unwrap();
                    assert!(
                        status.success(),
                        "cold Store {phase} failed: {status}: {output}"
                    );
                    // A first phase that ended early leaves nothing for the restart to reopen: the test ends
                    // here as its child did, never running the restart over an empty directory.
                    if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output) {
                        crate::root::exit::needs_dropped_in_plugins("what its child needs");
                    }
                    assert!(
                        output.contains(WITNESS),
                        "cold Store {phase} did not finish"
                    );
                    break;
                }
                assert!(
                    std::time::Instant::now() < until,
                    "cold Store {phase} timed out"
                );
                std::thread::park_timeout(std::time::Duration::from_millis(5));
            }
        }
        return;
    };
    // The refused edit's operator log names why (the public answer stays generic).
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    let directory = std::path::PathBuf::from(std::env::var_os(DIRECTORY).unwrap());
    if phase == "first" {
        let mut fixture = super::config_document_patch::durable_admin_in_directory(directory).await;
        // The parent owns the directory even if an assertion fails in either child.
        fixture.retain_files_for_restart();
        let description = describe(&fixture).await;
        let action = &description["actions"][0];
        let client = crate::root::test_plugins::operator_client();
        let endpoint = format!(
            "http://{}{}",
            fixture.addr,
            action["href"].as_str().unwrap()
        );
        let installed = fixture.handle.load();
        let stored = fixture.overlay.read_bytes_async().await.unwrap();
        let first = client
            .put(&endpoint)
            .header("If-Match", action["etag"].as_str().unwrap())
            .header("Idempotency-Key", "instance-cold-reopen")
            .header("Content-Type", "application/json")
            .body(edit(action, 4321))
            .send()
            .await
            .unwrap();
        let first_status = first.status();
        let first_text = first.text().await.unwrap();
        // The Store is a protected boot instance: any changed Store input is refused. The
        // operator log names the protected input; the public answer of a document edit stays
        // generic (busbar-core-admin v1/json/config_document.rs).
        assert_eq!(
            first_status,
            StatusCode::BAD_REQUEST,
            "instance edit: {first_text}"
        );
        assert!(
            first_text.contains("BUSBAR-8105")
                && first_text.contains("patched configuration failed runtime validation"),
            "the refusal is the runtime-validation refusal: {first_text}"
        );
        assert!(std::sync::Arc::ptr_eq(&installed, &fixture.handle.load()));
        assert_eq!(
            fixture.overlay.read_bytes_async().await.unwrap(),
            stored,
            "the refused edit leaves the overlay bytes unchanged"
        );
        // A second edit with another value is refused the same way and changes neither authority.
        let stale = client
            .put(&endpoint)
            .header("If-Match", action["etag"].as_str().unwrap())
            .header("Idempotency-Key", "instance-cold-stale")
            .header("Content-Type", "application/json")
            .body(edit(action, 9999))
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), StatusCode::BAD_REQUEST);
        assert!(std::sync::Arc::ptr_eq(&installed, &fixture.handle.load()));
        assert_eq!(fixture.overlay.read_bytes_async().await.unwrap(), stored);
        std::fs::write(
            fixture.directory.join("committed-overlay.json"),
            stored.unwrap_or_default(),
        )
        .unwrap();
        // This process leaves on purpose, as `main` leaves (root/exit.rs, FIRST-START-TAKEOVER
        // §2.7): armed right after Store admission, it hands its unpublished first start over
        // while the Store is still open, so the restarted process takes the dataset over at once.
        crate::root::exit::arm(&fixture.overlay.core_store_handle().unwrap());
        tokio::task::spawn_blocking(crate::root::exit::hand_over_before_return)
            .await
            .unwrap();
    } else {
        assert_eq!(phase, "restart");
        crate::dist_root_install::install();
        let config_path = directory.join("config.yaml");
        let base = std::fs::read_to_string(&config_path).unwrap();
        let deploy = busbar_kernel::config::deploy_from_yaml_str(
            &base,
            &crate::root::boot::axis_test_grammar(),
        )
        .unwrap();
        let catalog = std::fs::read_to_string(directory.join("providers.yaml")).unwrap();
        let defs = busbar_kernel::config::providers::catalog_from_str(
            &catalog,
            &crate::root::boot::axis_test_grammar(),
        )
        .unwrap();
        let config = busbar_kernel::config::resolve(&deploy, &defs).unwrap();
        let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
            as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
        let plugins = crate::root::test_plugins::trusted_config(&directory);
        let opened = crate::root::min3_boot::fixture::open(&config, &plugins, rules.clone())
            .await
            .expect("a new process opens the same durable Store file");
        let (admitted, _serving) = opened.admit_serving().await;
        let core = admitted.core;
        assert_ne!(
            core.info().durability,
            busbar_contract::persistence::Durability::Ephemeral
        );
        let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(core).unwrap();
        assert_eq!(
            overlay
                .read_bytes_async()
                .await
                .unwrap()
                .unwrap_or_default(),
            std::fs::read(directory.join("committed-overlay.json")).unwrap(),
            "the new process reads the exact durable authority left after the refusals"
        );
        let mut loaded = busbar_kernel::load_config_from_disk_with_store(
            &config_path,
            None,
            false,
            busbar_kernel::config::EnvSubst::Strict,
            &*admitted.rules,
            Some(overlay),
        )
        .await
        .unwrap();
        let recovered = loaded.disk_candidate().unwrap();
        let store = recovered.store.unwrap();
        let seal = busbar_kernel::seal::acquire();
        let settings = store.settings.authoring(&seal);
        let settings = serde_json::to_value(settings).unwrap();
        let booted = config.store.as_ref().unwrap().settings.authoring(&seal);
        let booted = serde_json::to_value(booted).unwrap();
        assert_ne!(settings["lock_wait_ms"], 4321);
        assert_eq!(
            settings["lock_wait_ms"], booted["lock_wait_ms"],
            "a cold reopen keeps the lock_wait_ms the operator file booted with"
        );
        assert_eq!(
            settings["path"],
            directory.join("application.store").to_str().unwrap()
        );
        assert_eq!(std::fs::read_to_string(config_path).unwrap(), base);
    }
    println!("{WITNESS}");
}

#[tokio::test]
async fn instance_settings_uses_one_config_transaction_and_retains_exact_replay() {
    const CHILD: &str = "BUSBAR_INSTANCE_SETTINGS_REPLAY_CHILD";
    const WITNESS: &str = "instance settings actual Store replay completed";
    if super::config_document_patch::ran_in_child(CHILD, WITNESS) {
        return;
    }
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    let fixture = super::config_document_patch::durable_admin("instance-settings-replay").await;
    let client = crate::root::test_plugins::operator_client();
    let before = fixture.handle.load();
    let description = describe(&fixture).await;
    assert_eq!(description["management"]["available"], true);
    assert_eq!(description["actions"].as_array().unwrap().len(), 1);
    let action = &description["actions"][0];
    assert_eq!(action["operation_id"], "PutConfigSettings");
    assert_eq!(action["verb"], "put_config_settings");
    assert_eq!(action["required_scope"], "full");
    assert_eq!(action["method"], "PUT");
    assert_eq!(action["effect"], "mutation");
    assert_eq!(action["source"]["pointer"], "/store/settings");
    assert_ne!(action["etag"], description["etag"]);
    let openapi: Value = client
        .get(format!("http://{}/api/v1/admin/openapi.json", fixture.addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let operation = &openapi["paths"]["/api/v1/admin/config/settings"]["put"];
    assert_eq!(operation["operationId"], action["operation_id"]);
    assert_eq!(operation["x-busbar-verb"], action["verb"]);
    assert_eq!(
        operation["x-busbar-required-scope"],
        action["required_scope"]
    );
    assert!(
        operation["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
            .as_array()
            .unwrap()
            .contains(&action["input_schema"])
    );
    let endpoint = format!(
        "http://{}{}",
        fixture.addr,
        action["href"].as_str().unwrap()
    );
    let etag = action["etag"].as_str().unwrap();
    let body = edit(action, 4321);

    // Even when the global policy permits unconditional config edits, this mode does not.
    for (index, header) in [None, Some("*"), Some("W/\"anything\"")]
        .into_iter()
        .enumerate()
    {
        let mut request = client
            .put(&endpoint)
            .header("Idempotency-Key", format!("instance-invalid-{index}"))
            .header("Content-Type", "application/json")
            .body(body.clone());
        if let Some(header) = header {
            request = request.header("If-Match", header);
        }
        let response = request.send().await.unwrap();
        assert_eq!(
            response.status(),
            if header.is_none() {
                StatusCode::PRECONDITION_REQUIRED
            } else {
                StatusCode::BAD_REQUEST
            }
        );
        assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    }
    let duplicate = client
        .put(&endpoint)
        .header("If-Match", "\"stale\"")
        .header("If-Match", etag)
        .header("Idempotency-Key", "instance-duplicate-precondition")
        .header("Content-Type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    let missing_key = client
        .put(&endpoint)
        .header("If-Match", etag)
        .header("Content-Type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(missing_key.status(), StatusCode::BAD_REQUEST);
    assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    let stored = fixture.overlay.read_bytes_async().await.unwrap();
    // The Store is a protected boot instance (BUSBAR-8105): every changed Store input is refused,
    // whatever the value; nothing is persisted and nothing is installed.
    let first = client
        .put(&endpoint)
        .header("If-Match", etag)
        .header("Idempotency-Key", "instance-refused")
        .header("Content-Type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    let first_status = first.status();
    let first_etag = first.headers().get("etag").cloned();
    let first_bytes = first.bytes().await.unwrap();
    let first_text = String::from_utf8_lossy(&first_bytes);
    assert_eq!(
        first_status,
        StatusCode::BAD_REQUEST,
        "instance edit: {first_text}"
    );
    // The operator log names the protected input (root/boot/inputs.rs); the public answer of a
    // document edit stays generic (busbar-core-admin v1/json/config_document.rs).
    assert!(
        first_text.contains("BUSBAR-8105")
            && first_text.contains("patched configuration failed runtime validation"),
        "the refusal is the runtime-validation refusal: {first_text}"
    );
    assert!(!first_text.contains("application.store"));
    assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    assert_eq!(
        fixture.overlay.read_bytes_async().await.unwrap(),
        stored,
        "the refused edit leaves the overlay bytes unchanged"
    );
    assert_eq!(
        std::fs::read(&fixture.config_path).unwrap(),
        serde_json::to_vec_pretty(&fixture.document).unwrap(),
        "the operator source remains intact"
    );

    // The refusal is the retained outcome of its key: the same key and bytes replay it exactly.
    let replay = client
        .put(&endpoint)
        .header("If-Match", etag)
        .header("Idempotency-Key", "instance-refused")
        .header("Content-Type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(replay.headers().get("etag").cloned(), first_etag);
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    assert_eq!(replay.bytes().await.unwrap(), first_bytes);
    assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    // Other bytes under the same key are an idempotency mismatch.
    let mismatched = client
        .put(&endpoint)
        .header("If-Match", etag)
        .header("Idempotency-Key", "instance-refused")
        .header("Content-Type", "application/json")
        .body(edit(action, 4322))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatched.status(), StatusCode::CONFLICT);
    assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    // A fresh key with another value is refused the same way.
    let changed = client
        .put(&endpoint)
        .header("If-Match", etag)
        .header("Idempotency-Key", "instance-refused-other")
        .header("Content-Type", "application/json")
        .body(edit(action, 4322))
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status(), StatusCode::BAD_REQUEST);
    assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    assert_eq!(fixture.overlay.read_bytes_async().await.unwrap(), stored);
    let after = describe(&fixture).await;
    assert_eq!(
        after["etag"], description["etag"],
        "a refused edit leaves discovery unchanged"
    );
    assert_eq!(after["actions"][0]["etag"], etag);
    println!("{WITNESS}");
}

#[tokio::test]
async fn instance_settings_cannot_overwrite_a_higher_priority_typed_overlay() {
    const CHILD: &str = "BUSBAR_INSTANCE_SETTINGS_PRECEDENCE_CHILD";
    const WITNESS: &str = "instance settings precedence refusal completed";
    if super::config_document_patch::ran_in_child(CHILD, WITNESS) {
        return;
    }
    let fixture = super::config_document_patch::durable_admin("instance-settings-precedence").await;
    let client = crate::root::test_plugins::operator_client();
    let endpoint = format!("http://{}/api/v1/admin/config/settings", fixture.addr);
    let before = describe(&fixture).await;
    let typed = client
        .put(&endpoint)
        .header("If-Match", before["actions"][0]["etag"].as_str().unwrap())
        .json(&json!({"store":fixture.document["store"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(typed.status(), StatusCode::OK);
    let description = describe(&fixture).await;
    let action = &description["actions"][0];
    let installed = fixture.handle.load();
    let stored = fixture
        .overlay
        .read_required_async()
        .await
        .unwrap()
        .unwrap();
    assert!(stored.root.as_ref().unwrap().store.is_some());
    let response = client
        .put(&endpoint)
        .header("If-Match", action["etag"].as_str().unwrap())
        .header("Idempotency-Key", "instance-shadowed")
        .header("Content-Type", "application/json")
        .body(edit(action, 4321))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(std::sync::Arc::ptr_eq(&installed, &fixture.handle.load()));
    let after = fixture
        .overlay
        .read_required_async()
        .await
        .unwrap()
        .unwrap();
    assert!(after.document_patch.is_none());
    assert!(after.root.as_ref().unwrap().store.is_some());
    println!("{WITNESS}");
}

#[tokio::test]
async fn instance_settings_refuses_target_confusion_and_source_drift_without_store_change() {
    const CHILD: &str = "BUSBAR_INSTANCE_SETTINGS_SOURCE_CHILD";
    const WITNESS: &str = "instance settings source refusals completed";
    if super::config_document_patch::ran_in_child(CHILD, WITNESS) {
        return;
    }
    let fixture = super::config_document_patch::durable_admin("instance-settings-source").await;
    let client = crate::root::test_plugins::operator_client();
    let description = describe(&fixture).await;
    let action = &description["actions"][0];
    let endpoint = format!("http://{}/api/v1/admin/config/settings", fixture.addr);
    let before = fixture.handle.load();
    for (index, (field, value)) in [
        ("kind", "core"),
        ("id", "other-store"),
        ("target_revision", "invalid-schema-revision"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut body: Value = serde_json::from_str(&edit(action, 4321)).unwrap();
        body["instance_edit"][field] = json!(value);
        let response = client
            .put(&endpoint)
            .header("If-Match", action["etag"].as_str().unwrap())
            .header("Idempotency-Key", format!("instance-target-{index}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(!response.status().is_success());
        assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    }
    let mut changed = fixture.document.clone();
    changed["store"]["settings"]["lock_wait_ms"] = json!(9876);
    std::fs::write(&fixture.config_path, serde_json::to_vec(&changed).unwrap()).unwrap();
    let response = client
        .put(&endpoint)
        .header("If-Match", action["etag"].as_str().unwrap())
        .header("Idempotency-Key", "instance-source-drift")
        .header("Content-Type", "application/json")
        .body(edit(action, 4321))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(std::sync::Arc::ptr_eq(&before, &fixture.handle.load()));
    assert!(fixture
        .overlay
        .read_required_async()
        .await
        .unwrap()
        .is_none_or(|doc| doc.document_patch.is_none()));
    println!("{WITNESS}");
}
