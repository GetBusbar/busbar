// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::{json, persistence::*, Secret};
use busbar_core_admin::v1::contract::AdminError;
use busbar_kernel::config::transaction::config_transaction;
use busbar_kernel::persistence::scoped::ScopedStore;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn apply_refuses_unrecoverable_store_overlay_before_replacing_security_state() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_FAILURE_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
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
            .expect("the test runner names its test thread")
            .to_string();
        for failure in ["read", "corrupt", "newer"] {
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CHILD, failure)
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .expect("start the isolated actual-root test"),
            );
            let until = Instant::now() + Duration::from_secs(60);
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
                    if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output) {
                        break;
                    }
                    assert!(
                        status.success()
                            && output.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
                        "the actual-root usage witness failed: {status}: {output}"
                    );
                    assert!(
                        output.contains(&format!("{WITNESS} {failure}")),
                        "the exact child did not complete its assertions: {output}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "the actual-root usage witness timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let selected = std::env::var(CHILD).expect("exact overlay failure scenario");
    assert!(matches!(selected.as_str(), "read" | "corrupt" | "newer"));
    for failure in ["read", "corrupt", "newer"]
        .into_iter()
        .filter(|failure| *failure == selected)
    {
        let served = faulted_admin(Some(json::json!({"security_team": {}})), false, |app| {
            app.hook_registry.insert(
                "security_gate".into(),
                json::from_value(&json::json!({
                    "kind": "gate", "module": "test-hook", "global": true,
                }))
                .unwrap(),
            );
        })
        .await;
        let calls = overlay_scope(served.core.clone());
        let faults = served.faults.clone();
        let overlay = served.overlay.clone();
        let handle = served.handle.clone();
        let document = served.document.clone();
        let addr = served.addr;
        let client = crate::root::test_plugins::operator_client();
        let before = handle.load();
        match failure {
            "read" => faults.fail_reads.store(true, Ordering::SeqCst),
            "corrupt" => {
                calls
                    .put(
                        "busbar.config.overlay.v1",
                        b"head",
                        Secret::new(b"{ not json".to_vec()),
                    )
                    .await
                    .unwrap();
            }
            "newer" => {
                let doc = busbar_kernel::config::overlay::OverlayDoc {
                    version: busbar_kernel::config::overlay::OVERLAY_VERSION + 1,
                    ..Default::default()
                };
                busbar_kernel::config::overlay::write_async(&overlay, &doc)
                    .await
                    .unwrap();

                let schema = "busbar.config.overlay.v1";
                let raw = calls.get(schema, b"head").await.unwrap().unwrap();
                let mut head = json::parse_value(raw.expose(&busbar_kernel::seal::lend())).unwrap();
                let generation: [u8; 16] = json::from_value(&head["generation"]).unwrap();
                let bytes = json::to_vec(&doc.authoring(&busbar_kernel::seal::acquire())).unwrap();
                assert!(bytes.len() <= busbar_contract::bounded::MAX_RECORD_BYTES);
                let mut chunk = b"chunk:".to_vec();
                chunk.extend_from_slice(&generation);
                chunk.extend_from_slice(&0_u64.to_be_bytes());
                calls
                    .put(schema, &chunk, Secret::new(bytes.clone()))
                    .await
                    .unwrap();
                head["length"] = json::json!(bytes.len());
                let digest: [u8; 32] = busbar_contract::crypto::sha256(&bytes);
                head["digest"] = json::json!(digest);
                calls
                    .put(schema, b"head", Secret::new(json::to_vec(&head).unwrap()))
                    .await
                    .unwrap();
                assert!(matches!(
                    busbar_kernel::config::overlay::read_state_async(&overlay).await,
                    busbar_kernel::config::overlay::OverlayReadState::VersionTooNew(_)
                ));
            }
            _ => unreachable!(),
        }
        let response = client
            .post(format!("http://{addr}/api/v1/admin/config/apply"))
            .json(&json::json!({"config": document}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400, "{failure}");
        let after = handle.load();
        assert!(Arc::ptr_eq(&after, &before), "{failure} must not swap");
        assert!(after.hook_registry.contains_key("security_gate"));
        assert!(after.groups_registry.contains_key("security_team"));
        assert_eq!(after.config_version, before.config_version);
        served.server.abort();
    }
    println!("{WITNESS} {selected}");
}
#[tokio::test]
async fn reload_refuses_a_store_read_failure_and_preserves_the_running_generation() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_FAILURE_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");

    let served = faulted_admin(Some(json::json!({"persisted_team": {}})), true, |_| {}).await;
    let dir = served.directory.clone();
    let faults = served.faults.clone();
    let handle = served.handle.clone();
    let addr = served.addr;
    let client = crate::root::test_plugins::operator_client();
    let before = handle.load();
    faults.fail_reads.store(true, Ordering::SeqCst);
    let response = client
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400);
    assert!(Arc::ptr_eq(&handle.load(), &before));
    assert!(handle.load().groups_registry.contains_key("persisted_team"));
    served.server.abort();
    drop(served);
    let _ = std::fs::remove_dir_all(dir);
    println!("{WITNESS}");
}
#[tokio::test]
async fn group_creation_refuses_store_failure_and_unknown_commit() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_FAILURE_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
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
            .expect("the test runner names its test thread")
            .to_string();
        for failure in ["false", "true"] {
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CHILD, failure)
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .expect("start the isolated actual-root test"),
            );
            let until = Instant::now() + Duration::from_secs(60);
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
                    if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output) {
                        break;
                    }
                    assert!(
                        status.success()
                            && output.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
                        "the actual-root usage witness failed: {status}: {output}"
                    );
                    assert!(
                        output.contains(&format!("{WITNESS} {failure}")),
                        "the exact child did not complete its assertions: {output}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "the actual-root usage witness timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let selected = std::env::var(CHILD).expect("exact overlay failure scenario");
    assert!(matches!(selected.as_str(), "false" | "true"));
    for unknown in [false, true]
        .into_iter()
        .filter(|unknown| unknown.to_string() == selected)
    {
        let served = faulted_admin(None, true, |_| {}).await;
        let faults = served.faults.clone();
        let overlay = served.overlay.clone();
        let handle = served.handle.clone();
        let addr = served.addr;
        let client = crate::root::test_plugins::operator_client();
        let before = handle.load();
        if unknown {
            faults.lose_reply.store(true, Ordering::SeqCst);
        } else {
            faults.fail_writes.store(true, Ordering::SeqCst);
        }
        let response = client
            .post(format!("http://{addr}/api/v1/admin/groups"))
            .json(&json::json!({"name": "candidate_team", "config": {}}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400, "unknown={unknown}");
        let body = response.bytes().await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("not confirmed"), "{body}");
        assert!(!body.contains("nothing was changed"), "{body}");
        let after = handle.load();
        assert!(Arc::ptr_eq(&after, &before));
        assert!(!after.groups_registry.contains_key("candidate_team"));
        faults.fail_reads.store(false, Ordering::SeqCst);
        let durable = overlay.read_required_async().await.unwrap();
        assert_eq!(
            durable.is_some_and(|doc| doc.groups.contains_key("candidate_team")),
            unknown,
            "only the unknown-outcome case applied the Store write"
        );
        served.server.abort();
    }
    println!("{WITNESS} {selected}");
}
#[tokio::test]
async fn settings_preserves_a_large_store_overlay_across_reload() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_FAILURE_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let served = faulted_admin(None, true, |_| {}).await;
    let dir = served.directory.clone();
    let overlay = served.overlay.clone();
    let rules = served.rules.clone();
    let addr = served.addr;
    let _client = crate::root::test_plugins::operator_client();
    let groups: std::collections::BTreeMap<String, busbar_kernel::config::GroupCfg> = (0..32)
        .map(|index| (format!("persisted-team-{index:04}"), Default::default()))
        .collect();
    busbar_kernel::config::overlay::write_async(
        &overlay,
        &busbar_kernel::config::overlay::OverlayDoc {
            groups: groups.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let response = crate::root::test_plugins::operator_client()
        .put(format!("http://{addr}/api/v1/admin/config/settings"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"routing": {"default_policy_timeout_ms": 31}}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        200,
        "{:?}",
        response.text().await
    );
    let loaded = busbar_kernel::load_config_from_disk_with_store(
        &dir.join("config.yaml"),
        Some(&dir.join("providers.yaml")),
        false,
        busbar_kernel::config::EnvSubst::Strict,
        rules.as_ref(),
        Some(overlay.clone()),
    )
    .await
    .unwrap();
    let doc = loaded.overlay_doc.unwrap();
    assert_eq!(
        doc.root
            .unwrap()
            .routing
            .and_then(|r| r.default_policy_timeout_ms),
        Some(31)
    );
    assert_eq!(
        json::to_value(&doc.groups).unwrap(),
        json::to_value(&groups).unwrap()
    );
    assert!(
        overlay
            .read_bytes_async()
            .await
            .unwrap()
            .expect("actual stored overlay bytes")
            .len()
            > busbar_contract::bounded::MAX_RECORD_BYTES
    );
    served.server.abort();
    drop(served);
    let _ = std::fs::remove_dir_all(dir);
    println!("{WITNESS}");
}
#[tokio::test]
async fn unknown_settings_receipt_requires_successful_reload_before_new_mutation() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_FAILURE_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let served = faulted_admin(None, true, |_| {}).await;
    let dir = served.directory.clone();
    let config_path = dir.join("config.yaml");
    let original_config = std::fs::read(&config_path).unwrap();
    let document = served.document.clone();
    let faults = served.faults.clone();
    let overlay = served.overlay.clone();
    let handle = served.handle.clone();
    let addr = served.addr;
    let client = crate::root::test_plugins::operator_client();
    let before = handle.load();
    faults.lose_reply.store(true, Ordering::SeqCst);
    let put = |fee| {
        let client = client.clone();
        async move {
            client
                .put(format!("http://{addr}/api/v1/admin/config/settings"))
                .json(&json::json!({"routing": {"default_policy_timeout_ms": fee}}))
                .send()
                .await
                .unwrap()
        }
    };
    assert_eq!(put(17).await.status().as_u16(), 400);
    assert!(Arc::ptr_eq(&handle.load(), &before));
    assert_eq!(
        overlay
            .read_required_async()
            .await
            .unwrap()
            .unwrap()
            .root
            .unwrap()
            .routing
            .and_then(|r| r.default_policy_timeout_ms),
        Some(17),
        "the Store applied the candidate before its reply was lost"
    );

    assert_eq!(put(29).await.status().as_u16(), 400);
    assert!(Arc::ptr_eq(&handle.load(), &before));
    let candidates = faults.requests.lock().unwrap().clone();
    assert_eq!(candidates.len(), 2);
    assert_eq!(
        candidates[0].candidate().id.operation,
        candidates[1].candidate().id.operation
    );
    assert_eq!(candidates[0].fingerprint(), candidates[1].fingerprint());

    let mut invalid = document.clone();
    invalid["groups"] = json::json!({"broken": {"parent": "missing"}});
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(&invalid).unwrap(),
    )
    .unwrap();
    let failed = client
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status().as_u16(), 400);
    assert!(Arc::ptr_eq(&handle.load(), &before));
    let group = client
        .post(format!("http://{addr}/api/v1/admin/groups"))
        .json(&json::json!({"name": "after_failed_reload", "config": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(group.status().as_u16(), 400);
    assert!(Arc::ptr_eq(&handle.load(), &before));
    assert_eq!(
        faults.requests.lock().unwrap().clone().len(),
        2,
        "quarantine admits no new candidate"
    );

    std::fs::write(&config_path, original_config).unwrap();
    let reset = client
        .delete(format!("http://{addr}/api/v1/admin/overlay/root"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        reset.status().as_u16(),
        400,
        "a reset rebuild also retains quarantine"
    );
    assert!(Arc::ptr_eq(&handle.load(), &before));
    assert_eq!(faults.requests.lock().unwrap().clone().len(), 2);

    let reloaded = client
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .send()
        .await
        .unwrap();
    assert_eq!(reloaded.status().as_u16(), 200);
    let recovered = handle.load();
    assert!(!Arc::ptr_eq(&recovered, &before));
    assert_eq!(
        recovered
            .overlay_path
            .as_ref()
            .unwrap()
            .read_required_async()
            .await
            .unwrap()
            .unwrap()
            .root
            .unwrap()
            .routing
            .and_then(|r| r.default_policy_timeout_ms),
        Some(17),
        "reload publishes the recovered Store generation"
    );
    assert_eq!(
        put(41).await.status().as_u16(),
        200,
        "the published fresh carrier can mutate"
    );
    assert_eq!(
        overlay
            .read_required_async()
            .await
            .unwrap()
            .unwrap()
            .root
            .unwrap()
            .routing
            .and_then(|r| r.default_policy_timeout_ms),
        Some(41),
        "the new mutation persists to the same configured Store"
    );
    assert!(
        busbar_kernel::config::overlay::persist_root_async(
            Some(&overlay),
            &busbar_kernel::config::overlay::RootSettings::default(),
        )
        .await
        .is_err(),
        "publishing a new carrier never clears the old generation's quarantine"
    );
    served.server.abort();
    drop(served);
    let _ = std::fs::remove_dir_all(dir);
    println!("{WITNESS}");
}
#[tokio::test]
async fn an_unknown_store_overlay_commit_never_swaps_or_claims_success() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_TRANSACTION_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-store-overlay");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator = crate::root::test_plugins::bind_operator();
    let mut document = json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Fixture {
        backend: actual,
        rules,
        owners: _owners,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("actual native Store opens");
    let faults = OverlayFaults::new(actual);
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let (mut app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(core.clone()),
        false,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("native rate history boots before activation");
    limits
        .keep()
        .await
        .expect("the booted actual rates and limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }

    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(core.clone())
        .expect("actual Store overlay");
    app.overlay_path = Some(overlay.clone());
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(
        crate::root::real_store::hydrated(Arc::new(app)).await,
    ));
    let before = handle.load();
    faults.lose_reply.store(true, Ordering::SeqCst);
    let commit = || {
        let overlay = overlay.clone();
        config_transaction::<_, _, AdminError>(&handle, move |txn| {
            let mut next = (**txn.app()).clone();
            next.config_version = next.config_version.wrapping_add(1);
            Ok(txn.commit_async(
                Arc::new(next),
                async move {
                    busbar_kernel::config::overlay::persist_root_async(
                        Some(&overlay),
                        &busbar_kernel::config::overlay::RootSettings {
                            routing: Some(busbar_kernel::config::patch::RoutingPatch {
                                default_policy_timeout_ms: Some(17),
                            }),
                            ..Default::default()
                        },
                    )
                    .await
                },
                (),
            ))
        })
    };
    assert!(
        commit().await.is_err(),
        "a lost receipt cannot report success"
    );
    assert!(
        Arc::ptr_eq(&handle.load(), &before),
        "unknown means no swap"
    );
    assert_eq!(
        overlay
            .read_required_async()
            .await
            .unwrap()
            .unwrap()
            .root
            .unwrap()
            .routing
            .and_then(|r| r.default_policy_timeout_ms),
        Some(17),
        "this exercises an applied write whose reply was lost"
    );
    assert!(
        commit().await.is_err(),
        "resolving a prior receipt requires reload"
    );
    assert!(Arc::ptr_eq(&handle.load(), &before));
    let candidates = faults.requests.lock().unwrap().clone();
    assert_eq!(candidates.len(), 2, "one write and its exact replay");
    assert_eq!(
        candidates[0].candidate().id.operation,
        candidates[1].candidate().id.operation
    );
    assert_eq!(candidates[0].fingerprint(), candidates[1].fingerprint());
    println!("{WITNESS}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_store_overlay_persist_finishes_before_releasing_the_domain() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_TRANSACTION_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-store-overlay");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator = crate::root::test_plugins::bind_operator();
    let mut document = json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Fixture {
        backend: actual,
        rules,
        owners: _owners,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("actual native Store opens");
    let faults = OverlayFaults::new(actual);
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let (mut app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(core.clone()),
        false,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("native rate history boots before activation");
    limits
        .keep()
        .await
        .expect("the booted actual rates and limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }

    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(core.clone())
        .expect("actual Store overlay");
    app.overlay_path = Some(overlay.clone());
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(
        crate::root::real_store::hydrated(Arc::new(app)).await,
    ));
    let before = handle.load().config_version;
    let barrier = Arc::new(tokio::sync::Notify::new());
    *faults.block_read.lock().unwrap() = Some(barrier.clone());
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let victim = {
        let handle = handle.clone();
        let backend = overlay.clone();
        tokio::spawn(async move {
            config_transaction::<_, _, AdminError>(&handle, move |txn| {
                let mut next = (**txn.app()).clone();
                next.config_version = next.config_version.wrapping_add(1);
                Ok(txn.commit_async(
                    Arc::new(next),
                    async move {
                        entered_tx.send(()).unwrap();
                        busbar_kernel::config::overlay::persist_root_async(
                            Some(&backend),
                            &busbar_kernel::config::overlay::RootSettings {
                                routing: Some(busbar_kernel::config::patch::RoutingPatch {
                                    default_policy_timeout_ms: Some(23),
                                }),
                                ..Default::default()
                            },
                        )
                        .await
                    },
                    (),
                ))
            })
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .unwrap()
        .unwrap();
    victim.abort();
    assert!(victim.await.is_err());
    let domain_held = tokio::time::timeout(
        Duration::from_millis(100),
        config_transaction::<_, _, AdminError>(&handle, |txn| Ok(txn.done(()))),
    )
    .await
    .is_err();
    let version_while_blocked = handle.load().config_version;

    barrier.notify_one();
    assert!(
        domain_held,
        "the cancelled caller's Store operation still owns the domain"
    );
    assert_eq!(version_while_blocked, before);
    tokio::time::timeout(
        Duration::from_secs(10),
        config_transaction::<_, _, AdminError>(&handle, |txn| Ok(txn.done(()))),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(handle.load().config_version, before + 1);
    assert_eq!(
        overlay
            .read_required_async()
            .await
            .unwrap()
            .unwrap()
            .root
            .unwrap()
            .routing
            .and_then(|r| r.default_policy_timeout_ms),
        Some(23),
        "the Store persistence completed before the generation became live"
    );
    println!("{WITNESS}");
}

/// One served actual root whose configuration overlay is written through [`OverlayFaults`].
struct FaultedAdmin {
    /// The `admin_listen` native listener every operator request goes to.
    addr: std::net::SocketAddr,
    /// The admin listener's serving task.
    server: tokio::task::JoinHandle<()>,
    handle: Arc<busbar_kernel::state::AppHandle>,
    /// The served App's root rules (the deployment's native reader and candidate factory).
    rules: Arc<dyn busbar_kernel::appbuild::RootRules>,
    /// The Store the overlay is written to, over `faults`.
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
    overlay: Arc<busbar_kernel::config::overlay::OverlayStore>,
    faults: Arc<OverlayFaults>,
    directory: std::path::PathBuf,
    document: json::Value,
    _kept: crate::distribution::rig::native_admin::Kept,
}

/// The actual root over the actual Store staged in a fresh scratch directory, booted in the
/// production order and served on its native listeners (`native_admin`), so every operator
/// request is judged by the native admin authority (a bare `axum::serve` has none: 401).
///
/// `groups` is the document's `groups:` section, if any. With `files`, the document and an empty
/// provider catalog are written as the `config.yaml` and `providers.yaml` the App was started
/// from. `edit` shapes the built boot App before it is served.
///
/// The configuration overlay is written through [`OverlayFaults`], a fault-injecting backend over
/// a Store of its own: the deployment's Store is opened inside the boot walk, where no test may
/// wrap it. The App is built over no overlay and then carries that one, as the original fixture's
/// App did (`App::overlay_path` is the only place a build keeps it); every reload reopens that same
/// Store (`OverlayStore::reopen_for_reload_async`), so each fault reaches every overlay read and
/// publication the admin plane makes.
async fn faulted_admin(
    groups: Option<json::Value>,
    files: bool,
    edit: impl FnOnce(&mut busbar_kernel::state::App) + 'static,
) -> FaultedAdmin {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-store-overlay");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let plugin_config = plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    // The data chain is the deliberate anonymous posture the native boot asks for (an empty chain
    // is refused): admin requests are judged by `admin_auth` alone. The document states it, so a
    // reload or apply reads the very document that serves.
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    if let Some(groups) = groups {
        document["groups"] = groups;
    }
    document["plugins"] = plugins::config_document(&plugin_config);
    let serving =
        crate::distribution::rig::native_admin::AdminServing::new(document.clone(), plugin_config)
            .without_overlay()
            .edit(edit);
    let serving = if files {
        let config_path = directory.join("config.yaml");
        let providers_path = directory.join("providers.yaml");
        std::fs::write(
            &config_path,
            busbar_contract::yaml::to_string(&document).unwrap(),
        )
        .unwrap();
        std::fs::write(&providers_path, "{}\n").unwrap();
        serving.edit(move |app| {
            app.config_path = Some(config_path);
            app.providers_path = Some(providers_path);
        })
    } else {
        serving
    };
    let faults = OverlayFaults::new(crate::root::real_store::native_backend().await);
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(core.clone())
        .expect("actual Store overlay");
    let carried = overlay.clone();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        serving.edit(move |app| app.overlay_path = Some(carried)),
    )
    .await;
    let served = prepared.serve(app).await;
    let rules = Arc::clone(&served.current().root_rules);
    let handle = Arc::clone(served.handle());
    let (addr, server, kept) = served.into_parts();
    FaultedAdmin {
        addr,
        server,
        handle,
        rules,
        core,
        overlay,
        faults,
        directory,
        document,
        _kept: kept,
    }
}

fn overlay_scope(core: Arc<busbar_kernel::persistence::facade::CoreStore>) -> ScopedStore {
    ScopedStore::host_private(
        core,
        "busbar.config.overlay",
        ["busbar.config.overlay.v1".to_string()],
    )
    .unwrap()
}

struct OverlayFaults {
    inner: Arc<dyn PersistenceBackend>,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
    lose_reply: AtomicBool,
    block_read: std::sync::Mutex<Option<Arc<tokio::sync::Notify>>>,
    requests: std::sync::Mutex<Vec<PreparedCandidate>>,
}
impl OverlayFaults {
    fn new(inner: Arc<dyn PersistenceBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_reads: AtomicBool::new(false),
            fail_writes: AtomicBool::new(false),
            lose_reply: AtomicBool::new(false),
            block_read: Default::default(),
            requests: Default::default(),
        })
    }
}
impl PersistenceBackend for OverlayFaults {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            let schema = b"busbar.config.overlay.v1";
            let overlay = request.addresses.iter().any(|address| {
                address
                    .key
                    .windows(schema.len())
                    .any(|bytes| bytes == schema)
            });
            if overlay {
                if self.fail_reads.load(Ordering::SeqCst) {
                    return Err(Failure::Unavailable);
                }
                let block = self.block_read.lock().unwrap().take();
                if let Some(block) = block {
                    block.notified().await;
                }
            }
            self.inner.read(request).await
        })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            let schema = b"busbar.config.overlay.v1";
            let publication = candidate.candidate().mutations.iter().any(|mutation| matches!(mutation, Mutation::Put { address, .. } if address.key.ends_with(b"head") && address.key.windows(schema.len()).any(|bytes| bytes == schema)));
            if publication {
                self.requests.lock().unwrap().push(candidate.clone());
                if self.fail_writes.load(Ordering::SeqCst) {
                    return Err(Failure::Refused);
                }
            }
            let lose = publication && self.lose_reply.swap(false, Ordering::SeqCst);
            let result = self.inner.commit(candidate, key).await?;
            if lose {
                Err(Failure::Unknown)
            } else {
                Ok(result)
            }
        })
    }
}

/// Replace the stored overlay document with `bytes` (its head re-pointed at them, digest and
/// length included), as a Store holding an overlay this binary did not write would.
async fn store_overlay_bytes(served: &FaultedAdmin, bytes: &[u8]) {
    busbar_kernel::config::overlay::write_async(
        &served.overlay,
        &busbar_kernel::config::overlay::OverlayDoc::default(),
    )
    .await
    .unwrap();
    let calls = overlay_scope(served.core.clone());
    let schema = "busbar.config.overlay.v1";
    let raw = calls.get(schema, b"head").await.unwrap().unwrap();
    let mut head = json::parse_value(raw.expose(&busbar_kernel::seal::lend())).unwrap();
    let generation: [u8; 16] = json::from_value(&head["generation"]).unwrap();
    assert!(bytes.len() <= busbar_contract::bounded::MAX_RECORD_BYTES);
    let mut chunk = b"chunk:".to_vec();
    chunk.extend_from_slice(&generation);
    chunk.extend_from_slice(&0_u64.to_be_bytes());
    calls
        .put(schema, &chunk, Secret::new(bytes.to_vec()))
        .await
        .unwrap();
    head["length"] = json::json!(bytes.len());
    let digest: [u8; 32] = busbar_contract::crypto::sha256(bytes);
    head["digest"] = json::json!(digest);
    calls
        .put(schema, b"head", Secret::new(json::to_vec(&head).unwrap()))
        .await
        .unwrap();
}

/// `GET /config/settings` over the stored overlay `bytes`: the stored state the read saw, the
/// answer's `desired_status`, and every line the process logged.
async fn settings_read_over(
    bytes: &[u8],
) -> (
    busbar_kernel::config::overlay::OverlayReadState,
    String,
    String,
) {
    let logs = crate::distribution::rig::LogCapture::install_global();
    let served = faulted_admin(None, true, |_| {}).await;
    store_overlay_bytes(&served, bytes).await;
    let state = busbar_kernel::config::overlay::read_state_async(&served.overlay).await;
    let response = crate::root::test_plugins::operator_client()
        .get(format!(
            "http://{}/api/v1/admin/config/settings",
            served.addr
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let body = response.bytes().await.unwrap();
    let body = json::parse_value(&body).unwrap();
    let status = body["desired_status"]
        .as_str()
        .unwrap_or_else(|| panic!("the read states its overlay status: {body}"))
        .to_owned();
    served.server.abort();
    (state, status, logs.text())
}

/// BUSBAR-3017: a settings read over an unreadable Store overlay reports no root overrides with
/// `desired_status: unreadable` and logs the code with the endpoint.
#[tokio::test]
async fn err_busbar_3017_a_settings_read_over_an_unreadable_overlay_logs_the_code() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_SETTINGS_READ_CHILD";
    const WITNESS: &str = "settings read over an unreadable overlay assertions completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    let (state, status, text) = settings_read_over(b"[\"not an overlay document\"]").await;
    assert!(matches!(
        state,
        busbar_kernel::config::overlay::OverlayReadState::Unreadable
    ));
    assert_eq!(status, "unreadable");
    let banner = busbar_kernel::diagnostics::CONFIG_SETTINGS_OVERLAY_UNREADABLE
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the read carries {banner}: {text}"));
    assert!(line.contains("GET /config/settings"), "{line}");
    assert!(line.contains("unreadable/corrupt"), "{line}");
    println!("{WITNESS}");
}

/// BUSBAR-3018: a settings read over a Store overlay from a newer busbar reports no root
/// overrides with `desired_status: newer_version` and logs the code with the overlay's version.
#[tokio::test]
async fn err_busbar_3018_a_settings_read_over_a_newer_overlay_logs_the_code() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_SETTINGS_READ_CHILD";
    const WITNESS: &str = "settings read over a newer overlay assertions completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    let newer = busbar_kernel::config::overlay::OVERLAY_VERSION + 1;
    let bytes = json::to_vec(&json::json!({ "version": newer })).unwrap();
    let (state, status, text) = settings_read_over(&bytes).await;
    assert!(matches!(
        state,
        busbar_kernel::config::overlay::OverlayReadState::VersionTooNew(v) if v == newer
    ));
    assert_eq!(status, "newer_version");
    let banner = busbar_kernel::diagnostics::CONFIG_SETTINGS_OVERLAY_VERSION_TOO_NEW
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the read carries {banner}: {text}"));
    assert!(line.contains("GET /config/settings"), "{line}");
    assert!(line.contains(&format!("overlay_version={newer}")), "{line}");
    println!("{WITNESS}");
}

/// What `GET /config/settings` answered over an overlay the test spoiled, and what the process
/// logged while it answered: (status, body, log text).
async fn settings_read_over_a_spoiled_overlay(
    spoil: impl AsyncFnOnce(&ScopedStore, &Arc<busbar_kernel::config::overlay::OverlayStore>),
) -> (u16, json::Value, String) {
    let served = faulted_admin(None, true, |_| {}).await;
    let calls = overlay_scope(served.core.clone());
    let overlay = served.overlay.clone();
    let addr = served.addr;
    let client = crate::root::test_plugins::operator_client();
    let put = client
        .put(format!("http://{addr}/api/v1/admin/config/settings"))
        .json(&json::json!({"routing": {"default_policy_timeout_ms": 42}}))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status().as_u16(), 200, "{:?}", put.text().await);
    spoil(&calls, &overlay).await;
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    let response = client
        .get(format!("http://{addr}/api/v1/admin/config/settings"))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    drop(guard);
    let logged = crate::root::test_plugins::captured_text(&captured);
    served.server.abort();
    (status, body, logged)
}

/// BUSBAR-3017: a settings read over an overlay the Store cannot read answers no root overrides,
/// says so (`desired_status` unreadable) and logs one WARN diagnostic.
#[tokio::test]
async fn a_settings_read_over_an_unreadable_overlay_reports_no_overrides_and_logs_busbar_3017() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_FAILURE_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let (status, body, logged) = settings_read_over_a_spoiled_overlay(async |calls, _| {
        calls
            .put(
                "busbar.config.overlay.v1",
                b"head",
                Secret::new(b"{ not json".to_vec()),
            )
            .await
            .expect("the actual Store persists the corrupted head");
    })
    .await;
    assert_eq!(status, 200, "{body:?}");
    assert_eq!(body["desired_status"], "unreadable");
    assert!(
        body["settings"]["routing"].is_null(),
        "no root overrides are reported: {body:?}"
    );
    assert_eq!(
        logged.matches("BUSBAR-3017").count(),
        1,
        "exactly one BUSBAR-3017 line: {logged}"
    );
    assert!(logged.contains("WARN"), "{logged}");
    assert!(!logged.contains("BUSBAR-3018"), "{logged}");
    println!("{WITNESS}");
}

/// BUSBAR-3018: a settings read over an overlay a newer busbar wrote (version 4294967295) answers
/// no root overrides, says so (`desired_status` newer_version) and logs one WARN diagnostic
/// carrying the version.
#[tokio::test]
async fn a_settings_read_over_a_newer_overlay_reports_no_overrides_and_logs_busbar_3018() {
    const CHILD: &str = "BUSBAR_ADMIN_OVERLAY_FAILURE_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let (status, body, logged) = settings_read_over_a_spoiled_overlay(async |calls, overlay| {
        let doc = busbar_kernel::config::overlay::OverlayDoc {
            version: u32::MAX,
            ..Default::default()
        };
        busbar_kernel::config::overlay::write_async(overlay, &doc)
            .await
            .unwrap();
        let schema = "busbar.config.overlay.v1";
        let raw = calls.get(schema, b"head").await.unwrap().unwrap();
        let mut head = json::parse_value(raw.expose(&busbar_kernel::seal::lend())).unwrap();
        let generation: [u8; 16] = json::from_value(&head["generation"]).unwrap();
        let bytes = json::to_vec(&doc.authoring(&busbar_kernel::seal::acquire())).unwrap();
        let mut chunk = b"chunk:".to_vec();
        chunk.extend_from_slice(&generation);
        chunk.extend_from_slice(&0_u64.to_be_bytes());
        calls
            .put(schema, &chunk, Secret::new(bytes.clone()))
            .await
            .unwrap();
        head["length"] = json::json!(bytes.len());
        let digest: [u8; 32] = busbar_contract::crypto::sha256(&bytes);
        head["digest"] = json::json!(digest);
        calls
            .put(schema, b"head", Secret::new(json::to_vec(&head).unwrap()))
            .await
            .unwrap();
        assert!(matches!(
            busbar_kernel::config::overlay::read_state_async(overlay).await,
            busbar_kernel::config::overlay::OverlayReadState::VersionTooNew(u32::MAX)
        ));
    })
    .await;
    assert_eq!(status, 200, "{body:?}");
    assert_eq!(body["desired_status"], "newer_version");
    assert!(
        body["settings"]["routing"].is_null(),
        "no root overrides are reported: {body:?}"
    );
    assert_eq!(
        logged.matches("BUSBAR-3018").count(),
        1,
        "exactly one BUSBAR-3018 line: {logged}"
    );
    assert!(logged.contains("WARN"), "{logged}");
    assert!(logged.contains("overlay_version=4294967295"), "{logged}");
    assert!(!logged.contains("BUSBAR-3017"), "{logged}");
    println!("{WITNESS}");
}
