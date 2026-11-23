// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use std::collections::HashSet;
use std::sync::Arc;

use busbar_contract::json;
use busbar_contract::persistence::*;
use std::sync::atomic::{AtomicBool, Ordering};
struct OverlayWriteOutage {
    actual: Arc<dyn PersistenceBackend>,
    armed: AtomicBool,
    failures: std::sync::atomic::AtomicUsize,
}
impl PersistenceBackend for OverlayWriteOutage {
    fn info(&self) -> BackendInfo {
        self.actual.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.actual.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.actual.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.actual.scan(request)
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            let overlay = candidate.candidate().mutations.iter().any(|mutation| {
                let key = match mutation {
                    Mutation::Put { address, .. } | Mutation::Delete(address) => &address.key,
                    Mutation::DeleteRange { prefix, .. } => prefix,
                };
                key.windows(b"busbar.config.overlay.v1".len())
                    .any(|part| part == b"busbar.config.overlay.v1")
            });
            if overlay && self.armed.load(Ordering::SeqCst) {
                self.failures.fetch_add(1, Ordering::SeqCst);
                return Err(Failure::Refused);
            }
            self.actual.commit(candidate, key).await
        })
    }
}

#[tokio::test]
async fn test_admin_v1_config_settings_persist_failure_does_not_install_limits() {
    const CHILD: &str = "BUSBAR_ADMIN_PERSIST_8E706DEE46E0";
    const WITNESS: &str = "actual root case test_admin_v1_config_settings_persist_failure_does_not_install_limits completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_persist_failure_does_not_install_limits-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let dir = directory.clone();
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential")
        .expect("write actual provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(&providers_path, json::to_vec_pretty(&definitions).unwrap()).unwrap();
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let read = crate::root::boot::axis_test_read(&plugin_config);
    let mut deploy = busbar_kernel::config::deploy_from_deserializer(&document, read.grammar())
        .expect("the actual admin deployment parses");
    read.attach(&mut deploy)
        .expect("the document was parsed under the admitted read");
    let config = busbar_kernel::config::resolve(&deploy, &definitions)
        .expect("the actual admin deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Fixture {
        backend: anchor,
        rules,
        owners: _owners,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store opens the configuration authority");
    let outage = Arc::new(OverlayWriteOutage {
        actual: anchor,
        armed: AtomicBool::new(false),
        failures: std::sync::atomic::AtomicUsize::new(0),
    });
    let anchor = crate::root::real_store::core_over(outage.clone()).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional configuration records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay),
        HashSet::new(),
        HashSet::new(),
        (Some(config_path.clone()), Some(providers_path)),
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
        app.store.record_hard_down_all_cells(
            0,
            "tripped before configuration change",
            busbar_kernel::store::now()
        ),
        "the actual destination-wide failure trips the configured m0 lane"
    );
    let app = crate::root::real_store::hydrated(Arc::new(app)).await;
    outage.armed.store(true, Ordering::SeqCst);
    let router = busbar_kernel::build_router(app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let before = busbar_kernel::config::limits::installed();

    let rejected_cap: usize = 7_654_321;
    let put = reqwest::Client::new()
        .put(format!("http://{addr}/api/v1/admin/config/settings"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({ "limits": { "request_body_max_bytes": rejected_cap } }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        put.status().as_u16(),
        400,
        "the Store refusal must fail the persist step: {:?}",
        put.text().await
    );

    let after = busbar_kernel::config::limits::installed();
    assert_ne!(
        after.as_ref().map(|l| l.request_body_max_bytes),
        Some(rejected_cap),
        "a persist failure must leave the REJECTED config's limits uninstalled — the response just \
         claimed nothing was changed, and these are process-wide values the old (still-serving) App \
         reads through"
    );
    assert_eq!(
        after.map(|l| l.request_body_max_bytes),
        before.map(|l| l.request_body_max_bytes),
        "the limits installed before the rejected apply are the ones still installed after it"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        outage.failures.load(Ordering::SeqCst) > 0,
        "the rejection must cross the planted real Store overlay write failure"
    );
    let _ = handle.await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_persist_failure_does_not_rotate_gov_credentials() {
    const CHILD: &str = "BUSBAR_ADMIN_PERSIST_5FD5D7D51822";
    const WITNESS: &str = "actual root case test_admin_v1_config_settings_persist_failure_does_not_rotate_gov_credentials completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store("test_admin_v1_config_settings_persist_failure_does_not_rotate_gov_credentials-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let token_path = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&token_path, "admintok-v1").expect("write the test operator input");
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&token_path) },
    });
    let dir = directory.clone();
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential")
        .expect("write actual provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(&providers_path, json::to_vec_pretty(&definitions).unwrap()).unwrap();
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &definitions)
        .expect("the actual admin deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let crate::root::min3_boot::fixture::Fixture {
        backend: anchor,
        rules,
        owners: _owners,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store opens the configuration authority");
    let outage = Arc::new(OverlayWriteOutage {
        actual: anchor,
        armed: AtomicBool::new(false),
        failures: std::sync::atomic::AtomicUsize::new(0),
    });
    let anchor = crate::root::real_store::core_over(outage.clone()).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional configuration records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay),
        HashSet::new(),
        HashSet::new(),
        (Some(config_path.clone()), Some(providers_path)),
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
        app.store.record_hard_down_all_cells(
            0,
            "tripped before configuration change",
            busbar_kernel::store::now()
        ),
        "the actual destination-wide failure trips the configured m0 lane"
    );
    let app = crate::root::real_store::hydrated(Arc::new(app)).await;
    outage.armed.store(true, Ordering::SeqCst);
    let governance = app
        .governance
        .clone()
        .expect("the serving governance authority");
    let before_signing = governance
        .sign_engine_identity(b"persist failure credential witness")
        .expect("the original signing key is installed");
    let router = busbar_kernel::build_router(app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    std::fs::write(&signing_key, hex::encode([10u8; 32])).unwrap();

    let client = reqwest::Client::new();
    let put = client
        .put(format!("http://{addr}/api/v1/admin/config/settings"))
        .header("authorization", "Bearer admintok-v1")
        .header("content-type", "application/json")
        .body(json::json!({ "routing": { "default_policy_timeout_ms": 42 } }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        put.status().as_u16(),
        400,
        "the Store refusal must fail the persist step: {:?}",
        put.text().await
    );

    assert_eq!(
        governance.sign_engine_identity(b"persist failure credential witness"),
        Some(before_signing),
        "a failed persist must preserve the serving governance signing key"
    );
    let still_authorized = client
        .get(format!("http://{addr}/api/v1/admin/config/settings"))
        .header("authorization", "Bearer admintok-v1")
        .send()
        .await
        .unwrap();
    assert_eq!(
        still_authorized.status().as_u16(),
        200,
        "the original operator credential remains authorized after the rejected apply"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        outage.failures.load(Ordering::SeqCst) > 0,
        "the rejection must cross the planted real Store overlay write failure"
    );
    let _ = handle.await;
    println!("{WITNESS}");
}
