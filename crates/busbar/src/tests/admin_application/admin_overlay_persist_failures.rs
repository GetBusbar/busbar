// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;

use busbar_contract::json;
use busbar_contract::persistence::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The planted overlay-write failure: once armed, every configuration-overlay commit is refused.
struct OverlayOutage {
    armed: AtomicBool,
    failures: AtomicUsize,
}

/// The actual Store the deployment opens, its overlay writes refused while the outage is armed.
struct OverlayWriteOutage {
    actual: Arc<dyn PersistenceBackend>,
    outage: Arc<OverlayOutage>,
}

/// The deployment served in the production boot order (the native admin fixture: the admitted
/// read, its native candidate producer, the book and limits commit) over the actual Store behind
/// the overlay-write outage.
async fn serve_behind_outage(
    document: json::Value,
    directory: &std::path::Path,
    definitions: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
    config_path: std::path::PathBuf,
    providers_path: std::path::PathBuf,
) -> (
    crate::distribution::rig::native_admin::ServedAdmin,
    Arc<OverlayOutage>,
) {
    let outage = Arc::new(OverlayOutage {
        armed: AtomicBool::new(false),
        failures: AtomicUsize::new(0),
    });
    let planted = Arc::clone(&outage);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path), Some(providers_path))
        .decorate_store(move |actual| {
            Arc::new(OverlayWriteOutage {
                actual,
                outage: Arc::clone(&planted),
            }) as Arc<dyn PersistenceBackend>
        }),
    )
    .await;
    (served, outage)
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
            if overlay && self.outage.armed.load(Ordering::SeqCst) {
                self.outage.failures.fetch_add(1, Ordering::SeqCst);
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
    // The file is the whole configuration a settings write rebuilds from, so it carries the
    // deliberate plaintext acceptance every fixture listener carries (BUSBAR-3172).
    let mut file_document = document.clone();
    file_document["listen_insecure_transport"] =
        json::json!({ "accept": ["plaintext"], "reason": "test fixture listener" });
    // The fixture serves the empty data chain as the anonymous caller with no grant (the boot
    // refuses an empty chain); the file a rebuild reads states that same posture.
    file_document["auth"]["chain"] = json::json!(["anonymous"]);
    std::fs::write(&config_path, json::to_vec_pretty(&file_document).unwrap()).unwrap();
    let (served, outage) = serve_behind_outage(
        document,
        &directory,
        definitions,
        config_path,
        providers_path,
    )
    .await;
    assert!(
        served.current().store.record_hard_down_all_cells(
            0,
            "tripped before configuration change",
            busbar_kernel::store::now()
        ),
        "the actual destination-wide failure trips the configured m0 lane"
    );
    outage.armed.store(true, Ordering::SeqCst);
    let (addr, handle, _kept) = served.into_parts();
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
    let put_status = put.status().as_u16();
    let refusal = put.text().await.unwrap_or_default();
    assert_eq!(
        put_status, 400,
        "the Store refusal must fail the persist step: {refusal}"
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
        "the rejection must cross the planted real Store overlay write failure: {refusal}"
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
    // The file is the whole configuration a settings write rebuilds from, so it carries the
    // deliberate plaintext acceptance every fixture listener carries (BUSBAR-3172).
    let mut file_document = document.clone();
    file_document["listen_insecure_transport"] =
        json::json!({ "accept": ["plaintext"], "reason": "test fixture listener" });
    // The fixture serves the empty data chain as the anonymous caller with no grant (the boot
    // refuses an empty chain); the file a rebuild reads states that same posture.
    file_document["auth"]["chain"] = json::json!(["anonymous"]);
    std::fs::write(&config_path, json::to_vec_pretty(&file_document).unwrap()).unwrap();
    let (served, outage) = serve_behind_outage(
        document,
        &directory,
        definitions,
        config_path,
        providers_path,
    )
    .await;
    assert!(
        served.current().store.record_hard_down_all_cells(
            0,
            "tripped before configuration change",
            busbar_kernel::store::now()
        ),
        "the actual destination-wide failure trips the configured m0 lane"
    );
    let governance = served
        .current()
        .governance
        .clone()
        .expect("the serving governance authority");
    let before_signing = governance
        .sign_engine_identity(b"persist failure credential witness")
        .expect("the original signing key is installed");
    outage.armed.store(true, Ordering::SeqCst);
    let (addr, handle, _kept) = served.into_parts();
    std::fs::write(&token_path, "admintok-v2").unwrap();

    let client = reqwest::Client::new();
    let put = client
        .put(format!("http://{addr}/api/v1/admin/config/settings"))
        .header("authorization", "Bearer admintok-v1")
        .header("content-type", "application/json")
        .body(json::json!({ "routing": { "default_policy_timeout_ms": 42 } }).to_string())
        .send()
        .await
        .unwrap();
    let put_status = put.status().as_u16();
    let refusal = put.text().await.unwrap_or_default();
    assert_eq!(
        put_status, 400,
        "the Store refusal must fail the persist step: {refusal}"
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
        "the rejection must cross the planted real Store overlay write failure: {refusal}"
    );
    let _ = handle.await;
    println!("{WITNESS}");
}
