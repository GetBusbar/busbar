// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;
use busbar_kernel::config::groups::{LimitMetric, LimitWindow};
use busbar_kernel::config::{GroupCfg, LimitCfg};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

/// What a test drives in the Store the served deployment admits: the next native read waits for a
/// sibling task's word, and every scan may be refused.
#[derive(Default)]
struct ReadControls {
    started: tokio::sync::Notify,
    word: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    heard: AtomicBool,
    fail_metering: AtomicBool,
    fail_reads: AtomicBool,
}

/// The backend the boot opens for the configured Store, under the test's [`ReadControls`].
struct RecordReads {
    actual: busbar_contract::persistence::axis::OpenedBackend,
    controls: Arc<ReadControls>,
}
impl busbar_contract::persistence::PersistenceBackend for RecordReads {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.actual.info()
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.actual.clock(dataset)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.actual.commit(candidate, key)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        Box::pin(async move {
            if self.controls.fail_metering.load(Ordering::SeqCst) {
                return Err(busbar_contract::persistence::Failure::Unavailable);
            }
            self.actual.scan(request).await
        })
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            if self.controls.fail_reads.load(Ordering::SeqCst) {
                return Err(busbar_contract::persistence::Failure::Unavailable);
            }
            let word = self.controls.word.lock().unwrap().take();
            if let Some(word) = word {
                self.controls.started.notify_one();
                tokio::time::timeout(Duration::from_secs(5), word)
                    .await
                    .expect("the sibling task releases the native read")
                    .unwrap();
                self.controls.heard.store(true, Ordering::SeqCst);
            }
            self.actual.read(request).await
        })
    }
}

/// The admin deployment served over its configured Store, as boot admits it, with that Store's
/// backend under `controls`.
async fn serve_recorded(
    mut document: serde_json::Value,
    directory: &std::path::Path,
    provider_defs: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
    groups: BTreeMap<String, GroupCfg>,
    controls: &Arc<ReadControls>,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    crate::distribution::rig::native_admin::Kept,
) {
    // Build the groups, their scoped pool and the configured rates in one boot generation.
    document["groups"] = serde_json::to_value(&groups).expect("usage groups serialize");
    document["pools"]["frontier"] = serde_json::json!({"members": [{"model": "m"}]});
    let recorded = Arc::clone(controls);
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(directory),
        )
        .without_overlay()
        .providers(provider_defs)
        .decorate_store(move |actual| {
            Arc::new(RecordReads {
                actual,
                controls: Arc::clone(&recorded),
            })
        }),
    )
    .await;
    prepared.serve(app).await.into_parts()
}

fn usage_group_cfg() -> GroupCfg {
    let limit = |metric, amount, per, pool: Option<&str>| LimitCfg {
        of: None,
        metric,
        amount,
        per: Some(per),
        scope: pool.map(|value| busbar_contract::records::ScopeRef::of("pool", value)),
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    };
    GroupCfg {
        limits: vec![
            limit(LimitMetric::Requests, 5, LimitWindow::Day, None),
            limit(LimitMetric::Budget, 1_000, LimitWindow::Month, None),
            limit(
                LimitMetric::Budget,
                500,
                LimitWindow::Month,
                Some("frontier"),
            ),
        ],
        ..Default::default()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn get_group_usage_reads_the_store_off_the_async_worker() {
    const CHILD: &str = "BUSBAR_SERVICE_RECORD_READ_CHILD";
    const WITNESS: &str = "actual Store read observations completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let groups = BTreeMap::from([("acme".to_string(), usage_group_cfg())]);
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-service-group-usage-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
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
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[("m", "usage-store-fixture")],
    );
    let controls = Arc::new(ReadControls::default());
    let (addr, server, _book) =
        serve_recorded(document, &directory, provider_defs, groups, &controls).await;

    let (tell, word) = tokio::sync::oneshot::channel();
    *controls.word.lock().unwrap() = Some(word);
    let waiting = Arc::clone(&controls);
    let sibling = tokio::spawn(async move {
        waiting.started.notified().await;
        let _ = tell.send(());
    });
    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://{addr}/api/v1/admin/groups/acme/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "group usage answered: {body}");
    assert!(
        controls.heard.load(Ordering::SeqCst),
        "the sibling task progressed while the real group-usage read awaited its native backend"
    );
    sibling.abort();
    let _ = sibling.await;
    server.abort();
    println!("{WITNESS}");
}

#[tokio::test(flavor = "current_thread")]
async fn usage_read_store_failure_logs_the_real_error() {
    const CHILD: &str = "BUSBAR_SERVICE_RECORD_READ_CHILD";
    const WITNESS: &str = "actual Store read observations completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let groups = BTreeMap::from([("acme".to_string(), usage_group_cfg())]);
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-service-group-usage-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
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
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[("m", "usage-store-fixture")],
    );
    let controls = Arc::new(ReadControls::default());
    let (addr, server, _book) =
        serve_recorded(document, &directory, provider_defs, groups, &controls).await;

    #[derive(Clone)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = Captured(captured.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _capture = tracing::subscriber::set_default(subscriber);
    controls.fail_metering.store(true, Ordering::SeqCst);
    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://{addr}/api/v1/admin/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert_eq!(status, 500, "usage answered: {text}");
    let error = json::parse_value(&body).unwrap();
    assert_eq!(error["error"]["code"], "internal");
    let messages = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert!(
        messages.contains("usage.metering") && messages.contains("Unavailable"),
        "the real Store error and which read failed must be logged: {messages}"
    );
    server.abort();
    println!("{WITNESS}");
}

/// BUSBAR-8018: a group `/usage` read whose Store read fails answers 500 internal (never a partial
/// or understated figure) and logs the code with the group and the bucket.
#[tokio::test(flavor = "current_thread")]
async fn a_group_usage_store_read_failure_answers_500_and_logs_busbar_8018() {
    const CHILD: &str = "BUSBAR_SERVICE_RECORD_READ_CHILD";
    const WITNESS: &str = "actual Store read observations completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let groups = BTreeMap::from([("acme".to_string(), usage_group_cfg())]);
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-service-group-usage-8018-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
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
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[("m", "usage-store-fixture")],
    );
    let controls = Arc::new(ReadControls::default());
    let (addr, server, _book) =
        serve_recorded(document, &directory, provider_defs, groups, &controls).await;

    #[derive(Clone)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = Captured(captured.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _capture = tracing::subscriber::set_default(subscriber);
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/admin/groups/acme/usage");
    let healthy = client
        .get(&url)
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(healthy.status().as_u16(), 200, "a healthy Store answers");
    assert!(
        !String::from_utf8(captured.lock().unwrap().clone())
            .unwrap()
            .contains("BUSBAR-8018"),
        "a healthy read logs no 8018"
    );
    controls.fail_reads.store(true, Ordering::SeqCst);
    controls.fail_metering.store(true, Ordering::SeqCst);
    let response = client
        .get(&url)
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert_eq!(status, 500, "group usage answered: {text}");
    let error = json::parse_value(&body).unwrap();
    assert_eq!(error["error"]["code"], "internal");
    let messages = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert!(
        messages.contains("BUSBAR-8018") && messages.contains("acme"),
        "the code and the group must be logged: {messages}"
    );
    server.abort();
    println!("{WITNESS}");
}
