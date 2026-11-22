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

struct RecordReads {
    actual: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    started: Arc<tokio::sync::Notify>,
    word: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    heard: Arc<AtomicBool>,
    fail_metering: AtomicBool,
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
            if self.fail_metering.load(Ordering::SeqCst) {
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
            let word = self.word.lock().unwrap().take();
            if let Some(word) = word {
                self.started.notify_one();
                tokio::time::timeout(Duration::from_secs(5), word)
                    .await
                    .expect("the sibling task releases the native read")
                    .unwrap();
                self.heard.store(true, Ordering::SeqCst);
            }
            self.actual.read(request).await
        })
    }
}

fn usage_group_cfg() -> GroupCfg {
    let limit = |metric, amount, per, pool: Option<&str>| LimitCfg {
        selected: None,
        metric,
        amount,
        per: Some(per),
        scope: pool.map(busbar_contract::records::ScopeRef::pool),
        on_exhaust: None,
        downgrade_to: None,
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

fn usage_cost(
    groups: &std::collections::BTreeMap<String, GroupCfg>,
) -> busbar_kernel::cost::CostModel {
    let card = std::collections::BTreeMap::from([(
        "m".to_string(),
        busbar_kernel::config::RateEntryCfg {
            input_utok: 10.0,
            output_utok: 10.0,
            cache_read_utok: 0.0,
            cache_write_utok: Some(0.0),
            ..Default::default()
        },
    )]);
    busbar_kernel::cost::CostModel::resolve_parts(Some(&card), 0, groups)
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
        "pools": {"rate_card": BTreeMap::from([("m", busbar_kernel::config::RateEntryCfg {
            input_utok: 10.0, output_utok: 10.0, ..Default::default()
        })])},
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
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &provider_defs)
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
        .expect("the configured native backend opens");
    let started = Arc::new(tokio::sync::Notify::new());
    let heard = Arc::new(AtomicBool::new(false));
    let store = Arc::new(RecordReads {
        actual,
        started: started.clone(),
        word: std::sync::Mutex::new(None),
        heard: heard.clone(),
        fail_metering: AtomicBool::new(false),
    });
    let core = crate::root::real_store::core_over(store.clone()).await;
    let (mut app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(core),
        true,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds the node book and rates");
    limits
        .keep()
        .await
        .expect("the product limits commit after the actual book opens");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    app.cost = Arc::new(usage_cost(&groups));
    app.groups_registry = groups;

    let (tell, word) = tokio::sync::oneshot::channel();
    *store.word.lock().unwrap() = Some(word);
    let sibling = tokio::spawn(async move {
        started.notified().await;
        let _ = tell.send(());
    });
    let router = busbar_kernel::build_router(Arc::new(app));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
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
        heard.load(Ordering::SeqCst),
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
        "pools": {"rate_card": BTreeMap::from([("m", busbar_kernel::config::RateEntryCfg {
            input_utok: 10.0, output_utok: 10.0, ..Default::default()
        })])},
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
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &provider_defs)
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
        .expect("the configured native backend opens");
    let started = Arc::new(tokio::sync::Notify::new());
    let heard = Arc::new(AtomicBool::new(false));
    let store = Arc::new(RecordReads {
        actual,
        started: started.clone(),
        word: std::sync::Mutex::new(None),
        heard: heard.clone(),
        fail_metering: AtomicBool::new(false),
    });
    let core = crate::root::real_store::core_over(store.clone()).await;
    let (mut app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(core),
        true,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds the node book and rates");
    limits
        .keep()
        .await
        .expect("the product limits commit after the actual book opens");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    app.cost = Arc::new(usage_cost(&groups));
    app.groups_registry = groups;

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
    store.fail_metering.store(true, Ordering::SeqCst);
    let router = busbar_kernel::build_router(Arc::new(app));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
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
