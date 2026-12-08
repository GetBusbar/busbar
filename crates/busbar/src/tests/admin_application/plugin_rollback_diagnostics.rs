// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin catalog and rollback diagnostics, observed on the served admin listener:
//! BUSBAR-6004 (the plugins dir cannot be fingerprinted), BUSBAR-6007 (a rollback cannot persist
//! its version pin) and BUSBAR-6008 (a rollback's rebuild failed and reverting the pin failed).
//!
//! Each case runs alone in its own child process (`isolated!`, `own_dispatcher`) and installs a
//! process-global observer there, so events logged on the admin worker threads and on the
//! blocking pool are captured as well as the test thread's own.

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::persistence::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt as _;

use crate::root::test_plugins as plugins;

const TOKEN: &str = "admintok";

/// Every event the child logged, one line each: its level, then every field as `name=value`.
#[derive(Clone, Default)]
struct Logged(Arc<Mutex<Vec<String>>>);

impl Logged {
    /// Install this observer as the child's process-global dispatcher.
    fn install() -> Self {
        let logged = Self::default();
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(logged.clone()),
        )
        .expect("the isolated exact child installs its observer once");
        logged
    }

    /// The logged lines at `level` that carry `diag=<code>`.
    fn coded(&self, level: tracing::Level, code: &str) -> Vec<String> {
        let level = format!("{level} ");
        let diag = format!(" diag={code} ");
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.starts_with(&level) && format!("{line} ").contains(&diag))
            .cloned()
            .collect()
    }

    /// Every logged line carrying `diag=<code>`, at any level.
    fn any(&self, code: &str) -> Vec<String> {
        let diag = format!(" diag={code} ");
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|line| format!("{line} ").contains(&diag))
            .cloned()
            .collect()
    }
}

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push(line);
    }
}

async fn body(response: reqwest::Response, status: u16) -> json::Value {
    let actual = response.status().as_u16();
    let bytes = response.bytes().await.unwrap();
    assert_eq!(actual, status, "{}", String::from_utf8_lossy(&bytes));
    if bytes.is_empty() {
        json::Value::new()
    } else {
        json::parse_value(&bytes).unwrap()
    }
}

/// The store plugin listing, answered 200.
#[cfg(target_os = "linux")]
async fn list(client: &reqwest::Client, url: &str) -> json::Value {
    body(
        client.get(url).bearer_auth(TOKEN).send().await.unwrap(),
        200,
    )
    .await
}

/// The installed-archive rows of a store listing: each row's name, file and archive digest.
#[cfg(target_os = "linux")]
fn archive_rows(listing: &json::Value) -> Vec<String> {
    let mut rows: Vec<String> = listing["items"]
        .as_array()
        .expect("the plugin listing has items")
        .iter()
        .filter(|row| row["loader"] != "compiled-in")
        .map(|row| {
            format!(
                "{}|{}|{}",
                row["name"].as_str().unwrap_or("-"),
                row["file"].as_str().unwrap_or("-"),
                row["archive_sha256"].as_str().unwrap_or("-"),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// BUSBAR-6004: a plugins dir that cannot be fingerprinted (a real I/O error, not a missing dir)
/// is warned once on entry to the failing state, logged at debug while it recurs, and the store
/// catalog read still answers through the direct scan. Once the dir fingerprints cleanly again
/// the state is left, so the next failure is warned again.
///
/// The fault is a real one the fingerprint meets: an entry whose name is not UTF-8 (Linux file
/// names are bytes). It is not an archive name, so the direct scan skips it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unfingerprintable_plugins_dir_warns_busbar_6004_once_and_the_catalog_still_reads() {
    use std::os::unix::ffi::OsStrExt as _;
    const CHILD: &str = "BUSBAR_PLUGIN_DIAG_6004_CHILD";
    const WITNESS: &str = "actual root case busbar-6004 fingerprint warning completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    let logged = Logged::install();
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("plugin-diag-6004-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([7u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, TOKEN).expect("write the test operator input");
    let trusted = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&trusted);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, server, kept) = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, trusted),
    )
    .await
    .into_parts();
    let plugins_dir = kept.current().plugins_dir.clone();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{addr}/api/v1/admin/plugins?type=store");

    // A clean directory fingerprints: the read answers and nothing is logged under 6004.
    let clean = archive_rows(&list(&client, &url).await);
    assert!(
        !clean.is_empty(),
        "the staged Store archive is listed from the plugins dir"
    );
    assert!(
        logged.any("BUSBAR-6004").is_empty(),
        "a fingerprintable dir logs no BUSBAR-6004: {:?}",
        logged.any("BUSBAR-6004")
    );

    // The fault: an entry the fingerprint cannot name.
    let unnamed = plugins_dir.join(std::ffi::OsStr::from_bytes(b"operator-notes-\xff"));
    std::fs::write(&unnamed, b"not an archive").expect("place the non-UTF-8 entry");

    // Entering the failing state warns once; the read still answers via the direct scan.
    assert_eq!(
        archive_rows(&list(&client, &url).await),
        clean,
        "the catalog read still works through the direct scan"
    );
    let warned = logged.coded(tracing::Level::WARN, "BUSBAR-6004");
    assert_eq!(
        warned.len(),
        1,
        "entering the failing state warns once: {warned:?}"
    );
    let dir = format!("dir={}", plugins_dir.display());
    assert!(
        warned[0].contains(&dir) && warned[0].contains("error="),
        "the warning names the dir and the error: {warned:?}"
    );
    assert!(
        warned[0].contains("bypassing the catalog cache"),
        "the warning says the cache is bypassed: {warned:?}"
    );

    // Recurrence logs at debug, not warn.
    assert_eq!(archive_rows(&list(&client, &url).await), clean);
    assert_eq!(
        logged.coded(tracing::Level::WARN, "BUSBAR-6004").len(),
        1,
        "a recurrence is not warned again: {:?}",
        logged.any("BUSBAR-6004")
    );
    assert!(
        !logged
            .coded(tracing::Level::DEBUG, "BUSBAR-6004")
            .is_empty(),
        "a recurrence logs at debug: {:?}",
        logged.any("BUSBAR-6004")
    );

    // Self-healing: once the dir fingerprints again the state is left, so a new failure warns.
    std::fs::remove_file(&unnamed).expect("clear the fault");
    assert_eq!(archive_rows(&list(&client, &url).await), clean);
    assert_eq!(
        logged.coded(tracing::Level::WARN, "BUSBAR-6004").len(),
        1,
        "a clean read warns nothing"
    );
    std::fs::write(&unnamed, b"not an archive").expect("place the fault again");
    assert_eq!(archive_rows(&list(&client, &url).await), clean);
    assert_eq!(
        logged.coded(tracing::Level::WARN, "BUSBAR-6004").len(),
        2,
        "re-entering the failing state warns again: {:?}",
        logged.any("BUSBAR-6004")
    );
    assert!(
        logged
            .any("BUSBAR-6004")
            .iter()
            .all(|line| line.starts_with("WARN ") || line.starts_with("DEBUG ")),
        "BUSBAR-6004 is benign: warn or debug only: {:?}",
        logged.any("BUSBAR-6004")
    );

    std::fs::remove_file(&unnamed).expect("clear the fault");
    server.abort();
    let _ = server.await;
    kept.stop().await;
    let _ = std::fs::remove_dir_all(&directory);
    println!("{WITNESS}");
}

/// The configuration-overlay faults a rollback case plants under the actual Store.
#[derive(Default)]
struct PinFault {
    /// Refuse every overlay commit.
    refuse: AtomicBool,
    /// Pass overlay commits until one publishes the overlay head (the persisted pin), then make
    /// the rebuild that follows fail (`break_rebuild` is overwritten) and refuse every later
    /// overlay commit (the compensating revert).
    after_pin: AtomicBool,
    break_rebuild: Mutex<Option<std::path::PathBuf>>,
    refused: AtomicUsize,
}

/// The actual Store the deployment opens, its overlay commits shaped by a [`PinFault`].
struct PinFaultStore {
    actual: Arc<dyn PersistenceBackend>,
    fault: Arc<PinFault>,
}

impl PersistenceBackend for PinFaultStore {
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
            let head = busbar_kernel::persistence::scoped::migration_address(
                true,
                "busbar.config.overlay",
                "busbar.config.overlay.v1",
                b"head",
            )
            .expect("the overlay head address")
            .key;
            let mutations = &candidate.candidate().mutations;
            let overlay = mutations.iter().any(|mutation| {
                let key = match mutation {
                    Mutation::Put { address, .. } | Mutation::Delete(address) => &address.key,
                    Mutation::DeleteRange { prefix, .. } => prefix,
                };
                key.windows(b"busbar.config.overlay.v1".len())
                    .any(|part| part == b"busbar.config.overlay.v1")
            });
            let publishes_head = mutations.iter().any(|mutation| {
                matches!(mutation, Mutation::Put { address, .. }
                    if address.key == head || address.key.ends_with(b"head"))
            });
            if overlay && self.fault.refuse.load(Ordering::SeqCst) {
                self.fault.refused.fetch_add(1, Ordering::SeqCst);
                return Err(Failure::Refused);
            }
            let decision = self.actual.commit(candidate, key).await;
            if overlay
                && publishes_head
                && decision.is_ok()
                && self.fault.after_pin.swap(false, Ordering::SeqCst)
            {
                if let Some(config) = self.fault.break_rebuild.lock().unwrap().as_ref() {
                    std::fs::write(config, b"providers: [unterminated\n")
                        .expect("break the configuration the rebuild reads");
                }
                self.fault.refuse.store(true, Ordering::SeqCst);
            }
            decision
        })
    }
}

/// A served deployment over the actual Store behind `fault`, with a trusted signed rollback
/// archive `old.tar.gz` staged and pinned in its plugins dir (as
/// `rollback_reads_the_target_and_merges_pins` stages it).
struct Rollback {
    addr: std::net::SocketAddr,
    server: tokio::task::JoinHandle<()>,
    kept: crate::distribution::rig::native_admin::Kept,
    overlay: Arc<busbar_kernel::config::overlay::OverlayStore>,
    module: String,
    module_version: String,
    directory: std::path::PathBuf,
}

async fn rollback_fixture(tag: &str, fault: &Arc<PinFault>) -> Rollback {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::fixture_store_library();
    let store = crate::root::test_plugins::native_image(&library_path);
    let module = store.name;
    let module_version = store.version;
    let mut manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    manifest.version = module_version.clone();
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!("{tag}-{}", busbar_kernel::door::op_id().counter()));
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest.clone(),
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), &archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::fixture_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, TOKEN).unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "groups": {},
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let config_path = directory.join("config.yaml");
    *fault.break_rebuild.lock().unwrap() = Some(config_path.clone());
    let planted = Arc::clone(fault);
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .decorate_store(move |actual| {
            Arc::new(PinFaultStore {
                actual,
                fault: Arc::clone(&planted),
            }) as Arc<dyn PersistenceBackend>
        }),
    )
    .await;
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let publisher_key = plugins::key(67);
    let publisher = busbar_kernel::config::PluginPublisher {
        name: "acme".into(),
        plugins: vec![manifest.name.clone()],
        keys: vec![busbar_kernel::config::PluginPublisherKey {
            public_key: hex::encode(publisher_key.verifying_key().to_bytes()),
            revoked: false,
        }],
    };
    app.plugins_cfg.trust.publishers.push(publisher);
    document["plugins"] = serde_json::json!({"enabled":true, "dir":directory, "trust":super::service_plugin_integration::trust_document(&app.plugins_cfg)});
    let providers_path = directory.join("providers.yaml");
    std::fs::write(&providers_path, "{}\n").unwrap();
    app.config_path = Some(config_path.clone());
    app.providers_path = Some(providers_path);
    let overlay = app
        .overlay_path
        .clone()
        .expect("the served deployment has the Store's configuration overlay");
    std::fs::remove_file(directory.join("store.tar.gz")).unwrap();
    manifest.publisher = "acme".into();
    manifest.version = module_version.clone();
    let target = plugins::signed(&publisher_key, manifest, &library);
    std::fs::write(directory.join("old.tar.gz"), &target).unwrap();
    document["plugins"]["fetch"] = serde_json::json!([{
        "url": "https://distribution-fixtures.example/old.tar.gz",
        "sha256": busbar_contract::redacted::sha256_hex(&target),
    }]);
    app.plugins_cfg.fetch = serde_json::from_value(document["plugins"]["fetch"].clone())
        .expect("the exact rollback archive pin parses");
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(&document).unwrap(),
    )
    .unwrap();
    let (addr, server, kept) = prepared.serve(app).await.into_parts();
    Rollback {
        addr,
        server,
        kept,
        overlay,
        module,
        module_version,
        directory,
    }
}

async fn pinned(rollback: &Rollback) -> Option<String> {
    rollback
        .overlay
        .read_required_async()
        .await
        .expect("the actual overlay reads")
        .and_then(|doc| doc.plugin_versions.get(&rollback.module).cloned())
}

async fn roll_back(rollback: &Rollback) -> reqwest::Response {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap()
        .post(format!(
            "http://{}/api/v1/admin/plugins/rollback",
            rollback.addr
        ))
        .bearer_auth(TOKEN)
        .json(&json::json!({"file":"old.tar.gz"}))
        .send()
        .await
        .unwrap()
}

/// BUSBAR-6007: a rollback whose version-pin write to the overlay fails is logged at error
/// naming the plugin, fails closed (nothing swapped: the serving generation and the overlay are
/// unchanged) and says the running engine still serves the current plugin.
#[tokio::test]
async fn a_rollback_whose_pin_write_fails_logs_busbar_6007_and_swaps_nothing() {
    const CHILD: &str = "BUSBAR_PLUGIN_DIAG_6007_CHILD";
    const WITNESS: &str = "actual root case busbar-6007 rollback pin persist completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    let logged = Logged::install();
    let fault = Arc::new(PinFault::default());
    let rollback = rollback_fixture("plugin-diag-6007", &fault).await;
    let handle = rollback.kept.handle().clone();
    let version = handle.load().config_version;
    assert_eq!(pinned(&rollback).await, None, "no pin before the rollback");
    fault.refuse.store(true, Ordering::SeqCst);

    let refused = body(roll_back(&rollback).await, 400).await;
    assert!(
        fault.refused.load(Ordering::SeqCst) > 0,
        "the overlay write met the planted fault"
    );
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("could not confirm the version pin")
            && message.contains("still serves the current plugin"),
        "the refusal says nothing was swapped: {refused}"
    );
    let errors = logged.coded(tracing::Level::ERROR, "BUSBAR-6007");
    assert_eq!(errors.len(), 1, "one BUSBAR-6007 at error: {errors:?}");
    assert!(
        errors[0].contains("plugin=plugin:old.tar.gz") && errors[0].contains("error="),
        "BUSBAR-6007 names the plugin and the error: {errors:?}"
    );
    assert!(
        errors[0].contains("nothing swapped"),
        "BUSBAR-6007 says nothing was swapped: {errors:?}"
    );
    assert!(
        logged.any("BUSBAR-6008").is_empty(),
        "no rebuild ran, so no BUSBAR-6008: {:?}",
        logged.any("BUSBAR-6008")
    );
    assert_eq!(
        handle.load().config_version,
        version,
        "fail-closed: the serving generation is not swapped"
    );
    fault.refuse.store(false, Ordering::SeqCst);
    assert_eq!(
        pinned(&rollback).await,
        None,
        "fail-closed: the overlay carries no rolled-back pin"
    );

    rollback.server.abort();
    let _ = rollback.server.await;
    let _ = std::fs::remove_dir_all(&rollback.directory);
    println!("{WITNESS}");
}

/// BUSBAR-6008: a rollback whose rebuild fails after the pin was persisted, and whose
/// compensating revert of that pin also fails, is logged at error naming the plugin and both
/// errors; disk then carries the rolled-forward pin while the running engine still serves the
/// prior generation.
#[tokio::test]
async fn a_rollback_whose_rebuild_and_revert_fail_logs_busbar_6008() {
    const CHILD: &str = "BUSBAR_PLUGIN_DIAG_6008_CHILD";
    const WITNESS: &str = "actual root case busbar-6008 rollback revert completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    let logged = Logged::install();
    let fault = Arc::new(PinFault::default());
    let rollback = rollback_fixture("plugin-diag-6008", &fault).await;
    let handle = rollback.kept.handle().clone();
    let version = handle.load().config_version;
    assert_eq!(pinned(&rollback).await, None, "no pin before the rollback");
    fault.after_pin.store(true, Ordering::SeqCst);

    let failed = body(roll_back(&rollback).await, 500).await;
    assert_eq!(failed["error"]["code"], "internal", "{failed}");
    assert!(
        !fault.after_pin.load(Ordering::SeqCst),
        "the pin was persisted before the rebuild"
    );
    assert!(
        fault.refused.load(Ordering::SeqCst) > 0,
        "the compensating revert met the planted fault"
    );
    let errors = logged.coded(tracing::Level::ERROR, "BUSBAR-6008");
    assert_eq!(errors.len(), 1, "one BUSBAR-6008 at error: {errors:?}");
    assert!(
        errors[0].contains("plugin=plugin:old.tar.gz")
            && errors[0].contains("rebuild_error=")
            && errors[0].contains("revert_error="),
        "BUSBAR-6008 names the plugin and both errors: {errors:?}"
    );
    assert!(
        logged.any("BUSBAR-6007").is_empty(),
        "the pin itself was persisted, so no BUSBAR-6007: {:?}",
        logged.any("BUSBAR-6007")
    );
    assert_eq!(
        handle.load().config_version,
        version,
        "the running engine still serves the prior generation"
    );
    fault.refuse.store(false, Ordering::SeqCst);
    assert_eq!(
        pinned(&rollback).await.as_deref(),
        Some(rollback.module_version.as_str()),
        "disk carries the rolled-forward pin the running engine does not serve"
    );

    rollback.server.abort();
    let _ = rollback.server.await;
    let _ = std::fs::remove_dir_all(&rollback.directory);
    println!("{WITNESS}");
}
