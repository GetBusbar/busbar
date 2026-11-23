// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait};
use busbar_contract::persistence::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

struct OverlayReads {
    actual: Arc<dyn PersistenceBackend>,
    fail: AtomicBool,
    started: AtomicBool,
    gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    entered: tokio::sync::Notify,
}
impl PersistenceBackend for OverlayReads {
    fn info(&self) -> BackendInfo {
        self.actual.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.actual.clock(dataset)
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        self.actual.commit(candidate, key)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.actual.scan(request)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            let head = busbar_kernel::persistence::scoped::migration_address(
                true,
                "busbar.config.overlay",
                "busbar.config.overlay.v1",
                b"head",
            )
            .unwrap();
            if request.addresses.contains(&head) {
                if self.fail.load(Ordering::SeqCst) {
                    return Err(Failure::Unavailable);
                }
                let gate = self.gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    self.started.store(true, Ordering::SeqCst);
                    self.entered.notify_one();
                    tokio::time::timeout(std::time::Duration::from_secs(6), gate)
                        .await
                        .expect("the actual read is released within its bound")
                        .unwrap();
                }
            }
            self.actual.read(request).await
        })
    }
}

/// The named-map section these reads are served under. Core's own `/identity-providers` and
/// `/export` named-map paths are removed in 1.6.0 (ADMIN-API-1.6 §0.2, CON-6): the named-map
/// CRUD serves plane-owned sections only, so the reads go through the fixture plane's section
/// (`admin_served_surface`'s `PROBE`), published and configured.
fn section() -> busbar_kernel::config::named_map::NamedMapSection {
    busbar_kernel::config::named_map::NamedMapSection::Plane(
        super::admin_application_admin_served_surface::PROBE_SECTION,
    )
}

/// The named-defs deployment served as the product serves it (`native_admin::prepare` and
/// `serve`): its admin listener judges the operator credential through the native admin authority
/// over the deployment's opened auth instances, its plane list holds the fixture plane with its
/// section configured, and its configuration overlay is read through `OverlayReads` over a native
/// test Store, as the served faulted-overlay tests read theirs.
struct NamedDefs {
    addr: std::net::SocketAddr,
    server: tokio::task::JoinHandle<()>,
    faults: Arc<OverlayReads>,
    overlay: Arc<busbar_kernel::config::overlay::OverlayStore>,
    _kept: crate::distribution::rig::native_admin::Kept,
}

async fn serve_named_defs() -> NamedDefs {
    crate::dist_root_install::install();
    busbar_kernel::plane_driver::registry::publish_planes(&[
        &super::admin_application_admin_served_surface::PROBE,
    ]);
    assert!(
        busbar_kernel::config::named_map::NamedMapSection::sections().contains(&section()),
        "the published plane's named-definition list is a named-map section"
    );
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-service-named-defs-{}",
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
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = serde_json::json!({
        "providers": {},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let faults = Arc::new(OverlayReads {
        actual: crate::root::real_store::native_backend().await,
        fail: AtomicBool::new(false),
        started: AtomicBool::new(false),
        gate: std::sync::Mutex::new(None),
        entered: tokio::sync::Notify::new(),
    });
    let core = crate::root::real_store::core_over(faults.clone()).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(core)
        .expect("actual Store overlay");
    let carried = overlay.clone();
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .without_overlay()
            .edit(move |app| app.overlay_path = Some(carried)),
    )
    .await;
    app.plane_sections
        .get_or_insert_with(Default::default)
        .insert(super::admin_application_admin_served_surface::PROBE_SECTION);
    let (addr, server, kept) = prepared.serve(app).await.into_parts();
    NamedDefs {
        addr,
        server,
        faults,
        overlay,
        _kept: kept,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn list_named_defs_reads_the_overlay_off_the_async_worker() {
    const CHILD: &str = "BUSBAR_NAMED_DEFS_BOOT_01";
    const WITNESS: &str =
        "actual root case list_named_defs_reads_the_overlay_off_the_async_worker completed";
    isolated!(CHILD, WITNESS);
    let NamedDefs {
        addr,
        server,
        faults,
        overlay: _overlay,
        _kept,
    } = serve_named_defs().await;
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    *faults.gate.lock().unwrap() = Some(gate);
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let watching = faults.clone();
    let watchdog = std::thread::spawn(move || {
        let free = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok();
        let _ = release.send(());
        free && watching.started.load(Ordering::SeqCst)
    });
    let waiting = faults.clone();
    let sibling = tokio::spawn(async move {
        waiting.entered.notified().await;
        let _ = done.send(());
    });
    let client = reqwest::Client::new();
    let root = section().path_root();
    let response = client
        .get(format!("http://{addr}/api/v1/admin{root}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let page = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert!(page["items"].as_array().unwrap().is_empty(), "{page}");
    assert!(
        watchdog.join().unwrap(),
        "the sibling task progressed while the actual overlay read awaited its native backend"
    );
    sibling.abort();
    let _ = sibling.await;
    server.abort();
    println!("{WITNESS}");
}

#[tokio::test(flavor = "current_thread")]
async fn get_named_def_reads_the_overlay_off_the_async_worker() {
    const CHILD: &str = "BUSBAR_NAMED_DEFS_BOOT_02";
    const WITNESS: &str =
        "actual root case get_named_def_reads_the_overlay_off_the_async_worker completed";
    isolated!(CHILD, WITNESS);
    let NamedDefs {
        addr,
        server,
        faults,
        overlay: _overlay,
        _kept,
    } = serve_named_defs().await;
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    *faults.gate.lock().unwrap() = Some(gate);
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let watching = faults.clone();
    let watchdog = std::thread::spawn(move || {
        let free = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok();
        let _ = release.send(());
        free && watching.started.load(Ordering::SeqCst)
    });
    let waiting = faults.clone();
    let sibling = tokio::spawn(async move {
        waiting.entered.notified().await;
        let _ = done.send(());
    });
    let client = reqwest::Client::new();
    let root = section().path_root();
    let response = client
        .get(format!("http://{addr}/api/v1/admin{root}/absent"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
    let error = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "not_found");
    assert!(
        watchdog.join().unwrap(),
        "the sibling task progressed while the actual overlay read awaited its native backend"
    );
    sibling.abort();
    let _ = sibling.await;
    server.abort();
    println!("{WITNESS}");
}

#[tokio::test(flavor = "current_thread")]
async fn named_defs_still_flag_an_unparseable_overlay_entry() {
    const CHILD: &str = "BUSBAR_NAMED_DEFS_BOOT_03";
    const WITNESS: &str =
        "actual root case named_defs_still_flag_an_unparseable_overlay_entry completed";
    isolated!(CHILD, WITNESS);
    let NamedDefs {
        addr,
        server,
        faults: _faults,
        overlay,
        _kept,
    } = serve_named_defs().await;
    busbar_kernel::config::overlay::persist_named_map_async(
        Some(&overlay),
        section(),
        "broken",
        // A plane entry whose `timeout:` is no duration: the plane grammar cannot read it.
        Some(&serde_json::json!({ (busbar_contract::section::ENTRY_TIMEOUT_KEY): true })),
    )
    .await
    .expect("the actual Store retains the unparseable definition");
    let client = reqwest::Client::new();
    let root = section().path_root();
    let response = client
        .get(format!("http://{addr}/api/v1/admin{root}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let page = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    let names: Vec<&str> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["broken"], "the unparseable overlay entry is listed");
    let response = client
        .get(format!("http://{addr}/api/v1/admin{root}/broken"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let one = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(
        one, page["items"][0],
        "the list and the single read give the one flagged view"
    );
    server.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn named_defs_propagate_store_overlay_read_failures() {
    const CHILD: &str = "BUSBAR_NAMED_DEFS_BOOT_04";
    const WITNESS: &str =
        "actual root case named_defs_propagate_store_overlay_read_failures completed";
    isolated!(CHILD, WITNESS);
    let NamedDefs {
        addr,
        server,
        faults,
        overlay: _overlay,
        _kept,
    } = serve_named_defs().await;
    faults.fail.store(true, Ordering::SeqCst);
    let client = reqwest::Client::new();
    let root = section().path_root();
    for suffix in ["", "/absent"] {
        let response = client
            .get(format!("http://{addr}/api/v1/admin{root}{suffix}"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400);
        let error = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(error["error"]["code"], "invalid_request");
    }
    server.abort();
    println!("{WITNESS}");
}
