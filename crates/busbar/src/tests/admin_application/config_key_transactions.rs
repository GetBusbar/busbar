// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use crate::root::test_plugins as plugins;
use axum::http::StatusCode;
use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::persistence::*;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn slow_store_read_does_not_stall_the_executor() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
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
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "groups": {"team": {}},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    let signing_path = directory.join("transaction-signing.key");
    std::fs::write(&signing_path, [7_u8; 32]).unwrap();
    document["auth"]["signing_key"] = serde_json::json!({"file": signing_path});
    let (config_path, providers_path) = disk_base(&directory, &mut document);
    // The delayed Store enters at the Store open, so the served deployment (its native admin
    // authority, the operator credential, the configuration lock) reads keys through it.
    let delay = Duration::from_millis(400);
    let reads = Arc::new(AtomicU64::new(0));
    let layer_reads = Arc::clone(&reads);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path))
        .decorate_store(move |backend| SlowStore::new(backend, delay, Arc::clone(&layer_reads))),
    )
    .await;
    let (addr, server, _kept) = served.into_parts();
    let reads_before = reads.load(Ordering::SeqCst);
    let (stop, worst, probe, worst_window) = spawn_liveness_probe();

    tokio::time::sleep(Duration::from_millis(20)).await;
    worst.store(0, Ordering::SeqCst);
    *worst_window
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    // DIAG-STALL (diagnostic, remove once pinned): the phase marks of the delete's path.
    let diag_t0 = Instant::now();
    busbar_kernel::test_hooks::diag_stall::arm();

    let status = tokio::spawn(delete_team(addr)).await.expect("delete joins");
    stop.store(true, Ordering::SeqCst);
    let ticks = probe.await.expect("probe joins");
    let diag_marks = busbar_kernel::test_hooks::diag_stall::disarm();
    let diag_window = *worst_window
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    diag_stall_report(
        diag_t0,
        &diag_marks,
        diag_window,
        worst.load(Ordering::SeqCst),
    );

    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "no keys are bound, so the delete succeeds"
    );
    assert!(
        reads.load(Ordering::SeqCst) >= 1,
        "the test must actually have gone through the slow `list_keys` it is measuring"
    );
    assert!(ticks > 0, "the probe must have run");
    let worst_gap = worst.load(Ordering::SeqCst);
    assert!(
        worst_gap < delay.as_millis() as u64 / 2,
        "EXECUTOR STALLED: the liveness probe's worst tick gap was {worst_gap}ms while a {}ms store \
         read ran under the config-mutation lock. A blocking store call reached the async thread — \
         the native Store future must yield while its read is pending.",
        delay.as_millis()
    );
    assert!(
        reads.load(Ordering::SeqCst) > reads_before,
        "the measured delete actually reached the delayed Store"
    );
    server.abort();
    println!("{WITNESS}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cap_is_read_from_the_post_lock_snapshot() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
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
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "groups": {"team": {}},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    let signing_path = directory.join("transaction-signing.key");
    std::fs::write(&signing_path, [7_u8; 32]).unwrap();
    document["auth"]["signing_key"] = serde_json::json!({"file": signing_path});
    let (config_path, providers_path) = disk_base(&directory, &mut document);
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    app.max_keys_per_principal = 5;
    let g = app.governance.as_ref().expect("actual governance").clone();
    let calls = g.core_store_handle().unwrap();
    app.overlay_path = Some(
        busbar_kernel::config::overlay::OverlayStore::from_core(calls).expect("actual overlay"),
    );
    let served = prepared.serve(app).await;
    let app = served.current();
    let handle = std::sync::Arc::clone(served.handle());
    let (addr, server, kept) = served.into_parts();
    assert_eq!(mint(addr, "first", Some("team")).await, StatusCode::CREATED);

    // The mint arrives while the cap change holds the configuration lock; the change is a real
    // fresh generation (built through the native candidate factory), lowering the cap to 1.
    let minting = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        mint(addr, "second", Some("team")).await
    });
    kept.publish_variant(|next| {
        std::thread::sleep(Duration::from_millis(300));
        next.max_keys_per_principal = 1;
    })
    .await;
    let status = minting.await.expect("mint joins");

    assert_eq!(
        handle.load().max_keys_per_principal,
        1,
        "the cap change committed"
    );
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "STALE CAP: the mint admitted a key against a `max_keys_per_principal` read from a snapshot \
         older than its own lock acquisition. `txn.app()` is the only config a body can see, so \
         this must enforce the post-lock cap of 1."
    );
    server.abort();
    println!("{WITNESS}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_mints_never_bind_a_deleted_group() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    if std::env::var_os(CHILD).is_none() {
        // Each fresh Store gets one real process-wide rate history owner.
        let name = std::thread::current().name().unwrap().to_string();
        for round in 0..=10u32 {
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CHILD, round.to_string())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap(),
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
                    assert!(
                        status.success(),
                        "actual round {round} failed: {status}: {output}"
                    );
                    assert!(
                        output.contains(WITNESS)
                            || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                        "round {round} completion witness absent: {output}"
                    );
                    break;
                }
                assert!(Instant::now() < until, "actual round {round} timed out");
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let round: u32 = std::env::var(CHILD).unwrap().parse().unwrap();

    if round == 0 {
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
        let operator = crate::distribution::rig::native_admin::bind_operator(
            &crate::root::test_plugins::trusted_config(&directory),
        );
        let mut document = serde_json::json!({
            "providers": {},
            "groups": {"team": {}},
            "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
            "auth": { "chain": ["anonymous"], "admin_auth": [operator] },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        });
        let signing_path = directory.join("transaction-signing.key");
        std::fs::write(&signing_path, [7_u8; 32]).unwrap();
        document["auth"]["signing_key"] = serde_json::json!({"file": signing_path});
        let (config_path, providers_path) = disk_base(&directory, &mut document);
        let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
            crate::distribution::rig::native_admin::AdminServing::new(
                document.clone(),
                crate::root::test_plugins::trusted_config(&directory),
            )
            .without_overlay()
            .config_paths(Some(config_path), Some(providers_path)),
        )
        .await;
        let g = app.governance.as_ref().expect("actual governance").clone();
        let calls = g.core_store_handle().unwrap();
        app.overlay_path = Some(
            busbar_kernel::config::overlay::OverlayStore::from_core(calls).expect("actual overlay"),
        );
        let served = prepared.serve(app).await;
        let (addr, server, _book) = served.into_parts();
        assert_eq!(
            mint(addr, "bound-control", Some("team")).await,
            StatusCode::CREATED
        );
        let keys = g.all_keys_async().await.expect("control key readable");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].group.as_deref(), Some("team"));
        server.abort();
        println!("{WITNESS}");
        return;
    }
    {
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
        let operator = crate::distribution::rig::native_admin::bind_operator(
            &crate::root::test_plugins::trusted_config(&directory),
        );
        let mut document = serde_json::json!({
            "providers": {},
            "groups": {"team": {}},
            "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
            "auth": { "chain": ["anonymous"], "admin_auth": [operator] },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        });
        let signing_path = directory.join("transaction-signing.key");
        std::fs::write(&signing_path, [7_u8; 32]).unwrap();
        document["auth"]["signing_key"] = serde_json::json!({"file": signing_path});
        let (config_path, providers_path) = disk_base(&directory, &mut document);
        let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
            crate::distribution::rig::native_admin::AdminServing::new(
                document.clone(),
                crate::root::test_plugins::trusted_config(&directory),
            )
            .without_overlay()
            .config_paths(Some(config_path), Some(providers_path)),
        )
        .await;
        let g = app.governance.as_ref().expect("actual governance").clone();
        let calls = g.core_store_handle().unwrap();
        app.overlay_path = Some(
            busbar_kernel::config::overlay::OverlayStore::from_core(calls).expect("actual overlay"),
        );
        let served = prepared.serve(app).await;
        let handle = std::sync::Arc::clone(served.handle());
        let (addr, server, _book) = served.into_parts();
        let mut minting = Vec::new();
        let mut deleting = None;
        for i in 0..8 {
            minting.push(tokio::spawn(async move {
                mint(addr, &format!("k{round}-{i}"), Some("team")).await
            }));
            if i == 2 {
                deleting = Some(tokio::spawn(delete_team(addr)));
            }
        }
        let deleting = deleting.expect("delete spawned");
        let mut created = 0;
        for m in minting {
            match m.await.expect("mint task joins") {
                StatusCode::CREATED => created += 1,
                StatusCode::BAD_REQUEST => {}
                status => panic!("mint must create or refuse the deleted group, got {status}"),
            }
        }
        let deleted = deleting.await.expect("delete task joins");
        assert_eq!(
            deleted,
            if created == 0 {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::CONFLICT
            },
            "deletion succeeds only if no bound mint committed"
        );

        let live = handle.load();
        let keys = g.all_keys_async().await.expect("keys readable");
        assert_eq!(keys.len(), created, "every successful mint is durable");
        assert_eq!(
            live.groups_registry.contains_key("team"),
            created != 0,
            "the group remains exactly when a bound mint prevented deletion"
        );
        for key in keys {
            if let Some(bound) = key.group.as_deref() {
                assert!(
                    live.groups_registry.contains_key(bound)
                        && live.cost.group_named(bound).is_some(),
                    "DANGLING BIND: key `{}` is durably bound to group `{bound}`, which no longer \
                     exists. A bind's existence check and its store write must share one \
                     transaction.",
                    key.id
                );
            }
        }
        server.abort();
    }
    println!("{WITNESS}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_rebinds_never_bind_a_deleted_group() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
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
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "groups": {"team": {}, "other": {}},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    let signing_path = directory.join("transaction-signing.key");
    std::fs::write(&signing_path, [7_u8; 32]).unwrap();
    document["auth"]["signing_key"] = serde_json::json!({"file": signing_path});
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay(),
    )
    .await;
    let g = app.governance.as_ref().expect("actual governance").clone();
    let calls = g.core_store_handle().unwrap();
    app.overlay_path = Some(
        busbar_kernel::config::overlay::OverlayStore::from_core(calls).expect("actual overlay"),
    );
    let served = prepared.serve(app).await;
    let handle = std::sync::Arc::clone(served.handle());
    let (addr, server, _book) = served.into_parts();
    let mut ids = Vec::new();
    for i in 0..6 {
        let (key, _tok) = g
            .mint_signed_async(
                busbar_kernel::governance::NewKeySpec {
                    name: format!("r{i}"),
                    group: Some("other".to_string()),
                    labels: Default::default(),
                    ..Default::default()
                },
                u64::MAX,
                0,
            )
            .await
            .expect("mint");
        ids.push(key.id);
    }
    let mut rebinding = Vec::new();
    for id in ids {
        rebinding.push(tokio::spawn(async move {
            crate::root::test_plugins::operator_client()
                .put(format!("http://{addr}/api/v1/admin/keys/{id}"))
                .json(&json::json!({"group": "team"}))
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let deleting = tokio::spawn(delete_team(addr));
    for r in rebinding {
        r.await.expect("rebind joins");
    }
    deleting.await.expect("delete joins");

    let live = handle.load();
    for key in g.all_keys_async().await.expect("keys readable") {
        if let Some(bound) = key.group.as_deref() {
            assert!(
                live.groups_registry.contains_key(bound),
                "DANGLING REBIND: key `{}` points at removed group `{bound}`",
                key.id
            );
        }
    }
    server.abort();
    println!("{WITNESS}");
}
async fn mint(addr: std::net::SocketAddr, name: &str, group: Option<&str>) -> StatusCode {
    let body = match group {
        Some(g) => json::json!({"name": name, "group": g}),
        None => json::json!({"name": name}),
    };
    let response = crate::root::test_plugins::operator_client()
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .json(&body)
        .send()
        .await
        .unwrap();
    status_with_body(response).await
}
async fn delete_team(addr: std::net::SocketAddr) -> StatusCode {
    let response = crate::root::test_plugins::operator_client()
        .delete(format!("http://{addr}/api/v1/admin/groups/team"))
        .send()
        .await
        .unwrap();
    status_with_body(response).await
}
/// The status, with the body printed when the write is not a success: the isolated child's
/// stdout is the failure message the parent reports.
async fn status_with_body(response: reqwest::Response) -> StatusCode {
    let status = response.status();
    if !status.is_success() {
        println!("{status}: {}", response.text().await.unwrap_or_default());
    }
    status
}
/// DIAG-STALL (diagnostic, remove once pinned): the worst tick gap's window, `(start, end)`.
type WorstWindow = Arc<std::sync::Mutex<Option<(Instant, Instant)>>>;

fn spawn_liveness_probe() -> (
    Arc<AtomicBool>,
    Arc<AtomicU64>,
    tokio::task::JoinHandle<u64>,
    WorstWindow,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let worst = Arc::new(AtomicU64::new(0));
    let window: WorstWindow = Arc::new(std::sync::Mutex::new(None));
    let probe = {
        let (stop, worst, window) = (stop.clone(), worst.clone(), window.clone());
        tokio::spawn(async move {
            let mut last = Instant::now();
            let mut ticks = 0u64;
            while !stop.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
                let now = Instant::now();
                let gap = now.duration_since(last).as_millis() as u64;
                let before = worst.fetch_max(gap, Ordering::SeqCst);
                if gap > before {
                    *window
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((last, now));
                }
                last = now;
                ticks += 1;
            }
            ticks
        })
    };
    (stop, worst, probe, window)
}

/// DIAG-STALL (diagnostic, remove once pinned): one greppable line per phase mark of the delete's
/// path (`phase=<mark> ms=<until the next mark>`), then the worst tick gap with the phase that was
/// in progress when the worker stopped yielding (`during`, the last mark at or before the gap's
/// start) and every mark recorded inside the gap (`inside`: the marks the stalled stretch itself
/// passed). Printed after the measured delete, so it does not move what it reports.
fn diag_stall_report(
    t0: Instant,
    marks: &[(Instant, &'static str)],
    window: Option<(Instant, Instant)>,
    worst_ms: u64,
) {
    let at = |instant: Instant| instant.saturating_duration_since(t0).as_secs_f64() * 1000.0;
    for (index, (instant, phase)) in marks.iter().enumerate() {
        let next = marks.get(index + 1).map(|(next, _)| *next);
        let ms = next.map_or(0.0, |next| {
            next.saturating_duration_since(*instant).as_secs_f64() * 1000.0
        });
        println!(
            "DIAG-STALL phase={phase} ms={ms:.1} at_ms={:.1}{}",
            at(*instant),
            if next.is_none() { " last" } else { "" }
        );
    }
    match window {
        Some((start, end)) => {
            let during = marks
                .iter()
                .rev()
                .find(|(instant, _)| *instant <= start)
                .map_or("before_first_mark", |(_, phase)| *phase);
            let inside: Vec<&str> = marks
                .iter()
                .filter(|(instant, _)| *instant > start && *instant < end)
                .map(|(_, phase)| *phase)
                .collect();
            let after = marks
                .iter()
                .find(|(instant, _)| *instant >= end)
                .map_or("after_last_mark", |(_, phase)| *phase);
            println!(
                "DIAG-STALL worst_gap_ms={worst_ms} during={during} gap_start_ms={:.1} \
                 gap_end_ms={:.1} inside=[{}] next={after}",
                at(start),
                at(end),
                inside.join(",")
            );
        }
        None => println!("DIAG-STALL worst_gap_ms={worst_ms} during=none (no gap recorded)"),
    }
}
struct SlowStore {
    inner: Arc<dyn PersistenceBackend>,
    delay: Duration,
    reads: Arc<AtomicU64>,
}
impl SlowStore {
    /// `inner` with every key scan of the identity namespace delayed by `delay`, counted in `reads`.
    fn new(
        inner: Arc<dyn PersistenceBackend>,
        delay: Duration,
        reads: Arc<AtomicU64>,
    ) -> Arc<dyn PersistenceBackend> {
        Arc::new(Self {
            inner,
            delay,
            reads,
        })
    }
}
impl PersistenceBackend for SlowStore {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            busbar_kernel::test_hooks::diag_stall::mark("store.read");
            let answer = self.inner.read(request).await;
            busbar_kernel::test_hooks::diag_stall::mark("store.read.done");
            answer
        })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            if request.namespace.0 == *b"busbar.identity1" && request.prefix.first() == Some(&b'K')
            {
                busbar_kernel::test_hooks::diag_stall::mark("store.list_keys");
                self.reads.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                let page = self.inner.scan(request).await;
                busbar_kernel::test_hooks::diag_stall::mark("store.list_keys.done");
                return page;
            }
            busbar_kernel::test_hooks::diag_stall::mark("store.scan");
            let page = self.inner.scan(request).await;
            busbar_kernel::test_hooks::diag_stall::mark("store.scan.done");
            page
        })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            busbar_kernel::test_hooks::diag_stall::mark("store.commit");
            let decision = self.inner.commit(candidate, key).await;
            busbar_kernel::test_hooks::diag_stall::mark("store.commit.done");
            decision
        })
    }
}
/// The `config.json` and `providers.json` a served App starts from: a group change builds its
/// generation on the disk documents, so an App without them refuses it as ephemeral.
fn disk_base(
    directory: &std::path::Path,
    document: &mut serde_json::Value,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let plugins = json::to_vec_pretty(&crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(directory),
    ))
    .unwrap();
    document["plugins"] = serde_json::from_slice(&plugins).unwrap();
    // Boot and disk rebuilds use this same explicit verifier of core-signed tokens. An empty
    // chain is refused by the real loader; do not rely on the serving fixture rewriting it.
    document["auth"]["chain"] = serde_json::json!(["keys"]);
    // The listeners serve plaintext as the served fixture does (`plaintext_listeners`): a
    // configuration generation built from this file must state that acceptance itself.
    let plaintext = serde_json::json!({"accept": ["plaintext"], "reason": "test fixture listener"});
    document["listen_insecure_transport"] = plaintext.clone();
    document["admin_listen_insecure_transport"] = plaintext;
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    (config_path, providers_path)
}
