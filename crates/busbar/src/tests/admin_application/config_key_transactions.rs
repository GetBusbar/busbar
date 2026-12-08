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
/// M4: a configuration build's synchronous validation (`config_validate::check_with`: the semantic
/// pass, the root rules, the plugin registry build and any plugins fetch) must not hold the
/// runtime's only worker. The root rules' `check` is the one hook inside `check_with` a test can
/// slow down: it spends `VALIDATION_COST` of blocking work, and the assertion counts the ticks a
/// 5 ms ticker task made WHILE that check ran (not the worst gap of the whole build, so another
/// synchronous stretch elsewhere in the build cannot make this test flaky after a correct fix).
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn config_build_validation_runs_off_the_only_worker() {
    const CHILD: &str = "BUSBAR_CONFIG_BUILD_VALIDATION_OFF_WORKER_CHILD";
    const WITNESS: &str =
        "actual root case config_build_validation_runs_off_the_only_worker completed";
    isolated!(CHILD, WITNESS);
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("config-build-validation-off-worker");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules: Arc<dyn busbar_kernel::appbuild::RootRules> =
        Arc::new(busbar_kernel::appbuild::AcceptAll);
    let crate::root::min3_boot::fixture::Admitted {
        core: opened,
        rules,
    } = crate::root::min3_boot::fixture::open(&cfg, &plugin_config, rules)
        .await
        .unwrap()
        .admit()
        .await;

    let (stop, ticks, worst, ticker) = spawn_timer_ticker();
    // Only the build's own `check` is slowed: the fixture's admission above ran unslowed.
    let slow = Arc::new(SlowCheck {
        inner: rules,
        ticks: Arc::clone(&ticks),
        checks: AtomicU64::new(0),
        fewest_inside: AtomicU64::new(u64::MAX),
    });
    let rules: Arc<dyn busbar_kernel::appbuild::RootRules> = slow.clone();
    tokio::time::sleep(Duration::from_millis(20)).await;
    worst.store(0, Ordering::SeqCst);

    // Spawned, so the build is polled on the runtime's only worker (the test body runs on the
    // runner's own thread, which is not a worker).
    let cfg = crate::root::test_plugins::plaintext_listeners(cfg);
    let built = tokio::spawn(async move {
        busbar_kernel::appbuild::build_app_from_config_with_store(
            cfg,
            plugin_config,
            None,
            Default::default(),
            Default::default(),
            (None, None),
            None,
            &rules,
            Some(opened),
            false,
        )
        .await
        .map(|_| ())
    })
    .await
    .expect("the build task joins");
    stop.store(true, Ordering::SeqCst);
    ticker.await.expect("the ticker joins");

    built.expect("the actual product builds the deployment");
    let checks = slow.checks.load(Ordering::SeqCst);
    assert!(
        checks >= 1,
        "the build must have gone through the slowed root check it is measuring"
    );
    let inside = slow.fewest_inside.load(Ordering::SeqCst);
    let worst_gap = worst.load(Ordering::SeqCst);
    assert!(
        inside >= MIN_TICKS_INSIDE_VALIDATION,
        "EXECUTOR STALLED: the {}ms ticker advanced only {inside} times during the {}ms of \
         synchronous validation (at least {MIN_TICKS_INSIDE_VALIDATION} required; {checks} \
         check(s); worst tick gap over the whole build {worst_gap}ms). \
         config_validate::check_with ran on the runtime's only worker: build_app_native must \
         hand the worker off while it validates.",
        VALIDATION_TICK.as_millis(),
        VALIDATION_COST.as_millis(),
    );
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
    let _app = served.current();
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
    #[allow(clippy::new_ret_no_self)] // a constructor returning the backend trait object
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

// M4 (a configuration build's validation runs off the runtime worker): the runtime-type guard,
// an unchanged refusal, and builds that still run one at a time.

/// M4 runtime-type guard: the build's validation leaves the runtime worker only on a multi-thread
/// runtime (`block_in_place` panics on a current-thread one). On a current-thread runtime the same
/// group delete validates inline and applies.
#[tokio::test(flavor = "current_thread")]
async fn config_apply_on_a_current_thread_runtime_does_not_panic() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    let probe = Arc::new(CheckProbe::default());
    let served = crate::distribution::rig::native_admin::serve(
        team_serving("m4-current-thread").wrap_rules(probe.wrap()),
    )
    .await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _kept) = served.into_parts();
    probe.reset();

    let (status, body) = tokio::spawn(delete_team_with_body(addr))
        .await
        .expect("the delete joins: no panic on the current-thread runtime");

    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the group delete applies on a current-thread runtime: {body}"
    );
    assert!(
        probe.checks.load(Ordering::SeqCst) >= 1,
        "the delete's build ran its validation (the inline path of the runtime-type guard)"
    );
    assert!(
        !handle.load().groups_registry.contains_key("team"),
        "the validated generation is the one applied"
    );
    server.abort();
    println!("{WITNESS}");
}

/// M4: a validation refusal raised off the runtime worker refuses the change with the same error
/// and applies nothing; the same change applies once validation accepts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn refused_validation_off_the_worker_refuses_and_applies_nothing() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    let probe = Arc::new(CheckProbe::default());
    let served = crate::distribution::rig::native_admin::serve(
        team_serving("m4-refused-validation").wrap_rules(probe.wrap()),
    )
    .await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _kept) = served.into_parts();
    probe.reset();
    probe.refuse.store(true, Ordering::SeqCst);
    let before = handle.load();

    let (status, body) = tokio::spawn(delete_team_with_body(addr))
        .await
        .expect("the refused delete joins");

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a validation refusal is the same invalid-configuration answer: {body}"
    );
    assert!(
        body.contains(WIDGET_RULE_REFUSAL),
        "the refusal carries the validation's own error: {body}"
    );
    assert!(
        probe.checks.load(Ordering::SeqCst) >= 1,
        "the refusal came from the build's validation"
    );
    let after = handle.load();
    assert!(
        Arc::ptr_eq(&after, &before),
        "a refused validation publishes nothing"
    );
    assert!(
        after.groups_registry.contains_key("team"),
        "a refused validation applies nothing"
    );

    probe.refuse.store(false, Ordering::SeqCst);
    let (status, body) = tokio::spawn(delete_team_with_body(addr))
        .await
        .expect("the accepted delete joins");
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the same change applies once validation accepts it: {body}"
    );
    assert!(!handle.load().groups_registry.contains_key("team"));
    server.abort();
    println!("{WITNESS}");
}

/// M4: with validation off the runtime worker (whose queue another thread then serves), two
/// concurrent configuration changes still build one at a time under the configuration-mutation
/// lock: their validations never overlap, and the second builds on the first's result (both
/// groups are served at the end; neither change is lost).
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn concurrent_config_applies_validate_one_at_a_time() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    let probe = Arc::new(CheckProbe::default());
    let served = crate::distribution::rig::native_admin::serve(
        team_serving("m4-concurrent-applies").wrap_rules(probe.wrap()),
    )
    .await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _kept) = served.into_parts();
    probe.reset();
    // Each validation holds its thread long enough for the other request to arrive meanwhile.
    probe.cost_ms.store(150, Ordering::SeqCst);

    let first = tokio::spawn(create_group(addr, "widgets_a"));
    let second = tokio::spawn(create_group(addr, "widgets_b"));
    let (first, second) = (
        first.await.expect("the first create joins"),
        second.await.expect("the second create joins"),
    );

    assert_eq!(first.0, StatusCode::CREATED, "widgets_a: {}", first.1);
    assert_eq!(second.0, StatusCode::CREATED, "widgets_b: {}", second.1);
    assert!(
        probe.checks.load(Ordering::SeqCst) >= 2,
        "both changes went through the build's validation"
    );
    assert_eq!(
        probe.most.load(Ordering::SeqCst),
        1,
        "TWO CONFIG BUILDS AT ONCE: validations overlapped; builds must run one at a time"
    );
    let served_now = handle.load();
    assert!(
        served_now.groups_registry.contains_key("widgets_a")
            && served_now.groups_registry.contains_key("widgets_b"),
        "LOST UPDATE: the second change must build on the first's result"
    );
    server.abort();
    println!("{WITNESS}");
}

/// The served deployment of the M4 tests (the set-up of the tests above, without the delayed
/// Store): the actual store, the operator, a `team` group and the disk documents a group change
/// builds its generation on.
fn team_serving(tag: &str) -> crate::distribution::rig::native_admin::AdminServing {
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(tag);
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
    crate::distribution::rig::native_admin::AdminServing::new(
        document,
        crate::root::test_plugins::trusted_config(&directory),
    )
    .config_paths(Some(config_path), Some(providers_path))
}

async fn delete_team_with_body(addr: std::net::SocketAddr) -> (StatusCode, String) {
    let response = crate::root::test_plugins::operator_client()
        .delete(format!("http://{addr}/api/v1/admin/groups/team"))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

async fn create_group(addr: std::net::SocketAddr, name: &'static str) -> (StatusCode, String) {
    let response = crate::root::test_plugins::operator_client()
        .post(format!("http://{addr}/api/v1/admin/groups"))
        .json(&json::json!({"name": name, "config": {}}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

/// The error the probe's root check refuses with when armed to refuse.
const WIDGET_RULE_REFUSAL: &str = "widget rule refused this configuration (m4 probe)";

/// What the M4 tests observe of the build's root check (called inside the build's validation):
/// how many ran, how many ran at once, and whether to refuse or dwell.
#[derive(Default)]
struct CheckProbe {
    checks: AtomicU64,
    inflight: AtomicU64,
    most: AtomicU64,
    cost_ms: AtomicU64,
    refuse: AtomicBool,
}

impl CheckProbe {
    fn reset(&self) {
        self.checks.store(0, Ordering::SeqCst);
        self.most.store(0, Ordering::SeqCst);
    }

    fn wrap(
        self: &Arc<Self>,
    ) -> impl FnOnce(
        Arc<dyn busbar_kernel::appbuild::RootRules>,
    ) -> Arc<dyn busbar_kernel::appbuild::RootRules>
           + 'static {
        let probe = Arc::clone(self);
        move |inner| {
            Arc::new(ProbedCheck { inner, probe }) as Arc<dyn busbar_kernel::appbuild::RootRules>
        }
    }
}

/// The served deployment's own rules with `check` observed by a [`CheckProbe`]; every other rule
/// is forwarded unchanged.
struct ProbedCheck {
    inner: Arc<dyn busbar_kernel::appbuild::RootRules>,
    probe: Arc<CheckProbe>,
}

impl busbar_kernel::appbuild::RootRules for ProbedCheck {
    fn restart_reader(&self) -> Option<&dyn busbar_kernel::appbuild::RootRules> {
        self.inner.restart_reader()
    }
    fn prepare_read(
        &self,
        input: &busbar_kernel::config::grammar::PhaseOneIn<'_>,
    ) -> Result<
        busbar_kernel::config::grammar::PreparedConfigRead,
        busbar_kernel::config::GrammarRefusal,
    > {
        self.inner.prepare_read(input)
    }
    fn prepare_candidate<'a>(
        &'a self,
        cfg: &'a busbar_kernel::config::RootCfg,
        plugins: &'a busbar_kernel::config::PluginsCfg,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Option<busbar_kernel::appbuild::CandidatePreparation>, String>,
    > {
        self.inner.prepare_candidate(cfg, plugins)
    }
    fn grammar(
        &self,
        input: &busbar_kernel::config::grammar::PhaseOneIn<'_>,
    ) -> Result<busbar_kernel::config::Grammar, busbar_kernel::config::GrammarRefusal> {
        self.inner.grammar(input)
    }
    fn secret_resolver<'a>(
        &'a self,
        cfg: &'a busbar_kernel::config::RootCfg,
        plugins: &'a busbar_kernel::config::PluginsCfg,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Arc<busbar_kernel::config::secret::SecretResolver>, String>,
    > {
        self.inner.secret_resolver(cfg, plugins)
    }
    fn check(&self, cfg: &busbar_kernel::config::RootCfg) -> Result<(), String> {
        let probe = &self.probe;
        probe.checks.fetch_add(1, Ordering::SeqCst);
        let now = probe.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        probe.most.fetch_max(now, Ordering::SeqCst);
        let cost = probe.cost_ms.load(Ordering::SeqCst);
        if cost > 0 {
            std::thread::sleep(Duration::from_millis(cost));
        }
        probe.inflight.fetch_sub(1, Ordering::SeqCst);
        if probe.refuse.load(Ordering::SeqCst) {
            return Err(WIDGET_RULE_REFUSAL.to_owned());
        }
        self.inner.check(cfg)
    }
    fn held_document(
        &self,
        path: &std::path::Path,
    ) -> Option<busbar_contract::secure::SecureString> {
        self.inner.held_document(path)
    }
    fn check_built(&self, app: &mut busbar_kernel::state::App) -> Result<(), String> {
        self.inner.check_built(app)
    }
    fn check_publication(&self, app: &busbar_kernel::state::App) -> Result<(), String> {
        self.inner.check_publication(app)
    }
    fn mounted_plugin_paths(
        &self,
        app: &busbar_kernel::state::App,
    ) -> Option<std::collections::HashSet<String>> {
        self.inner.mounted_plugin_paths(app)
    }
    fn planes_awaiting_restart(&self, cfg: &busbar_kernel::config::RootCfg) -> Vec<&'static str> {
        self.inner.planes_awaiting_restart(cfg)
    }
    fn destinations_applied(&self, destinations: &busbar_kernel::config::Destinations) {
        self.inner.destinations_applied(destinations)
    }
    fn claim_ticket_admission(
        &self,
        identity: &busbar_kernel::host_services::VerifiedTicketIdentity,
    ) -> busbar_kernel::host_services::TicketClaimDisposition {
        self.inner.claim_ticket_admission(identity)
    }
    fn unloaded_plane_refusal(&self, keys: &[&str]) -> Option<String> {
        self.inner.unloaded_plane_refusal(keys)
    }
}

/// The stand-in for a heavy configuration's validation: blocking, non-yielding work.
const VALIDATION_COST: Duration = Duration::from_millis(150);
/// The timer ticker's period while the build validates.
const VALIDATION_TICK: Duration = Duration::from_millis(5);
/// A free worker ticks about 30 times in `VALIDATION_COST`; a held one ticks 0 times. 10 leaves
/// room for a loaded debug runner without letting a held worker pass.
const MIN_TICKS_INSIDE_VALIDATION: u64 = 10;
/// A task that wakes every `VALIDATION_TICK` on the runtime's timer: the live tick count (read by
/// [`SlowCheck`] around its blocking work) and the worst interval between two wakes (reported in
/// the failure message only).
fn spawn_timer_ticker() -> (
    Arc<AtomicBool>,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
    tokio::task::JoinHandle<()>,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicU64::new(0));
    let worst = Arc::new(AtomicU64::new(0));
    let ticker = {
        let (stop, ticks, worst) = (stop.clone(), ticks.clone(), worst.clone());
        tokio::spawn(async move {
            let mut last = Instant::now();
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(VALIDATION_TICK).await;
                let now = Instant::now();
                worst.fetch_max(
                    now.duration_since(last).as_millis() as u64,
                    Ordering::SeqCst,
                );
                last = now;
                ticks.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    (stop, ticks, worst, ticker)
}
/// The admitted fixture's rules, with `check` (called inside `config_validate::check_with`)
/// spending `VALIDATION_COST` of blocking work first and recording how far the ticker advanced
/// during it (the fewest over every call). Every other rule is the fixture's own.
struct SlowCheck {
    inner: Arc<dyn busbar_kernel::appbuild::RootRules>,
    ticks: Arc<AtomicU64>,
    checks: AtomicU64,
    fewest_inside: AtomicU64,
}
impl busbar_kernel::appbuild::RootRules for SlowCheck {
    fn restart_reader(&self) -> Option<&dyn busbar_kernel::appbuild::RootRules> {
        self.inner.restart_reader()
    }
    fn prepare_read(
        &self,
        input: &busbar_kernel::config::grammar::PhaseOneIn<'_>,
    ) -> Result<
        busbar_kernel::config::grammar::PreparedConfigRead,
        busbar_kernel::config::GrammarRefusal,
    > {
        self.inner.prepare_read(input)
    }
    fn prepare_candidate<'a>(
        &'a self,
        cfg: &'a busbar_kernel::config::RootCfg,
        plugins: &'a busbar_kernel::config::PluginsCfg,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Option<busbar_kernel::appbuild::CandidatePreparation>, String>,
    > {
        self.inner.prepare_candidate(cfg, plugins)
    }
    fn grammar(
        &self,
        input: &busbar_kernel::config::grammar::PhaseOneIn<'_>,
    ) -> Result<busbar_kernel::config::Grammar, busbar_kernel::config::GrammarRefusal> {
        self.inner.grammar(input)
    }
    fn secret_resolver<'a>(
        &'a self,
        cfg: &'a busbar_kernel::config::RootCfg,
        plugins: &'a busbar_kernel::config::PluginsCfg,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Arc<busbar_kernel::config::secret::SecretResolver>, String>,
    > {
        self.inner.secret_resolver(cfg, plugins)
    }
    fn check(&self, cfg: &busbar_kernel::config::RootCfg) -> Result<(), String> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        let before = self.ticks.load(Ordering::SeqCst);
        std::thread::sleep(VALIDATION_COST);
        let after = self.ticks.load(Ordering::SeqCst);
        self.fewest_inside
            .fetch_min(after.saturating_sub(before), Ordering::SeqCst);
        self.inner.check(cfg)
    }
    fn held_document(
        &self,
        path: &std::path::Path,
    ) -> Option<busbar_contract::secure::SecureString> {
        self.inner.held_document(path)
    }
    fn check_built(&self, app: &mut busbar_kernel::state::App) -> Result<(), String> {
        self.inner.check_built(app)
    }
    fn check_publication(&self, app: &busbar_kernel::state::App) -> Result<(), String> {
        self.inner.check_publication(app)
    }
    fn mounted_plugin_paths(
        &self,
        app: &busbar_kernel::state::App,
    ) -> Option<std::collections::HashSet<String>> {
        self.inner.mounted_plugin_paths(app)
    }
    fn planes_awaiting_restart(&self, cfg: &busbar_kernel::config::RootCfg) -> Vec<&'static str> {
        self.inner.planes_awaiting_restart(cfg)
    }
    fn destinations_applied(&self, destinations: &busbar_kernel::config::Destinations) {
        self.inner.destinations_applied(destinations)
    }
    fn claim_ticket_admission(
        &self,
        identity: &busbar_kernel::host_services::VerifiedTicketIdentity,
    ) -> busbar_kernel::host_services::TicketClaimDisposition {
        self.inner.claim_ticket_admission(identity)
    }
    fn unloaded_plane_refusal(&self, keys: &[&str]) -> Option<String> {
        self.inner.unloaded_plane_refusal(keys)
    }
}

/// BUSBAR-1008: a group delete whose check for bound keys cannot read the keys is refused with a
/// generic 500 `internal`, the group is kept, and the failure is logged with the code and the
/// group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_1008_a_group_delete_that_cannot_read_keys_logs_the_code() {
    const CHILD: &str = "BUSBAR_ADMIN_KEY_TRANSACTION_CHILD";
    const WITNESS: &str = "group delete key read failure assertions completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    let logs = crate::distribution::rig::LogCapture::install_global();
    crate::dist_root_install::install();
    let failing = Arc::new(AtomicBool::new(false));
    let layer = Arc::clone(&failing);
    let served = crate::distribution::rig::native_admin::serve(
        team_serving("admin-group-delete-key-read")
            .decorate_store(move |backend| FailingKeyScan::new(backend, Arc::clone(&layer))),
    )
    .await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _kept) = served.into_parts();
    assert!(handle.load().groups_registry.contains_key("team"));
    failing.store(true, Ordering::SeqCst);
    let (status, body) = delete_team_with_body(addr).await;
    failing.store(false, Ordering::SeqCst);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let body = json::parse_value(body.as_bytes()).expect("an error envelope");
    assert_eq!(body["error"]["code"], "internal");
    assert!(
        handle.load().groups_registry.contains_key("team"),
        "the refused delete keeps the group"
    );
    let line = logs.line_with(&busbar_kernel::diagnostics::GROUP_DELETE_KEY_READ_FAILED);
    assert!(line.contains("group=team"), "{line}");
    assert!(
        line.contains("group delete: cannot read keys to check bindings"),
        "{line}"
    );
    // The control: with the keys readable again the same delete succeeds.
    let (status, body) = delete_team_with_body(addr).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    server.abort();
    println!("{WITNESS}");
}

/// `inner` whose key scans of the identity namespace fail while `failing` is set.
struct FailingKeyScan {
    inner: Arc<dyn PersistenceBackend>,
    failing: Arc<AtomicBool>,
}
impl FailingKeyScan {
    #[allow(clippy::new_ret_no_self)] // a constructor returning the backend trait object
    fn new(
        inner: Arc<dyn PersistenceBackend>,
        failing: Arc<AtomicBool>,
    ) -> Arc<dyn PersistenceBackend> {
        Arc::new(Self { inner, failing })
    }
}
impl PersistenceBackend for FailingKeyScan {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            if request.namespace.0 == *b"busbar.identity1"
                && request.prefix.first() == Some(&b'K')
                && self.failing.load(Ordering::SeqCst)
            {
                return Err(Failure::Unavailable);
            }
            self.inner.scan(request).await
        })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        self.inner.commit(candidate, key)
    }
}
