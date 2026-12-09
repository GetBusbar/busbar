// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;

use busbar_kernel as kernel;

use crate::root::test_plugins as plugins;

/// The product deployment with the actual store and, when given, a `decisions` section, read
/// through the real parse and resolve. A described plane has no runtime refused state: a section
/// it refuses refuses the configuration, so the read is the judgement.
fn read_deployment(
    decisions: Option<serde_json::Value>,
) -> (std::path::PathBuf, Result<kernel::config::RootCfg, String>) {
    read_deployment_over(decisions, false)
}

/// [`read_deployment`] over the in-memory application Store, or (`durable`) over the neutral durable
/// fixture Store.
fn read_deployment_over(
    decisions: Option<serde_json::Value>,
    durable: bool,
) -> (std::path::PathBuf, Result<kernel::config::RootCfg, String>) {
    crate::dist_root_install::install();
    let library_path = if durable {
        crate::root::test_plugins::fixture_store_library()
    } else {
        crate::root::test_plugins::application_store_library()
    };
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!("plane-health-{}", kernel::door::op_id().counter()));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = if durable {
        crate::root::test_plugins::fixture_store_settings(&directory)
    } else {
        crate::root::test_plugins::application_store_settings(&directory)
    };
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let mut document = serde_json::json!({
        "providers": {},
        "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    if let Some(section) = decisions {
        document["decisions"] = section;
    }
    let read =
        kernel::config::deploy_from_deserializer(document, &crate::root::boot::axis_test_grammar())
            .map_err(|e| e.to_string())
            .and_then(|deploy| {
                kernel::config::resolve(&deploy, &Default::default())
                    .map_err(|errors| errors.join("; "))
            });
    (directory, read)
}

async fn lane_less_app(decisions: Option<serde_json::Value>) -> Arc<kernel::state::App> {
    Arc::new(lane_less_built(decisions).await)
}

async fn lane_less_built(decisions: Option<serde_json::Value>) -> kernel::state::App {
    lane_less_built_over(decisions, false).await
}

/// [`lane_less_built`] over the in-memory application Store, or (`durable`) the durable fixture Store.
async fn lane_less_built_over(
    decisions: Option<serde_json::Value>,
    durable: bool,
) -> kernel::state::App {
    let (directory, read) = read_deployment_over(decisions, durable);
    let config = read.expect("the product deployment parses and resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules =
        Arc::new(crate::root::door_steps::Rules::default()) as Arc<dyn kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the actual product builds the readiness deployment");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
            crate::root::kernel::ROOT_RATE_CARD
                .keep_in_store(
                    app.governance
                        .as_ref()
                        .expect("the actual deployment configured governance")
                        .core_store_handle()
                        .expect("the configured Store exposes its rate-history slots"),
                    146,
                )
                .expect("the native rate-card Store binds");
        };
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the configured Store boots its initial rate history");
    }
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    assert_eq!(
        app.engine_tables_view().lane_count(),
        0,
        "no model lane may mask the plane's readiness"
    );
    app
}

async fn lane_less_healthz(decisions: Option<serde_json::Value>) -> (u16, Vec<u8>) {
    let resp =
        kernel::endpoints::healthz(kernel::state::CurrentApp(lane_less_app(decisions).await)).await;
    let status = resp.status().as_u16();
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    (status, body.to_vec())
}

#[tokio::test]
async fn healthz_with_no_model_lane_is_ready_when_a_configured_plane_opened() {
    assert_eq!(
        lane_less_healthz(Some(serde_json::json!({ "models": {} }))).await,
        (200, b"ok".to_vec()),
        "a lane-less deployment whose configured plane's section was admitted is ready"
    );
}

#[tokio::test]
async fn healthz_with_no_model_lane_is_unready_when_the_planes_open_refused() {
    // A described plane has no runtime refused state: a section it refuses refuses the
    // configuration, so the deployment never starts and no health answer exists to be 200.
    let (_directory, read) = read_deployment(Some(serde_json::json!({ "models": [] })));
    let refusal =
        read.expect_err("a decisions section the plane refuses refuses the configuration");
    assert!(
        refusal.contains("decisions"),
        "the refusal names the plane's section: {refusal}"
    );
}

#[tokio::test]
async fn healthz_of_an_admin_only_engine_is_ready() {
    assert_eq!(
        lane_less_healthz(None).await,
        (200, b"ok".to_vec()),
        "no model plane, no providers and no other plane configured: lanes do not count against health"
    );
}

#[tokio::test]
async fn readiness_requires_its_root_state_and_present_configured_plane() {
    let app = lane_less_app(Some(serde_json::json!({ "models": {} }))).await;
    let missing = kernel::endpoints::readyz(kernel::state::CurrentApp(app.clone()), None).await;
    assert_eq!(missing.status(), 503);
    let core = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap();
    let journal = kernel::persistence::journal::runtime::RuntimeJournal::open(
        core,
        899,
        kernel::persistence::journal::runtime::BufferBudget {
            records: 1,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let probes = Arc::new(kernel::endpoints::ProbeState::new(Some(journal)));
    let response = kernel::endpoints::readyz(
        kernel::state::CurrentApp(app.clone()),
        Some(axum::Extension(probes.clone())),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert!(
        app.plane_sections
            .as_ref()
            .is_some_and(|sections| sections.contains("decisions")),
        "the configuration read records the decisions plane as configured"
    );
}

#[tokio::test]
async fn readiness_observes_journal_custody_without_affecting_liveness_or_admission() {
    let app = lane_less_app(None).await;
    let gov = app.governance.as_ref().unwrap();
    let core = gov.core_store_handle().unwrap();
    let journal = kernel::persistence::journal::runtime::RuntimeJournal::open(
        core,
        900,
        kernel::persistence::journal::runtime::BufferBudget {
            records: 1,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let probes = Arc::new(kernel::endpoints::ProbeState::new(Some(journal.clone())));
    let before = gov.admissions().live();
    for blocked in [false, true] {
        if blocked {
            journal
                .stage_run(&[busbar_kernel_wal::Entry::new(
                    busbar_kernel_wal::RecordClass::Load,
                    Vec::new(),
                )])
                .unwrap();
        }
        let response = kernel::endpoints::readyz(
            kernel::state::CurrentApp(app.clone()),
            Some(axum::Extension(probes.clone())),
        )
        .await;
        assert_eq!(response.status().as_u16(), if blocked { 503 } else { 200 });
        assert_eq!(
            response.headers()["content-type"],
            "text/plain; charset=utf-8"
        );
        assert_eq!(kernel::endpoints::livez().await.status(), 200);
        assert_eq!(gov.admissions().live(), before);
    }
    probes.begin_stopping();
    journal.stop_staging().unwrap();
    let response = kernel::endpoints::readyz(
        kernel::state::CurrentApp(app),
        Some(axum::Extension(probes)),
    )
    .await;
    assert_eq!(response.status(), 503);
    assert_eq!(kernel::endpoints::livez().await.status(), 200);
}

#[tokio::test]
async fn probe_routes_are_public_and_head_has_no_body() {
    use tower::ServiceExt;
    let mut app = lane_less_app(None).await;
    Arc::get_mut(&mut app).unwrap().governance = None;
    let handle = Arc::new(kernel::state::AppHandle::new(app));
    let probes = Arc::new(kernel::endpoints::ProbeState::new(None));
    let router = kernel::router::build_admin_router_on_with_dispatch_layer(
        &handle,
        1024,
        false,
        crate::root::listener::deferred_dispatch_layer,
    )
    .layer(axum::Extension(probes.clone()));
    let data = kernel::router::build_router(handle.load()).layer(axum::Extension(probes));
    for router in [router, data] {
        for path in ["/livez", "/readyz"] {
            for method in ["GET", "HEAD"] {
                let response = router
                    .clone()
                    .oneshot(
                        axum::http::Request::builder()
                            .method(method)
                            .uri(path)
                            .body(axum::body::Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    200,
                    "{method} {path} without credentials"
                );
                assert_eq!(
                    response.headers()["content-type"],
                    "text/plain; charset=utf-8"
                );
                let body = axum::body::to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap();
                assert_eq!(
                    body.as_ref(),
                    if method == "HEAD" {
                        b"".as_slice()
                    } else {
                        b"ok".as_slice()
                    }
                );
            }
        }
    }
}

#[tokio::test]
async fn readiness_refuses_missing_durability_and_closed_governed_admission() {
    let app = lane_less_app(None).await;
    let gov = app.governance.as_ref().unwrap();
    let without_journal = Arc::new(kernel::endpoints::ProbeState::new(None));
    assert_eq!(
        kernel::endpoints::readyz(
            kernel::state::CurrentApp(app.clone()),
            Some(axum::Extension(without_journal))
        )
        .await
        .status(),
        503
    );
    let journal = kernel::persistence::journal::runtime::RuntimeJournal::open(
        gov.core_store_handle().unwrap(),
        901,
        kernel::persistence::journal::runtime::BufferBudget {
            records: 1,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let probes = Arc::new(kernel::endpoints::ProbeState::new(Some(journal)));
    assert_eq!(
        kernel::endpoints::readyz(
            kernel::state::CurrentApp(app.clone()),
            Some(axum::Extension(probes.clone()))
        )
        .await
        .status(),
        200
    );
    gov.admissions().close();
    assert_eq!(
        kernel::endpoints::readyz(
            kernel::state::CurrentApp(app),
            Some(axum::Extension(probes))
        )
        .await
        .status(),
        503
    );
    assert_eq!(kernel::endpoints::livez().await.status(), 200);
}

/// The codes `GET /info` lists under `readiness.reasons` for `app` on a handle bound to `probes`
/// (the same judgement `/readyz` answers from).
fn readiness_codes(
    app: &Arc<kernel::state::App>,
    probes: Arc<kernel::endpoints::ProbeState>,
) -> Vec<String> {
    let handle = kernel::state::AppHandle::new(app.clone());
    assert!(handle.set_probes(probes).is_ok());
    handle
        .readiness(&handle.load())
        .iter()
        .map(|reason| reason.diagnostic.banner().to_string())
        .collect()
}

/// BUSBAR-1015: a governed deployment whose probes were bound without a journal is not ready,
/// and names the code as its reason; with a journal the reason is gone.
#[tokio::test]
async fn err_busbar_1015_probes_without_a_journal_name_the_code() {
    let app = lane_less_app(None).await;
    let gov = app.governance.as_ref().unwrap();
    let banner = kernel::diagnostics::READINESS_DURABILITY_ABSENT
        .banner()
        .to_string();
    assert_eq!(banner, "BUSBAR-1015");
    let without_journal = Arc::new(kernel::endpoints::ProbeState::new(None));
    assert_eq!(
        kernel::endpoints::readyz(
            kernel::state::CurrentApp(app.clone()),
            Some(axum::Extension(without_journal.clone()))
        )
        .await
        .status(),
        503
    );
    let codes = readiness_codes(&app, without_journal);
    assert!(codes.contains(&banner), "{codes:?}");
    let journal = kernel::persistence::journal::runtime::RuntimeJournal::open(
        gov.core_store_handle().unwrap(),
        902,
        kernel::persistence::journal::runtime::BufferBudget {
            records: 1,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let codes = readiness_codes(
        &app,
        Arc::new(kernel::endpoints::ProbeState::new(Some(journal))),
    );
    assert!(!codes.contains(&banner), "{codes:?}");
}

/// BUSBAR-1016: a journal whose custody buffer is full refuses money; readiness closes and names
/// the code as its reason, while liveness stays open.
#[tokio::test]
async fn err_busbar_1016_a_journal_refusing_money_names_the_code() {
    let app = lane_less_app(None).await;
    let gov = app.governance.as_ref().unwrap();
    let banner = kernel::diagnostics::READINESS_JOURNAL_REFUSES_MONEY
        .banner()
        .to_string();
    assert_eq!(banner, "BUSBAR-1016");
    let journal = kernel::persistence::journal::runtime::RuntimeJournal::open(
        gov.core_store_handle().unwrap(),
        903,
        kernel::persistence::journal::runtime::BufferBudget {
            records: 1,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let probes = Arc::new(kernel::endpoints::ProbeState::new(Some(journal.clone())));
    let codes = readiness_codes(&app, probes.clone());
    assert!(!codes.contains(&banner), "{codes:?}");
    journal
        .stage_run(&[busbar_kernel_wal::Entry::new(
            busbar_kernel_wal::RecordClass::Load,
            Vec::new(),
        )])
        .unwrap();
    assert_eq!(
        kernel::endpoints::readyz(
            kernel::state::CurrentApp(app.clone()),
            Some(axum::Extension(probes.clone()))
        )
        .await
        .status(),
        503
    );
    let codes = readiness_codes(&app, probes);
    assert!(codes.contains(&banner), "{codes:?}");
    assert_eq!(kernel::endpoints::livez().await.status(), 200);
    journal.stop_staging().unwrap();
}

/// BUSBAR-7112: a configured plane whose door did not open is the readiness reason
/// `readiness-plane-not-open`: `/readyz` answers 503 and the reason carries the code and the time
/// the refusal began. The same deployment with every door open is ready.
#[tokio::test]
async fn a_configured_plane_whose_door_did_not_open_is_not_ready_with_busbar_7112() {
    const REFUSED_MS: u64 = 1_700_000_000_123;
    let mut app = lane_less_built(Some(serde_json::json!({ "models": {} }))).await;
    let core = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap();
    let journal = kernel::persistence::journal::runtime::RuntimeJournal::open(
        core,
        898,
        kernel::persistence::journal::runtime::BufferBudget {
            records: 1,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let probes = Arc::new(kernel::endpoints::ProbeState::new(Some(journal)));
    let reasons = |app: &kernel::state::App| -> Vec<(u16, u64)> {
        probes
            .readiness(app)
            .iter()
            .map(|reason| (reason.diagnostic.code, reason.since_ms))
            .collect()
    };
    assert_eq!(reasons(&app), vec![], "every door open: nothing to report");
    let mut flipped = 0;
    for slot in app.plane_slots.values_mut() {
        if let Some(door) = slot.downcast_ref::<kernel::plane_driver::door::DoorSlot>() {
            let mut refused = door.clone();
            refused.opened = false;
            refused.refused_ms = REFUSED_MS;
            *slot = Arc::new(refused);
            flipped += 1;
        }
    }
    assert!(flipped > 0, "the configured plane holds a door slot");
    assert_eq!(
        reasons(&app),
        vec![(7112, REFUSED_MS)],
        "one reason: the code and when its door was first refused"
    );
    let app = Arc::new(app);
    let response = kernel::endpoints::readyz(
        kernel::state::CurrentApp(app),
        Some(axum::Extension(probes)),
    )
    .await;
    assert_eq!(response.status(), 503);
}

/// BUSBAR-7030: booting a configured STATEFUL plane (a registration in its section) over the
/// in-memory store warns with the code; a deployment with no plane registration does not.
#[tokio::test]
async fn a_stateful_plane_over_the_in_memory_store_warns_busbar_7030() {
    #[derive(Clone, Default)]
    struct Printed(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Printed {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let printed = Printed::default();
    let writer = printed.clone();
    let _logs = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_target(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );
    tracing::callsite::rebuild_interest_cache();
    let warned = || {
        String::from_utf8(printed.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains("diag=BUSBAR-7030"))
            .count()
    };
    let _ = lane_less_built(None).await;
    assert_eq!(warned(), 0, "no plane registration: nothing to lose");
    let _ = lane_less_built(Some(serde_json::json!({ "models": {} }))).await;
    assert_eq!(
        warned(),
        1,
        "a registered plane on the in-memory store warns once"
    );
}

/// BUSBAR-7030 as published (docs/errors/1.6/BUSBAR-7030.md): a STATEFUL plane (a registration in
/// its section) on the in-memory store is a WARN, not a boot refusal: the node boots and one WARN
/// line carries the code and says plane task state will not survive a restart. The same stateful
/// plane on a durable Store warns nothing: its state survives a restart.
#[tokio::test]
async fn busbar_7030_warns_only_for_a_stateful_plane_on_the_in_memory_store_and_never_refuses() {
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    let ephemeral = lane_less_built_over(Some(serde_json::json!({ "models": {} })), false).await;
    let logged = crate::root::test_plugins::captured_text(&captured);
    let warned: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("diag=BUSBAR-7030"))
        .collect();
    assert_eq!(warned.len(), 1, "warned once: {logged}");
    assert!(warned[0].contains("WARN"), "a WARN: {}", warned[0]);
    assert!(
        warned[0].contains("will NOT survive a restart")
            && warned[0].contains("Configure a durable store plugin"),
        "it names the loss and the fix: {}",
        warned[0]
    );
    assert!(
        !logged
            .lines()
            .any(|line| line.contains("diag=BUSBAR-7030") && line.contains("ERROR")),
        "never an error: {logged}"
    );
    assert!(
        !ephemeral.plane_slots.is_empty(),
        "not a boot refusal: the stateful plane is configured on the booted node"
    );
    drop(guard);

    let (guard, captured) = crate::root::test_plugins::capture_logs();
    let durable = lane_less_built_over(Some(serde_json::json!({ "models": {} })), true).await;
    let logged = crate::root::test_plugins::captured_text(&captured);
    drop(guard);
    assert_ne!(
        durable
            .governance
            .as_ref()
            .expect("the durable Store's governance")
            .core_store_handle()
            .expect("its CoreStore")
            .info()
            .durability,
        busbar_contract::persistence::Durability::Ephemeral,
        "the fixture Store is durable"
    );
    assert!(
        !durable.plane_slots.is_empty(),
        "the same stateful plane is configured"
    );
    assert!(
        !logged.contains("diag=BUSBAR-7030"),
        "a durable Store keeps plane task state: nothing to warn: {logged}"
    );
}

/// BUSBAR-9028: until the root binds the durability service the probes read, the handle's
/// readiness names `readiness-unbound` since the handle was made; once probes are bound the
/// reason is gone.
#[tokio::test]
async fn an_unbound_probe_service_is_not_ready_with_busbar_9028() {
    let app = lane_less_app(None).await;
    let before = kernel::store::now_ms();
    let handle = kernel::state::AppHandle::new(app.clone());
    let after = kernel::store::now_ms();
    let reasons = handle.readiness(&app);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert_eq!(reasons[0].diagnostic.code, 9028);
    assert!(
        (before..=after).contains(&reasons[0].since_ms),
        "since the handle was made: {}",
        reasons[0].since_ms
    );
    let unbound = kernel::endpoints::readyz(kernel::state::CurrentApp(app), None).await;
    assert_eq!(unbound.status(), 503);
}
