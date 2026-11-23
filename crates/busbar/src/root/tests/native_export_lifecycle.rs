// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Installed native Export images through the real S9 registry, Needs, pump and observation owner.
//! No ExportPort double: the webhook makes actual HTTP requests; metrics routes come from the image.
use super::*;
use crate::root::export_observer::{ExportGeneration, ExportObservers};
use busbar_contract::export_calls::{Delivered, ExportDropReason, ExportLossKind};
use busbar_contract::export_stream::ExportStream;
use busbar_kernel::export::pump::{PortDoor, StopReport};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::sync::{mpsc, oneshot, Notify};

const WAIT: Duration = Duration::from_secs(5);

struct NativeExport {
    door: Arc<PortDoor>,
    witness: Arc<NativeWitness>,
    returned: mpsc::UnboundedReceiver<(u64, u32, Option<u64>)>,
    pumps: Option<crate::root::exports::ports::Exports>,
    observers: Arc<ExportObservers>,
    _generation: ExportGeneration,
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
    startup: Option<busbar_kernel::persistence::startup::Startup>,
    rules: Arc<dyn RootRules>,
    /// The boot App the boot composition built and completed (`min3_boot::finish`, its native
    /// generation installed): handed out with its still unkept limits once, as the boot hands it.
    boot: busbar_kernel::state::App,
    limits: std::sync::Mutex<Option<busbar_kernel::InstalledLimits>>,
    plugins: PluginsCfg,
    document: serde_json::Value,
    name: String,
    directory: PathBuf,
}

fn stage_image(directory: &Path, kind: &str, path: &Path, publisher: &str) -> String {
    // A MIN-3 image is named by its stamp; the root admits no other image.
    let manifest = crate::root::test_plugins::native_manifest(kind, path, publisher);
    let module = manifest.name.clone();
    let bytes = std::fs::read(path).expect("read the separately built actual image");
    let archive =
        crate::root::test_plugins::signed(&crate::root::test_plugins::key(0x5a), manifest, &bytes);
    std::fs::write(directory.join(format!("{module}.tar.gz")), archive).unwrap();
    module
}

impl NativeExport {
    /// `variable` names the test-library variable (scripts/test-libs.sh) that holds the image of the exporter
    /// under test. Unset is a failure naming the variable: never a skip, never a profile-directory fallback.
    ///
    /// The deployment boots through the production composition, as the shared native admin fixture
    /// boots it (`rig::native_admin::prepare` then `Prepared::serve`): the Store admitted once by
    /// `min3_boot::prepare_bootstrap`, every instance prepared, the boot App built over the Store, and
    /// `min3_boot::finish` opening the exporter and its pump door. The rules carry the native
    /// listener plan and the native candidate factory, so every later generation is prepared by the
    /// real candidate producer.
    async fn open(variable: &str, settings: serde_json::Value) -> Self {
        crate::dist_root_install::install();
        busbar_core_admin::install();
        // The linked operator credential, published and bound as the production start stage does
        // (finish builds an App, which refuses BUSBAR-3115 with no operator credential bound).
        crate::root::test_plugins::bind_operator();
        let name = format!("native-export-{}", busbar_kernel::door::op_id().counter());
        let directory = crate::root::test_plugins::scratch(&name);
        let store_module = stage_image(
            &directory,
            "store",
            &crate::root::test_plugins::application_store_library(),
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
            panic!("{variable} is unset: it names the Export image under test (. scripts/test-libs.sh && test_libs); this test never skips")
        }));
        assert!(
            path.is_absolute() && path.is_file(),
            "{variable} must name an existing image file, got {}",
            path.display()
        );
        let export_module = stage_image(
            &directory,
            "export",
            &path,
            busbar_plugin_loader::sign::FIRST_PARTY_PUBLISHER,
        );
        let plugins = crate::root::test_plugins::trusted_config(&directory);
        // The candidate build needs the node's operator credential, as every booted node has one.
        crate::dist_root_install::install();
        let operator = crate::root::test_plugins::bind_operator();
        let mut document = serde_json::json!({
            "providers": {},
            // An empty chain is refused (2723c6e305): the open relay is named, `anonymous`, with its grant.
            "auth": {
                "chain": ["anonymous"],
                "role_bindings": {"anonymous": {"*": {"allowed_pools": ["*"]}}},
                "admin_auth": [operator]
            },
            "identity-providers": {operator: {"module": operator, "settings": {"sha256": busbar_contract::redacted::sha256_hex(b"native-export-operator")}}},
            "store": {"module": store_module, "settings": crate::root::test_plugins::application_store_settings(&directory)},
            "advanced": {"block_private_addresses": false},
            "export": {},
        });
        // The receiver is a loopback mock without TLS: the plaintext is accepted explicitly, on
        // this one exporter, exactly as the BUSBAR-3160 refusal directs. No check is loosened.
        document["export"][&name] = serde_json::json!({
            "module": export_module,
            "settings": settings,
            "insecure_transport": {"accept": "plaintext", "reason": "test receiver is a loopback mock without TLS"},
        });
        Self::write_config(&directory, &document).unwrap();
        crate::root::connector::install_io_reactor();

        // The start stage's images: every linked image of this build and the staged plugins, the
        // document typed under the read that holds them, as the boot types it.
        let process = super::resources().expect("the test process loader resources");
        let shared =
            crate::root::boot::images::process().expect("the process's one loader resources");
        let images = crate::root::boot::images::fixture(process, &plugins)
            .expect("actual installed-image admission");
        let read = Arc::new(
            images
                .prepared_read(&busbar_kernel::config::grammar::PhaseOneIn::of(&plugins))
                .expect("the admitted images' prepared read"),
        );
        let mut deploy =
            busbar_kernel::config::deploy_from_deserializer(&document, read.grammar()).unwrap();
        read.attach(&mut deploy)
            .expect("the document parsed under this read");
        let resolved = busbar_kernel::config::resolve_with_provider_planes(
            &deploy,
            &std::collections::HashMap::new(),
            &crate::root::min3_provider_plan::descriptors(&images)
                .expect("the admitted planes describe their providers"),
        )
        .expect("the native Export deployment resolves");
        let catalogs = resolved.catalogs;
        let cfg = crate::root::test_plugins::plaintext_listeners(resolved.config);
        let guard = crate::root::connector::dest_judge(&cfg).guard().clone();
        // The root's own configuration reader, as main builds it.
        let config_rules = crate::root::boot_app::ProtectedRules {
            reader: crate::root::boot_app::ConfigRules {
                process: Arc::clone(&shared),
            },
            images: images
                .protect(&cfg)
                .expect("the booted images protect the boot's configuration"),
            instances: Arc::new(crate::root::boot::inputs::BootInstances::capture(&cfg)),
            booted: Default::default(),
        };
        // The one admission of the Store's writer: S6 retains it for `finish` and root shutdown.
        let (bootstrap, startup) = crate::root::min3_boot::prepare_bootstrap(
            crate::root::connector::io_reactor(),
            process,
            images.clone(),
            &cfg,
            guard.clone(),
            None,
        )
        .await
        .expect("actual native Store admission")
        .expect("the configured Store is an admitted MIN-3 image");
        let sources = bootstrap.sources();
        let ready = crate::root::min3_boot::prepare_serving(
            bootstrap, process, images, &cfg, &catalogs, guard,
        )
        .await
        .expect("prepare every configured instance of the native Export deployment");
        let core = startup.store().expect("S6 retained the admitted Store");
        busbar_kernel::governance::principal_transition::pending_guard_native(Arc::clone(&core))
            .await
            .expect("no principal transition is pending on the Store");
        crate::root::boot::bind_plugin_floor(Arc::clone(&core))
            .await
            .expect("bind the Store's plugin-floor authority");
        let rules = Arc::new(crate::root::door_steps::Rules::with_reader(
            Some(crate::root::connector::dest_judge(&cfg)
                as Arc<dyn busbar_kernel::host_services::DestJudge>),
            Arc::new(config_rules),
        ));
        let mut boot_cfg = Self::admitted(&document, &plugins, &*rules);
        boot_cfg.operator_file_defs = Some(Arc::new(busbar_kernel::config::OperatorFileDefs::of(
            &deploy.identity_providers,
        )));
        let (mut app, rotation, limits) =
            busbar_kernel::appbuild::build_boot_app(busbar_kernel::appbuild::BootBuild {
                cfg: boot_cfg,
                judged: None,
                plugins_cfg: plugins.clone(),
                overlay_path: None,
                base_hook_names: Default::default(),
                base_group_names: Default::default(),
                config_paths: (Some(directory.join("config.yaml")), None),
                rules: &(Arc::clone(&rules) as Arc<dyn RootRules>),
                boot_store: Arc::clone(&core),
                secret_resolver: ready.resolver(),
                narrator: Some(&ready.narration()),
            })
            .await
            .expect("build the boot App over its actual admitted native owners");
        assert!(rotation.is_none(), "the fixture has no credential rotation");
        limits.stage_boot();

        let node = Arc::new(crate::root::plane_node::Node::new());
        node.rebind_terminal_storage(
            &busbar_kernel::limits::process_admission::ProcessAdmission::new(
                cfg.limits.max_inbound_concurrent,
            ),
        );
        let services = crate::root::serve::compose(
            crate::root::connector::dest_judge(&cfg)
                as Arc<dyn busbar_kernel::host_services::DestJudge>,
            &app,
            Arc::clone(&core),
        );
        let observers = ExportObservers::new();
        let reservation = observers
            .reserve(ready.export_names())
            .expect("reserve the deployment's export observers");
        let (startup, _workers, exports, native, selected) = crate::root::min3_boot::finish(
            ready,
            startup,
            services.kernel(),
            busbar_kernel::plane_driver::port_work::governed_binder(
                app.governance.clone(),
                app.role_bindings.clone(),
            ),
            Some(crate::root::min3_boot::ServingEnvironment::new(&app)),
            &reservation,
        )
        .await
        .expect("open every configured instance, the installed native Export included");
        let plan = Arc::new(
            crate::root::min3_listener_plan::NativeListenerPlan::new(
                crate::root::door_steps::listener_needs(&cfg)
                    .expect("the deployment's listener needs"),
                &native.framers,
            )
            .expect("plan the deployment's native listeners"),
        );
        selected
            .install_initial(&mut app)
            .expect("install the selected policy");
        app.secret_resolver = Arc::clone(&native.resolver);
        let epoch = app
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire);
        crate::root::min3_admin_auth::install(&mut app, Arc::clone(&native.auth), epoch)
            .expect("install the native admin authority");
        // Every later generation is prepared by the native candidate factory over these listeners,
        // as the production boot's rules prepare it.
        let factory = crate::distribution::rig::native_admin::native_candidate_factory(
            shared, sources, &core, &native, &plan, &node, &observers, &services,
        );
        let rules = Arc::new(
            rules
                .with_native_listeners(Arc::clone(&plan))
                .with_native_candidate(factory),
        ) as Arc<dyn RootRules>;
        app.root_rules = Arc::clone(&rules);
        crate::root::min3_candidate::install_initial(
            &mut app,
            Arc::clone(&native),
            Arc::clone(&services),
        )
        .expect("retain the native generation's owners on the App");

        // The witness observes the very port `finish` opened, through the door's own binding
        // seam: same port, same disk binding, no second open and no second door.
        let door = Arc::clone(
            exports
                .doors
                .get(&name)
                .expect("finish opened the configured native exporter's door"),
        );
        let bound = door.binding();
        let (returned, answers) = mpsc::unbounded_channel();
        let witness = Arc::new(NativeWitness {
            port: Arc::clone(&bound.port),
            attempts: AtomicU64::new(0),
            returned,
        });
        door.swap_binding(
            &bound,
            busbar_kernel::export::pump::ExportBinding {
                port: witness.clone(),
                disk: Arc::clone(&bound.disk),
            },
        )
        .map_err(|(refused, _)| refused)
        .expect("the witness forwards the opened port in its exact served shape");
        let generation = reservation.commit();
        exports.start().expect("the published native pump starts");
        Self {
            door,
            witness,
            returned: answers,
            pumps: Some(exports),
            observers,
            _generation: generation,
            core,
            startup: Some(startup),
            rules,
            boot: app,
            limits: std::sync::Mutex::new(Some(limits)),
            plugins,
            document,
            name,
            directory,
        }
    }

    /// `document` read as an admin apply reads its body: phase 1 over `plugins` through the serving
    /// `rules` (the admitted images retained as the read's owner), typed under that read, resolved.
    /// The native candidate factory opens a next generation's instances from exactly that read.
    fn admitted(
        document: &serde_json::Value,
        plugins: &PluginsCfg,
        rules: &dyn RootRules,
    ) -> RootCfg {
        let read = Arc::new(
            busbar_kernel::config::grammar::prepare_read_for(
                &busbar_kernel::config::grammar::PhaseOneIn::of(plugins),
                rules,
            )
            .expect("the serving rules admit the document's plugins again"),
        );
        let mut deploy =
            busbar_kernel::config::deploy_from_deserializer(document, read.grammar()).unwrap();
        read.attach(&mut deploy)
            .expect("the document parsed under this read");
        let resolved = busbar_kernel::config::resolve_with_provider_planes(
            &deploy,
            &std::collections::HashMap::new(),
            read.provider_planes(),
        )
        .expect("the document resolves under its admitted read");
        crate::root::test_plugins::plaintext_listeners(resolved.config)
    }

    fn config(document: &serde_json::Value, plugins: &PluginsCfg) -> RootCfg {
        // The document is typed under the read that holds the admitted images, as the boot types
        // it: a dropped-in exporter's module word is judged from that read.
        let images = crate::root::boot::images::fixture(
            super::resources().expect("the test process loader resources"),
            plugins,
        )
        .expect("actual installed-image admission");
        let read = Arc::new(
            images
                .prepared_read(&busbar_kernel::config::grammar::PhaseOneIn::of(plugins))
                .expect("the admitted images' prepared read"),
        );
        let mut deploy =
            busbar_kernel::config::deploy_from_deserializer(document, read.grammar()).unwrap();
        read.attach(&mut deploy)
            .expect("the document parsed under this read");
        busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap()
    }

    fn send(&self, line: &[u8], hold: Box<dyn Send>) {
        assert_eq!(
            self.door
                .deliver(ExportStream::Logs as u8, line.to_vec(), hold),
            Delivered::Queued
        );
    }

    async fn stop(&mut self, deadline: Instant) -> StopReport {
        let pumps = self.pumps.take().expect("one actual root pump owner");
        let reports = tokio::task::spawn_blocking(move || pumps.stop_until(deadline))
            .await
            .unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].0, self.name);
        reports[0].1
    }

    async fn quiesced(&self) -> StopReport {
        tokio::time::timeout(WAIT, async {
            loop {
                let report = self.door.stop_until(Instant::now());
                if report.worker_stopped {
                    return report;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("native cancellation finishes within the proof bound")
    }

    async fn settle_loss(&self) {
        let first = self.observers.unresolved();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].instance, self.name);
        self.observers.step();
        self.observers.step();
        let still_pending = self.observers.unresolved();
        if !still_pending.is_empty() {
            assert_eq!(
                still_pending, first,
                "ownership transfer cannot replace first-loss facts"
            );
        }
        self.observers.stop_intake();
        let (app, _limits) = self.application(&self.document).await;
        busbar_kernel::audit::auditlog::register_test_audit_stream(&Arc::new(app)).await;
        tokio::time::timeout(WAIT, async {
            loop {
                self.observers.step();
                busbar_kernel::audit::auditlog::flush_pending()
                    .await
                    .unwrap();
                self.observers.step();
                if self.observers.is_settled() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the exact original gets a native confirmation");
        let rows =
            busbar_kernel::audit::auditlog::AUDIT_LOG.list_filtered(0, usize::MAX, None, None);
        let recorded: Vec<_> = rows
            .iter()
            .filter(|row| {
                row.action == "export.loss" && row.instance.as_deref() == Some(self.name.as_str())
            })
            .collect();
        assert_eq!(
            recorded.len(),
            1,
            "repeated transfer passes retain exactly one native original"
        );
        assert_eq!(
            recorded[0].resource,
            format!("dropped.stopped.count_{}", first[0].count)
        );
        assert_eq!(self.observers.late_callbacks(), 0);
    }
}

struct Receiver {
    url: String,
    requests: mpsc::UnboundedReceiver<Vec<u8>>,
    release: Arc<Notify>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Receiver {
    async fn start(retry: bool) -> Self {
        use axum::routing::post;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/receive", listener.local_addr().unwrap());
        let (send, requests) = mpsc::unbounded_channel();
        let release = Arc::new(Notify::new());
        let held = release.clone();
        let router = axum::Router::new().route(
            "/receive",
            post(move |body: axum::body::Bytes| {
                let send = send.clone();
                let held = held.clone();
                async move {
                    let released = held.notified();
                    tokio::pin!(released);
                    released.as_mut().enable();
                    send.send(body.to_vec()).unwrap();
                    if retry {
                        (
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            [("retry-after", "300")],
                        )
                    } else {
                        released.await;
                        (axum::http::StatusCode::OK, [("retry-after", "0")])
                    }
                }
            }),
        );
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        Self {
            url,
            requests,
            release,
            stop: Some(stop),
            task,
        }
    }

    async fn next(&mut self) -> Vec<u8> {
        tokio::time::timeout(WAIT, self.requests.recv())
            .await
            .unwrap()
            .expect("actual native HTTP attempt")
    }

    async fn finish(mut self) {
        self.release.notify_waiters();
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(WAIT, &mut self.task)
            .await
            .expect("receiver stops")
            .unwrap();
        assert!(
            self.requests.try_recv().is_err(),
            "stopping must not dispatch another delivery"
        );
    }
}

#[tokio::test]
async fn installed_webhook_retry_after_cannot_extend_stop_or_start_another_attempt() {
    let mut receiver = Receiver::start(true).await;
    let mut fixture = NativeExport::open(
        "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB",
        serde_json::json!({"url": receiver.url}),
    )
    .await;
    fixture.send(br#"{"case":"retry"}"#, Box::new(()));
    assert_eq!(receiver.next().await, br#"{"case":"retry"}"#);
    let (delivery, attempt, retry_after) = tokio::time::timeout(WAIT, fixture.returned.recv())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(delivery, 0);
    assert_eq!(
        (attempt, retry_after),
        (1, Some(300)),
        "the actual installed image returned Retry-After before stopping"
    );
    let began = Instant::now();
    let report = fixture.stop(began + Duration::from_millis(50)).await;
    assert!(
        began.elapsed() < WAIT,
        "Retry-After300 must not extend the root stop deadline"
    );
    assert!(
        !report.clean(),
        "the retrying original was never acknowledged"
    );
    // The first call may have returned immediately before or during cancellation. Its worker
    // owns the final loss callback in either ordering; observe actual custody release below.
    let door = fixture.door.clone();
    tokio::time::timeout(WAIT, async {
        while door.dropped() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.door.delivered(), 0);
    let stopped = fixture.quiesced().await;
    assert_eq!(
        (stopped.queued, stopped.in_flight, stopped.dropped),
        (0, 0, 1)
    );
    assert_eq!(fixture.witness.attempts.load(Ordering::Acquire), 1);
    fixture.settle_loss().await;
    receiver.finish().await;
}

#[tokio::test]
async fn installed_webhook_cancellation_counts_queued_and_inflight_and_retains_native_loss_receipt()
{
    struct Released(mpsc::UnboundedSender<()>);
    impl Drop for Released {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }
    let mut receiver = Receiver::start(false).await;
    let mut fixture = NativeExport::open(
        "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB",
        serde_json::json!({"url": receiver.url}),
    )
    .await;
    let (released, mut custody) = mpsc::unbounded_channel();
    fixture.send(b"first", Box::new(Released(released.clone())));
    assert_eq!(receiver.next().await, b"first");
    fixture.send(b"queued", Box::new(Released(released)));
    let report = fixture
        .stop(Instant::now() + Duration::from_millis(50))
        .await;
    assert!(
        !report.clean(),
        "unacknowledged in-flight and queued bytes cannot make exit0"
    );
    for _ in 0..2 {
        tokio::time::timeout(WAIT, custody.recv())
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(fixture.door.delivered(), 0);
    assert_eq!(fixture.door.dropped(), 2);
    let loss = fixture.observers.unresolved();
    assert_eq!(loss.len(), 1, "first event owns the retained original");
    assert_eq!(
        loss[0].kind,
        ExportLossKind::Dropped(ExportDropReason::Stopped)
    );
    assert!(loss[0].count > 0 && loss[0].count <= 2);
    let stopped = fixture.quiesced().await;
    assert_eq!(
        (stopped.queued, stopped.in_flight, stopped.dropped),
        (0, 0, 2)
    );
    assert_eq!(
        fixture.witness.attempts.load(Ordering::Acquire),
        1,
        "queued work was never reoffered after cancellation"
    );
    fixture.settle_loss().await;
    receiver.finish().await;
}

#[tokio::test]
async fn acknowledged_native_webhook_finishes_root_shutdown_and_retires_actual_writer() {
    let mut receiver = Receiver::start(false).await;
    let mut fixture = NativeExport::open(
        "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB",
        serde_json::json!({"url": receiver.url}),
    )
    .await;
    fixture.send(b"acknowledged", Box::new(()));
    assert_eq!(receiver.next().await, b"acknowledged");
    receiver.release.notify_waiters();
    tokio::time::timeout(WAIT, async {
        while fixture.door.delivered() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.finish_native(WAIT).await, 0);
    assert!(fixture.observers.is_settled());
    assert_eq!(fixture.door.dropped(), 0);
    assert!(
        fixture.write_probe().await.is_err(),
        "finish retired this exact native writer"
    );
    receiver.finish().await;
}

#[tokio::test]
async fn cancelled_native_webhook_root_finish_retains_writer_and_original_loss() {
    let mut receiver = Receiver::start(false).await;
    let mut fixture = NativeExport::open(
        "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB",
        serde_json::json!({"url": receiver.url}),
    )
    .await;
    fixture.send(b"in-flight", Box::new(()));
    assert_eq!(receiver.next().await, b"in-flight");
    fixture.send(b"queued", Box::new(()));
    assert_eq!(fixture.finish_native(Duration::from_millis(100)).await, 75);
    fixture
        .write_probe()
        .await
        .expect("incomplete finish cannot retire the admitted native writer");
    let stopped = fixture.quiesced().await;
    assert_eq!(
        (stopped.queued, stopped.in_flight, stopped.dropped),
        (0, 0, 2)
    );
    assert_eq!(fixture.door.delivered(), 0);
    assert_eq!(fixture.witness.attempts.load(Ordering::Acquire), 1);
    // A deadline may leave the original at the observer or already in native custody. Resume
    // the same owner, never manufacture another loss record or replace its receipt.
    fixture.observers.stop_intake();
    tokio::time::timeout(WAIT, async {
        loop {
            fixture.observers.step();
            busbar_kernel::audit::auditlog::flush_pending()
                .await
                .unwrap();
            fixture.observers.step();
            if fixture.observers.is_settled() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let rows = busbar_kernel::audit::auditlog::AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some("export.loss"),
        None,
    );
    let originals: Vec<_> = rows
        .iter()
        .filter(|row| row.instance.as_deref() == Some(fixture.name.as_str()))
        .collect();
    assert_eq!(
        originals.len(),
        1,
        "root finish and resumed settlement confirm one original"
    );
    assert!(matches!(
        originals[0].resource.as_str(),
        "dropped.stopped.count_1" | "dropped.stopped.count_2"
    ));
    assert_eq!(fixture.observers.late_callbacks(), 0);
    receiver.finish().await;
}

/// Observation-only forwarding boundary: every answer and cancellation is the installed image's.
struct NativeWitness {
    port: Arc<dyn busbar_ports::export::ExportPort>,
    attempts: AtomicU64,
    returned: mpsc::UnboundedSender<(u64, u32, Option<u64>)>,
}
impl busbar_ports::export::ExportPort for NativeWitness {
    fn streams(&self) -> u32 {
        self.port.streams()
    }
    fn scopes(&self) -> &[busbar_ports::export::ScopeInfo] {
        self.port.scopes()
    }
    fn recorder(&self) -> Option<busbar_ports::export::RecorderNeeds> {
        self.port.recorder()
    }
    fn span_records(&self) -> bool {
        self.port.span_records()
    }
    fn custody_ceiling(&self) -> Option<u32> {
        self.port.custody_ceiling()
    }
    fn pending_capacity(&self) -> Option<u64> {
        self.port.pending_capacity()
    }
    fn confirm(
        &self,
        cx: busbar_ports::CallCx,
        delivery: u64,
    ) -> BoxFut<'_, Result<busbar_ports::export::Custody, busbar_ports::PortError>> {
        self.port.confirm(cx, delivery)
    }
    fn render(
        &self,
        scope: u32,
        snapshot: &[busbar_ports::export::FamilyIn<'_>],
        sink: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), busbar_ports::PortError> {
        self.port.render(scope, snapshot, sink)
    }
    fn deliver<'a>(
        &'a self,
        cx: busbar_ports::CallCx,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<busbar_ports::export::Delivered, busbar_ports::PortError>> {
        self.attempts.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move {
            let answer = self
                .port
                .deliver(cx, stream, delivery, attempt, lines)
                .await;
            let retry = match &answer {
                Err(busbar_ports::PortError::Failed { retry_after_s, .. }) => *retry_after_s,
                _ => None,
            };
            let _ = self.returned.send((delivery, attempt, retry));
            answer
        })
    }
}

impl NativeExport {
    async fn write_probe(&self) -> Result<(), String> {
        self.core
            .identity()
            .put_key(&busbar_contract::records::VirtualKey {
                id: format!(
                    "native-export-writer-probe-{}",
                    busbar_kernel::door::op_id().counter()
                ),
                enabled: true,
                ..Default::default()
            })
            .await
            .map(|_| ())
            .map_err(|error| format!("{error:?}"))
    }

    async fn finish_native(&mut self, budget: Duration) -> i32 {
        use crate::root::shutdown::{
            DrainClock, ExportRetry, PostServe, ShutdownDrain, ShutdownSignals,
        };
        self.persist(&self.document).unwrap();
        let (app, limits) = self.application(&self.document).await;
        limits.stage_boot();
        crate::root::door_steps::tests::boot_fixture_prices(&app).await;
        limits.keep().await.unwrap();
        let cfg = Self::config(&self.document, &self.plugins);
        let exports = busbar_kernel::export::plugin::open_prepared(
            &cfg.export,
            &self.pumps.as_ref().unwrap().calls(),
            app.amendments.clone(),
        )
        .unwrap();
        let app = Arc::new(
            busbar_kernel::export::plugin::assemble_routes(app, &cfg.export, Vec::new(), exports)
                .unwrap(),
        );
        busbar_kernel::audit::auditlog::register_test_audit_stream(&app).await;
        let observers = self.observers.clone();
        let post = PostServe {
            admin: None,
            lines: None,
            threads: Vec::new(),
            work_recovery: tokio::spawn(async {}),
            generation_workers: crate::root::min3_candidate::Workers::idle(),
            exports: self.pumps.take().expect("one root pump owner"),
            export_captures: app.exports.clone(),
            export_observer_retry: ExportRetry::start(observers.clone()),
            export_observers: observers,
            control_drain: Box::pin(async {}),
            node_lease: None,
            flusher: None,
            governance: app.governance.clone(),
            late: crate::root::serve::Services::idle(),
            book: None,
            startup: self
                .startup
                .take()
                .expect("the exact admitted native writer"),
            predecessor: None,
        };
        let drain = ShutdownDrain::new(DrainClock::new(budget));
        let (workers, safety) = tokio::sync::watch::channel(false);
        let (listeners, _) = tokio::sync::broadcast::channel(1);
        drain.start_deregister(
            Duration::ZERO,
            Arc::new(busbar_kernel::endpoints::ProbeState::new(None)),
            ShutdownSignals {
                safety,
                support: workers.clone(),
                workers,
                listeners,
            },
        );
        tokio::time::timeout(WAIT, crate::root::shutdown::finish(post, &drain))
            .await
            .expect("actual root finish respects its one shutdown budget")
    }

    async fn application(
        &self,
        document: &serde_json::Value,
    ) -> (busbar_kernel::state::App, busbar_kernel::InstalledLimits) {
        // The boot generation: the one App the boot composition built and completed in
        // `open` (its native generation installed, its rules the native candidate producer's),
        // handed out with its limits still to keep, as the boot hands them.
        assert_eq!(
            document, &self.document,
            "the boot generation is the deployment's own document"
        );
        let limits = self
            .limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("the boot generation's limits are handed out once, with its boot App");
        (self.boot.clone(), limits)
    }

    /// A later generation, built and published as an admin apply does: `document` read under the
    /// serving rules (so the native candidate factory opens it from that admitted read), built over
    /// the App `handle` serves, in one configuration transaction. The transaction reserves the
    /// candidate's durable epoch the factory binds its owners to; `built` inspects the unpublished
    /// candidate, and `persist` is the source write its commit awaits before it publishes.
    async fn publish(
        &self,
        handle: &Arc<busbar_kernel::state::AppHandle>,
        document: &serde_json::Value,
        built: impl FnOnce(&busbar_kernel::state::App) + Send + 'static,
        persist: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) -> Result<Arc<busbar_kernel::state::App>, busbar_kernel::config::transaction::TxnError> {
        use busbar_kernel::config::transaction::{Outcome, TxnError};
        busbar_kernel::config::transaction::config_reload_transaction(handle, |txn| {
            let current = Arc::clone(txn.app());
            let cfg = Self::admitted(document, &self.plugins, &*self.rules);
            let plugins = self.plugins.clone();
            let rules = Arc::clone(&self.rules);
            let core = Arc::clone(&self.core);
            let config_path = self.directory.join("config.yaml");
            Ok(txn.store_write_async(async move {
                let (next, rotation, limits) =
                    busbar_kernel::appbuild::build_app_from_config_with_store(
                        cfg,
                        plugins,
                        None,
                        Default::default(),
                        Default::default(),
                        (Some(config_path), None),
                        Some(&*current),
                        &rules,
                        Some(core),
                        false,
                    )
                    .await
                    .map_err(TxnError::Validation)?;
                assert!(rotation.is_none(), "the fixture has no credential rotation");
                built(&next);
                let next = Arc::new(next);
                let value = Arc::clone(&next);
                Ok(Outcome::commit_rates_async_then(
                    next,
                    async move { persist() },
                    limits,
                    "native-export-reload-proof".to_owned(),
                    async move { Ok(Outcome::Value(value)) },
                ))
            }))
        })
        .await
    }

    fn persist(&self, document: &serde_json::Value) -> Result<(), String> {
        Self::write_config(&self.directory, document)
    }

    fn write_config(directory: &Path, document: &serde_json::Value) -> Result<(), String> {
        let tree: busbar_contract::json::Value =
            busbar_contract::json::parse_value(document.to_string().as_bytes())
                .map_err(|error| error.to_string())?;
        let value = busbar_contract::json::to_yaml(&tree)?;
        let yaml = busbar_contract::yaml::to_string(&value).map_err(|error| error.to_string())?;
        std::fs::write(directory.join("config.yaml"), yaml).map_err(|error| error.to_string())
    }
}

#[tokio::test]
async fn installed_file_export_appends_the_delivered_line_to_its_destination() {
    let logs = crate::root::test_plugins::scratch("native-export-file-destination");
    let log = logs.join("requests.log");
    let fixture = NativeExport::open(
        "BUSBAR_TEST_EXPORT_FILE_CDYLIB",
        serde_json::json!({"path": log.to_str().unwrap()}),
    )
    .await;
    fixture.send(b"file-export-line", Box::new(()));
    tokio::time::timeout(WAIT, async {
        while fixture.door.delivered() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the file image acknowledges the delivered line");
    let written = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(bytes) = std::fs::read(&log) {
                if !bytes.is_empty() {
                    return bytes;
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("core appended the line to the destination the image was bound to");
    assert!(String::from_utf8_lossy(&written).contains("file-export-line"));
    assert_eq!(fixture.door.dropped(), 0);
}

#[tokio::test]
async fn installed_otlp_export_posts_the_delivered_span_to_its_collector() {
    let mut receiver = Receiver::start(false).await;
    let fixture = NativeExport::open(
        "BUSBAR_TEST_EXPORT_OTLP_CDYLIB",
        serde_json::json!({"url": receiver.url}),
    )
    .await;
    let span = br#"{"trace_id":"0000000000000001","span_id":"0000000000000001","name":"otlp-span","start":1,"duration_us":1}"#;
    assert_eq!(
        fixture
            .door
            .deliver(ExportStream::Traces as u8, span.to_vec(), Box::new(())),
        Delivered::Queued
    );
    let body = receiver.next().await;
    assert!(
        body.windows(9).any(|w| w == b"otlp-span"),
        "the OTLP request carries the delivered span's name"
    );
    receiver.release.notify_waiters();
    tokio::time::timeout(WAIT, async {
        while fixture.door.delivered() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the collector's 2xx acknowledges the span");
    receiver.finish().await;
}

#[tokio::test]
async fn installed_export_routes_and_restart_pending_follow_add_remove_and_reversion() {
    let mut fixture = NativeExport::open(
        "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB",
        serde_json::json!({"buffer_seconds": 60}),
    )
    .await;
    fixture.persist(&fixture.document).unwrap();
    let (app, limits) = fixture.application(&fixture.document).await;
    limits.stage_boot();
    crate::root::door_steps::tests::boot_fixture_prices(&app).await;
    limits.keep().await.unwrap();
    let cfg = NativeExport::config(&fixture.document, &fixture.plugins);
    let exports = busbar_kernel::export::plugin::open_prepared(
        &cfg.export,
        &fixture.pumps.as_ref().unwrap().calls(),
        app.amendments.clone(),
    )
    .unwrap();
    let boot = Arc::new(
        busbar_kernel::export::plugin::assemble_routes(app, &cfg.export, Vec::new(), exports)
            .unwrap(),
    );
    let boot_paths = boot.boot_route_paths.clone();
    assert!(boot_paths.contains("/metrics"));
    assert!(boot_paths.contains("/metrics/hooks"));
    assert_eq!(
        fixture
            .door
            .render_scope(busbar_plugin_abi::export::SCOPE_METRICS, &[])
            .unwrap()
            .status,
        200,
        "the installed native image actually renders its declared route"
    );
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(boot.clone()));
    let replacement = "replacement-metrics";
    let mut changed = fixture.document.clone();
    let definition = changed["export"]
        .as_object_mut()
        .unwrap()
        .remove(&fixture.name)
        .unwrap();
    changed["export"][replacement] = definition;
    changed["listen"] = serde_json::json!("127.0.0.1:19099");
    let mut removed = changed.clone();
    removed["export"] = serde_json::json!({});
    let mut reverted = fixture.document.clone();
    reverted["listen"] = changed["listen"].clone();
    let mut cases = vec![
        (
            changed.clone(),
            vec![
                format!("export.{}", fixture.name),
                format!("export.{replacement}"),
            ],
        ),
        (
            changed,
            vec![
                format!("export.{}", fixture.name),
                format!("export.{replacement}"),
            ],
        ),
        (removed.clone(), vec![format!("export.{}", fixture.name)]),
        (removed, vec![format!("export.{}", fixture.name)]),
        (reverted, Vec::new()),
    ];
    for (document, expected) in &mut cases {
        expected.sort();
        let prior = handle.load();
        let prior_version = prior.config_version;
        let prior_generation = prior.config_generation.load(Ordering::Acquire);
        let directory = fixture.directory.clone();
        let source = document.clone();
        let next = fixture
            .publish(
                &handle,
                document,
                {
                    let handle = Arc::clone(&handle);
                    let prior = Arc::clone(&prior);
                    let boot = Arc::clone(&boot);
                    let boot_paths = Arc::clone(&boot_paths);
                    let expected = expected.clone();
                    move |next| {
                        assert!(
                            Arc::ptr_eq(&handle.load(), &prior),
                            "candidate preparation cannot replace serving ownership"
                        );
                        assert!(
                            Arc::ptr_eq(&next.exports, &boot.exports),
                            "export membership remains bound to its boot native owner"
                        );
                        assert_eq!(next.boot_route_paths.as_ref(), boot_paths.as_ref());
                        let export_pending: Vec<_> = next
                            .config_pending_restart
                            .iter()
                            .filter(|path| path.starts_with("export."))
                            .cloned()
                            .collect();
                        assert_eq!(
                            export_pending, expected,
                            "pending membership is always recomputed against boot, including exact reversion"
                        );
                        assert!(
                            next.config_pending_restart
                                .iter()
                                .any(|path| path == "/listen"),
                            "unrelated unapplied listener state remains visible"
                        );
                    }
                },
                move || NativeExport::write_config(&directory, &source),
            )
            .await
            .unwrap();
        let live = handle.load();
        // The native candidate carries its prepared selected policy, which the publication gate
        // activates on a copy of it (AppHandle::swap_with_commit): the live App is that copy of
        // THIS candidate, the same generation the write published, never the prior one.
        assert!(!Arc::ptr_eq(&live, &prior));
        assert!(
            Arc::ptr_eq(
                live.config_projection
                    .as_ref()
                    .expect("the published generation carries its projection"),
                next.config_projection
                    .as_ref()
                    .expect("the candidate carries its projection"),
            ),
            "the live App is the generation this write published"
        );
        assert!(
            live.selected_policy.is_some(),
            "the published copy carries the activated selected policy"
        );
        assert_eq!(live.config_version, next.config_version);
        assert_eq!(
            live.config_generation.load(Ordering::Acquire),
            next.config_generation.load(Ordering::Acquire)
        );
        assert_eq!(live.config_version, prior_version + 1);
        assert!(live.config_generation.load(Ordering::Acquire) > prior_generation);
        assert!(Arc::ptr_eq(&live.exports, &boot.exports));
        assert_eq!(
            boot.config_version, 0,
            "retained boot requests keep their exact old generation"
        );
        assert_eq!(
            fixture
                .door
                .render_scope(busbar_plugin_abi::export::SCOPE_METRICS, &[])
                .unwrap()
                .status,
            200
        );
    }
    let live = handle.load();
    assert_eq!(
        live.plugin_routes.paths(),
        boot.plugin_routes.paths(),
        "reversion restores the actual declared routing table"
    );
    assert!(live
        .config_pending_restart
        .iter()
        .all(|path| !path.starts_with("export.")));
    assert!(fixture
        .publish(
            &handle,
            &fixture.document,
            |_| {},
            || Err("fixture source write refused".into()),
        )
        .await
        .is_err());
    assert!(
        Arc::ptr_eq(&handle.load(), &live),
        "failed candidate publication leaves the serving generation and routes intact"
    );
    assert_eq!(
        fixture.witness.attempts.load(Ordering::Acquire),
        0,
        "pull-only metrics never invents a delivery attempt"
    );
    assert!(fixture.stop(Instant::now() + WAIT).await.clean());
}
