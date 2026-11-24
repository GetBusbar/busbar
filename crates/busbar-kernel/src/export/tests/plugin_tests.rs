// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::ExportDefCfg;
use crate::export::pump::{BoundDisk, PortDoor};
use busbar_contract::export_calls::{
    ExportDropReason, ExportLossKind, ExportObservation, ExportObserver,
};
use busbar_plugin_abi::host_side::caller::{BoxFut, InstanceLimits};
use busbar_plugin_abi::kinds::export::export as x;
use busbar_ports::export::{Custody, ExportPort, FamilyIn, RecorderNeeds, ScopeInfo};
use busbar_ports::{CallCx, PortError};
use serde_json::Value;

fn def(module: &str) -> ExportDefCfg {
    serde_json::from_value(serde_json::json!({ "module": module })).expect("a minimal definition")
}

/// Each render a [`Port`] answered: its label, the scope it rendered, and how many families the
/// kernel handed it for that scope.
type Renders = Arc<std::sync::Mutex<Vec<(&'static str, u32, usize)>>>;

/// The label of a [`Port`] whose render unwinds after recording itself.
const PANICS: &str = "panics";

/// The kind-level export port under a real [`PortDoor`]: takes the logs stream, ACKs every line,
/// and answers each declared scope with its label as the body.
struct Port {
    label: &'static str,
    scopes: Vec<ScopeInfo>,
    renders: Renders,
}

impl ExportPort for Port {
    fn streams(&self) -> u32 {
        1 << ExportStream::Logs as u32
    }
    fn scopes(&self) -> &[ScopeInfo] {
        &self.scopes
    }
    fn recorder(&self) -> Option<RecorderNeeds> {
        None
    }
    fn span_records(&self) -> bool {
        false
    }
    fn deliver<'a>(
        &'a self,
        _: CallCx,
        _: u32,
        _: u64,
        _: u32,
        lines: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<busbar_ports::export::Delivered, PortError>> {
        let accepted = lines.len() as u64;
        Box::pin(async move {
            Ok(busbar_ports::export::Delivered::Acked {
                accepted,
                custody: Custody {
                    level: x::CUSTODY_ACCEPTED,
                    recheck_s: 0,
                },
            })
        })
    }
    fn custody_ceiling(&self) -> Option<u32> {
        None
    }
    fn pending_capacity(&self) -> Option<u64> {
        None
    }
    fn confirm(&self, _: CallCx, _: u64) -> BoxFut<'_, Result<Custody, PortError>> {
        Box::pin(async {
            Err(PortError::Refused {
                code: busbar_plugin_abi::fail::refused::R_UNSUPPORTED,
                text: "the port does not declare confirm".into(),
                error: None,
            })
        })
    }
    fn render(
        &self,
        scope: u32,
        families: &[FamilyIn<'_>],
        sink: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), PortError> {
        self.renders
            .lock()
            .unwrap()
            .push((self.label, scope, families.len()));
        if self.label == PANICS {
            panic!("a crossing unwinds");
        }
        sink("text/plain; version=0.0.4", self.label.as_bytes());
        Ok(())
    }
}

/// The instance of every door these tests prepare: the real binder holds no binding for it.
const INSTANCE: u64 = 1;

/// A real bound disk with no destination bound: the kernel binder over nothing, written through the host's
/// disk lane. The port only ACKs, so the pump never appends (an append would be refused as `Foreign`).
fn no_disk() -> Arc<BoundDisk> {
    let binder: Arc<dyn crate::plugin_config::ConfigBinder> = Arc::new(
        crate::plugin_config::Binder::new(Arc::default(), Vec::new()),
    );
    Arc::new(BoundDisk::new(
        INSTANCE,
        binder,
        Arc::new(crate::host_disk::DiskLane::default()),
    ))
}

/// The losses one instance's door reported, in order; custody and held gauges are not losses.
#[derive(Default)]
struct Seen {
    observations: std::sync::Mutex<Vec<ExportLossKind>>,
    observed: tokio::sync::Notify,
}

impl ExportObserver for Seen {
    fn observe(&self, observation: ExportObservation) {
        let kind = match observation {
            ExportObservation::Dropped { reason, .. } => ExportLossKind::Dropped(reason),
            ExportObservation::CaptureRefused => ExportLossKind::CaptureRefused,
            ExportObservation::IntegrityFailed => ExportLossKind::IntegrityFailed,
            ExportObservation::Custody { .. } | ExportObservation::Held { .. } => return,
        };
        self.observations.lock().unwrap().push(kind);
        self.observed.notify_one();
    }
}

/// The system host clock, as the root builds it.
fn clock() -> busbar_contract::clock::HostClock {
    fn sleep(at: std::time::Instant) -> busbar_contract::clock::Sleep {
        Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(at)))
    }
    busbar_contract::clock::HostClock::system(sleep)
}

/// A prepared (unstarted) door over a [`Port`] declaring `scopes`, its losses reported to `seen`.
fn door_over(
    label: &'static str,
    scopes: &[(u32, &str)],
    renders: &Renders,
    seen: Arc<Seen>,
) -> Arc<PortDoor> {
    let port = Arc::new(Port {
        label,
        scopes: scopes
            .iter()
            .map(|(scope, path)| ScopeInfo {
                scope: *scope,
                path: (*path).into(),
            })
            .collect(),
        renders: Arc::clone(renders),
    });
    PortDoor::prepare(
        label,
        port,
        no_disk(),
        &InstanceLimits::default(),
        seen,
        clock(),
    )
}

/// A prepared door that declares no scope, and what it reports.
fn double() -> (Arc<PortDoor>, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let door = door_over("double", &[], &Renders::default(), Arc::clone(&seen));
    (door, seen)
}

fn get(path: &str) -> EndpointRequest {
    EndpointRequest {
        method: "GET".into(),
        path: path.into(),
        query: String::new(),
        headers: Vec::new(),
        body: Vec::new(),
    }
}

#[test]
fn an_opened_instance_mounts_only_its_non_public_paths_and_the_scrape_sink_its_public_ones() {
    let run = |scopes: &[(u32, &str)], scrape: bool, opened: bool| {
        let cfg = ExportCfg {
            read: Default::default(),
            skipped: Vec::new(),
            plugins: vec![crate::config::PluginExportSettings {
                name: "tp".into(),
                def: def("observer"),
                projection: Projection::for_test(&[ExportStream::Metrics], &[]),
                scrape,
            }],
            ..ExportCfg::default()
        };
        let sink = PluginSink {
            granted: None,
            name: "tp".into(),
            module: "observer".into(),
            sink: door_over(
                "unused",
                scopes,
                &Renders::default(),
                Arc::new(Seen::default()),
            ),
            scrape,
            projection: Projection::for_test(&[ExportStream::Metrics], &[]),
            span_record: false,
            admission: Admission::of("fixture"),
            started: std::sync::atomic::AtomicBool::new(false),
            reads: None,
        };
        let boot = if opened { vec![sink] } else { Vec::new() };
        project_routes(&cfg, &boot).len()
    };
    let metrics = (x::SCOPE_METRICS, "/metrics");
    let hooks = (x::SCOPE_HOOKS, "/metrics/hooks");
    assert_eq!(run(&[metrics], false, true), 0);
    assert_eq!(run(&[metrics, hooks], false, true), 0);
    assert_eq!(run(&[], false, true), 0);
    assert_eq!(run(&[metrics], true, true), 1);
    assert_eq!(run(&[metrics, hooks], true, true), 2);
    assert_eq!(run(&[metrics], false, false), 0);
}

#[test]
fn replacement_export_cannot_lend_its_grant_to_the_old_named_instance() {
    let app = crate::inbound::native::tests::app();
    for old_module in ["third-party", "trusted-observer"] {
        let called = Renders::default();
        let sink = |name: &str, module: &str, scrape, label| PluginSink {
            granted: None,
            name: name.into(),
            module: module.into(),
            sink: door_over(
                label,
                &[(x::SCOPE_HOOKS, "/observations")],
                &called,
                Arc::new(Seen::default()),
            ),
            scrape,
            projection: Projection::for_test(&[ExportStream::Metrics], &[]),
            span_record: false,
            admission: Admission::of("fixture"),
            started: std::sync::atomic::AtomicBool::new(false),
            reads: None,
        };
        let cfg = ExportCfg {
            read: Default::default(),
            skipped: Vec::new(),
            plugins: vec![crate::config::PluginExportSettings {
                name: "reused-name".into(),
                def: def("trusted-observer"),
                projection: Projection::for_test(&[ExportStream::Metrics], &[]),
                scrape: true,
            }],
            ..ExportCfg::default()
        };
        let boot = [
            sink("reused-name", old_module, false, "old"),
            sink("other-name", "trusted-observer", true, "trusted"),
        ];
        let routes = route_decls_from(&cfg, &boot);
        let route = routes
            .iter()
            .find(|r| r.route.path == "/observations")
            .unwrap();
        let reply = route
            .dispatch
            .handle_http_with_app(&app, &get("/observations"));
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"trusted");
        assert_eq!(
            (
                called
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(label, _, _)| *label)
                    .collect::<Vec<_>>(),
                route.scrape
            ),
            (vec!["trusted"], true),
            "the old display name never confers the new module's grant"
        );

        called.lock().unwrap().clear();
        let routes = route_decls_from(&cfg, &boot[..1]);
        for route in routes {
            let _ = route
                .dispatch
                .handle_http_with_app(&app, &get(&route.route.path));
        }
        assert!(
            called.lock().unwrap().is_empty(),
            "an unopened replacement never falls back to the old module"
        );
    }
}

/// The metrics, hooks and an undefined scope, at the paths a scrape sink declares them.
const SCRAPE_SCOPES: [(u32, &str); 3] = [
    (x::SCOPE_METRICS, "/metrics"),
    (x::SCOPE_HOOKS, "/metrics/hooks"),
    (7, "/metrics/other"),
];

/// The configuration that admits `scrape` as the scrape sink and `other` as an ordinary metrics
/// subscriber, and their opened instances, each over a door declaring every [`SCRAPE_SCOPES`] path.
fn scrape_and_subscriber(
    scrape: &'static str,
    other: &'static str,
    renders: &Renders,
) -> (ExportCfg, Vec<PluginSink>) {
    let settings = |name: &'static str, scrape: bool| crate::config::PluginExportSettings {
        name: name.into(),
        def: def(name),
        projection: Projection::for_test(&[ExportStream::Metrics], &[]),
        scrape,
    };
    let sink = |name: &'static str, scrape: bool| PluginSink {
        granted: None,
        name: name.into(),
        module: name.into(),
        sink: door_over(name, &SCRAPE_SCOPES, renders, Arc::new(Seen::default())),
        scrape,
        projection: Projection::for_test(&[ExportStream::Metrics], &[]),
        span_record: false,
        admission: Admission::of("fixture"),
        started: std::sync::atomic::AtomicBool::new(false),
        reads: None,
    };
    let cfg = ExportCfg {
        read: Default::default(),
        skipped: Vec::new(),
        plugins: vec![settings(scrape, true), settings(other, false)],
        ..ExportCfg::default()
    };
    (cfg, vec![sink(scrape, true), sink(other, false)])
}

/// The mounted dispatch serving `path`, as the admin listener looks it up.
fn mounted(cfg: &ExportCfg, boot: &[PluginSink], path: &str) -> Arc<dyn PluginHttpDispatch> {
    let routes = route_decls_from(cfg, boot);
    let route = routes
        .iter()
        .find(|r| r.route.path == path)
        .unwrap_or_else(|| panic!("{path} is mounted"));
    Arc::clone(&route.dispatch)
}

/// Serve `path` through `dispatch` the way the admin listener serves a plugin route: on the
/// blocking lane, under the request's exact App generation.
async fn serve(
    dispatch: Arc<dyn PluginHttpDispatch>,
    app: &Arc<crate::state::App>,
    path: &'static str,
) -> EndpointResponse {
    let app = Arc::clone(app);
    tokio::task::spawn_blocking(move || dispatch.handle_http_with_app(&app, &get(path)))
        .await
        .expect("the dispatch returns")
}

/// The scopes `label` was handed a snapshot for, in order, with each snapshot's family count.
fn handed(renders: &Renders, label: &str) -> Vec<(u32, usize)> {
    renders
        .lock()
        .unwrap()
        .iter()
        .filter(|(l, _, _)| *l == label)
        .map(|(_, scope, families)| (*scope, *families))
        .collect()
}

/// The snapshot reaches an export instance only as the admitted scrape sink, through its own mounted
/// scope routes: an instance that is not the scrape sink mounts neither the whole-registry scope nor
/// the hooks scope, so no dispatch ever hands it either snapshot.
#[tokio::test]
async fn an_ungranted_crossing_reads_no_snapshot() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let renders = Renders::default();
    let (cfg, boot) = scrape_and_subscriber("sink", "ungranted", &renders);
    let app = crate::inbound::native::tests::app();
    let routes = route_decls_from(&cfg, &boot);
    let ungranted = |path: &str| {
        routes
            .iter()
            .any(|r| r.source_instance == "ungranted" && r.route.path == path)
    };
    assert!(!ungranted("/metrics"), "no whole-registry route");
    assert!(!ungranted("/metrics/hooks"), "no hooks route");
    for route in &routes {
        let path: &'static str = SCRAPE_SCOPES
            .iter()
            .map(|(_, path)| *path)
            .find(|path| *path == route.route.path)
            .expect("a declared scope path");
        let _ = serve(Arc::clone(&route.dispatch), &app, path).await;
    }
    assert_eq!(handed(&renders, "ungranted"), Vec::new());
}

/// The scrape sink's own dispatch is where the snapshot is read: its whole-registry scope is handed
/// the recorder's families, its hooks scope the families of the hooks this generation configures (none
/// here), and a scope the kernel does not define is refused and never rendered. Before and after that
/// crossing, the instance beside it that is not the scrape sink is handed nothing.
#[tokio::test]
async fn the_snapshot_lend_is_captured_inside_the_crossing() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let renders = Renders::default();
    let (cfg, boot) = scrape_and_subscriber("inside", "outside", &renders);
    let app = crate::inbound::native::tests::app();
    assert!(
        route_decls_from(&cfg, &boot)
            .iter()
            .all(|r| r.source_instance != "outside"),
        "outside the crossing no route reads the snapshot"
    );
    let whole = serve(mounted(&cfg, &boot, "/metrics"), &app, "/metrics").await;
    let hooks = serve(
        mounted(&cfg, &boot, "/metrics/hooks"),
        &app,
        "/metrics/hooks",
    )
    .await;
    let unknown = serve(
        mounted(&cfg, &boot, "/metrics/other"),
        &app,
        "/metrics/other",
    )
    .await;
    assert_eq!(
        (
            whole.status,
            handed(&renders, "inside").first().map(|r| r.0)
        ),
        (200, Some(x::SCOPE_METRICS)),
        "the whole-registry scope is handed the recorder's families"
    );
    assert_eq!(
        (hooks.status, handed(&renders, "inside").get(1).copied()),
        (200, Some((x::SCOPE_HOOKS, 0))),
        "an App configuring no hook is handed no hook families"
    );
    assert_eq!(
        (unknown.status, handed(&renders, "inside").len()),
        (404, 2),
        "an undefined scope is refused, never rendered"
    );
    assert_eq!(handed(&renders, "outside"), Vec::new());
}

/// A scrape crossing that unwinds on the blocking lane leaves nothing behind for the next crossing
/// on that thread: the scrape sink's next dispatches still refuse an undefined scope and hand the
/// hooks scope its (empty) families, and the instance that is not the scrape sink is still handed
/// nothing.
#[tokio::test]
async fn nested_and_panicking_crossings_restore_the_prior_lend() {
    let renders = Renders::default();
    let (unwinding_cfg, unwinding_boot) = scrape_and_subscriber(PANICS, "beside", &renders);
    let (cfg, boot) = scrape_and_subscriber("after", "ungranted", &renders);
    let unwinds = mounted(&unwinding_cfg, &unwinding_boot, "/metrics/hooks");
    let other = mounted(&cfg, &boot, "/metrics/other");
    let hooks = mounted(&cfg, &boot, "/metrics/hooks");
    let app = crate::inbound::native::tests::app();
    let (unknown, hooks) = tokio::task::spawn_blocking(move || {
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            unwinds.handle_http_with_app(&app, &get("/metrics/hooks"))
        }));
        assert!(unwound.is_err());
        (
            other.handle_http_with_app(&app, &get("/metrics/other")),
            hooks.handle_http_with_app(&app, &get("/metrics/hooks")),
        )
    })
    .await
    .expect("the crossing after the unwound one returns");
    assert_eq!(
        (
            unknown.status,
            handed(&renders, "after").first().map(|r| r.0)
        ),
        (404, Some(x::SCOPE_HOOKS)),
        "the undefined scope is still refused, never rendered"
    );
    assert_eq!(
        (hooks.status, handed(&renders, "after")),
        (200, vec![(x::SCOPE_HOOKS, 0)])
    );
    assert_eq!(handed(&renders, "ungranted"), Vec::new());
}

#[test]
fn a_module_on_the_axis_resolves_and_an_unregistered_one_is_refused_as_before() {
    for module in ["k9-axis-sink", "k9-tail"] {
        let mut errors = Vec::new();
        let projection = resolve_projection(
            "audit-tail",
            module,
            Some(&[ExportStream::Logs]),
            None,
            None,
            false,
            &mut errors,
        );
        let configured = configured_instance(
            "audit-tail",
            &def(module),
            projection,
            Some(Vec::new()),
            false,
            || vec!["prometheus".into()],
            &mut errors,
        )
        .expect("admitted probe data lowers to an instance");
        let cfg = crate::config::ExportCfg {
            read: Default::default(),
            plugins: vec![configured],
            ..Default::default()
        };
        assert!(errors.is_empty(), "{module}: {errors:?}");
        assert_eq!(cfg.plugins.len(), 1, "{module}");
        assert_eq!(cfg.plugins[0].name, "audit-tail");

        assert!(cfg.projection_union().wants_stream(ExportStream::Logs));
    }

    let mut errors = Vec::new();
    let configured = configured_instance(
        "audit-tail",
        &def("k9-never-registered"),
        Projection::default(),
        None,
        false,
        || vec!["prometheus".into()],
        &mut errors,
    );
    let cfg = crate::config::ExportCfg {
        read: Default::default(),
        plugins: configured.into_iter().collect(),
        ..Default::default()
    };
    assert!(cfg.plugins.is_empty());
    assert_eq!(
        errors,
        vec![
            // Catalog words are declaration data for this diagnostic policy.
            crate::diagnostics::coded::config_export_invalid(
                "export.audit-tail.module: unknown exporter 'k9-never-registered'; the built-in \
                 export modules are prometheus"
            )
            .to_string()
        ]
    );
}

#[test]
fn a_sink_that_will_not_open_refuses_naming_the_instance() {
    let refusal = instance_opened::<()>(
        "tail",
        Err("bytes that are not a library do not open".into()),
    )
    .expect_err("a failed actual open must refuse the configured instance");
    assert!(refusal.starts_with("export.tail: "), "{refusal}");
}

#[test]
fn a_plugin_sink_sheds_deliveries_beyond_its_inflight_cap() {
    assert_eq!(
        MAX_INFLIGHT_PLUGIN_DELIVERIES,
        crate::export::pump::MAX_QUEUED_LINES,
        "the default admission is the pump's own queue bound"
    );
    assert_eq!(MAX_INFLIGHT_PLUGIN_DELIVERIES, 4096);
    let fill = |a: &Admission, n: usize| -> Vec<_> {
        (0..n)
            .map(|i| {
                a.gate
                    .try_enter()
                    .unwrap_or_else(|| panic!("slot {i} is within the cap"))
            })
            .collect()
    };
    let host = Admission::of("k9-tail");
    let held = fill(&host, MAX_INFLIGHT_PLUGIN_DELIVERIES);
    assert!(
        host.gate.try_enter().is_none(),
        "the delivery past the cap is shed"
    );
    drop(held);
    assert!(
        host.gate.try_enter().is_some(),
        "a released slot admits again"
    );
}

#[test]
fn default_admission_is_per_instance_and_a_healthy_instance_accepts_a_full_queue() {
    let queue = crate::export::pump::MAX_QUEUED_LINES;
    let first = Admission::of("k9-tail");
    let second = Admission::of("k9-tail");
    let held: Vec<_> = (0..queue)
        .map(|i| {
            first
                .gate
                .try_enter()
                .unwrap_or_else(|| panic!("line {i} is within the pump queue bound"))
        })
        .collect();
    assert!(first.gate.try_enter().is_none(), "past the bound is shed");
    assert!(
        second.gate.try_enter().is_some(),
        "a second instance of the same module is not starved by the first"
    );
    drop(held);
}

struct ConfirmRead(Arc<tokio::sync::Notify>);
impl busbar_kernel_audit::amend::AmendSink for ConfirmRead {
    fn sealed(
        &self,
        _: &busbar_kernel_audit::amend::Amendment,
    ) -> Result<
        busbar_kernel_audit::amend::AmendCommit,
        busbar_kernel_audit::amend::AmendPersistError,
    > {
        let confirmed = self.0.clone();
        Ok(Box::pin(async move {
            confirmed.notify_one();
            Ok(())
        }))
    }
}
async fn opened(module: &str, door: Arc<PortDoor>) -> (PluginSink, Arc<tokio::sync::Notify>) {
    let confirmed = Arc::new(tokio::sync::Notify::new());
    let reads = Arc::new(crate::audit::amend::NodeAmendments::new());
    reads
        .bind(
            Some(Arc::new(ConfirmRead(confirmed.clone()))),
            0,
            &crate::teller::Kernel::new().durability_token(),
        )
        .await
        .unwrap();
    (
        PluginSink {
            granted: None,
            name: module.to_string(),
            module: module.into(),
            admission: Admission::of(module),
            sink: door,
            scrape: false,
            projection: Projection::for_test(&[ExportStream::Logs], &[]),
            span_record: false,
            started: std::sync::atomic::AtomicBool::new(false),
            reads: Some(reads),
        },
        confirmed,
    )
}

/// Hold every admission slot of `s`, as that many deliveries in flight would.
fn saturate(s: &PluginSink, slots: usize) -> Vec<tokio::sync::OwnedSemaphorePermit> {
    (0..slots)
        .map(|i| {
            s.admission
                .gate
                .try_enter()
                .unwrap_or_else(|| panic!("slot {i} is within the cap"))
        })
        .collect()
}

fn reads_under(s: &PluginSink, op: &str) -> usize {
    s.reads
        .as_ref()
        .map(|journal| journal.recent())
        .unwrap_or_default()
        .into_iter()
        .filter(|a| {
            matches!(&a.body, crate::audit::amend::AmendBody::Access(x) if x.op_class.as_str() == op)
        })
        .count()
}

/// One event delivered to every sink of `sinks`, their access amendments recorded as one set.
fn deliver_event_to(
    sinks: &[PluginSink],
    stream: ExportStream,
    op: &str,
    f: &mut impl FnMut(Projection, bool) -> Rendered,
) {
    let mut handed = Handed::default();
    for s in sinks {
        deliver_one(s, stream, f, &mut handed);
    }
    handed.record(op);
}

/// One event delivered to the single sink `s`, its access amendment recorded as the event's set.
fn deliver_event(
    s: &PluginSink,
    stream: ExportStream,
    op: &str,
    f: &mut impl FnMut(Projection, bool) -> Rendered,
) {
    let mut handed = Handed::default();
    deliver_one(s, stream, f, &mut handed);
    handed.record(op);
}

fn payload(_: Projection, _: bool) -> Rendered {
    Rendered {
        line: br#"{"path":"/v1/x"}"#.to_vec(),
        members: crate::export::projection::Members::default(),
    }
}

#[tokio::test]
async fn a_shed_line_is_not_audited_as_read_and_a_queued_one_is() {
    let (shedding, seen) = double();
    // An unstarted door's queue, full: the next line is the door's own QueueFull drop.
    for _ in 0..crate::export::pump::MAX_QUEUED_LINES {
        assert_eq!(
            shedding.deliver(ExportStream::Logs as u8, Vec::new(), Box::new(())),
            Delivered::Queued
        );
    }
    let (s, _) = opened("q128b-u31-36-shed", Arc::clone(&shedding)).await;
    start_one(&s);
    deliver_event(&s, ExportStream::Logs, "q128b-u31-36-shed", &mut payload);
    assert_eq!(
        reads_under(&s, "q128b-u31-36-shed"),
        0,
        "a shed line is no read"
    );
    assert_eq!(shedding.dropped(), 1);
    assert_eq!(
        *seen.observations.lock().unwrap(),
        vec![ExportLossKind::Dropped(ExportDropReason::QueueFull)]
    );

    let (queueing, seen) = double();
    let (s, confirmed) = opened("q128b-u31-36-queued", Arc::clone(&queueing)).await;
    start_one(&s);
    deliver_event(&s, ExportStream::Logs, "q128b-u31-36-queued", &mut payload);
    tokio::time::timeout(std::time::Duration::from_secs(1), confirmed.notified())
        .await
        .unwrap();
    assert_eq!(
        reads_under(&s, "q128b-u31-36-queued"),
        1,
        "a queued line is one read"
    );
    assert_eq!(queueing.dropped(), 0);
    assert!(seen.observations.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_delivery_before_start_never_overrides_the_sinks_stated_admission() {
    let (paused, seen) = double();
    let (s, confirmed) = opened("q128b-u31-37", Arc::clone(&paused)).await;
    deliver_event(&s, ExportStream::Logs, "q128b-u31-37-early", &mut payload);
    assert_eq!(
        reads_under(&s, "q128b-u31-37-early"),
        0,
        "nothing is fed before start"
    );
    assert_eq!(
        *seen.observations.lock().unwrap(),
        vec![ExportLossKind::CaptureRefused]
    );
    start_one(&s);
    deliver_event(&s, ExportStream::Logs, "q128b-u31-37-late", &mut payload);
    tokio::time::timeout(std::time::Duration::from_secs(1), confirmed.notified())
        .await
        .unwrap();
    assert_eq!(
        reads_under(&s, "q128b-u31-37-late"),
        1,
        "after start the instance's own admission decides, and it admits"
    );
    assert_eq!(
        *seen.observations.lock().unwrap(),
        vec![ExportLossKind::CaptureRefused],
        "the early refusal was the only loss"
    );
}

struct DeclaringAxis;

impl ExportAxis for DeclaringAxis {
    fn probe(
        &self,
        _: &str,
        _: &str,
        _: &busbar_contract::plugin_settings::ResolvedSettings,
        _: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Option<busbar_contract::export_calls::Probed> {
        None
    }
    fn check(
        &self,
        _: &str,
        _: u32,
        _: &[(String, &busbar_contract::plugin_settings::ResolvedSettings)],
    ) -> Option<Vec<String>> {
        None
    }
    fn linked(&self, _: &str, _: Option<&(dyn std::any::Any + Send + Sync)>) -> bool {
        true
    }
    fn first_party(&self, _: &str, _: Option<&(dyn std::any::Any + Send + Sync)>) -> bool {
        true
    }
    fn secret_refs(&self, module: &str) -> Vec<String> {
        match module {
            "declaring-sink" => vec!["auth_header.value".into()],
            _ => Vec::new(),
        }
    }
    fn reference_fields(&self, module: &str) -> Vec<String> {
        match module {
            "declaring-sink" => vec!["url".into()],
            _ => Vec::new(),
        }
    }
}

fn settings_of(v: Value) -> serde_json::Map<String, Value> {
    match v {
        Value::Object(map) => map,
        other => panic!("not settings: {other}"),
    }
}

#[test]
fn a_reference_at_a_reference_capable_url_reaches_the_sink_resolved() {
    let (url, token) = (
        format!("BUSBAR_T_REFCAP_EXPORT_URL_{}", std::process::id()),
        format!("BUSBAR_T_REFCAP_EXPORT_TOKEN_{}", std::process::id()),
    );
    let resolver = crate::config::secret::fixed_resolver(vec![
        (
            crate::config::secret::fixed_reference(&url),
            Ok(busbar_contract::redacted::Secret::new(
                b"https://siem.example/in".to_vec(),
            )),
        ),
        (
            crate::config::secret::fixed_reference(&token),
            Ok(busbar_contract::redacted::Secret::new(
                b"Bearer t0k".to_vec(),
            )),
        ),
    ]);
    let sink_settings =
        |axis: &dyn ExportAxis,
         module: &str,
         settings: &busbar_contract::plugin_settings::Settings| {
            sink_settings_with_resolver(axis, module, settings, &resolver)
        };

    let written = settings_of(serde_json::json!({
        "url": serde_json::to_value(crate::config::secret::fixed_reference(&url).authoring(&crate::seal::acquire())).unwrap(),
        "auth_header": { "name": "Authorization", "value": serde_json::to_value(crate::config::secret::fixed_reference(&token).authoring(&crate::seal::acquire())).unwrap() },
        "batch": 10,
    }));
    let handed = sink_settings(
        &DeclaringAxis,
        "declaring-sink",
        &crate::config::secret::test_settings(&written),
    )
    .expect("resolves");
    let diagnostic = format!("{handed:?}");
    assert!(
        !diagnostic.contains("Bearer t0k"),
        "the settings owner must not expose a resolved credential through Debug"
    );
    assert_eq!(
        (&crate::config::secret::test_resolved_value(&handed)),
        &serde_json::json!({
            "url": "https://siem.example/in",
            "auth_header": { "name": "Authorization", "value": "Bearer t0k" },
            "batch": 10,
        })
    );
    assert_eq!(
        written["url"],
        serde_json::to_value(
            crate::config::secret::fixed_reference(&url).authoring(&crate::seal::acquire())
        )
        .unwrap()
    );

    let literal = settings_of(serde_json::json!({ "url": "https://collector.example/v1/traces" }));
    assert_eq!(
        &crate::config::secret::test_resolved_value(
            &sink_settings(
                &DeclaringAxis,
                "declaring-sink",
                &crate::config::secret::test_settings(&literal)
            )
            .expect("as written")
        ),
        &Value::Object(literal.clone())
    );

    let resolver = crate::config::secret::fixed_value(&token, b"Bearer t0k");
    let sink_settings =
        |axis: &dyn ExportAxis,
         module: &str,
         settings: &busbar_contract::plugin_settings::Settings| {
            sink_settings_with_resolver(axis, module, settings, &resolver)
        };

    let err = sink_settings(
        &DeclaringAxis,
        "declaring-sink",
        &crate::config::secret::test_settings(&written),
    )
    .unwrap_err();
    assert!(err.contains("url"), "{err}");
    assert!(!err.contains("Bearer t0k"), "{err}");

    let undeclared =
        settings_of(serde_json::json!({ "url": { "module": "unbound-source", "settings": {} } }));
    assert_eq!(
        &crate::config::secret::test_resolved_value(
            &sink_settings(
                &DeclaringAxis,
                "silent-sink",
                &crate::config::secret::test_settings(&undeclared)
            )
            .expect("as written")
        ),
        &Value::Object(undeclared.clone())
    );
}

#[test]
fn export_reference_diagnostics_keep_secret_and_plain_fields_distinct() {
    let url_var = format!("BUSBAR_T_EXPORT_CLASS_URL_{}", std::process::id());
    let token_var = format!("BUSBAR_T_EXPORT_CLASS_TOKEN_{}", std::process::id());
    let url = "https://classification.example/collector";
    let token = "Bearer export-classification-fixture";
    let resolver = crate::config::secret::fixed_resolver(vec![
        (
            crate::config::secret::fixed_reference(&url_var),
            Ok(busbar_contract::redacted::Secret::new(
                url.as_bytes().to_vec(),
            )),
        ),
        (
            crate::config::secret::fixed_reference(&token_var),
            Ok(busbar_contract::redacted::Secret::new(
                token.as_bytes().to_vec(),
            )),
        ),
    ]);
    let sink_settings =
        |axis: &dyn ExportAxis,
         module: &str,
         settings: &busbar_contract::plugin_settings::Settings| {
            sink_settings_with_resolver(axis, module, settings, &resolver)
        };

    let written = settings_of(serde_json::json!({
        "url": serde_json::to_value(crate::config::secret::fixed_reference(&url_var).authoring(&crate::seal::acquire())).unwrap(),
        "auth_header": { "name": "Authorization", "value": serde_json::to_value(crate::config::secret::fixed_reference(&token_var).authoring(&crate::seal::acquire())).unwrap() },
    }));
    let output = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct Output(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Output {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let writing = output.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || Output(writing.clone()))
        .finish();
    let handed = tracing::subscriber::with_default(subscriber, || {
        sink_settings(
            &DeclaringAxis,
            "declaring-sink",
            &crate::config::secret::test_settings(&written),
        )
    });
    let handed = handed.expect("the two references resolve");
    assert_eq!(
        (&crate::config::secret::test_resolved_value(&handed))["url"],
        url
    );
    assert_eq!(
        (&crate::config::secret::test_resolved_value(&handed))["auth_header"]["value"],
        token
    );
    assert_eq!(
        written["url"],
        serde_json::to_value(
            crate::config::secret::fixed_reference(&url_var).authoring(&crate::seal::acquire())
        )
        .unwrap()
    );
    assert_eq!(
        written["auth_header"]["value"],
        serde_json::to_value(
            crate::config::secret::fixed_reference(&token_var).authoring(&crate::seal::acquire())
        )
        .unwrap()
    );
    let literal = settings_of(serde_json::json!({
        "url": "https://literal.example/collector",
        "auth_header": { "name": "Authorization", "value": "Bearer literal-fixture" },
    }));
    assert_eq!(
        &crate::config::secret::test_resolved_value(
            &sink_settings(
                &DeclaringAxis,
                "declaring-sink",
                &crate::config::secret::test_settings(&literal)
            )
            .expect("existing literal settings still pass through")
        ),
        &Value::Object(literal.clone())
    );
    let captured = String::from_utf8(output.lock().unwrap().clone()).expect("UTF-8 diagnostics");
    let events: Vec<_> = captured.lines().collect();
    assert!(
        events
            .iter()
            .all(|line| !line.contains(url) && !line.contains(token)),
        "reference diagnostics must never include resolved values"
    );
    assert!(
        events.iter().any(|line| line.contains("setting=\"url\" ")
            && line.contains("reference-capable (not secret)")),
        "the URL reference must retain its plain-setting classification"
    );
    assert!(
        events
            .iter()
            .any(|line| line.contains("setting=\"auth_header.value\" ")
                && line.contains("SECRET REFERENCE")),
        "the declared credential must be identified as a secret reference"
    );
}

#[test]
fn the_host_words_the_one_instance_refusal() {
    let names = ["a".to_string(), "b".to_string(), "c".to_string()];
    let why = "The sink holds one port, so a second instance could only be ignored.";
    assert_eq!(
        word_one_instance("probe", &names, vec![why.to_string()]),
        [
            format!("export.b: a second `module: probe` instance (already defined as 'a'). {why}"),
            format!("export.c: a second `module: probe` instance (already defined as 'a'). {why}"),
        ]
    );
    let unworded = word_one_instance("probe", &names[..2], Vec::new());
    assert_eq!(unworded.len(), 1, "{unworded:?}");
    assert!(
        unworded[0]
            .starts_with("export.b: a second `module: probe` instance (already defined as 'a'). "),
        "{unworded:?}"
    );

    let whole = vec![
        "export.b: a second `module: probe` instance (already defined as 'a'). Old.".to_string(),
    ];
    assert_eq!(
        word_one_instance("probe", &names[..2], whole.clone()),
        whole
    );
}

#[test]
fn export_restart_metadata_compares_boot_membership_module_and_effective_projection() {
    let streams = [ExportStream::Logs as u8, ExportStream::Events as u8];
    let desired: ExportDefCfg = serde_json::from_value(serde_json::json!({
        "module": "neutral-sink",
        "streams": ["logs", "events"],
        "settings": { "destination": "before" }
    }))
    .unwrap();
    let mut errors = Vec::new();
    let projection = resolve_projection(
        "sink",
        "neutral-sink",
        Some(&declared_flows(&streams)),
        desired.streams.as_deref(),
        None,
        false,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    let boot = Some(("neutral-sink", projection, streams.as_slice()));
    assert!(!definition_requires_restart("sink", boot, Some(&desired)));
    assert!(definition_requires_restart("sink", None, Some(&desired)));
    assert!(definition_requires_restart("sink", boot, None));
    assert!(!definition_requires_restart("sink", None, None));

    let mut settings_only = desired.clone();
    settings_only.settings = settings_only
        .settings
        .edit(
            &serde_json::from_value(serde_json::json!({"destination": "after"})).unwrap(),
            &[],
        )
        .unwrap();
    assert!(!definition_requires_restart(
        "sink",
        boot,
        Some(&settings_only)
    ));
    assert!(definition_requires_restart(
        "sink",
        None,
        Some(&settings_only)
    ));

    let mut changed_module = desired.clone();
    changed_module.module = "other-sink".into();
    assert!(definition_requires_restart(
        "sink",
        boot,
        Some(&changed_module)
    ));

    let mut narrowed = desired.clone();
    narrowed.streams = Some(vec!["events".into()]);
    assert!(definition_requires_restart("sink", boot, Some(&narrowed)));
    narrowed.fields = Some(vec![
        "seq".into(),
        "ts".into(),
        "prev_hash".into(),
        "node_id".into(),
    ]);
    let events_projection = resolve_projection(
        "sink",
        "neutral-sink",
        Some(&declared_flows(&streams)),
        narrowed.streams.as_deref(),
        None,
        false,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    let events_boot = Some(("neutral-sink", events_projection, streams.as_slice()));
    assert!(definition_requires_restart(
        "sink",
        events_boot,
        Some(&narrowed)
    ));
    let narrow_projection = resolve_projection(
        "sink",
        "neutral-sink",
        Some(&declared_flows(&streams)),
        narrowed.streams.as_deref(),
        narrowed.fields.as_deref(),
        false,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    let narrow_boot = Some(("neutral-sink", narrow_projection, streams.as_slice()));
    assert!(!definition_requires_restart(
        "sink",
        narrow_boot,
        Some(&narrowed)
    ));
    narrowed.fields.as_mut().unwrap().reverse();
    assert!(!definition_requires_restart(
        "sink",
        narrow_boot,
        Some(&narrowed)
    ));
}

/// Seals and confirmations in the order the sink saw them: `S` per staged original, `C` per
/// awaited confirmation. A run of `S` with no `C` between is one unit the sink can commit at once.
#[derive(Default, Clone)]
struct SealOrder(Arc<std::sync::Mutex<Vec<char>>>);
impl busbar_kernel_audit::amend::AmendSink for SealOrder {
    fn sealed(
        &self,
        _: &busbar_kernel_audit::amend::Amendment,
    ) -> Result<
        busbar_kernel_audit::amend::AmendCommit,
        busbar_kernel_audit::amend::AmendPersistError,
    > {
        self.0.lock().unwrap().push('S');
        let order = self.clone();
        Ok(Box::pin(async move {
            order.0.lock().unwrap().push('C');
            Ok(())
        }))
    }
}

impl SealOrder {
    /// Commit units: maximal runs of seals with no confirmation between them.
    fn units(&self) -> usize {
        let order = self.0.lock().unwrap();
        order
            .iter()
            .enumerate()
            .filter(|(at, c)| **c == 'S' && (*at == 0 || order[at - 1] == 'C'))
            .count()
    }
    fn confirmed(&self) -> usize {
        self.0.lock().unwrap().iter().filter(|c| **c == 'C').count()
    }
}

/// W2: one event handed to three sinks is one amendment per sink, staged as one unit and
/// confirmed by one await, so the event costs one durable commit, not three.
#[tokio::test]
async fn export_three_sinks_one_commit_per_event() {
    let order = SealOrder::default();
    let reads = Arc::new(crate::audit::amend::NodeAmendments::new());
    reads
        .bind(
            Some(Arc::new(order.clone())),
            0,
            &crate::teller::Kernel::new().durability_token(),
        )
        .await
        .unwrap();
    let sinks: Vec<PluginSink> = (0..3)
        .map(|n| PluginSink {
            granted: None,
            name: format!("w2-sink-{n}"),
            module: format!("w2-sink-{n}").into(),
            sink: double().0,
            scrape: false,
            projection: Projection::for_test(&[ExportStream::Logs], &[]),
            span_record: false,
            admission: Admission::of("fixture"),
            started: std::sync::atomic::AtomicBool::new(false),
            reads: Some(Arc::clone(&reads)),
        })
        .collect();
    for s in &sinks {
        start_one(s);
    }
    deliver_event_to(&sinks, ExportStream::Logs, "w2-one-event", &mut payload);
    for _ in 0..1000 {
        if order.confirmed() == 3 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(order.confirmed(), 3, "each sink's access is confirmed");
    assert_eq!(
        sinks.iter().map(|s| reads_under(s, "w2-one-event")).max(),
        Some(3),
        "one amendment per sink"
    );
    assert_eq!(
        order.units(),
        1,
        "one event's three sink amendments are one commit unit, seen as {:?}",
        order.0.lock().unwrap()
    );
}

#[tokio::test]
async fn failed_export_read_amendment_reports_integrity_without_line_loss() {
    let (sink, seen) = double();
    // An unbound native amendment owner refuses the transfer; queued delivery is independent.
    let journal = Arc::new(crate::audit::amend::NodeAmendments::new());
    Handed {
        amendments: Some(journal),
        runtime: Some(tokio::runtime::Handle::current()),
        reads: vec![(
            Arc::from("export.integrity"),
            crate::export::projection::Members::default(),
        )],
        completion: CaptureCompletion {
            sinks: vec![sink.clone()],
            capture: None,
            finished: false,
        },
        permits: Vec::new(),
    }
    .record("export-integrity-refusal");
    tokio::time::timeout(std::time::Duration::from_secs(1), seen.observed.notified())
        .await
        .unwrap();
    assert_eq!(
        *seen.observations.lock().unwrap(),
        vec![ExportLossKind::IntegrityFailed]
    );
    assert_eq!(
        sink.dropped(),
        0,
        "integrity failure does not invent delivery loss"
    );
}

#[tokio::test]
async fn saturated_capture_reports_refusal_before_rendering_any_line() {
    let (sink, seen) = double();
    let (s, _) = opened("capture-full", sink).await;
    start_one(&s);
    let _permits = saturate(&s, MAX_INFLIGHT_PLUGIN_DELIVERIES);
    deliver_event(&s, ExportStream::Logs, "capture-full", &mut |_, _| {
        panic!("admission precedes rendering")
    });
    assert_eq!(
        *seen.observations.lock().unwrap(),
        vec![ExportLossKind::CaptureRefused]
    );
    assert_eq!(reads_under(&s, "capture-full"), 0);
}

struct HeldCaptureRead {
    entered: Arc<tokio::sync::Notify>,
    release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

impl busbar_kernel_audit::amend::AmendSink for HeldCaptureRead {
    fn sealed(
        &self,
        _: &busbar_kernel_audit::amend::Amendment,
    ) -> Result<
        busbar_kernel_audit::amend::AmendCommit,
        busbar_kernel_audit::amend::AmendPersistError,
    > {
        let release = self.release.lock().unwrap().take().unwrap();
        let entered = self.entered.clone();
        Ok(Box::pin(async move {
            entered.notify_one();
            release
                .await
                .map_err(|_| busbar_kernel_audit::amend::AmendPersistError)
        }))
    }
}

async fn held_capture() -> (
    Arc<Exports>,
    Arc<Seen>,
    tokio::sync::oneshot::Sender<()>,
    Arc<tokio::sync::Notify>,
) {
    let (sink, seen) = double();
    let (mut s, _) = opened("held-capture", sink).await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release, receive) = tokio::sync::oneshot::channel();
    let reads = Arc::new(crate::audit::amend::NodeAmendments::new());
    reads
        .bind(
            Some(Arc::new(HeldCaptureRead {
                entered: entered.clone(),
                release: std::sync::Mutex::new(Some(receive)),
            })),
            0,
            &crate::teller::Kernel::new().durability_token(),
        )
        .await
        .unwrap();
    s.reads = Some(reads);
    start_one(&s);
    let exports = Arc::new(Exports {
        sinks: vec![s],
        ..Exports::default()
    });
    (exports, seen, release, entered)
}

#[tokio::test]
async fn capture_fence_waits_for_admitted_native_read_and_prevents_late_projection() {
    let (exports, seen, release, entered) = held_capture().await;
    // Every other slot of the instance's own gate is in flight: the captured line takes the last.
    let _others = saturate(&exports.sinks[0], MAX_INFLIGHT_PLUGIN_DELIVERIES - 1);
    exports.sinks[0].sink.start().unwrap();
    deliver_to(&exports, ExportStream::Logs, "held-capture", payload);
    tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    assert!(
        exports.sinks[0].admission.gate.try_enter().is_none(),
        "the pending read retains its real admission permit"
    );
    exports.close_capture();
    deliver_to(&exports, ExportStream::Logs, "late-capture", |_, _| {
        panic!("closed intake must not project")
    });
    deliver_on(&exports, ExportStream::Logs, "late-capture", |_| {
        panic!("closed intake must not project")
    });
    let mut drain = Box::pin(exports.drain_capture());
    assert!(
        futures::poll!(&mut drain).is_pending(),
        "a queued line still owes its native read receipt"
    );
    assert!(seen.observations.lock().unwrap().is_empty());
    release.send(()).unwrap();
    let report = tokio::time::timeout(std::time::Duration::from_secs(1), drain)
        .await
        .unwrap();
    assert!(!report.interrupted);
    // The queued line holds its permit until the pump delivers it.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while exports.sinks[0].sink.delivered() < 1 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the started pump delivers the queued line");
    assert!(
        exports.sinks[0].admission.gate.try_enter().is_some(),
        "settlement releases the retained permit"
    );
    assert!(
        seen.observations.lock().unwrap().is_empty(),
        "fenced attempts never call the closed observer"
    );
    assert_eq!(reads_under(&exports.sinks[0], "held-capture"), 1);
    assert_eq!(reads_under(&exports.sinks[0], "late-capture"), 0);
}

#[tokio::test]
async fn cancelling_capture_drain_does_not_cancel_the_native_read() {
    let (exports, seen, release, entered) = held_capture().await;
    deliver_to(&exports, ExportStream::Logs, "held-capture", payload);
    tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    let mut drain = Box::pin(exports.drain_capture());
    assert!(futures::poll!(&mut drain).is_pending());
    drop(drain);
    assert!(
        !release.is_closed(),
        "caller timeout must not release accepted read custody"
    );
    assert!(seen.observations.lock().unwrap().is_empty());
    release.send(()).unwrap();
    let report = tokio::time::timeout(std::time::Duration::from_secs(1), exports.drain_capture())
        .await
        .unwrap();
    assert!(!report.interrupted);
}

#[test]
fn cancelled_capture_producer_reports_integrity_before_quiescence() {
    for poll_first in [false, true] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (exports, seen, _release) = runtime.block_on(async {
            let (exports, seen, release, entered) = held_capture().await;
            deliver_to(&exports, ExportStream::Logs, "cancelled-capture", payload);
            if poll_first {
                tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
                    .await
                    .unwrap();
            }
            (exports, seen, release)
        });
        drop(runtime); // Cancels the real task, including destruction before its first poll.
        let report = futures::executor::block_on(exports.drain_capture());
        assert!(
            report.interrupted,
            "task destruction is not successful producer settlement"
        );
        assert_eq!(
            *seen.observations.lock().unwrap(),
            vec![ExportLossKind::IntegrityFailed]
        );
    }
}

#[tokio::test]
async fn capture_drain_includes_projection_already_entered_before_fence() {
    let (exports, _, _, _) = held_capture().await;
    let (entered, entering) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let worker_exports = exports.clone();
    let worker = std::thread::spawn(move || {
        deliver_to(
            &worker_exports,
            ExportStream::Logs,
            "projecting",
            |p, takes| {
                entered.send(()).unwrap();
                released.recv().unwrap();
                payload(p, takes)
            },
        );
    });
    entering
        .recv_timeout(std::time::Duration::from_secs(1))
        .unwrap();
    let mut drain = Box::pin(exports.drain_capture());
    assert!(
        futures::poll!(&mut drain).is_pending(),
        "the fence must include an admitted synchronous producer"
    );
    release.send(()).unwrap();
    worker.join().unwrap();
    let report = drain.await;
    assert!(!report.interrupted);
}

#[tokio::test]
async fn projection_panic_after_an_accepted_sink_keeps_integrity_and_incomplete_capture() {
    let (mut exports, seen, _, _) = held_capture().await;
    let (second, second_seen) = double();
    let (mut s, _) = opened("second-capture", second).await;
    // A projection of its own, so the second sink renders its own record (a shared one is rendered once).
    s.projection = Projection::for_test(
        &[ExportStream::Logs],
        &[busbar_contract::export_calls::codes::ExportField::Outcome],
    );
    start_one(&s);
    Arc::get_mut(&mut exports).unwrap().sinks.push(s);
    let mut rendered = 0;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        deliver_to(&exports, ExportStream::Logs, "capture-panic", |p, takes| {
            rendered += 1;
            assert_eq!(
                rendered, 1,
                "fixture panics while rendering the second sink"
            );
            payload(p, takes)
        });
    }));
    assert!(result.is_err());
    let report = exports.drain_capture().await;
    assert!(report.interrupted);
    assert_eq!(
        *seen.observations.lock().unwrap(),
        vec![ExportLossKind::IntegrityFailed]
    );
    assert!(second_seen.observations.lock().unwrap().is_empty());
}

/// GR-OFFPATH #3: one event is rendered once per distinct projection (as 1.5.5's `PayloadCache`), not once
/// per sink, and every sink still queues its own line. Two sinks share a projection, a third differs.
#[tokio::test]
async fn one_event_renders_once_per_distinct_projection() {
    use busbar_contract::export_calls::codes::ExportField;
    let mut sinks: Vec<PluginSink> = Vec::new();
    let mut confirmed = None;
    for (module, fields) in [
        ("render-once-a", &[][..]),
        ("render-once-b", &[][..]),
        ("render-once-c", &[ExportField::Outcome][..]),
    ] {
        let (mut s, this) = opened(module, double().0).await;
        // One node journal for every sink, as the opened exports have it: one event's reads are one commit.
        match sinks.first() {
            Some(first) => s.reads = first.reads.clone(),
            None => confirmed = Some(this),
        }
        s.projection = Projection::for_test(&[ExportStream::Logs], fields);
        start_one(&s);
        sinks.push(s);
    }
    let confirmed = confirmed.unwrap();
    let exports = Exports {
        sinks,
        ..Exports::default()
    };
    let mut rendered = Vec::new();
    deliver_on(&exports, ExportStream::Logs, "render-once", |p| {
        rendered.push(p);
        payload(p, false)
    });
    assert_eq!(
        rendered,
        vec![
            Projection::for_test(&[ExportStream::Logs], &[]),
            Projection::for_test(&[ExportStream::Logs], &[ExportField::Outcome]),
        ],
        "one render per distinct projection, in sink order"
    );
    tokio::time::timeout(std::time::Duration::from_secs(1), confirmed.notified())
        .await
        .unwrap();
    assert_eq!(
        reads_under(&exports.sinks[0], "render-once"),
        3,
        "the event's three reads"
    );
    for s in &exports.sinks {
        let own = s
            .reads
            .as_ref()
            .unwrap()
            .recent()
            .into_iter()
            .filter(|a| {
                matches!(&a.body, crate::audit::amend::AmendBody::Access(x)
                    if x.op_class.as_str() == "render-once" && x.name == *s.module)
            })
            .count();
        assert_eq!(own, 1, "{} queued its own line", s.name);
    }

    // The span-aware path keys on the span grant too: a span-taking sink is rendered apart.
    let mut exports = exports;
    exports.sinks[1].span_record = true;
    let mut takes = Vec::new();
    deliver_to(&exports, ExportStream::Logs, "render-once-spans", |p, t| {
        takes.push(t);
        payload(p, t)
    });
    assert_eq!(takes, vec![false, true, false]);
}

/// The one module of [`FirstPartyOnly`] the axis says is first party; every other is a third party's.
const FIRST_PARTY_METRICS: &str = "first-party-metrics";
const THIRD_PARTY_METRICS: &str = "third-party-metrics";

/// An export axis whose every module carries the metrics stream and declares the host recorder,
/// and which judges only [`FIRST_PARTY_METRICS`] first party (linked, or dropped in signed by the
/// release key).
struct FirstPartyOnly;

impl ExportAxis for FirstPartyOnly {
    fn probe(
        &self,
        _: &str,
        _: &str,
        _: &busbar_contract::plugin_settings::ResolvedSettings,
        _: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Option<busbar_contract::export_calls::Probed> {
        let metrics = ExportStream::ALL
            .iter()
            .position(|stream| *stream == ExportStream::Metrics)
            .expect("metrics is in the stream vocabulary");
        Some((
            Some(vec![u8::try_from(metrics).expect("a stream byte")]),
            Vec::new(),
            Some(busbar_contract::export_calls::RecorderRequirements {
                retention_seconds: 60,
                key_gauge_limit: crate::config::DEFAULT_KEY_GAUGE_LIMIT,
            }),
        ))
    }
    fn check(
        &self,
        _: &str,
        _: u32,
        _: &[(String, &busbar_contract::plugin_settings::ResolvedSettings)],
    ) -> Option<Vec<String>> {
        Some(Vec::new())
    }
    fn linked(&self, _: &str, _: Option<&(dyn std::any::Any + Send + Sync)>) -> bool {
        true
    }
    fn first_party(&self, module: &str, _: Option<&(dyn std::any::Any + Send + Sync)>) -> bool {
        module == FIRST_PARTY_METRICS
    }
}

static FIRST_PARTY_ONLY: FirstPartyOnly = FirstPartyOnly;

/// PROOF-093-E:48 (cut-root/TESTS.tsv:131, SECURITY, #65): the host recorder backs busbar's own
/// `/metrics`, so an export instance whose image is not first party has its recorder declaration
/// not honoured (`off_path::export::honoured`) and is never the scrape sink: configuration
/// admission (`config::resolve_export`) keeps it as an ordinary `metrics` subscriber with no
/// recorder. A first-party instance declaring the same is the scrape sink and its recorder is
/// granted; beside a third party's declaration it is still the one sink (the third party's never
/// counts as one). The export axis is process-wide (`preflight::publish_root_rows`), so the walk
/// runs in a fresh process of this test binary.
#[test]
fn a_third_party_metrics_sink_never_serves_metrics() {
    const TEST: &str = "export::plugin::tests::a_third_party_metrics_sink_never_serves_metrics";
    const CHILD: &str = "BUSBAR_THIRD_PARTY_METRICS_CHILD";
    if std::env::var(CHILD).as_deref() != Ok(TEST) {
        let output = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args(["--exact", TEST, "--test-threads=1", "--nocapture"])
            .env(CHILD, TEST)
            .output()
            .expect("run this test in its own process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
            "{TEST} in its own process: {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        export_axis: Some(&FIRST_PARTY_ONLY),
        ..Default::default()
    });
    let instance = |module: &str| -> ExportDefCfg {
        serde_json::from_value(serde_json::json!({ "module": module, "streams": ["metrics"] }))
            .expect("a metrics definition")
    };
    let admit = |defs: &[(&str, &str)]| {
        let defs: crate::config::ExportDefs = defs
            .iter()
            .map(|(name, module)| ((*name).to_owned(), instance(module)))
            .collect();
        let mut errors = Vec::new();
        let cfg = crate::config::resolve_export(&defs, &mut errors);
        assert!(errors.is_empty(), "admitted without a refusal: {errors:?}");
        let scraping: Vec<(String, bool)> = cfg
            .plugins
            .iter()
            .map(|p| (p.name.clone(), p.scrape))
            .collect();
        (scraping, cfg.recorder)
    };

    let (scraping, recorder) = admit(&[("theirs", THIRD_PARTY_METRICS)]);
    assert_eq!(
        scraping,
        vec![("theirs".to_owned(), false)],
        "a third party's metrics instance is an ordinary subscriber, never the scrape sink"
    );
    assert_eq!(recorder, None, "its recorder declaration is not honoured");

    let (scraping, recorder) = admit(&[("ours", FIRST_PARTY_METRICS)]);
    assert_eq!(scraping, vec![("ours".to_owned(), true)]);
    assert_eq!(
        recorder,
        Some(busbar_contract::export_calls::RecorderRequirements {
            retention_seconds: 60,
            key_gauge_limit: crate::config::DEFAULT_KEY_GAUGE_LIMIT,
        }),
        "a first-party instance's recorder declaration is honoured"
    );

    for defs in [
        [
            ("theirs", THIRD_PARTY_METRICS),
            ("ours", FIRST_PARTY_METRICS),
        ],
        [
            ("ours", FIRST_PARTY_METRICS),
            ("theirs", THIRD_PARTY_METRICS),
        ],
    ] {
        let (mut scraping, recorder) = admit(&defs);
        scraping.sort();
        assert_eq!(
            scraping,
            vec![("ours".to_owned(), true), ("theirs".to_owned(), false)],
            "only the first-party instance is the scrape sink, in either order"
        );
        assert!(recorder.is_some());
    }
}

/// UD-64: a 1.5.5 setup whose exporter was linked in (`prometheus`) meets a build with no export
/// plugin installed. The refusal never prints an empty list of modules: it says no installed plugin
/// answers to the word and to install the plugin that does.
#[test]
fn an_unknown_exporter_with_no_export_plugin_installed_names_what_to_install() {
    let mut errors = Vec::new();
    let configured = configured_instance(
        "metrics",
        &def("prometheus"),
        Projection::default(),
        None,
        false,
        Vec::new,
        &mut errors,
    );
    assert!(configured.is_none());
    assert_eq!(
        errors,
        vec![crate::diagnostics::coded::config_export_invalid(
            "export.metrics.module: unknown exporter 'prometheus': no installed export plugin \
             provides `prometheus`; installed: none. Install the export plugin that answers to \
             `prometheus` (its identity or a former name)"
        )
        .to_string()]
    );
}

/// One instance, `metrics`, of `module`, with `uninstalled` as written.
fn uninstalled(module: &str, acceptance: serde_json::Value) -> crate::config::ExportDefs {
    let def: ExportDefCfg =
        serde_json::from_value(serde_json::json!({ "module": module, "uninstalled": acceptance }))
            .expect("a definition with an acceptance");
    [("metrics".to_owned(), def)].into_iter().collect()
}

/// UD-36 / UD-64: an instance no installed plugin answers to, under an `uninstalled` acceptance, is
/// skipped (not opened, exports nothing) with one line naming the word, the acceptance and its
/// reason; the configuration is not refused.
#[test]
fn an_uninstalled_acceptance_skips_an_unanswered_exporter_instead_of_refusing() {
    let defs = uninstalled(
        "k9-never-registered",
        serde_json::json!({ "accept": "skip", "reason": "carried by the upgrade" }),
    );
    let mut errors = Vec::new();
    let cfg = crate::config::resolve_export(&defs, &mut errors);
    assert!(errors.is_empty(), "skipped, not refused: {errors:?}");
    assert!(cfg.plugins.is_empty(), "the instance is not opened");
    assert_eq!(cfg.skipped.len(), 1, "{:?}", cfg.skipped);
    let line = &cfg.skipped[0];
    assert!(
        line.starts_with(
            "export.metrics: no installed export plugin answers to `k9-never-registered`"
        ) && line.contains("export.metrics.uninstalled accepts it: carried by the upgrade"),
        "{line}"
    );
}

/// The acceptance needs its reason: without one the configuration is refused naming the key, and
/// nothing is skipped.
#[test]
fn an_uninstalled_acceptance_without_a_reason_is_refused() {
    for acceptance in [
        serde_json::json!({ "accept": "skip" }),
        serde_json::json!({ "accept": "skip", "reason": " " }),
        serde_json::json!({ "accept": "skip", "reason": "two\nlines" }),
    ] {
        let defs = uninstalled("k9-never-registered", acceptance.clone());
        let mut errors = Vec::new();
        let cfg = crate::config::resolve_export(&defs, &mut errors);
        assert!(
            cfg.skipped.is_empty() && cfg.plugins.is_empty(),
            "{acceptance}"
        );
        assert_eq!(errors.len(), 1, "{acceptance}: {errors:?}");
        assert!(
            errors[0].contains("export.metrics.uninstalled.reason"),
            "{acceptance}: {errors:?}"
        );
    }
}

/// `accept` has one word; another is refused as written.
#[test]
fn an_uninstalled_acceptance_accepts_only_skip() {
    let written = serde_json::json!({
        "module": "k9-never-registered",
        "uninstalled": { "accept": "load", "reason": "no" }
    });
    assert!(serde_json::from_value::<ExportDefCfg>(written).is_err());
}
