// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::projection::{Projection, Rendered};
use crate::limits::admission::AdmissionGate;
use crate::plugin_routes::PluginHttpDispatch;
use busbar_contract::export_calls::{Delivered, ExportAxis, ExportLossKind};
use busbar_contract::export_stream::ExportStream;
use busbar_contract::kinds::codes::endpoint::*;
use std::sync::Arc;

// The export sinks' config admission, boot (open, start), reload refresh and route table run off
// the request path; the request path below only delivers to and serves from what they opened.
#[cfg(test)]
use super::projection::resolve_projection;
#[cfg(test)]
use crate::config::ExportCfg;
pub(crate) use crate::off_path::export::{
    check, check_one_instance, configured_instance, installed_modules, one_instance, probe,
    queue_refresh, refresh_pending, scrape_instance,
};
#[cfg(test)]
use crate::off_path::export::{
    declared_flows, definition_requires_restart, instance_opened, project_routes, route_decls_from,
    sink_settings_with_resolver, start_one, word_one_instance,
};
pub use crate::off_path::export::{open_prepared, requires_restart, start};

/// Default per-instance admission: the pump's own queue bound, so a healthy instance is never shed below it.
pub(crate) const MAX_INFLIGHT_PLUGIN_DELIVERIES: usize =
    busbar_contract::export_calls::MAX_QUEUED_LINES;

pub(crate) fn axis() -> Option<&'static dyn ExportAxis> {
    crate::preflight::root_rows().export_axis
}

pub(crate) struct PluginSink {
    pub(crate) name: String,
    pub(crate) module: Arc<str>,
    pub(crate) sink: Arc<super::pump::PortDoor>,

    pub(crate) scrape: bool,
    /// The recorder grant this sink opened with (DES-NATIVE-FIRST-PARTY r3 §3.2): `requires_restart` compares a
    /// candidate's judgement with it, never re-judges the open sink.
    pub(crate) granted: Option<busbar_contract::export_calls::RecorderRequirements>,
    pub(crate) projection: Projection,

    pub(crate) span_record: bool,

    pub(crate) admission: Admission,
    pub(crate) started: std::sync::atomic::AtomicBool,

    pub(crate) reads: Option<Arc<crate::audit::amend::NodeAmendments>>,
}

pub(crate) struct Admission {
    pub(crate) gate: AdmissionGate,
}

/// The opened exports retained by an application generation. All dependencies are present
/// before this owner is returned; starting a pump only changes its lifecycle state.
#[derive(Default)]
pub struct Exports {
    pub(crate) sinks: Vec<PluginSink>,
    pub(crate) refreshes: std::sync::Mutex<crate::off_path::export::Refreshes>,
    pub(crate) captures: Arc<Captures>,
}

/// Completion of the actual admitted capture producers, including native read confirmations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureReport {
    /// A producer was destroyed or panicked before it completed its work.
    pub interrupted: bool,
}

#[derive(Default)]
struct CaptureState {
    closed: bool,
    active: usize,
    interrupted: bool,
}

#[derive(Default)]
pub(crate) struct Captures {
    state: std::sync::Mutex<CaptureState>,
    settled: tokio::sync::Notify,
}

impl Captures {
    fn enter(self: &Arc<Self>) -> Option<CapturePermit> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed {
            return None;
        }
        let Some(active) = state.active.checked_add(1) else {
            state.interrupted = true;
            return None;
        };
        state.active = active;
        Some(CapturePermit {
            owner: self.clone(),
            completed: false,
        })
    }
}

struct CapturePermit {
    owner: Arc<Captures>,
    completed: bool,
}

impl Drop for CapturePermit {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap_or_else(|p| p.into_inner());
        state.interrupted |= !self.completed;
        state.active -= 1;
        drop(state);
        self.owner.settled.notify_waiters();
    }
}

impl Exports {
    /// Fence capture before projection or enqueue, while retaining every previously admitted producer.
    /// This does not stop pumps or close the bound observer; root does those after capture settlement.
    pub fn close_capture(&self) {
        self.captures
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .closed = true;
    }

    /// Close intake and await all admitted capture work, including detached native read confirmations.
    /// Cancelling this waiter never cancels a producer. Root supplies its existing shutdown deadline.
    pub async fn drain_capture(&self) -> CaptureReport {
        self.close_capture();
        loop {
            let settled = self.captures.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            {
                let state = self
                    .captures
                    .state
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if state.active == 0 {
                    return CaptureReport {
                        interrupted: state.interrupted,
                    };
                }
            }
            settled.await;
        }
    }
}

/// Connect the complete generation's audit observer after AppHandle and routes exist.
pub fn publish_observers(app: &crate::state::App) -> Result<(), String> {
    crate::audit::auditlog::publish_export_observers(app)
}

/// Deliver one event's `stream` record to every sink that takes it. The record is rendered once per distinct
/// (projection, span grant) and that one render is handed to each sink sharing it (1.5.5's `PayloadCache`).
pub(super) fn deliver_to(
    exports: &Exports,
    stream: ExportStream,
    op: &str,
    f: impl FnMut(Projection, bool) -> Rendered,
) {
    deliver(exports, stream, op, true, f);
}

/// [`deliver_to`] for a stream whose record never carries the span record: one render per projection.
pub(crate) fn deliver_on(
    exports: &Exports,
    stream: ExportStream,
    op: &str,
    mut f: impl FnMut(Projection) -> Rendered,
) {
    deliver(exports, stream, op, false, |projection, _| f(projection));
}

fn deliver(
    exports: &Exports,
    stream: ExportStream,
    op: &str,
    spans: bool,
    mut f: impl FnMut(Projection, bool) -> Rendered,
) {
    let Some(capture) = exports.captures.enter() else {
        return;
    };
    let mut handed = Handed {
        completion: CaptureCompletion {
            capture: Some(capture),
            sinks: Vec::new(),
            finished: false,
        },
        ..Handed::default()
    };
    let key = |s: &PluginSink| (s.projection, spans && s.span_record);
    let mut renders = Renders::default();
    for (at, s) in exports.sinks.iter().enumerate() {
        if !s.projection.wants_stream(stream) {
            continue;
        }
        let this = key(s);
        // A later sink renders the same record: keep this one for it, else hand it over outright.
        let shared = exports.sinks[at + 1..]
            .iter()
            .any(|t| t.projection.wants_stream(stream) && key(t) == this);
        deliver_one(
            s,
            stream,
            &mut |projection, takes| renders.take(this, shared, || f(projection, takes)),
            &mut handed,
        );
    }
    drop(renders);
    handed.record(op);
}

/// One event's renders still owed to a later sink, by (projection, span grant). Empty (no allocation) when no
/// two sinks share a projection. A render no sink came to take is scrubbed on drop, as a queued line is.
#[derive(Default)]
struct Renders(Vec<((Projection, bool), Rendered)>);

impl Renders {
    fn take(
        &mut self,
        key: (Projection, bool),
        keep: bool,
        render: impl FnOnce() -> Rendered,
    ) -> Rendered {
        let rendered = match self.0.iter().position(|(k, _)| *k == key) {
            Some(at) if keep => {
                let (_, r) = &self.0[at];
                return Rendered {
                    line: r.line.clone(),
                    members: r.members,
                };
            }
            Some(at) => return self.0.swap_remove(at).1,
            None => render(),
        };
        if !keep {
            return rendered;
        }
        let copy = Rendered {
            line: rendered.line.clone(),
            members: rendered.members,
        };
        self.0.push((key, rendered));
        copy
    }
}

impl Drop for Renders {
    fn drop(&mut self) {
        for (_, r) in &mut self.0 {
            busbar_contract::abi::sdk::wipe::wipe_bytes(&mut r.line);
        }
    }
}

/// The sinks of one event that queued their line and still owe a durable access amendment.
/// They are recorded together: one amendment per sink, one durable commit per event.
#[derive(Default)]
struct Handed {
    amendments: Option<Arc<crate::audit::amend::NodeAmendments>>,
    runtime: Option<tokio::runtime::Handle>,
    reads: Vec<(Arc<str>, crate::export::projection::Members)>,
    permits: Vec<Arc<tokio::sync::OwnedSemaphorePermit>>,
    // Last: callbacks and permit custody are released before the capture count reaches zero.
    completion: CaptureCompletion,
}

#[derive(Default)]
struct CaptureCompletion {
    sinks: Vec<Arc<super::pump::PortDoor>>,
    capture: Option<CapturePermit>,
    finished: bool,
}

impl CaptureCompletion {
    fn finish(&mut self, integrity_failed: bool) {
        if integrity_failed {
            for sink in &self.sinks {
                sink.shed(ExportLossKind::IntegrityFailed);
            }
        }
        self.finished = true;
        if let Some(capture) = &mut self.capture {
            capture.completed = true;
        }
    }
}

impl Drop for CaptureCompletion {
    fn drop(&mut self) {
        if !self.finished {
            // Covers panic, runtime shutdown, and destruction before the task's first poll.
            // The callback precedes capture permit release, so drain cannot race past evidence.
            for sink in &self.sinks {
                sink.shed(ExportLossKind::IntegrityFailed);
            }
        }
        self.sinks.clear();
    }
}

impl Handed {
    fn record(mut self, op: &str) {
        if self.reads.is_empty() {
            self.completion.finish(false);
            return;
        }
        let Some(runtime) = self.runtime.clone() else {
            return; // CaptureCompletion records any already accepted read as interrupted.
        };
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "the operation class word (an ingress protocol name, the native data op, or an audit action name) moves into the amendment task that outlives the call; once per event some sink read, a short fixed word, not request-sized"
            )
        )]
        let op = op.to_owned();
        // The future owns the complete work object before spawning, including its final release
        // guard. Even destruction before its first poll reports integrity and releases ownership.
        runtime.spawn(async move {
            let mut work = self;
            let failed = match &work.amendments {
                Some(amendments) => crate::audit::amend::export_reads(amendments, &op, &work.reads)
                    .await
                    .is_err(),
                None => true,
            };
            work.completion.finish(failed);
        });
    }
}

fn deliver_one(
    s: &PluginSink,
    stream: ExportStream,
    f: &mut impl FnMut(Projection, bool) -> Rendered,
    handed: &mut Handed,
) {
    if !s.started.load(std::sync::atomic::Ordering::Acquire) {
        s.sink.shed(ExportLossKind::CaptureRefused);
        return;
    }
    let Some(permit) = s.admission.gate.try_enter() else {
        s.sink.shed(ExportLossKind::CaptureRefused);
        return;
    };
    let Rendered { line, members } = f(s.projection, s.span_record);
    let amendments = s.reads.clone();
    let runtime = if amendments.is_some() {
        match handed
            .runtime
            .clone()
            .map_or_else(tokio::runtime::Handle::try_current, Ok)
        {
            Ok(runtime) => Some(runtime),
            Err(_) => {
                s.sink.shed(ExportLossKind::CaptureRefused);
                return;
            }
        }
    } else {
        None
    };
    // Retain admission through both actual delivery and its durable access
    // amendment, even if the sink releases its delivery permit immediately.
    let permit = Arc::new(permit);
    match s.sink.deliver(stream as u8, line, Box::new(permit.clone())) {
        Delivered::Queued => {
            let (Some(amendments), Some(runtime)) = (amendments, runtime) else {
                return;
            };
            handed.amendments.get_or_insert(amendments);
            handed.runtime.get_or_insert(runtime);
            handed.reads.push((Arc::clone(&s.module), members));
            handed.completion.sinks.push(s.sink.clone());
            handed.permits.push(permit);
        }
        Delivered::Shed => {} // The adapter already reported its exact refusal or loss.
    }
}

pub(crate) struct Unopened;

impl PluginHttpDispatch for Unopened {
    fn handle_http(&self, _: &EndpointRequest) -> EndpointResponse {
        EndpointResponse {
            status: 502,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

pub(crate) struct Served(pub(crate) Arc<super::pump::PortDoor>);

impl PluginHttpDispatch for Served {
    fn handle_http_with_app(
        &self,
        app: &Arc<crate::state::App>,
        req: &EndpointRequest,
    ) -> EndpointResponse {
        let Some(scope) = self.0.scope(&req.path) else {
            return self.handle_http(req);
        };
        // Plugin HTTP dispatch runs on the blocking lane. Collect under the request's
        // exact App generation before making the one synchronous render call.
        let families = match scope {
            busbar_plugin_sdk::kinds::export::export::SCOPE_METRICS => {
                let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                    return EndpointResponse {
                        status: 503,
                        headers: Vec::new(),
                        body: Vec::new(),
                    };
                };
                match runtime.block_on(super::scrape::app_families(app)) {
                    Ok(families) => families,
                    Err(_) => {
                        return EndpointResponse {
                            status: 503,
                            headers: Vec::new(),
                            body: Vec::new(),
                        }
                    }
                }
            }
            busbar_plugin_sdk::kinds::export::export::SCOPE_HOOKS => {
                super::scrape::hook_families(app)
            }
            _ => {
                return EndpointResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: Vec::new(),
                }
            }
        };
        match self.0.render_scope(scope, &families) {
            Ok(response) => EndpointResponse {
                status: response.status,
                headers: response.headers,
                body: response.body,
            },
            Err(error) => {
                tracing::warn!(%error, "export scope render failed");
                EndpointResponse {
                    status: 502,
                    headers: Vec::new(),
                    body: Vec::new(),
                }
            }
        }
    }

    /// A request that names none of the instance's snapshot scopes, or arrives without the App
    /// generation a scope's snapshot is collected under: a MIN-3 export instance answers nothing else.
    fn handle_http(&self, _: &EndpointRequest) -> EndpointResponse {
        tracing::warn!(
            error = super::pump::SERVES_NO_ROUTES,
            "export plugin route failed"
        );
        EndpointResponse {
            status: 502,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

/// An iterator's items listed by `Debug` as a collected `Vec` of them prints, with nothing collected.
struct Listed<I>(I);

impl<I> std::fmt::Debug for Listed<I>
where
    I: Iterator + Clone,
    I::Item: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.clone()).finish()
    }
}

/// Complete the unpublished application's export routes from the instances opened in S8.
/// ListenerPlan freezes its physical mounts only after this assembly succeeds.
pub fn assemble_routes(
    mut app: crate::state::App,
    cfg: &crate::config::ExportCfg,
    seats: Vec<crate::plane_driver::port::PortSeat>,
    exports: Exports,
) -> Result<crate::state::App, String> {
    // Two seated planes stating one admin route: neither is published.
    crate::plane_driver::port_admin::admin_conflict(&seats)?;
    let routes = crate::off_path::export::project_routes(cfg, &exports.sinks);
    // One line per export instance at its setup: whether it is the scrape sink, whether it holds the
    // host recorder, whether its projection takes the metrics stream, and the paths it mounts. Names
    // and paths only, never a setting.
    for instance in &cfg.plugins {
        let mounted = Listed(
            routes
                .iter()
                .filter(|decl| decl.source_instance == instance.name)
                .map(|decl| decl.route.path.as_str()),
        );
        tracing::info!(
            instance = %instance.name,
            module = %instance.def.module.trim(),
            scrape_sink = instance.scrape,
            recorder = instance.scrape && cfg.recorder.is_some(),
            metrics_stream = instance
                .projection
                .wants_stream(busbar_contract::export_stream::ExportStream::Metrics),
            opened = exports.sinks.iter().any(|sink| sink.name == instance.name),
            mounted = ?mounted,
            "export instance set up"
        );
    }
    let routes = app
        .plugin_routes
        .with_export_routes_beside(routes, &crate::plugin_routes::plane_routes(&seats))?;
    app.boot_route_paths = Arc::new(routes.paths());
    app.plugin_routes = Arc::new(routes);
    app.port_seats = seats.into();
    app.exports = Arc::new(exports);
    Ok(app)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/plugin_tests.rs"]
mod tests;
