// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The serving generation's composition: what `serve` builds once per configuration, per published
//! generation or per process lifecycle (its native seats and their billing, the data listener's
//! mounts, its boot-time workers), never per request. The request path only reads what this built;
//! `serve` re-exports it.

use std::sync::{Arc, Mutex};

use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::plane_driver::PlaneMoney;
use busbar_kernel::plane_routes::{PlaneRefusalSpec, PlaneRouteSpec};

use crate::root::serve::*;

impl Served {
    /// One process-owned scanner. Kept and joined by main before storage retirement.
    pub(crate) fn spawn_work_recovery(
        &self,
        app: Arc<busbar_kernel::state::AppHandle>,
        workers: Arc<crate::root::min3_candidate::Workers>,
        mut shutdown: tokio::sync::broadcast::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        struct Ready(Arc<crate::root::min3_candidate::Workers>);
        impl Drop for Ready {
            fn drop(&mut self) {
                self.0.recovery_scheduler(false);
            }
        }
        workers.recovery_scheduler(true);
        let ready = Ready(workers);
        tokio::spawn(async move {
            let _ready = ready;
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.recv() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                }
                let current = app.load();
                let Ok(generation) = crate::root::min3_candidate::generation(&current) else {
                    continue;
                };
                tokio::select! {
                    biased;
                    _ = shutdown.recv() => break,
                    _ = crate::root::min3_boot::recover_ports(&generation.native, current) => {}
                }
            }
        })
    }

    pub(crate) fn spawn_ticks(&self) {
        // The post holds the Node weakly; a Node already gone has no lease to tick.
        if let Some(node) = self.post.as_ref().and_then(|post| post.node()) {
            tokio::spawn(LeaseTick { node }.ticks());
        }
    }
}

pub(crate) struct LeaseTick {
    pub(crate) node: Arc<crate::root::plane_node::Node>,
}

impl LeaseTick {
    pub(crate) async fn tick(&self) -> Result<(), String> {
        // Native node-lease renewal belongs to the book's root-owned lifecycle.
        // This worker only retries original journal custody asynchronously.
        self.node.retry_held_journal().await
    }

    pub(crate) async fn ticks(self) {
        let every = busbar_kernel::host_records::FLUSH_INTERVAL;
        let mut at = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        at.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let this = Arc::new(self);
        let shutdown = busbar_kernel::detached::worker_shutdown();

        type JournalFlush =
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>;
        let mut flushing: Option<JournalFlush> = None;
        // The existing native audit queue owns uncertain refusal/export originals. Keep its
        // driver independent of the journal so an isolated lost ACK needs no later request.
        let mut auditing: Option<JournalFlush> = None;
        // The store settle pass is its own future: a stalled store never blocks the flush.
        let mut settling: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>> =
            None;
        // PERF-1 A: the retained process pulse drives the terminal book's retirement pipeline
        // (`Node::drive_retire`): it touches a held unit only when one of its joins changed, so a
        // pass costs what changed, never the units held. A tick's pass, and a money commit's
        // (LOADSMOKE-2: the join those units wait on changed), also re-examines the units money
        // held at their join (`drive_retire_tick`); a journal pulse's pass does not. The
        // whole-book sweep is the shutdown drain's alone.
        type NativeDrive = std::pin::Pin<Box<dyn std::future::Future<Output = usize> + Send>>;
        let drive = |node: &Arc<crate::root::plane_node::Node>, tick: bool| -> NativeDrive {
            let node = Arc::clone(node);
            Box::pin(async move {
                if tick {
                    node.drive_retire_tick().await
                } else {
                    node.drive_retire().await
                }
            })
        };
        let mut driving: Option<NativeDrive> = None;
        // A wake (a tick or a journal-progress pulse) that came while a drive ran: the drive may
        // have passed the units it concerns, so one more pass follows (a tick's, when a tick
        // came). The drive's own journal confirmations fire the pulse; it was lost while it ran.
        let mut again = false;
        let mut again_tick = false;
        // LOADSMOKE-2, LEVEL: the money writer's committed watermark the units money held at their
        // join were last re-examined against. Each loop pass compares it with the watermark now:
        // one that moved past it, with units held, gets a tick's pass (those units' join changed),
        // so a commit whose pulse came while nothing waited on it is never lost.
        let mut money_seen = busbar_kernel::governance::batch::seam::committed_before();
        loop {
            let committed = busbar_kernel::governance::batch::seam::committed_before();
            if committed > money_seen && this.node.native_pending() != 0 {
                money_seen = committed;
                if driving.is_some() {
                    again = true;
                    again_tick = true;
                } else {
                    driving = Some(drive(&this.node, true));
                }
            }
            tokio::select! {
                biased;
                () = busbar_kernel::detached::shutdown_fired(shutdown.clone()) => {
                    return;
                }
                _ = at.tick() => {
                    // The 5047/5051 limiter's pass: held counts whose minute is over, and rows its
                    // budget refused, surface as summary records (cold; at most one sweep a second).
                    busbar_core_connector::egress_audit::flush_held(false);
                    if flushing.is_none() {
                        let tick = Arc::clone(&this);
                        flushing = Some(Box::pin(async move { tick.tick().await }));
                    }
                    if auditing.is_none() && busbar_kernel::audit::auditlog::has_unsettled_audit() {
                        auditing = Some(Box::pin(async {
                            busbar_kernel::audit::auditlog::flush_pending()
                                .await
                                .map_err(|error| error.to_string())
                        }));
                    }
                    if settling.is_none() {
                        let node = Arc::clone(&this.node);
                        settling = Some(Box::pin(async move { node.settle_store().await }));
                    }
                    if driving.is_some() {
                        again = true;
                        again_tick = true;
                    } else if this.node.native_pending() != 0 {
                        driving = Some(drive(&this.node, true));
                    }
                }
                // r2's journal-progress trigger: a confirmed audit run can advance staged native
                // entries before the next regular tick. Heard while a drive runs too: it is then
                // remembered and answered by one more sweep when the drive ends.
                () = crate::root::durability::records_pulse().notified(),
                    if driving.is_some() || this.node.native_pending() != 0 =>
                {
                    if driving.is_some() {
                        again = true;
                    } else {
                        driving = Some(drive(&this.node, false));
                    }
                }
                // LOADSMOKE-2: the money writer committed. Heard whatever the node holds (a guard
                // read at the select's entry would miss a unit installed after it); the loop's
                // level check above decides the pass, so a finished unit leaves the book once its
                // money commits, never a second later on the next tick.
                () = crate::root::durability::money_pulse().notified() => {}
                result = async {
                    match flushing.as_mut() {
                        Some(flushing) => flushing.await,
                        None => std::future::pending().await,
                    }
                } => {
                    flushing = None;
                    if let Err(error) = result { tracing::warn!(reason = error, "native journal custody is still pending"); }
                }
                result = async {
                    match auditing.as_mut() {
                        Some(auditing) => auditing.await,
                        None => std::future::pending().await,
                    }
                } => {
                    auditing = None;
                    if let Err(error) = result { tracing::warn!(reason = error, "native audit originals are still pending"); }
                }
                () = async {
                    match settling.as_mut() {
                        Some(settling) => settling.await,
                        None => std::future::pending().await,
                    }
                } => { settling = None; }
                _ = async {
                    match driving.as_mut() {
                        Some(driving) => driving.await,
                        None => std::future::pending().await,
                    }
                } => {
                    driving = None;
                    let tick = std::mem::take(&mut again_tick);
                    if std::mem::take(&mut again) && this.node.native_pending() != 0 {
                        driving = Some(drive(&this.node, tick));
                    }
                }
            }
        }
    }
}

/// THE SERVING GENERATION'S PLANES, composed once after the first app is built: the native seats
/// `min3_boot::finish` opened, the node's posting site and, with a governance book, the billing of
/// the requests those seats serve. With no book a port request is not a billed unit (audit rows
/// only).
pub(crate) fn compose_native(
    native: Arc<crate::root::min3_boot::Booted>,
    gov: Option<Arc<busbar_kernel::governance::GovState>>,
) -> Served {
    let ports = native.seats.clone();
    let Some(gov) = gov else {
        return Served {
            ports,
            native: Some(native),
            ..Served::default()
        };
    };
    let node = crate::root::plane_node::node();
    let post = Arc::new(crate::root::plane_node::NodeEndPost::new(Arc::clone(&node)));
    // This generation's seats' walks record their dials on its units' records-to-be.
    native.journal.bind(&post);
    let billing = busbar_kernel::plane_driver::port_billing::PortBilling::new(
        native_money(
            &node,
            &gov,
            Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::EndPost>,
        ),
        Arc::clone(&gov),
        node.kernel_and_keys().1,
        // A unit's audit rows stay in its custody until it retires (PERF-1-AUDIT C.2).
        Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::AuditSink>,
    )
    .with_journal(Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::HookJournal>);
    Served {
        ports,
        native: Some(native),
        post: Some(post),
        billing: Some(billing),
    }
}

/// The serving generation's money seam, bound to the Node so the exit walk reports every unit it
/// still holds at shutdown (SHUTDOWN-HANG F4 `open_at_exit`; PROOF-007).
fn native_money(
    node: &crate::root::plane_node::Node,
    gov: &Arc<busbar_kernel::governance::GovState>,
    post: Arc<dyn busbar_kernel::plane_driver::EndPost>,
) -> Arc<PlaneMoney> {
    let money = Arc::new(PlaneMoney::new(Arc::clone(gov), post));
    node.bind_native_money(&money);
    money
}

#[cfg(test)]
#[path = "serve_open_units_tests.rs"]
mod open_units_tests;

/// Project only the candidate retained by this request. A current global handle is never
/// consulted, so a reload cannot substitute a different physical route token mid-request.
pub(crate) fn native_slot(
    app: &busbar_kernel::state::App,
    slot: &str,
) -> Option<Arc<crate::root::min3_physical::NativeSlot>> {
    app.config_projection
        .as_ref()?
        .downcast_ref::<crate::root::door_steps::DoorConfig>()?
        .native_slots
        .get(slot)
        .cloned()
}

/// Install a complete prepared map on an unpublished candidate; the caller publishes App
/// only after every slot has passed its actual transport/route/class checks.
pub(crate) fn install_native_slots(
    app: &mut busbar_kernel::state::App,
    slots: crate::root::min3_physical::NativeSlots,
) -> Result<(), String> {
    if slots.iter().any(|(name, slot)| name != slot.slot()) {
        return Err("native slot map key differs from its physical owner".into());
    }
    let mut config = app
        .config_projection
        .as_ref()
        .and_then(|value| value.downcast_ref::<crate::root::door_steps::DoorConfig>())
        .ok_or("native listener candidate has no root configuration projection")?
        .clone();
    config.native_slots = slots;
    app.config_projection = Some(Arc::new(config));
    Ok(())
}

pub(crate) fn chain_auth(data_chain: &[ChainAuth]) -> busbar_kernel::guest::LineAuth {
    let points = data_chain.iter().fold(0, |set, (_, p)| set | p.bits());
    let tail = busbar_kernel::guest::LineAuth::Chain(
        data_chain.iter().map(|(name, _)| name.clone()).collect(),
        busbar_contract::route::AuthPoints(points),
    );
    tail
}

pub(crate) fn guest_refusal(listener: &str, refusal: busbar_kernel::guest::GuestRefusal) -> String {
    use busbar_kernel::guest::{GuestRefusal, Line};
    let methods = |line: &Line| {
        [
            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
        ]
        .into_iter()
        .filter(|method| line.route.methods & busbar_contract::route::method_bit(method) != 0)
        .collect::<Vec<_>>()
        .join("|")
    };
    let named = |lines: &[Line]| {
        lines
            .iter()
            .map(|l| format!("{:?} {}", l.claimant, l.route.path))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let tail = match refusal {
        GuestRefusal::EqualPrecedence(pair) => format!(
            "{listener}: route conflict between {:?} {} {} and {:?} {} {}; both match at equal precedence; \
             disable one conflicting plugin",
            pair.0.claimant, methods(&pair.0), pair.0.route.path,
            pair.1.claimant, methods(&pair.1), pair.1.route.path
        ),
        GuestRefusal::PeerMix(mix) => format!(
            "{listener}: the lines {} need the Peer auth point and the lines {} need a \
             per-request point without it; on one listener, every line that needs a point needs \
             Peer or none does",
            named(mix.0.as_slice()),
            named(mix.1.as_slice())
        ),
        GuestRefusal::Malformed(bad) => format!(
            "{listener}: the line {} matches no request: it breaks {:?} at {}",
            named(std::slice::from_ref(&bad.0)),
            bad.1.rule,
            bad.1.field
        ),
        GuestRefusal::PointNotOffered(line) => format!(
            "{listener}: the line {} needs the auth points {:#x} and its transport offers {:#x}",
            named(std::slice::from_ref(&*line)),
            line.auth.points().bits(),
            line.offered.bits()
        ),
    };
    tail
}

pub(crate) const CORE_CLAIMANT: &str = "core";

pub(crate) const METHODS: [RouteMethod; 5] = [
    RouteMethod::Get,
    RouteMethod::Post,
    RouteMethod::Put,
    RouteMethod::Patch,
    RouteMethod::Delete,
];

/// A route served on the data listener beside core's own, as a core line: its path, method and
/// bar, and its handler. The listener seals, admits, routes and answers it exactly as it does
/// core's own routes. The production plan serves none; a test serves its own handlers through the
/// real listener with it.
pub(crate) type CoreMount = (
    String,
    RouteMethod,
    RouteAuth,
    axum::routing::MethodRouter<Arc<busbar_kernel::state::AppHandle>>,
);

/// The data listener's mounts for one serving generation: the sealed guest list and dispatch
/// snapshot, the native seats' routes and refusals, and the kernel refusal renderer.
pub(crate) struct DataMounts {
    /// The dispatch snapshot retained with the same sealed listener generation.
    pub(crate) data: Arc<DataRoutes>,
    pub(crate) routes: Vec<PlaneRouteSpec>,

    pub(crate) refusals: Vec<PlaneRefusalSpec>,

    pub(crate) refuse_by_path: Option<busbar_kernel::plane_routes::PlaneRefuseByPathFn>,
    /// The chain each plane line's data route is bound under, by plane instance and route id: its
    /// own effective chain, else the configured data chain with its built-in members (`keys`,
    /// `anonymous`), which name no opened instance and so are never a guest line's chain entry.
    pub(crate) chains: std::collections::BTreeMap<(String, u32), Vec<String>>,
    /// The routes served beside core's own ([`CoreMount`]); sealed as core lines above.
    pub(crate) core_mounts: Vec<CoreMount>,
}

impl std::fmt::Debug for DataMounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataMounts")
            .field("routes", &self.routes.len())
            .finish()
    }
}

/// Seal the data listener's guest list (the native port lines and core's own lines) and build the
/// generation's mounts over it. `built_in`: the built-in members the configured data chain names.
pub(crate) fn data_mounts(
    served: Served,
    data_chain: &[ChainAuth],
    built_in: &[String],
    route_chains: &crate::root::port_mount::RouteChains,
    core: &[(String, RouteMethod, RouteAuth)],
    core_mounts: &[CoreMount],
) -> Result<DataMounts, String> {
    use busbar_contract::route::{PATH_EXACT, PATH_PATTERN};
    use busbar_kernel::guest::{Claimant, GuestList, LineAuth, Matched};

    let (mut lines, listings) =
        crate::root::port_mount::guest_lines(&served.ports, data_chain, route_chains);
    // Every plane line is bound like a data route under the chain `guest_lines` resolves for it
    // (whether or not the guest list gates it): its own effective chain, else the data chain and
    // its built-in members.
    let chains: std::collections::BTreeMap<(String, u32), Vec<String>> = lines
        .iter()
        .filter_map(|line| {
            let Claimant::Plane(instance) = &line.claimant else {
                return None;
            };
            let own = route_chains
                .get(instance)
                .and_then(|own| own.get(&line.route.rung))
                .and_then(Option::as_ref);
            let names = match own {
                Some(own) => own
                    .entries
                    .iter()
                    .map(|(name, _)| name.clone())
                    .chain(own.built_in.iter().cloned())
                    .collect(),
                None => data_chain
                    .iter()
                    .map(|(name, _)| name.clone())
                    .chain(built_in.iter().cloned())
                    .collect(),
            };
            Some(((instance.clone(), line.route.rung), names))
        })
        .collect();
    // Core's own lines, then the routes served beside them, each sealed as a core line.
    let core = core
        .iter()
        .map(|(path, method, auth)| (path, method, auth))
        .chain(
            core_mounts
                .iter()
                .map(|(path, method, auth, _)| (path, method, auth)),
        );
    for (rung, (path, method, auth)) in (0u32..).zip(core) {
        lines.push(busbar_kernel::guest::Line {
            route: busbar_kernel::guest::Route {
                methods: listener_method_bits(*method),
                path_form: if path.contains('{') {
                    PATH_PATTERN
                } else {
                    PATH_EXACT
                },
                path: path.clone(),
                fields: Vec::new(),
                rung,
            },
            claimant: Claimant::Clean(CORE_CLAIMANT.to_string()),
            auth: match auth {
                RouteAuth::None | RouteAuth::Admin => LineAuth::None,
                RouteAuth::Key => chain_auth(data_chain),
            },
            upgrade: None,

            offered: crate::root::port_mount::LINE_OFFERED,
        });
    }
    let guests =
        GuestList::seal(lines).map_err(|refusal| guest_refusal("the data listener", refusal))?;
    let post = served.post.clone().unwrap_or_else(|| {
        Arc::new(crate::root::plane_node::NodeEndPost::new(
            crate::root::plane_node::node(),
        ))
    });
    let routes = DataRoutes::new(DispatchSnapshot {
        served,
        post,
        guests,
        listings,
        frames: Mutex::default(),
    })?;
    let mounted = crate::root::port_mount::routes(
        &routes.served.ports,
        routes.served.billing.as_ref(),
        Some(Arc::clone(&routes)),
    );
    let refusals = crate::root::port_mount::refusal_specs(&routes.served.ports, &routes.listings);

    let refuse_by_path: busbar_kernel::plane_routes::PlaneRefuseByPathFn = {
        let routes = Arc::clone(&routes);
        Arc::new(move |r: &busbar_kernel::plane_routes::KernelRefusal<'_>| {
            let line = match r.selected_line {
                Some(selected) => routes.guests.lines().iter().find(|line| {
                    line.claimant == selected.claimant && line.route == selected.route
                })?,
                None => match routes.guests.matched("", r.path, &[]) {
                    Matched::MethodMiss(line) => line,
                    _ => return None,
                },
            };
            let Claimant::Plane(instance) = &line.claimant else {
                return None;
            };
            let seat = routes
                .served
                .ports
                .iter()
                .find(|seat| &seat.instance == instance)?;
            if !seat
                .driver
                .routes()
                .data
                .iter()
                .any(|route| route.route == line.route.rung)
            {
                return None;
            }
            // The kernel lends its words for this call only; the refusal keeps its own copy.
            let refusal =
                crate::root::native_refusals::client(r.reason, r.status, r.text.to_owned());
            Some(crate::root::port_mount::render_kernel_refusal(
                seat,
                line.route.rung,
                "",
                r.target,
                refusal,
            ))
        })
    };
    Ok(DataMounts {
        data: routes,
        routes: mounted,
        refusals,
        refuse_by_path: Some(refuse_by_path),
        chains,
        core_mounts: core_mounts.to_vec(),
    })
}
