// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane routes whose record says money none: a catalog (core's list of what the key may see,
//! rendered by the plane), a principal-only route that moves no money, a public route, and an
//! optional route. The caller is verified where the record asks for it; the answer is recorded;
//! no unit is opened and no limit is counted.
//!
//! A route with a hook bound runs its hooks under the verified request itself
//! (`NativeDataRoute::hook_invocation`): the same hooks, in the same order and shown the same
//! facts as on a route that opens a unit, a refusing hook answering at its own status before
//! anything of the plane's answer is released. A route with no hook registers nothing.

use std::sync::Arc;

use axum::response::Response;
use busbar_kernel::auth::admission_table::Admission;
use busbar_kernel::auth::native_data::{NativeDataRoute, UnbilledInvocation};
use busbar_kernel::inbound::native::{
    CompletingPhysicalRequest, PhysicalRefusal, PhysicalUnbilledExecution, RouteTarget,
};
use busbar_kernel::plane_driver::dispatch::LaneQualifier;
use busbar_kernel::plane_driver::port::{HttpHead, HttpIn, PortSeat, ServeError, ServeIn, Served};
use busbar_kernel::plane_driver::port_auth::{
    headless_items, headless_refusal, Credentials, Principal, Subject,
};
use busbar_kernel_audit::HookApplied;

use super::data::{self, ClientPipe};
use super::InputError;

/// What the listener holds until the response has gone: the session, still running. It is run to
/// its end, never dropped running, beside its answer's delivery (`Prepared::send`).
pub(super) struct UnbilledWork(Option<Session>);

impl UnbilledWork {
    pub(super) async fn finish(self) {
        if let Some(mut work) = self.0 {
            work.run().await;
        }
    }
}

/// What a plane session ended with.
type SessionEnd = Result<Served, ServeError>;

/// THE PLANE SESSION OF A REQUEST THAT OPENS NO UNIT, run in place on its connection's task: no
/// task of its own (XRAY-155 principle 7; 1.5.5 served a request inside its connection's task,
/// v155 `src/tls.rs:597-599`). It is polled beside the wait for its head (`serve`) and then
/// beside its answer's delivery (`UnbilledWork::finish`), as its own task ran beside both. A
/// panic in it is caught as the task's was (`JoinError`): it has then ended with nothing served.
struct Session {
    /// The session while it runs; `None` once it has ended.
    running: Option<std::pin::Pin<Box<dyn std::future::Future<Output = SessionEnd> + Send>>>,
    /// What it served, once it has ended (`None` too when it panicked, or once taken).
    end: Option<SessionEnd>,
}

impl Session {
    fn start(work: impl std::future::Future<Output = SessionEnd> + Send + 'static) -> Self {
        Self {
            running: Some(Box::pin(work)),
            end: None,
        }
    }

    fn ended(&self) -> bool {
        self.running.is_none()
    }

    fn poll_run(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        let Some(work) = self.running.as_mut() else {
            return std::task::Poll::Ready(());
        };
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::future::Future::poll(work.as_mut(), cx)
        }));
        match polled {
            Ok(std::task::Poll::Pending) => return std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(end)) => self.end = Some(end),
            Err(_) => {}
        }
        self.running = None;
        std::task::Poll::Ready(())
    }

    /// Drive the session to its end.
    async fn run(&mut self) {
        std::future::poll_fn(|cx| self.poll_run(cx)).await;
    }

    /// Drive the session to its end: what it served (`None`: it panicked).
    async fn join(&mut self) -> Option<SessionEnd> {
        self.run().await;
        self.end.take()
    }
}

pub(super) enum UnbilledAuthority {
    Served(Arc<PhysicalUnbilledExecution>),
    /// Refused by one of the route's hooks, with no unit to hold the hooks' records: the records
    /// of the hooks that ran, in the order they ran, for the refusal's own audit line.
    HookRefused(Arc<PhysicalUnbilledExecution>, Vec<HookApplied>),
    /// Refused by the plane itself, with no unit: the outcome core read from its decision, for
    /// the request's one audit line.
    PlaneRefused(
        Arc<PhysicalUnbilledExecution>,
        busbar_contract::caps::Outcome,
    ),
    Refused(PhysicalRefusal),
}

pub(super) struct UnbilledResponse {
    pub(super) response: Response,
    pub(super) authority: UnbilledAuthority,
    pub(super) work: UnbilledWork,
}

pub(super) fn seat_of(
    binding: &busbar_kernel::inbound::native::RequestBinding,
) -> Result<(PortSeat, u32), InputError> {
    let RouteTarget::Plane(target) = binding.route().target() else {
        return Err(InputError::Invalid);
    };
    let routes = data_routes(binding)?;
    let seat = routes
        .served
        .ports
        .iter()
        .find(|seat| seat.driver.caller().same_incarnation(target.caller()))
        .cloned()
        .ok_or(InputError::Invalid)?;
    Ok((seat, target.mounted().route))
}

/// A verified request on a route that moves no money (catalog, principal-only), or an optional
/// route's request that presents a credential.
pub(super) async fn prepare_verified(
    mut request: CompletingPhysicalRequest,
    route: Arc<NativeDataRoute>,
) -> Result<UnbilledResponse, InputError> {
    let binding = request.binding().clone();
    let (seat, route_id) = seat_of(&binding)?;
    let deadline = binding.deadline().ok_or(InputError::Invalid)?;
    let mono_ns = binding.mono_ns().ok_or(InputError::Invalid)?;
    let preparation = request
        .begin_data_preparation()
        .map_err(|_| InputError::Invalid)?;
    let cx = busbar_ports::CallCx {
        deadline,
        request_id: binding.invocation().request_id().get(),
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    // Steps 2 and 3: the route's chain on the head, then key policy and the replay claim.
    let pending = match route.prepare(preparation, cx).await {
        Ok(pending) => pending,
        Err(failed) => return refused(request, failed, &route, &seat),
    };
    let authorization = match pending.complete().await {
        Ok(authorization) => authorization,
        Err(failed) => return refused(request, failed, &route, &seat),
    };
    // Step 5 on a catalog: core builds the list of what this key may see; the plane only
    // renders it. A restricted key sees only the members its grant names and no others. A
    // listing more than one plane declares is rendered by the plane the arbitration picks.
    let (render_seat, render_route, members) = if route.route_admission() == Admission::Catalog {
        listing(&binding, &seat, route_id, &authorization)?
    } else {
        (seat.clone(), route_id, Vec::new())
    };
    let principal = Principal::Verified(Subject::Identity(authorization.identity().clone()));
    let snapshot = Arc::clone(authorization.snapshot());
    let withheld = Arc::clone(route.withheld());
    // A route with a hook bound runs its hooks under this verified request, as a billed route
    // runs them under its pending admission: the request is registered for them before it is
    // served. A route with no hook registers nothing and its session is handed no invocation.
    // A hook-bound route whose request cannot be registered is not served: never unhooked.
    let hooked = route
        .hook_invocation(&seat, route_id, &authorization)
        .map_err(|_| InputError::Invalid)?
        .map(Arc::new);
    let owner = Arc::new(request.complete_unbilled(authorization)?);
    serve(
        owner,
        render_seat,
        render_route,
        ServeParts {
            snapshot,
            withheld,
            principal,
            members,
            hooked,
        },
    )
    .await
}

/// What one declarer of a listing lists for the caller: its seat, its route, and the names.
struct Listed {
    seat: PortSeat,
    route: u32,
    names: Vec<String>,
}

/// The catalog a verified caller reads on `seat`'s listing route `route`: the plane that renders
/// it, its route, and the names it lists.
///
/// One declarer (the path is this plane's alone): the names core's own table shows the key
/// (`endpoints::catalog_names`) and the seat's own members its grant approves, rendered by the
/// seat. Several declarers (`port_mount::SharedListings`, sealed on the first one's line): each
/// lists the members of its own walk kind the key may see (core's own table counted for the
/// declarer walking that table's kind, else for the first), and core picks the renderer by kinds
/// and declarations alone, naming no plane: (b) a declarer that lists every visible name renders
/// its own list, the first such in the arbitration order; (c) otherwise the first declarer
/// renders every visible name. A request a core ticket admitted is answered by the plane whose
/// route the ticket was spent on, as on any route.
fn listing(
    binding: &busbar_kernel::inbound::native::RequestBinding,
    seat: &PortSeat,
    route: u32,
    authorization: &busbar_kernel::auth::native_data::DataAuthorization,
) -> Result<(PortSeat, u32, Vec<String>), InputError> {
    let key = authorization.key();
    let table = || {
        busbar_kernel::endpoints::catalog_names(
            binding.app(),
            &busbar_kernel::governance::GovCtx {
                key: Some(Arc::clone(key)),
            },
            &LaneQualifier::default(),
        )
    };
    let own = |names: &mut Vec<String>, seat: &PortSeat| {
        // The seat's own member groups and members, each shown only where the key's grant approves it.
        for name in seat.request_routes.listed_for(key) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    };
    let routes = data_routes(binding)?;
    let shared = routes
        .listings
        .sealed_on(&seat.instance, route)
        .filter(|_| authorization.ticket_record().is_none());
    let Some(shared) = shared else {
        let mut names = table();
        own(&mut names, seat);
        return Ok((seat.clone(), route, names));
    };
    let mut declarers = Vec::with_capacity(shared.declarers.len());
    for (instance, route) in &shared.declarers {
        let seat = routes
            .served
            .ports
            .iter()
            .find(|seat| &seat.instance == instance)
            .ok_or(InputError::Invalid)?;
        declarers.push(Listed {
            seat: seat.clone(),
            route: *route,
            names: Vec::new(),
        });
    }
    // Core's own table is judged under one kind: it is the list of the declarer walking that
    // kind (the arbitration order puts it first), else of the first declarer.
    if let Some(first) = declarers.first_mut() {
        first.names = table();
    }
    for listed in &mut declarers {
        own(&mut listed.names, &listed.seat);
    }
    let mut visible: Vec<String> = Vec::new();
    for listed in &declarers {
        for name in &listed.names {
            if !visible.contains(name) {
                visible.push(name.clone());
            }
        }
    }
    // (b) a declarer that lists every visible name renders its own list.
    if let Some(at) = declarers
        .iter()
        .position(|listed| visible.iter().all(|name| listed.names.contains(name)))
    {
        let listed = declarers.swap_remove(at);
        return Ok((listed.seat, listed.route, listed.names));
    }
    // (c) otherwise the first declarer renders every visible name.
    let first = declarers.into_iter().next().ok_or(InputError::Invalid)?;
    Ok((first.seat, first.route, visible))
}

/// The serving generation's data routes the request was bound under.
fn data_routes(
    binding: &busbar_kernel::inbound::native::RequestBinding,
) -> Result<Arc<crate::root::serve::DataRoutes>, InputError> {
    binding
        .prepared()
        .data()
        .ok_or(InputError::Invalid)?
        .downcast::<crate::root::serve::DataRoutes>()
        .map_err(|_| InputError::Invalid)
}

/// A request on a route whose record admits a caller that presents nothing: a public route, or an
/// optional route with no credential on the head. No chain runs and no credential is read.
pub(super) async fn prepare_unverified(
    request: CompletingPhysicalRequest,
) -> Result<UnbilledResponse, InputError> {
    let binding = request.binding().clone();
    let (seat, route_id) = seat_of(&binding)?;
    let snapshot = binding.snapshot().map_err(|_| InputError::Capacity)?;
    let owner = Arc::new(request.complete_unverified()?);
    // Nothing a caller presents on such a route reaches the plane as a credential: the
    // carriers every data route withholds are withheld here too.
    let withheld: Arc<[Box<str>]> = Arc::from(vec![Box::<str>::from("authorization")]);
    serve(
        owner,
        seat,
        route_id,
        ServeParts {
            snapshot,
            withheld,
            principal: Principal::Anonymous,
            members: Vec::new(),
            // No caller is verified: there is no request to run a hook under, and a hook-bound
            // route that admits such a caller is not mounted (`NativeDataRoute::hooks_run`).
            hooked: None,
        },
    )
    .await
}

/// A signed route's request whose signature verified over its exact bytes and whose replay claim
/// was won (`NativeSignedRoute::admit`). The request the plane is handed is the owner's own
/// verified request: the body is taken from the value verification returned and from nowhere
/// else, so nothing is parsed that was not verified. The sender is no principal (it earned no
/// key): the plane is told the request is signed, and is given no identity and no credential.
pub(super) async fn serve_signed(
    owner: PhysicalUnbilledExecution,
    route: &busbar_kernel::auth::native_signed_route::NativeSignedRoute,
) -> Result<UnbilledResponse, InputError> {
    let owner = Arc::new(owner);
    let binding = owner.binding().clone();
    let (seat, route_id) = seat_of(&binding)?;
    let verified = Arc::clone(owner.signed_request().ok_or(InputError::Invalid)?);
    serve(
        owner,
        seat,
        route_id,
        ServeParts {
            snapshot: verified,
            withheld: Arc::clone(route.withheld()),
            principal: Principal::Anonymous,
            members: Vec::new(),
            // A signed sender earns no key for a hook to select by: a hook-bound signed route is
            // never mounted (`NativeSignedRoute::offered`), so no invocation is handed on.
            hooked: None,
        },
    )
    .await
}

fn refused(
    request: CompletingPhysicalRequest,
    failed: busbar_kernel::auth::native_data::DataPreparationFailed,
    route: &NativeDataRoute,
    seat: &PortSeat,
) -> Result<UnbilledResponse, InputError> {
    let (response, refusal) = data::refuse_prepared(request, failed, route, seat)?;
    Ok(UnbilledResponse {
        response,
        authority: UnbilledAuthority::Refused(refusal),
        work: UnbilledWork(None),
    })
}

/// What a request is served with besides its owner, seat and route.
struct ServeParts {
    snapshot: Arc<busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot>,
    withheld: Arc<[Box<str>]>,
    principal: Principal,
    members: Vec<String>,
    hooked: Option<Arc<UnbilledInvocation>>,
}

async fn serve(
    owner: Arc<PhysicalUnbilledExecution>,
    seat: PortSeat,
    route: u32,
    parts: ServeParts,
) -> Result<UnbilledResponse, InputError> {
    let ServeParts {
        snapshot,
        withheld,
        principal,
        members,
        hooked,
    } = parts;
    let binding = owner.binding().clone();
    let deadline = binding.deadline().ok_or(InputError::Invalid)?;
    let lease = snapshot.request().clone();
    let now_s = snapshot.now_s();
    let source = lease.storage().clone();
    let mut http = HttpIn::new(
        HttpHead::Snapshot(Arc::clone(&snapshot)),
        snapshot.body_bytes(),
        binding.invocation().request_id().get(),
    );
    // A headless session's refusal is rendered over the same request, the same carriers withheld.
    let withheld_rendering = Arc::clone(&withheld);
    // The plane is given the request minus the carriers the route's chain read, and the verified
    // identity, never the credential.
    http.withhold(withheld);
    let driver = Arc::clone(&seat.driver);
    let plane = seat.instance.clone();
    let (pipe, producer) = ClientPipe::open(
        source.clone(),
        data::plane_fault(&seat),
        Some(binding.cancellation()),
    );
    let executing = Arc::clone(&owner);
    // The registration lives until the session has ended (it is run to its end, never dropped
    // running): the hooks are heard under it for exactly that long.
    let registered = hooked.clone();
    let mut work = Session::start(async move {
        let served = if executing.check_executing().is_ok() {
            seat.driver
                // A request a core ticket admitted is handed to its plane as that ticket.
                .admitted_by(&executing)
                .serve(ServeIn {
                    request: lease,
                    admission: None,
                    // The verified request itself, for the route's hooks to run under. It opens
                    // no unit and allows no effect; `None` on a route with no hook.
                    invocation: registered
                        .as_ref()
                        .map(|registered| registered.context().clone()),
                    route,
                    http,
                    creds: Credentials {
                        bearer: None,
                        principal,
                        operator: false,
                        // Signed exactly when the owner holds the request a signature
                        // verified (`complete_signed`); no other owner can say so.
                        signed: executing.signed_request().map(|_| true),
                    },
                    audience: seat.audience.as_deref().unwrap_or_default(),
                    now_s,
                    // No unit: the route's record says money none and names no walk (a walk is
                    // served on a counted unit by the data path). A plane that forwards
                    // upstream from such a route has no unit to forward under and is refused
                    // by the walk.
                    unit: None,
                    upstream: None,
                    client: Some(producer.sink()),
                    carrier: seat.carrier.clone(),
                    intents: seat.intents.clone(),
                    members,
                    deadline: Some(deadline),
                })
                .await
        } else {
            Err(ServeError::NoRoute)
        };
        producer.close();
        served
    });
    let mut pipe = pipe;
    // The session runs here, in place, until its head is published (or it ends without one: its
    // producer's close then answers the head).
    let head = loop {
        tokio::select! {
            biased;
            head = &mut pipe.head => break Some(head),
            () = work.run(), if !work.ended() => {}
            () = binding.cancelled() => break None,
            () = tokio::time::sleep_until(deadline.into()) => break None,
        }
    };
    let Some(head) = head else {
        // No response was published: close the receivers, then run the session to its end.
        drop(pipe);
        let _ = work.join().await;
        return Err(InputError::Invalid);
    };
    let mut hook_refusal = None;
    let mut plane_refused = None;
    let (response, work) = match head {
        Ok(head) => (pipe.response(head), Some(work)),
        Err(_) => {
            drop(pipe);
            match work.join().await {
                // Refused, already rendered: by the plane (its own client error), or by one of
                // the route's hooks at the hook's own status, before anything of the plane's
                // answer was released.
                Some(Ok(Served::Refused(refused))) => {
                    if let Some(hooked) = hooked.as_ref() {
                        if let Some(hook) = hooked.refused_by() {
                            // The refusal names the hook that refused. No unit holds the hooks'
                            // records: the refusal's own audit line is written from them.
                            let hooks = hooked.hooks();
                            tracing::info!(
                                route,
                                request_id = binding.invocation().request_id().get(),
                                hook = hook.as_str(),
                                status = refused.decision.status,
                                hooks_ran = hooks.len(),
                                "a hook refused a request on a route that opens no unit"
                            );
                            hook_refusal = Some(hooks);
                        }
                    }
                    // The plane's own refusal: its line seals the outcome core reads from the
                    // decision, as a unit's line does (`data::refused_outcome`).
                    plane_refused = Some(data::refused_outcome(&refused));
                    (data::refusal_response(refused.items, &source)?, None)
                }
                ended => {
                    // Neither a head nor a refusal: the session failed (a plane FORWARD on a route
                    // that opens no unit has no unit and no upstream to walk, and ends `NotDriven`),
                    // ran to an end it never answered, or did not end. Said here, once, and answered
                    // as failed in the route's wire format, never an empty 502 that says nothing.
                    tracing::warn!(
                        plane = %plane,
                        route,
                        request_id = binding.invocation().request_id().get(),
                        ended = ?ended.as_ref().map(|served| served.as_ref().err()),
                        ran = matches!(ended, Some(Ok(Served::Ran(_)))),
                        "a session on a route that opens no unit ended with no head: answered as failed"
                    );
                    let refusal = headless_refusal();
                    let mut rendering = HttpIn::new(
                        HttpHead::Snapshot(Arc::clone(&snapshot)),
                        snapshot.body_bytes(),
                        binding.invocation().request_id().get(),
                    );
                    rendering.withhold(withheld_rendering);
                    let items = headless_items(
                        driver.render_refusal_now(route, &rendering, &refusal),
                        &refusal,
                    );
                    (data::refusal_response(items, &source)?, None)
                }
            }
        }
    };
    Ok(UnbilledResponse {
        response,
        authority: match (hook_refusal, plane_refused) {
            (Some(hooks), _) => UnbilledAuthority::HookRefused(owner, hooks),
            (None, Some(outcome)) => UnbilledAuthority::PlaneRefused(owner, outcome),
            (None, None) => UnbilledAuthority::Served(owner),
        },
        work: UnbilledWork(work),
    })
}
