// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane driver over the MIN-3 plane port (IF §11.3, §12.23). A [`PortDriver`] owns one plane instance opened
//! by `Registry::open_plane` and serves it through `PlanePort` alone: no `PlaneCalls`, no old `abi::plane`. It grows
//! slice by slice (PLANE-DRIVER.md) until it replaces `PlaneDriver`; this slice drives the stdin/stdout line carrier
//! (`ROUTE_LINE`): `request`, `end`, `PlaneOut::Emit` into `LineCarriers::emit_from_plane`, and
//! `admin(ADMIN_CARRIER_END)` once per carrier.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_contract::services::{Caller, Incarnation};
use busbar_plugin_sdk::fail::failed::F_INTERNAL;
use busbar_plugin_sdk::plane::{ADMIN_CARRIER_END, ADMIN_TICK, RQ_OUTPUT, RQ_PROJECT};
use busbar_plugin_sdk::records::{tag as g, Reply, U64Rec, Writer};
use busbar_ports::plane::{PlaneIn, PlanePort};
use busbar_ports::{CallCx, PortError};
use tracing::Instrument as _;

use crate::channels::line_carriers::{CarrierSink, LineCarriers};
use crate::host_services::{KernelServices, RecoveryWork};
use crate::limits::process_admission::{OwnedInput, RequestLease};

use super::port_auth::{
    admit, catalog, refuse, Admitted, Credentials, IssuedFor, Principal, Subject, TicketDoor,
};
use super::port_carrier::PortCarrier;
use super::port_channels::TickAnswer;
use super::port_charge::charge;
use super::port_egress::{PortUpstream, SessionFacts};
use super::port_intents::{IntentHost, Namespace, Resolver};
use super::port_money::PortMoney;
use super::port_routes::{admin_hydrate, recovery_request, recovery_route, Mounted, PortRoutes};
use super::port_serve::{AuditOnly, Books, Ran, SessionRun, UnitBooks};
use super::port_session::{hand_out, ClientSink, Effects, SessionError, ToClient};

use super::AuditSink;
use crate::push::StorePushQueue;
use crate::refusal::{ClientRefusal, RefusalMap};
use crate::teller::UnitCtx;
use busbar_plugin_sdk::types::{Bytes, Pair, Str};

/// How long the plane has to drop its per-carrier state at a carrier's end.
const CARRIER_END_GRACE: Duration = Duration::from_secs(5);

/// How long the plane has to answer one tick.
const TICK_GRACE: Duration = Duration::from_secs(30);

/// Why a line got no answer line.
#[derive(Debug)]
pub enum LineRefused {
    /// The plane declares no `ROUTE_LINE` route.
    NoLineRoute,
    /// The process account could not retain the complete response line.
    Capacity,
    /// The plane refused, failed or faulted, or broke a once rule, or answered with an item a later slice drives.
    Session(SessionError),
    /// The line's task was cancelled.
    Cancelled,
}

/// A line's effects outside its response line: an `Emit` is written to its carrier at once, which is before this
/// line's own response line (§12.23 rule 3).
struct LineEffects<'a> {
    carriers: &'a LineCarriers,
    owner: &'a Incarnation,
}

impl Effects for LineEffects<'_> {
    fn emit(&self, carrier: u64, bytes: &[u8]) {
        self.carriers.emit_from_plane(self.owner, carrier, bytes);
    }
}

/// A served request's effects: the line carriers' emits, and the client's streamed items when the route layer
/// gave a sink.
struct ServeEffects<'a> {
    data: Option<Arc<crate::auth::native_data::NativeDataPending>>,
    admitted_key: Option<Arc<busbar_contract::records::VirtualKey>>,
    /// An unbilled native admission holds its own seat at its instance's ticket desk
    /// (`DataAuthorization::issues_as_itself`): a credential may be issued for it. A DATA request's is
    /// its `data`'s; a line's and a recovery poll's never.
    own_seat: bool,
    delegated: bool,
    admission: Option<Arc<super::port_admission::Pending>>,
    request: Option<&'a crate::limits::process_admission::RequestLease>,
    lines: LineEffects<'a>,
    client: Option<Arc<dyn ClientSink>>,
    invocation: Option<crate::host_services::InvocationContext>,
    hooks: Option<super::port_hooks::Invocation>,
    /// The deadline the route layer stated ([`ServeIn::deadline`]), whatever admitted the request.
    deadline: Option<std::time::Instant>,
    /// The request's `busbar::request` summary, while that summary is enabled.
    summary: Option<Arc<super::timing::UnitSummary>>,
    /// The governed key a line session was admitted as ([`LineCaller::admitted`]); a DATA request carries its own in
    /// `data`.
    line_key: Option<&'a Arc<busbar_contract::records::VirtualKey>>,
    /// The one member the request's walk may name ([`Effects::issued_member`]): set only where a credential core
    /// issued for a member of the route's walk kind admitted it.
    issued_member: Option<Box<str>>,
    /// The request's admitted head as it arrived, borrowed for the walk (CALLER-KEY rule 5): nothing is captured
    /// of it here; only a walk of a Caller-source member set copies its carrier lines out, once, into wiped bytes
    /// (`PortEgress::far_end_bound`). A line or a recovery poll has none.
    http: Option<&'a HttpIn>,
}

impl ServeEffects<'_> {
    /// The request's own deadline (LEDGER S-C7): the earlier of a DATA binding's and the one the route
    /// layer stated, so a non-DATA admission is bounded too. `None`: neither states one.
    fn request_deadline(&self) -> Option<std::time::Instant> {
        let bound = self
            .data
            .as_ref()
            .and_then(|data| data.binding().deadline());
        match (bound, self.deadline) {
            (Some(bound), Some(stated)) => Some(bound.min(stated)),
            (bound, stated) => bound.or(stated),
        }
    }
}

impl Effects for ServeEffects<'_> {
    fn render_request(&self) -> Option<&crate::limits::process_admission::RequestLease> {
        self.request
    }
    fn admission_owner(&self) -> Option<&Arc<super::port_admission::Pending>> {
        self.admission.as_ref()
    }
    fn data(&self) -> Option<&Arc<crate::auth::native_data::NativeDataPending>> {
        self.data.as_ref()
    }
    fn admission(&self) -> Option<&super::port_admission::Pending> {
        self.admission.as_deref()
    }
    fn hooks(&self) -> Option<&super::port_hooks::Invocation> {
        self.hooks.as_ref()
    }
    fn issued_member(&self) -> Option<&str> {
        self.issued_member.as_deref()
    }

    fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
        self.invocation.as_ref()
    }

    fn emit(&self, carrier: u64, bytes: &[u8]) {
        self.lines.emit(carrier, bytes);
    }

    fn client(&self) -> Option<&dyn ClientSink> {
        self.client.as_deref()
    }
}

/// The stdio listener supplies the original request lease. Its output credit
/// follows the completed bytes through the writer queue.
enum LineBody {
    Owned(OwnedInput),
    Plain(Vec<u8>),
}

impl LineBody {
    fn empty(request: Option<&RequestLease>) -> Result<Self, LineRefused> {
        match request {
            Some(request) => request
                .adopt_input(Vec::new())
                .map(Self::Owned)
                .map_err(|_| LineRefused::Capacity),
            None => Ok(Self::Plain(Vec::new())),
        }
    }

    fn append(&mut self, bytes: Vec<u8>) -> Result<(), LineRefused> {
        match self {
            Self::Owned(owned) => {
                let next = owned
                    .request()
                    .adopt_input(bytes)
                    .map_err(|_| LineRefused::Capacity)?;
                owned.try_append(next).map_err(|_| LineRefused::Capacity)
            }
            Self::Plain(line) => {
                if line.is_empty() {
                    *line = bytes;
                } else {
                    line.extend_from_slice(&bytes);
                }
                Ok(())
            }
        }
    }

    fn finish(self, items: Vec<ToClient>) -> Result<bytes::Bytes, LineRefused> {
        let mut line = self;
        for item in items {
            match item {
                ToClient::Body(bytes) => line.append(Vec::from(bytes))?,
                ToClient::Msg { .. } => return Err(LineRefused::Session(SessionError::NotDriven)),
                ToClient::Head { .. } | ToClient::Trailers(_) | ToClient::End => {}
            }
        }
        Ok(line.into_bytes())
    }

    fn into_bytes(self) -> bytes::Bytes {
        match self {
            Self::Owned(owned) => owned.into_bytes(),
            Self::Plain(bytes) => bytes.into(),
        }
    }
}

/// A line's client side (IF §12.23 rule 3): the response line is handed to the carrier's writer at the response's
/// END, not when the session ends. A session that outlives its response (DETACH, a WAKE_AT, a channel: a
/// `subscriptions/listen` watcher) has answered its line once END is out, and goes on while the caller reads it.
struct LineAnswer {
    state: std::sync::Mutex<LineAnswerState>,
}

struct LineAnswerState {
    /// The BODY bytes so far: the first BODY's own buffer, later ones appended.
    line: Option<Result<LineBody, LineRefused>>,
    /// Where the line goes at END; `None` once it went, or once the session ended.
    ready: Option<tokio::sync::oneshot::Sender<bytes::Bytes>>,
    /// The line went to the writer at its END.
    answered: bool,
}

impl LineAnswer {
    fn new(ready: tokio::sync::oneshot::Sender<bytes::Bytes>, line: LineBody) -> Self {
        Self {
            state: std::sync::Mutex::new(LineAnswerState {
                line: Some(Ok(line)),
                ready: Some(ready),
                answered: false,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LineAnswerState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A replacement refusal needs the storage held by the unpublished response.
    fn discard_unpublished(&self) {
        let mut state = self.lock();
        if let Some(Ok(body)) = &mut state.line {
            *body = LineBody::Plain(Vec::new());
        }
    }

    /// The session ended: the writer waits no longer. `None`: the line was answered at its END, and nothing more is
    /// owed under its id. Else what was written with no END after it is the line still owed.
    fn close(&self) -> Option<Result<LineBody, LineRefused>> {
        let mut state = self.lock();
        if state.answered {
            return None;
        }
        state.ready = None;
        state.line.take()
    }
}

impl ClientSink for LineAnswer {
    fn poll_items(&self, _cx: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
        let mut guard = self.lock();
        let state = &mut *guard;
        if matches!(state.line, Some(Err(_))) {
            return Poll::Ready(false);
        }
        for item in items.drain(..) {
            match item {
                ToClient::Body(bytes) => {
                    if let Some(Ok(line)) = state.line.as_mut() {
                        if let Err(error) = line.append(Vec::from(bytes)) {
                            state.line = Some(Err(error));
                            state.ready = None;
                            return Poll::Ready(false);
                        }
                    }
                }
                ToClient::Msg { .. } => {
                    state.line = Some(Err(LineRefused::Session(SessionError::NotDriven)));
                    state.ready = None;
                    return Poll::Ready(false);
                }
                ToClient::End => {
                    if let (Some(ready), Some(Ok(line))) = (state.ready.take(), state.line.take()) {
                        let line = line.into_bytes();
                        state.answered = true;
                        // The caller's writer has gone only when the line's task has: nothing to answer.
                        let _ = ready.send(line);
                    }
                }
                ToClient::Head { .. } | ToClient::Trailers(_) => {}
            }
        }
        Poll::Ready(true)
    }
}

/// The argument of `admin(ADMIN_CARRIER_END)`: one `U64Rec(carrier)` (§12.23 rule 5).
pub(crate) fn carrier_end_arg(carrier: u64) -> Reply {
    let mut arg = Reply::new();
    arg.put_pod(g::TEXT, &U64Rec { value: carrier })
        .expect("one eight-byte record fits an empty reply");
    arg
}

/// The session ceiling `port`'s plane states (D_SESSION_CEILING_S), in whole seconds; `0` = it states
/// none. OWNER DECISION: the time limit of a plane's sessions is the plane's own, stated from its
/// protocol's specification or its own documented default. Core borrows no number for it.
#[must_use]
pub fn session_ceiling_secs(port: &dyn PlanePort) -> u64 {
    port.session_ceiling_s().unwrap_or(0)
}

/// WHEN A SESSION ENDS AT THE LATEST: `ceiling_secs` (the plane's stated ceiling, `0` = none) after
/// its request was taken up (`now`). `None`: the plane states no ceiling (or one the clock cannot
/// hold), and no engine number takes its place.
#[must_use]
pub fn session_ends(now: std::time::Instant, ceiling_secs: u64) -> Option<std::time::Instant> {
    if ceiling_secs == 0 {
        return None;
    }
    now.checked_add(Duration::from_secs(ceiling_secs))
}

/// One served MIN-3 plane instance: its driver, the audience its line session is bound to (the `canonical_uri`
/// of its config block, `None` when it states none), what its intents run against and who it is to the store.
#[derive(Clone)]
pub struct PortSeat {
    /// Actual admitted image metadata retained by the same read that opened this seat.
    pub image: Arc<super::image_identity::PlaneImageIdentity>,
    pub instance: String,
    /// The instance's own lane, `<instance><PLANE_LANE_SEP>` ([`PortSeat::instance_lane`]), built
    /// once with the seat: the shared text a unit this seat bills reads as its member set and first
    /// lane.
    pub lane: busbar_contract::kept::Text,
    /// Exact catalog and registration request domains retained by this serving generation.
    pub request_routes: Arc<super::request_admission::RequestRoutes>,
    /// The same stable instance capacity used by this seat's channel driver.
    /// Original unit allocation derives one unit account here and retains it through every attach.
    pub channel_budget: crate::channels::budget::InstanceBudget,
    pub driver: Arc<PortDriver>,
    pub audience: Option<String>,
    /// Core's public URL as this plane instance is given it (the value core writes at the plane's
    /// D_PUBLIC_URL_PATH): what `{public_url}` in a route's challenge is replaced with when the route
    /// is mounted. `None`: the operator configured none.
    pub public_url: Option<String>,
    /// What this instance's intents (records, push, signals, WORK) run against: [`PortDriver::serve`]'s `intents`.
    pub intents: Arc<dyn IntentHost>,
    /// The instance's record namespace (§12.5): the caller its pushes are queued under.
    pub who: Namespace,
    /// The egress walk a FORWARD runs over (`PortEgress`); `None` = this instance forwards nothing yet (its
    /// member set is not configured: a FORWARD fails `NotDriven`).
    pub upstream: Option<Arc<dyn PortUpstream>>,
    /// The channel carrier a session's CHANNEL, EX_MSG, WAKE_AT and DETACH run over (`PortCarrier`); `None` = this
    /// instance has no carrier yet: a CHANNEL is `P_ERROR` and a session ends with its walk.
    pub carrier: Option<Arc<PortCarrier>>,
}

impl PortSeat {
    /// The plane instance's configured public URL (D_PUBLIC_URL_PATH), if any.
    pub fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    /// The URL `{public_url}` in a route's challenge is written with, and core's protected-resource
    /// metadata for this seat is published under: the configured public URL; else the origin of the
    /// resource the seat is bound to (RFC 9728 section 3.1: a resource's metadata URL is its origin,
    /// the well-known string, then its path). A deployment that names its resource (a 1.5.5
    /// `canonical_uri`) and no public URL is served, and its 401 names the document of exactly
    /// that resource. Read from the operator's configuration only, never from a request. It is not
    /// core's identity: the plane's D_PUBLIC_URL_PATH and core's issuer stay unset.
    pub fn challenge_base(&self) -> Option<&str> {
        self.public_url().or_else(|| {
            self.audience
                .as_deref()
                .and_then(crate::auth::resource_metadata::origin)
        })
    }

    /// The session ceiling this seat's plane states, in whole seconds; `0` = it states none
    /// ([`session_ceiling_secs`]). What the listener bounds an upgraded session of this seat by.
    #[must_use]
    pub fn session_ceiling_secs(&self) -> u64 {
        self.driver.session_ceiling_secs()
    }

    /// One `admin(ADMIN_TICK)`: the plane's PUSHes are queued under this instance's namespace (EMITs already went
    /// to their carriers). A refused or failed tick, or a push the queue refuses, is logged and dropped: the next
    /// tick is the retry. Answers how many pushes were queued. `mono_ns`: the node's monotonic clock reading
    /// this tick took as it fired.
    async fn tick_once(&self, queue: &StorePushQueue, mono_ns: u64) -> usize {
        let out = match self.driver.tick(mono_ns).await {
            Ok(out) => out,
            Err(error) => {
                tracing::warn!(instance = %self.instance, ?error, "a plane tick failed");
                return 0;
            }
        };
        let who = self.who.caller();
        let mut queued = 0;
        for (ttl_s, recs) in out.tick().pushes() {
            match queue.enqueue(&who, ttl_s, recs).await {
                Ok(()) => queued += 1,
                Err(denied) => {
                    tracing::warn!(instance = %self.instance, ?denied, "a plane push was not queued");
                }
            }
        }
        queued
    }

    /// The tick timer task (§8.6 `tick_s`): `tick_once` every period until the task is dropped. A plane that
    /// states no period is never ticked (the task returns at once).
    pub async fn tick_task(self, queue: Arc<StorePushQueue>) {
        let Some(period) = self.driver.tick_s().filter(|s| *s > 0) else {
            return;
        };
        let period = Duration::from_secs(period);
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "off the request path: the plane's tick timer, one clock read per configured tick_s period"
            )
        )]
        let mut started = tokio::time::Instant::now();
        while let Some(deadline) = started.checked_add(period) {
            tokio::time::sleep_until(deadline).await;
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "off the request path: the plane's tick timer, one clock read per configured tick_s period"
                )
            )]
            let next_started = tokio::time::Instant::now();
            started = next_started;
            // The node's monotonic clock, read once as this tick fires: the deadline is set from
            // it and the plane is handed it.
            let mono_ns = crate::store::monotonic_ns();
            self.tick_once(&queue, mono_ns).await;
        }
    }
}

impl std::fmt::Debug for PortSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortSeat")
            .field("instance", &self.instance)
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

/// A plane instance served through its port.
pub struct PortDriver {
    pub(crate) port: Arc<dyn PlanePort>,
    pub(crate) services: Arc<KernelServices>,
    pub(crate) caller: Caller,
    pub(crate) refusals: Arc<dyn RefusalMap>,
    pub(crate) audit: Arc<dyn AuditSink>,
    /// The instance's stated-audit limiter: every rejected row its plane states passes it
    /// ([`super::stated_audit`]).
    pub(crate) stated: Arc<super::stated_audit::StatedAudits>,
    pub(crate) routes: PortRoutes,
    /// The data, upgrade and admin routes by id (`off_path::plane_port`): what a request is served on.
    pub(crate) mounted: BTreeMap<u32, Arc<Mounted>>,
    pub(crate) tickets: Arc<dyn TicketDoor>,
    /// The native ticket desk ([`PortDriver::ticket_desk`]).
    pub(crate) ticket_desk: Option<Arc<crate::auth::native_ticket::TicketDesk>>,
    /// The plane's root term (D_ROOT_TERM, [`PortDriver::with_root_term`]): the kind a credential core issued for a
    /// scope-none route of this instance must name. `None`: no scope-none route admits one.
    pub(crate) root_term: Option<Arc<str>>,
    /// The declared usage classes (D_USAGE_CLASS) in the Statement's order: a unit count's class indexes them.
    pub(crate) usage: Arc<[String]>,
    /// The indices in `usage` of core's fee units ([`PortDriver::fee_units`]), found as it binds.
    pub(crate) fee_units: Arc<[u32]>,
    /// The same fee units as a set ([`PortDriver::declared_fee_units`]), found in the same scan
    /// as it binds: the only fee units a request of an instance stating no charges is charged.
    pub(crate) declared_fee_units: crate::auth::route_record::FeeUnits,
    /// The same classes as the port declares them, shared with each hooked request's invocation.
    pub(crate) classes: Arc<[busbar_ports::plane::UsageClass]>,
    pub(crate) hooks: Option<Arc<super::native_hook_bindings::Bindings>>,
    /// The spans its sessions open, built as it binds: `forward` and its routes' entry spans.
    pub(crate) spans: super::timing::Spans,
    /// The declared data and upgrade routes the listener plan of this serving generation leaves
    /// unmounted (no instance reads the credential header, an unbound signed route, no native path
    /// admits it): written by the plan ([`PortDriver::set_unmounted`]), read by the admin listing,
    /// which lists only what is mounted (PM D-ENGINE-OWNER-Q-2).
    pub(crate) unmounted: std::sync::RwLock<std::collections::BTreeSet<u32>>,
}

impl PortDriver {
    /// Record the routes this generation's listener plan leaves unmounted (every other declared
    /// route is mounted). The plan writes the whole set each time it assembles the data listener.
    pub fn set_unmounted(&self, routes: std::collections::BTreeSet<u32>) {
        *self
            .unmounted
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = routes;
    }

    /// Whether `route` is mounted on the data listener: not left unmounted by the listener plan.
    #[must_use]
    pub fn route_mounted(&self, route: u32) -> bool {
        !self
            .unmounted
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&route)
    }

    pub(crate) fn has_hooks(&self, route: u32) -> bool {
        self.hooks
            .as_ref()
            .is_some_and(|binder| binder.active(route))
    }

    /// The exact instance owner admitted by root; callers must never mint a lookalike.
    pub fn caller(&self) -> &Caller {
        &self.caller
    }

    /// Complete core owned by this seat, for root's same-generation assembly check.
    pub fn core(&self) -> &Arc<KernelServices> {
        &self.services
    }

    /// Bind execution to this driver's core and exact registered instance/unit.
    pub fn invocation(
        &self,
        generation: Arc<crate::host_services::ServingGeneration>,
        unit: u64,
    ) -> Result<crate::host_services::InvocationContext, &'static str> {
        if !Arc::ptr_eq(&self.services, generation.core()) {
            return Err("the native seat belongs to a different core generation");
        }
        crate::host_services::InvocationContext::new(generation, self.caller.clone(), unit)
    }

    /// Consume a complete immutable hook binding before this driver is published in a seat.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<super::native_hook_bindings::Bindings>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    /// The instance's declared usage classes, in the order a unit count's class indexes them.
    #[must_use]
    pub fn usage_classes(&self) -> Arc<[String]> {
        Arc::clone(&self.usage)
    }

    /// The indices of the declared usage classes that are core's fee units
    /// ([`busbar_contract::plane::PER_REQUEST`], [`busbar_contract::plane::PER_SESSION`]): their
    /// counts settle the fee charged at admission and are never ledgered as usage on the serving
    /// member's lane (#21).
    #[must_use]
    pub fn fee_units(&self) -> Arc<[u32]> {
        Arc::clone(&self.fee_units)
    }

    /// The fee units the instance declares ([`Self::fee_units`] as a set), decided once as it
    /// binds: what a seat's request (`port_billing::Admit::fee_units`) and a line of its line
    /// session are charged, never a zero-priced leg of one it does not declare (reviewer 1,
    /// RULED 06:27 (3)).
    #[must_use]
    pub fn declared_fee_units(&self) -> crate::auth::route_record::FeeUnits {
        self.declared_fee_units
    }

    /// [`Self::fee_units`] a unit of a route whose record states `charges` may report: those its
    /// route charges (DESIGN-REFINE MONEY-DECLARED-UNITS). A route that charges no fee unit (a
    /// counted unit charges none) reports none, so the fee charged at its admission is refunded
    /// at its end, whatever it reports: it settles at nothing.
    #[must_use]
    pub fn fee_units_charged(&self, charges: &crate::auth::route_record::Charges) -> Arc<[u32]> {
        use crate::auth::route_record::Charges;
        match charges {
            Charges::Every => self.fee_units(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "bounded by the plane's declared fee unit classes; the Arc is the unit's owned charge set"
                )
            )]
            Charges::Only(names) => self
                .fee_units()
                .iter()
                .copied()
                .filter(|at| {
                    usize::try_from(*at)
                        .ok()
                        .and_then(|at| self.usage.get(at))
                        .is_some_and(|class| names.iter().any(|name| **name == **class))
                })
                .collect(),
        }
    }

    /// The routes this instance declares, sorted by where core mounts them.
    #[must_use]
    pub fn routes(&self) -> &PortRoutes {
        &self.routes
    }

    /// The instance's port: what its carrier's `demux`, its probes and its charges are asked through.
    #[must_use]
    pub fn port(&self) -> Arc<dyn PlanePort> {
        Arc::clone(&self.port)
    }

    /// `admin(ADMIN_HYDRATE)`: hands the plane the records it asked core to keep.
    ///
    /// # Errors
    /// The plane refused, failed or faulted.
    pub async fn hydrate(&self, stored: &[u8]) -> Result<Vec<u8>, PortError> {
        admin_hydrate(&*self.port, stored).await
    }

    /// The core-issued credentials (tickets) this instance admits on a route whose core bits hold
    /// `route_who::TICKET` (default: none; `port_serve::TicketGate` is the production door, built where the ticket
    /// key is known).
    #[must_use]
    pub fn with_tickets(mut self, tickets: Arc<dyn TicketDoor>) -> Self {
        self.tickets = tickets;
        self
    }

    /// The instance's native ticket desk (`auth::native_ticket`): where the credentials core issued for its
    /// resources (`I_ISSUE_FOR_RESOURCE`) redeem, and where its served principals are entered for that issue.
    /// Set only where core's ticket store is open.
    #[must_use]
    pub fn with_ticket_desk(mut self, desk: Arc<crate::auth::native_ticket::TicketDesk>) -> Self {
        self.ticket_desk = Some(desk);
        self
    }

    /// The plane's root term (its describe's D_ROOT_TERM): a credential core issued for a route whose scope is none
    /// must name it as its kind ([`super::port_auth::IssuedFor`], `auth::native_ticket::issued_for_route`).
    #[must_use]
    pub fn with_root_term(mut self, root_term: Option<&str>) -> Self {
        self.root_term = root_term.map(Arc::from);
        self
    }

    /// The plane's root term ([`Self::with_root_term`]).
    #[must_use]
    pub fn root_term(&self) -> Option<&str> {
        self.root_term.as_deref()
    }

    /// The instance's native ticket desk; `None`: core's ticket store is shut, so no route of this instance
    /// redeems an issued credential (its HOLDER routes admit principals only).
    #[must_use]
    pub fn ticket_desk(&self) -> Option<&Arc<crate::auth::native_ticket::TicketDesk>> {
        self.ticket_desk.as_ref()
    }

    /// This instance serving a request the native path admitted with no unit (`owner`): what the listener's
    /// unbilled path serves through ([`UnbilledServe::serve`]).
    #[must_use]
    pub fn admitted_by<'d>(
        &'d self,
        owner: &'d crate::inbound::native::PhysicalUnbilledExecution,
    ) -> UnbilledServe<'d> {
        UnbilledServe {
            driver: self,
            owner,
        }
    }

    /// A request the native path admitted with no unit keeps its verified identity and governed key.
    /// A ticket also keeps its class and record: it was already spent at the route's desk.
    async fn serve_unbilled(
        &self,
        input: ServeIn<'_>,
        owner: &crate::inbound::native::PhysicalUnbilledExecution,
    ) -> Result<Served, ServeError> {
        let Some(authorization) = owner.authorization() else {
            return Box::pin(self.serve_inner(input, None)).await;
        };
        let mut admitted = match authorization.ticket_record() {
            Some(record) => {
                if !authorization.made_on(self, input.route) {
                    return Err(ServeError::Invocation(
                        "the ticket's admission is not this route's",
                    ));
                }
                // A credential core issued is a step of a HOLDER route's chain (its core bits hold
                // PRINCIPAL; an admin route's hold OPERATOR alone): no other route is served as one.
                let route = self.mounted.get(&input.route).ok_or(ServeError::NoRoute)?;
                if route.effective & busbar_ports::plane::route_who::PRINCIPAL == 0 {
                    return Err(ServeError::Invocation(
                        "a ticket's admission on a route that admits no ticket",
                    ));
                }
                Admitted::ticket(authorization.identity().clone(), record)
                    .with_issued_for(authorization.issued_for())
            }
            None => {
                let route = self.mounted.get(&input.route).ok_or(ServeError::NoRoute)?;
                let class = super::port_auth::classify(route.effective, None, &*self.tickets);
                Admitted::verified(class, authorization.identity().clone())
            }
        };
        admitted.delegated = authorization.delegate().is_some();
        Box::pin(self.serve_as(
            input,
            None,
            Some(admitted),
            Some(Arc::clone(authorization.key())),
            authorization.issues_as_itself(),
        ))
        .await
    }

    /// Serves one request of a mounted route: admission (§12.11, the call site of `admit` for HTTP), then the
    /// whole session ([`run_session`]) with its books, on the caller's own task. The plane's calls are direct
    /// entries made between the session's awaits; nothing is handed to another thread.
    ///
    /// # Errors
    /// [`ServeError`]; a refusal is not an error, it is [`Served::Refused`].
    pub async fn serve(&self, input: ServeIn<'_>) -> Result<Served, ServeError> {
        Box::pin(self.serve_inner(input, None)).await
    }

    /// Consume the actual DATA/physical preparatory owner, retaining its charged original input.
    pub async fn serve_admitted(
        &self,
        mut input: ServeIn<'_>,
        data: Arc<crate::auth::native_data::NativeDataPending>,
    ) -> Result<NativeServed, ServeError> {
        let snapshot = data.snapshot();
        if !data.accepts(self, input.route)
            || input.unit.is_some()
            || !input.request.same_request(snapshot.request())
            || input.http.request_id != data.binding().invocation().request_id().get()
            || !input.http.same_head(snapshot)
            || input.http.body.as_ref() != snapshot.body()
            || input.now_s != snapshot.now_s()
            || input
                .invocation
                .as_ref()
                .is_some_and(|context| !context.same_unit(data.context()))
            || input
                .admission
                .as_ref()
                .is_some_and(|pending| !Arc::ptr_eq(pending, data.pending()))
        {
            return Err(ServeError::Invocation(
                "DATA input does not match its original physical request",
            ));
        }
        input.http.body = snapshot.body_bytes();
        // The carriers the route's chain judged never reach the plane, whoever built the input.
        input.http.withhold(Arc::clone(data.withheld()));
        input.invocation = Some(data.context().clone());
        input.admission = Some(Arc::clone(data.pending()));
        let served = Box::pin(self.serve_inner(input, Some(data.clone()))).await?;
        let decision = match &served {
            Served::Refused(refused) => Some(refused.decision.clone()),
            Served::Ran(_) => None,
        };
        Ok(NativeServed {
            served,
            retirement: NativeTaskRetirement {
                pending: data,
                decision,
                refusal: None,
            },
        })
    }

    async fn serve_inner(
        &self,
        input: ServeIn<'_>,
        data: Option<Arc<crate::auth::native_data::NativeDataPending>>,
    ) -> Result<Served, ServeError> {
        Box::pin(self.serve_as(input, data, None, None, false)).await
    }

    /// `ticket`: the native admission of an unbilled request, including its full verified identity.
    /// It replaces credential admission, which would lose role-bound authority or redeem a spent ticket.
    /// `own_seat`: the unbilled request holds its own seat at the instance's ticket desk
    /// (`DataAuthorization::issues_as_itself`); a DATA request's is its `data`'s.
    async fn serve_as(
        &self,
        input: ServeIn<'_>,
        data: Option<Arc<crate::auth::native_data::NativeDataPending>>,
        ticket: Option<Admitted>,
        admitted_key: Option<Arc<busbar_contract::records::VirtualKey>>,
        own_seat: bool,
    ) -> Result<Served, ServeError> {
        // The arrival's entry span, chosen by its head fields first (D_HEAD_SPAN), then its route
        // (D_ROUTE_SPAN), around the whole arrival: its admission and its session, whose `forward`
        // opens beneath it.
        let entry = self.spans.entry(input.route, |name| input.http.field(name));
        Box::pin(self.serve_entered(input, data, ticket, admitted_key, own_seat))
            .instrument(entry)
            .await
    }

    async fn serve_entered(
        &self,
        input: ServeIn<'_>,
        data: Option<Arc<crate::auth::native_data::NativeDataPending>>,
        ticket: Option<Admitted>,
        admitted_key: Option<Arc<busbar_contract::records::VirtualKey>>,
        own_seat: bool,
    ) -> Result<Served, ServeError> {
        if input.admission.is_some() && (input.unit.is_some() || input.invocation.is_none()) {
            return Err(ServeError::Invocation(
                "pending admission must own one unbilled invocation",
            ));
        }
        if let Some(context) = &input.invocation {
            if !Arc::ptr_eq(&self.services, context.generation().core())
                || !context.accepts(&self.caller)
                || input
                    .unit
                    .as_ref()
                    .is_none_or(|unit| unit.ctx.key.get() != context.unit())
                    && input
                        .admission
                        .as_ref()
                        .is_none_or(|pending| !pending.context().same_unit(context))
                    // A verified request on a route that opens no unit owns neither: it is
                    // there for the route's hooks to run under, and for nothing else.
                    && !context.opens_no_unit()
                // Such a request is never a unit to bill and never a pending admission.
                || context.opens_no_unit() && (input.unit.is_some() || input.admission.is_some())
            {
                return Err(ServeError::Invocation(
                    "the invocation does not own this native unit",
                ));
            }
        }
        let route = self
            .mounted
            .get(&input.route)
            .cloned()
            .ok_or(ServeError::NoRoute)?;
        let admission = if let Some(data) = data {
            ServingAdmission::Data(data)
        } else if let Some(ticket) = ticket {
            // The native admission, already judged against this route ([`Self::serve_unbilled`]: an issued
            // credential only on a route whose core bits hold PRINCIPAL).
            ServingAdmission::Credentials(Ok(ticket))
        } else {
            ServingAdmission::Credentials(
                admit(
                    route.route,
                    route.effective,
                    &input.creds,
                    IssuedFor::route(
                        &*self.tickets,
                        &route.record.scope,
                        self.root_term.as_deref(),
                    ),
                    &*self.refusals,
                    input.audience,
                    input.now_s,
                )
                .await,
            )
        };
        let hook_binder = self.hooks.clone();
        let arrived = input.now_s;
        let ServeIn {
            request,
            http,
            creds,
            unit,
            upstream,
            client,
            carrier,
            intents,
            members,
            invocation,
            admission: pending_admission,
            deadline,
            ..
        } = input;
        // Native admission owns the identity used by both intents and audit records. Credentials
        // supply a subject only when no verified admission already carries one.
        let principal = match (&admission, creds.principal) {
            (ServingAdmission::Data(data), _) => Some(Subject::Identity(data.identity().clone())),
            (ServingAdmission::Credentials(Ok(admitted)), _) if admitted.identity.is_some() => {
                admitted.identity.clone().map(Subject::Identity)
            }
            (_, Principal::Verified(subject)) => Some(subject),
            _ => None,
        };
        // The count owner is held for the whole session, including when the HTTP body is empty; dropping this
        // future between two crossings cancels the plugin session and releases it at once.
        // A panic in the session (core's side of a crossing; a plugin's own panic is a FAULT from busbar-ffi) ends
        // this one request as `Cancelled`, as it did when the session ran on a blocking thread, and the core's
        // task goes on: one `catch_unwind` frame per poll, no allocation.
        let session = serve_session(
            &*self.port,
            &self.spans,
            &*self.refusals,
            &*self.audit,
            &self.stated,
            self.caller.namespace(),
            LineEffects {
                carriers: self.services.line_carriers(),
                owner: self.caller.incarnation(),
            },
            Serving {
                request,
                route,
                admission,
                admitted_key,
                own_seat,
                http,
                principal,
                unit,
                upstream,
                client,
                carrier,
                intents,
                members,
                invocation,
                pending_admission,
                hook_binder,
                classes: Arc::clone(&self.classes),
                fee_units: self.fee_units(),
                now_s: arrived,
                deadline,
                root_term: self.root_term.clone(),
            },
        );
        Box::pin(futures::FutureExt::catch_unwind(
            std::panic::AssertUnwindSafe(session),
        ))
        .await
        .map_err(|_| ServeError::Cancelled)?
    }

    /// Render a core refusal in this exact admitted route's wire format without opening a unit.
    pub fn render_refusal_now(
        &self,
        route: u32,
        http: &HttpIn,
        refusal: &ClientRefusal,
    ) -> Result<Vec<ToClient>, ServeError> {
        let auth = self.refusal_auth(route)?;
        Ok(render_native_refusal(
            &*self.port,
            route,
            auth,
            http,
            refusal,
        ))
    }

    /// D_REFUSAL_ENVELOPE: the plane's rendering of a refusal core decided before the caller was verified, on a
    /// route whose plane declared it renders every refusal there. The plane is lent the route, its method and its
    /// path alone: no header field, no query, no identity, no request id, so it renders the same answer for every
    /// unverified caller of the route. `None`: the plane declared no envelope for the route, or could not render
    /// (core's own answer is used).
    #[must_use]
    pub fn render_unverified(
        &self,
        route: u32,
        method: &str,
        path: &str,
        refusal: &ClientRefusal,
    ) -> Option<Vec<ToClient>> {
        struct RenderOnly;
        impl Effects for RenderOnly {
            fn emit(&self, _: u64, _: &[u8]) {}
        }
        if !self.port.refusal_envelope(route) {
            return None;
        }
        let auth = self.refusal_auth(route).ok()?;
        let req = PlaneIn {
            route,
            flags: 0,
            auth,
            method,
            path,
            query: "",
            headers: &[],
            identity: &[],
            request_id: 0,
            carrier: 0,
            work: "",
            ticket_record: &[],
        };
        super::port_auth::rendered_refusal(&*self.port, &req, refusal, &RenderOnly)
    }

    fn refusal_auth(&self, route: u32) -> Result<u32, ServeError> {
        let mounted = self.mounted.get(&route).ok_or(ServeError::NoRoute)?;
        Ok(mounted.effective & mounted.effective.wrapping_neg())
    }

    /// D_HELD_PUSH: the plane's sessions state PUSH_TARGET and the held PUSH (root assembles held push for the
    /// instance only then: `KernelIntents::with_held_push`, `push::worker::refresh`).
    #[must_use]
    pub fn held_push(&self) -> bool {
        self.port.held_push()
    }

    /// D_TICK_S: the period core calls [`tick`](Self::tick) at, if the plane declares one.
    #[must_use]
    pub fn tick_s(&self) -> Option<u64> {
        self.port.tick_s()
    }

    /// D_SESSION_CEILING_S: the session ceiling the plane states, in whole seconds; `0` = none.
    #[must_use]
    pub fn session_ceiling_secs(&self) -> u64 {
        session_ceiling_secs(self.port.as_ref())
    }

    /// D_RETAIN_MAX: how many LK_RETAIN records core keeps for this instance; `0` = the plane states
    /// none (an LK_RETAIN STORE then fails).
    #[must_use]
    pub fn retain_max(&self) -> u64 {
        self.port.retain_max().unwrap_or(0)
    }

    /// The routes this instance declares D_ROUTE_MEDIA on, with their declarations (the resolver's re-check
    /// before the media service, `KernelIntents::with_media_routes`), fixed for the generation. Read once at
    /// boot; empty when the image declares none.
    #[must_use]
    pub fn media_routes(&self) -> Box<[(u32, busbar_ports::plane::RouteMedia)]> {
        let port = self.port.as_ref();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "construction: read once at boot, bounded by the plane image's declared route count"
            )
        )]
        port.routes()
            .iter()
            .filter_map(|route| {
                PlanePort::route_media(port, route.route).map(|policy| (route.route, policy))
            })
            .collect()
    }

    /// One `admin(ADMIN_TICK)` (§8.6): the plane's EMITs are written to their carriers at once (an ended carrier,
    /// or one another instance owns, drops it and counts), and its PUSHes are returned for the push queue, which
    /// belongs to the caller (it enqueues them under the instance's namespace, §12.9).
    ///
    /// # Errors
    /// The plane refused, failed or faulted, or its answer is not records.
    async fn tick(&self, mono_ns: u64) -> Result<TickAnswer, PortError> {
        let cx = CallCx {
            deadline: busbar_contract::mono_instant::instant_at(mono_ns) + TICK_GRACE,
            request_id: 0,
            stack: Default::default(),
            mono_ns,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        let answer = self.port.admin(cx, ADMIN_TICK, &[]).await?;
        let out = TickAnswer::read(answer).map_err(|_| PortError::Failed {
            code: F_INTERNAL,
            text: "the plane tick answer is not records".into(),
            retry_after_s: None,
            backend_status: None,
            error: None,
        })?;
        for (carrier, bytes) in out.tick().emits() {
            self.services.line_carriers().emit_from_plane(
                self.caller.incarnation(),
                carrier,
                bytes,
            );
        }
        Ok(out)
    }

    /// Whether the plane declares a `ROUTE_LINE` route.
    #[must_use]
    pub fn serves_lines(&self) -> bool {
        self.routes.line.is_some()
    }

    /// Opens a line carrier owned by this instance, serving as `principal`, written through `sink`.
    pub fn open_carrier(&self, principal: &Arc<str>, sink: CarrierSink) -> NonZeroU64 {
        NonZeroU64::new(
            self.services
                .open_carrier_session(&self.caller, principal, sink),
        )
        .expect("kernel carrier sessions are minted above zero")
    }

    /// Closes the carrier's writer side: an `Emit` to it is dropped from here on.
    pub fn close_carrier(&self, carrier: NonZeroU64) {
        self.services.close_carrier_session(carrier.get());
    }

    /// Tells the plane the carrier has ended, once, after its line sessions ended and its writer closed. The plane
    /// answers nothing; a plane that fails here has its fault handled by the port, and the carrier is gone anyway.
    pub async fn carrier_ended(&self, carrier: NonZeroU64) {
        let arg = carrier_end_arg(carrier.get());
        // The node's monotonic clock service, read once for this carrier's end: the deadline is
        // set from it and the plane is handed it.
        let mono_ns = crate::store::monotonic_ns();
        let cx = CallCx {
            deadline: busbar_contract::mono_instant::instant_at(mono_ns) + CARRIER_END_GRACE,
            request_id: 0,
            stack: Default::default(),
            mono_ns,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        if let Err(error) = self.port.admin(cx, ADMIN_CARRIER_END, arg.as_bytes()).await {
            tracing::warn!(?error, carrier = carrier.get(), "plane carrier end failed");
        }
    }
}

fn render_native_refusal(
    port: &dyn PlanePort,
    route: u32,
    auth: u32,
    http: &HttpIn,
    refusal: &ClientRefusal,
) -> Vec<ToClient> {
    struct RenderOnly;
    impl Effects for RenderOnly {
        fn emit(&self, _: u64, _: &[u8]) {}
    }
    let headers = lent_headers(http);
    let query = http.query();
    let req = PlaneIn {
        route,
        flags: 0,
        auth,
        method: http.method(),
        path: http.path(),
        query: &query,
        headers: &headers,
        identity: &[],
        request_id: http.request_id,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    refuse(port, &req, refusal, &RenderOnly)
}

/// A request's header fields lent to the plane for one call, on the stack up to 32 (as `LentFields`).
type LentPairs<'a> = smallvec::SmallVec<[Pair<'a>; 32]>;

/// The request's header fields as the plane reads them, borrowed from `http`.
fn lent_headers(http: &HttpIn) -> LentPairs<'_> {
    let mut headers = LentPairs::new();
    http.each_header(|name, value| {
        headers.push(Pair {
            name: Str::new(name),
            value: Bytes::new(value),
        });
    });
    headers
}

/// The carrier's own binding, as its lines see it: the principal its session was bound as, whether that was a
/// verified credential (an unbound session is anonymous), and the governed key its session admission admitted it
/// as (a registry key, or the key a role binding grants the verified identity; `None` when ungoverned).
#[derive(Clone, Debug)]
pub struct LineCaller {
    pub principal: Arc<str>,
    pub authenticated: bool,
    /// What ENTITLE judges every line of the session by: a role-bound principal holds no registry key to be
    /// found by its subject, exactly as for a DATA request ([`crate::auth::native_data::NativeDataPending::admitted_key`]).
    pub admitted: Option<Arc<busbar_contract::records::VirtualKey>>,
}

/// The caller and credential class verified when a stdio session opened.
#[derive(Clone, Debug)]
pub struct AdmittedLineCaller {
    pub(crate) caller: LineCaller,
    pub(crate) delegated: bool,
}

impl AdmittedLineCaller {
    /// The identity used for the carrier and its group limits.
    #[must_use]
    pub fn caller(&self) -> &LineCaller {
        &self.caller
    }
}

#[derive(Clone, Copy)]
enum LineAuthority<'a> {
    Caller(&'a LineCaller),
    Admitted(&'a AdmittedLineCaller),
}

impl<'a> LineAuthority<'a> {
    fn caller(self) -> &'a LineCaller {
        match self {
            Self::Caller(caller) => caller,
            Self::Admitted(from) => from.caller(),
        }
    }

    fn project(self, mut admission: Admitted) -> Admitted {
        if let Self::Admitted(from) = self {
            admission.delegated = from.delegated;
        }
        admission
    }
}

/// A line's admission (IF §12.11): the carrier's principal is the one credential a line has, so a PRINCIPAL route
/// takes it as the identity (ID_SUBJECT), OPTIONAL takes it when the carrier is authenticated, PUBLIC takes none.
/// A line carries no bearer, so an issued credential never applies: PRINCIPAL beside TICKET runs PRINCIPAL.
pub(crate) async fn admit_line(
    route: u32,
    effective: u32,
    caller: &LineCaller,
    refusals: &dyn RefusalMap,
) -> Result<Admitted, ClientRefusal> {
    let principal = if caller.authenticated {
        Principal::Verified(Subject::Shared(Arc::clone(&caller.principal)))
    } else {
        Principal::Anonymous
    };
    let creds = Credentials {
        bearer: None,
        principal,
        operator: false,
        signed: None,
    };
    admit(
        route,
        effective,
        &creds,
        IssuedFor::nothing(),
        refusals,
        "",
        0,
    )
    .await
}

/// What a port error becomes for the client: core's generic refusal, never the plugin's words (§12.15).
pub(crate) fn refusal_of(
    route: u32,
    error: &PortError,
    refusals: &dyn RefusalMap,
) -> ClientRefusal {
    refusals.for_port(route, error)
}

/// A port error's refusal of a request: core's refusal ([`refusal_of`]) rendered by the plane, or in core's own words
/// when it cannot. PLUGIN-FAULT-POLICY v3 N7: an open plugin instance (`Quarantined`, 503) also states
/// `Retry-After` = the open plane's remaining cooldown, at least 1 s. Cold: only a refused request builds it.
pub(crate) fn port_refused<K: super::port_session::Calls + ?Sized>(
    route: u32,
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    error: &PortError,
    refusals: &dyn RefusalMap,
    effects: &dyn Effects,
) -> (ClientRefusal, Vec<ToClient>) {
    let refusal = refusal_of(route, error, refusals);
    let mut items = super::port_auth::refuse_request(calls, req, body, &refusal, effects);
    if matches!(
        error,
        PortError::Call(busbar_plugin_sdk::fail::CallError::Quarantined)
    ) {
        super::port_serve::stamp_retry_after(
            &mut items,
            Some(crate::refusal::open_plane_retry_after()),
        );
    }
    (refusal, items)
}

/// Ties a request builder's two borrowed inputs to the one lifetime of the [`PlaneIn`] it returns (a closure
/// with elided reference parameters would give each its own, and the result borrows both).
fn one_lifetime<'a, F>(build: F) -> F
where
    F: Fn(u32, &'a [u8], &'a [u8]) -> PlaneIn<'a>,
{
    build
}

/// What a seat's core-built sessions (a line, a recovery poll) run against, borrowed from the seat for the session:
/// the driver's plane and books, and the seat's intents, walk and carrier.
struct Seated<'s> {
    port: &'s dyn PlanePort,
    spans: &'s super::timing::Spans,
    refusals: &'s dyn RefusalMap,
    audit: &'s dyn AuditSink,
    stated: &'s super::stated_audit::StatedAudits,
    services: &'s KernelServices,
    owner: &'s Incarnation,
    intents: &'s dyn IntentHost,
    upstream: Option<&'s Arc<dyn PortUpstream>>,
    carrier: Option<&'s Arc<PortCarrier>>,
    /// The driver's declared fee units ([`PortDriver::fee_units`]): a RUN_USAGE answer keeps their rows.
    fee_units: &'s [u32],
}

impl Seated<'_> {
    /// A session's effects: emits to the line carriers; no client sink (the items are collected).
    fn effects(&self) -> ServeEffects<'_> {
        ServeEffects {
            data: None,
            admitted_key: None,
            own_seat: false,
            delegated: false,
            request: None,
            admission: None,
            lines: LineEffects {
                carriers: self.services.line_carriers(),
                owner: self.owner,
            },
            client: None,
            invocation: None,
            hooks: None,
            deadline: None,
            // A line or a recovery poll is no caller's request: no request summary.
            summary: None,
            line_key: None,
            // A line carries no bearer: no issued credential admits it.
            issued_member: None,
            // A line or a recovery poll is no admitted head: no Caller-source member is given a key.
            http: None,
        }
    }

    /// What a session of this seat is driven against, with `effects`.
    fn driving<'a>(&'a self, effects: &'a ServeEffects<'a>) -> Driving<'a> {
        Driving {
            port: self.port,
            spans: self.spans,
            refusals: self.refusals,
            audit: self.audit,
            stated: self.stated,
            effects,
            intents: self.intents,
            upstream: self.upstream,
            carrier: self.carrier,
            fee_units: self.fee_units,
        }
    }
}

/// Why a durable-work poll was not delivered (§12.24 step 3).
#[derive(Debug)]
pub enum RecoverRefused {
    /// The work target lies on none of the instance's ROUTE_RECOVERY routes.
    NoRecoveryRoute,
    Refused(ClientRefusal),
    Session(ServeError),
}

impl PortSeat {
    fn seated(&self) -> Seated<'_> {
        Seated {
            port: &*self.driver.port,
            spans: &self.driver.spans,
            refusals: &*self.driver.refusals,
            audit: &*self.driver.audit,
            stated: &self.driver.stated,
            services: &self.driver.services,
            owner: self.driver.caller.incarnation(),
            intents: &*self.intents,
            upstream: self.upstream.as_ref(),
            carrier: self.carrier.as_ref(),
            fee_units: &self.driver.fee_units,
        }
    }

    /// Serves one line of `carrier` (IF §12.23 rule 3): admitted as the carrier's principal, then driven like any
    /// other session (FORWARD over this seat's walk, intents, upstream exchanges, channels, `end`). The response line,
    /// without its terminator, is the to-client BODY bytes; EMITs went to their carriers before it. It is handed to
    /// `answered` at the response's END, while a session that outlives its response (a subscription's watcher) goes
    /// on; what is returned is the line still owed when the session ended with no END (or a refusal's line), empty
    /// when nothing is owed. The plane's calls are direct entries on this task.
    ///
    /// # Errors
    /// [`LineRefused`]: no line route, a broken session, or a cancelled task.
    pub async fn answer_line<Answered, Written>(
        &self,
        carrier: NonZeroU64,
        request_id: u64,
        line: crate::plane_driver::SessionInput,
        from: &LineCaller,
        answered: Answered,
    ) -> Result<Vec<u8>, LineRefused>
    where
        Answered: FnOnce(Vec<u8>) -> Written,
        Written: std::future::Future<Output = ()>,
    {
        self.answer_line_inner(
            carrier,
            request_id,
            &line.bytes,
            None,
            LineAuthority::Caller(from),
            |bytes| answered(Vec::from(bytes)),
        )
        .await
        .map(Vec::from)
    }

    /// Serve a stdio line with the process byte credit of its admitted request.
    pub async fn answer_owned_line<Answered, Written>(
        &self,
        carrier: NonZeroU64,
        request_id: u64,
        line: OwnedInput,
        from: &LineCaller,
        answered: Answered,
    ) -> Result<bytes::Bytes, LineRefused>
    where
        Answered: FnOnce(bytes::Bytes) -> Written,
        Written: std::future::Future<Output = ()>,
    {
        self.answer_line_inner(
            carrier,
            request_id,
            line.as_ref(),
            Some(line.request()),
            LineAuthority::Caller(from),
            answered,
        )
        .await
    }

    /// Serve a stdio line under the authority verified for its carrier.
    pub async fn answer_admitted_line<Answered, Written>(
        &self,
        carrier: NonZeroU64,
        request_id: u64,
        line: OwnedInput,
        from: &AdmittedLineCaller,
        answered: Answered,
    ) -> Result<bytes::Bytes, LineRefused>
    where
        Answered: FnOnce(bytes::Bytes) -> Written,
        Written: std::future::Future<Output = ()>,
    {
        self.answer_line_inner(
            carrier,
            request_id,
            line.as_ref(),
            Some(line.request()),
            LineAuthority::Admitted(from),
            answered,
        )
        .await
    }

    async fn answer_line_inner<Answered, Written>(
        &self,
        carrier: NonZeroU64,
        request_id: u64,
        line: &[u8],
        request: Option<&RequestLease>,
        from: LineAuthority<'_>,
        answered: Answered,
    ) -> Result<bytes::Bytes, LineRefused>
    where
        Answered: FnOnce(bytes::Bytes) -> Written,
        Written: std::future::Future<Output = ()>,
    {
        let route = self
            .driver
            .routes
            .line
            .clone()
            .ok_or(LineRefused::NoLineRoute)?;
        if self
            .driver
            .hooks
            .as_ref()
            .is_some_and(|hooks| hooks.active(route.route))
        {
            return Err(LineRefused::Session(SessionError::HookPrerequisite));
        }
        let admission = admit_line(
            route.route,
            route.effective,
            from.caller(),
            &*self.driver.refusals,
        )
        .await
        .map(|admitted| from.project(admitted));
        let seated = self.seated();
        // The complete input owner, custody included, is held for the whole session.
        line_session(
            &seated,
            &route,
            admission,
            from.caller(),
            carrier.get(),
            request_id,
            line,
            request,
            answered,
        )
        .await
    }

    /// Refuses one line of `carrier` with `refusal` before any session runs (its caller's group limit
    /// blocked it): the line route renders the refusal in the plane's own wire, exactly as an
    /// admission refusal of [`Self::answer_line`]; the plane serves nothing.
    ///
    /// # Errors
    /// [`LineRefused::NoLineRoute`]: this seat serves no line route.
    pub async fn refuse_line(
        &self,
        carrier: NonZeroU64,
        request_id: u64,
        line: crate::plane_driver::SessionInput,
        from: &LineCaller,
        refusal: ClientRefusal,
    ) -> Result<Vec<u8>, LineRefused> {
        self.refuse_line_inner(carrier, request_id, &line.bytes, None, from, refusal)
            .await
            .map(Vec::from)
    }

    /// Refuse a stdio line using its admitted request's output storage.
    pub async fn refuse_owned_line(
        &self,
        carrier: NonZeroU64,
        request_id: u64,
        line: OwnedInput,
        from: &LineCaller,
        refusal: ClientRefusal,
    ) -> Result<bytes::Bytes, LineRefused> {
        self.refuse_line_inner(
            carrier,
            request_id,
            line.as_ref(),
            Some(line.request()),
            from,
            refusal,
        )
        .await
    }

    async fn refuse_line_inner(
        &self,
        carrier: NonZeroU64,
        request_id: u64,
        line: &[u8],
        request: Option<&RequestLease>,
        from: &LineCaller,
        refusal: ClientRefusal,
    ) -> Result<bytes::Bytes, LineRefused> {
        let route = self
            .driver
            .routes
            .line
            .clone()
            .ok_or(LineRefused::NoLineRoute)?;
        let seated = self.seated();
        Box::pin(line_session(
            &seated,
            &route,
            Err(refusal),
            from,
            carrier.get(),
            request_id,
            line,
            request,
            |_: bytes::Bytes| async {},
        ))
        .await
    }

    /// Delivers one durable-work poll (IF §12.24 step 3): `recovery_request` on the ROUTE_RECOVERY route the work's
    /// target lies on, as the restored principal `subject`, driven like any session with a client side that discards.
    /// Core infers nothing from the answer: the plane settles the work itself, or the row is polled again.
    ///
    /// # Errors
    /// [`RecoverRefused`]: no recovery route for the target, or the session broke.
    pub async fn recover(
        &self,
        work: &RecoveryWork,
        subject: &str,
        request_id: u64,
    ) -> Result<(), RecoverRefused> {
        let route = recovery_route(&self.driver.routes, work.target())
            .cloned()
            .ok_or(RecoverRefused::NoRecoveryRoute)?;
        if self
            .driver
            .hooks
            .as_ref()
            .is_some_and(|hooks| hooks.active(route.route))
        {
            return Err(RecoverRefused::Session(ServeError::Invocation(
                "recovery hook invocation requires an admitted unit",
            )));
        }
        let reference = work.reference();
        let seated = self.seated();
        Box::pin(recover_session(
            &seated,
            &route,
            &reference,
            subject,
            work.target(),
            request_id,
        ))
        .await
    }
}

/// One line on the caller's task: a refused admission is rendered by the plane (`render(RENDER_REFUSAL)`), else the
/// whole session; either way the body is the response line.
async fn line_session<Answered, Written>(
    seated: &Seated<'_>,
    route: &Mounted,
    admission: Result<Admitted, ClientRefusal>,
    from: &LineCaller,
    carrier: u64,
    request_id: u64,
    line: &[u8],
    request: Option<&RequestLease>,
    answered: Answered,
) -> Result<bytes::Bytes, LineRefused>
where
    Answered: FnOnce(bytes::Bytes) -> Written,
    Written: std::future::Future<Output = ()>,
{
    // Caller-scoped records, WORK and audit rows take a verified principal only.
    let principal = from.authenticated.then_some(&*from.principal);
    let mut effects = seated.effects();
    // ENTITLE judges every line by the key the session admission admitted its principal as.
    effects.line_key = from.admitted.as_ref();
    effects.request = request;
    let build = one_lifetime(|auth, identity, ticket_record| PlaneIn {
        route: route.route,
        flags: 0,
        auth,
        method: "POST",
        path: &route.pattern,
        query: "",
        headers: &[],
        identity,
        request_id,
        carrier,
        work: "",
        ticket_record,
    });
    let admitted = match admission {
        Ok(admitted) => admitted,
        Err(refusal) => {
            let lowest = route.effective & route.effective.wrapping_neg();
            let req = build(lowest, &[], &[]);
            return LineBody::empty(request)?.finish(super::port_auth::refuse_request(
                seated.port,
                &req,
                line,
                &refusal,
                &effects,
            ));
        }
    };
    let req = build(
        admitted.auth,
        admitted.identity_records(),
        admitted.ticket_record(),
    );
    effects.delegated = admitted.delegated;
    let (ready, answer) = tokio::sync::oneshot::channel();
    let sink = Arc::new(LineAnswer::new(ready, LineBody::empty(request)?));
    effects.client = Some(Arc::clone(&sink) as Arc<dyn ClientSink>);
    let session = async {
        let served = Box::pin(drive_session(
            &seated.driving(&effects),
            route.route,
            &req,
            line,
            principal,
            None,
            Some(&sink),
        ))
        .await;
        // The session ended: a line not yet answered at an END is no longer waited for.
        let owed = sink.close();
        (served, owed)
    };
    // The answer line goes out at its END while a held session goes on (a `subscriptions/listen` watcher).
    let deliver = deliver_line(answer, answered);
    let ((served, owed), ()) = tokio::join!(session, deliver);
    let Some(owed) = owed else {
        // The caller holds this line's answer: a held session ending later, however it ends, answers its id
        // no second time.
        if let Err(error) = served {
            tracing::debug!(?error, "a line's held session ended after its answer");
        }
        return Ok(bytes::Bytes::new());
    };
    match served {
        // What the sink holds with no END after it, then any item never handed to it, is the line owed.
        Ok(Served::Ran(ran)) => owed?.finish(ran.client),
        Ok(Served::Refused(refused)) => {
            drop(owed);
            LineBody::empty(request)?.finish(refused.items)
        }
        Err(ServeError::Session(error)) => Err(LineRefused::Session(error)),
        Err(ServeError::NoRoute) => Err(LineRefused::NoLineRoute),
        Err(ServeError::Cancelled) => Err(LineRefused::Cancelled),
        Err(ServeError::Invocation(_)) => Err(LineRefused::Session(SessionError::HookPrerequisite)),
    }
}

async fn deliver_line<Answered, Written>(
    answer: tokio::sync::oneshot::Receiver<bytes::Bytes>,
    answered: Answered,
) where
    Answered: FnOnce(bytes::Bytes) -> Written,
    Written: std::future::Future<Output = ()>,
{
    if let Ok(line) = answer.await {
        answered(line).await;
    }
}

/// One recovery poll on the caller's task. What the plane answers the (absent) client is dropped.
async fn recover_session(
    seated: &Seated<'_>,
    route: &Mounted,
    work: &str,
    subject: &str,
    target: &str,
    request_id: u64,
) -> Result<(), RecoverRefused> {
    struct Discard;
    impl ClientSink for Discard {
        fn poll_items(&self, _: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
            items.clear();
            Poll::Ready(true)
        }
    }
    let mut effects = seated.effects();
    effects.client = Some(Arc::new(Discard));
    let identity = busbar_ports::auth::Identity::of_subject(subject);
    let req = recovery_request(route, work, identity.identity_records(), target, request_id);
    match Box::pin(drive_session(
        &seated.driving(&effects),
        route.route,
        &req,
        &[],
        Some(subject),
        None,
        None,
    ))
    .await
    .map_err(RecoverRefused::Session)?
    {
        Served::Ran(_) => Ok(()),
        Served::Refused(refused) => Err(RecoverRefused::Refused(refused.decision)),
    }
}

/// One request of a mounted route, as the route layer read it. Its head is held as it arrived, never copied to be
/// served: the inbound request's own parts (moved in), the admitted DATA request's charged snapshot (shared), or the
/// text a core-built request (an admin call, a nested dispatch, a refusal render) already owns.
pub struct HttpIn {
    head: HttpHead,
    /// Shared inbound backing; clones retain its process byte credit without copying payload.
    pub body: bytes::Bytes,
    pub request_id: u64,
    /// The credential carriers core judged this request on (lowercase header names): never lent to the plane
    /// ([`Self::each_header`]), so neither the plane nor anything it forwards upstream sees them (a header
    /// `D_CARRIER`: core strips it upstream). Shared with the route that owns the list; nothing is copied per
    /// request.
    withheld: Option<Arc<[Box<str>]>>,
}

/// The head fields core withholds by a list of its own: the generic three (`authorization`, `proxy-authorization`,
/// `cookie`). Core names no other: the fields a client of the distribution presents a credential in beyond these
/// are its packaging data, stated once by the composition root before any configuration is read, in every build
/// whatever planes it links (`busbar_contract::conn::codes::state_credential_fields`), and withheld beside these
/// ([`is_withheld_by_core`]); so is the field the issuer owner carries a proof of possession in
/// ([`crate::issuer::seam::proof_field`]), when a build links one. Every carrier an admitted instance declares
/// ([`declare_carriers`]: the `keys` reader's configured `issued::KeyCarriers`, an auth instance's `D_CARRIER`
/// fields) is withheld beside them: declarations only add. A plane is never lent one of them, whatever the route's
/// chain read (an anonymous chain reads none): the plane builds every upstream request from what it is lent, so a
/// credential the client presented to Busbar never reaches an upstream through it. The upstream gets the credential
/// core seals for it; a caller's own credential reaches an upstream only through a Caller source
/// (`upstream_credentials: passthrough`), read at its one resolution point from the carrier assembly fixed
/// (`caller_source::AdmittedHead`), never through the plane.
pub const CLIENT_CREDENTIAL_FIELDS: [&str; 3] = ["authorization", "proxy-authorization", "cookie"];

/// Whether `name` is a head field core withholds whatever is admitted: one of [`CLIENT_CREDENTIAL_FIELDS`], one of
/// the client credential fields the distribution stated (`conn::codes::is_stated_credential_field`, decided once
/// at assembly), or the field the issuer owner carries a proof of possession in
/// ([`crate::issuer::seam::proof_field`]; a proof binds the caller's credential, so it is the caller's too). A build
/// that links no owner reads no proof, so names none.
#[must_use]
pub fn is_withheld_by_core(name: &str) -> bool {
    CLIENT_CREDENTIAL_FIELDS
        .iter()
        .any(|field| field.eq_ignore_ascii_case(name))
        || busbar_contract::conn::codes::is_stated_credential_field(name)
        || crate::issuer::seam::proof_field().is_some_and(|field| field.eq_ignore_ascii_case(name))
}

/// The credential carriers every admitted auth instance declares (its header `D_CARRIER` fields), lowercase and once
/// each, beside core's own fields: a head field a client's credential travels in whichever route's chain judged the
/// request, so no plane is lent one, on a route whose chain never read it as on one that did. Additive for the
/// process, like the stated kinds (`port_routes`): a carrier is never withdrawn, so a reload that drops an instance
/// keeps withholding its carrier (closed, never open). Read lock-free on every lent field, and found by its name in
/// any case ([`CarrierKey`]), never by a walk of them.
pub(crate) static DECLARED_CARRIERS: std::sync::LazyLock<
    arc_swap::ArcSwap<foldhash::HashSet<Carrier>>,
> = std::sync::LazyLock::new(|| arc_swap::ArcSwap::from_pointee(foldhash::HashSet::default()));

/// One declared head-field carrier ([`DECLARED_CARRIERS`]), keyed by its name in any case.
#[derive(Clone)]
pub(crate) struct Carrier(pub(crate) Box<str>);

/// A head field's name as a carrier key: hashed and compared by its ASCII lowercase, so a field named in any
/// case finds its declared [`Carrier`] without a lowered copy of the name.
pub(crate) trait CarrierKey {
    fn name(&self) -> &str;
}

impl CarrierKey for Carrier {
    fn name(&self) -> &str {
        &self.0
    }
}

impl CarrierKey for &str {
    fn name(&self) -> &str {
        self
    }
}

impl std::hash::Hash for dyn CarrierKey + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let name = self.name();
        for byte in name.bytes() {
            state.write_u8(byte.to_ascii_lowercase());
        }
        state.write_usize(name.len());
    }
}

impl PartialEq for dyn CarrierKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.name().eq_ignore_ascii_case(other.name())
    }
}

impl Eq for dyn CarrierKey + '_ {}

impl std::hash::Hash for Carrier {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (self as &dyn CarrierKey).hash(state);
    }
}

impl PartialEq for Carrier {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for Carrier {}

impl<'a> std::borrow::Borrow<dyn CarrierKey + 'a> for Carrier {
    fn borrow(&self) -> &(dyn CarrierKey + 'a) {
        self
    }
}

/// The query parameters every admitted auth instance declares a credential carrier (its `CF_QUERY` `D_CARRIER`
/// fields), once each: the caller's credential whichever route's chain judged the request, so no plane is lent
/// one in the query it builds the upstream target from ([`HttpIn::query`]). Additive for the process, like
/// [`DECLARED_CARRIERS`], and found by its exact name.
pub(crate) static DECLARED_QUERY_CARRIERS: std::sync::LazyLock<
    arc_swap::ArcSwap<foldhash::HashSet<Box<str>>>,
> = std::sync::LazyLock::new(|| arc_swap::ArcSwap::from_pointee(foldhash::HashSet::default()));

pub use crate::off_path::plane_port::{declare_carriers, declare_query_carriers};

/// Declare every credential carrier one admitted auth instance reads ([`declare_carriers`]), from what its image
/// states: every `D_CARRIER` presented in a header (`AuthPort::cred_headers` lists the same fields), a `CF_PROOF`
/// field included (a proof binds the caller's credential, so it is the caller's too). A `CF_COOKIE` carrier names a
/// cookie inside `cookie`, which core always withholds. A `CF_QUERY` carrier is a query parameter
/// ([`declare_query_carriers`]): never lent in the plane's query.
pub fn declare_auth_carriers(port: &dyn busbar_ports::auth::AuthPort) {
    declare_query_carriers(
        port.carriers()
            .iter()
            .filter(|carrier| carrier.place == busbar_ports::auth::CarrierPlace::Query)
            .map(|carrier| &*carrier.field),
    );
    let headers = port
        .carriers()
        .iter()
        .filter(|carrier| carrier.place == busbar_ports::auth::CarrierPlace::Header)
        .map(|carrier| &*carrier.field);
    declare_carriers(
        port.cred_headers()
            .iter()
            .map(|carrier| &**carrier)
            .chain(headers),
    );
}

/// Whether `name` is a head field a client's credential travels in: one core withholds whatever is admitted
/// ([`is_withheld_by_core`]: [`CLIENT_CREDENTIAL_FIELDS`] and the owner's proof field) or a carrier an admitted
/// auth instance declared ([`declare_carriers`]).
#[must_use]
pub fn is_client_credential(name: &str) -> bool {
    is_withheld_by_core(name) || DECLARED_CARRIERS.load().contains(&name as &dyn CarrierKey)
}

/// `query` (without its `?`) as a plane may see it: every parameter but those an admitted auth instance declares
/// a carrier ([`DECLARED_QUERY_CARRIERS`]), raw or form-encoded key alike. Borrowed when it holds none.
#[must_use]
pub fn lent_query(query: &str) -> std::borrow::Cow<'_, str> {
    let declared = DECLARED_QUERY_CARRIERS.load();
    if declared.is_empty() || query.is_empty() {
        return std::borrow::Cow::Borrowed(query);
    }
    let is_carrier = |key: &str| declared.contains(key);
    crate::auth::without_query_text_where(query, &is_carrier)
        .map_or(std::borrow::Cow::Borrowed(query), std::borrow::Cow::Owned)
}

/// Where a request's method, target and header fields live (see [`HttpIn`]).
pub enum HttpHead {
    /// The inbound request's parts: its route method, its URI (path and query read from it) and its header map.
    Parts {
        method: &'static str,
        uri: http::Uri,
        headers: http::HeaderMap,
    },
    /// The admitted DATA request's charged snapshot.
    Snapshot(Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>),
    /// A head core built itself, already owned by its caller.
    Text {
        method: String,
        path: String,
        query: String,
        headers: Vec<(String, Vec<u8>)>,
    },
}

impl HttpIn {
    #[must_use]
    pub fn new(head: HttpHead, body: bytes::Bytes, request_id: u64) -> Self {
        Self {
            head,
            body,
            request_id,
            withheld: None,
        }
    }

    /// Withhold these credential carriers (lowercase names) from every header the plane is lent.
    pub fn withhold(&mut self, carriers: Arc<[Box<str>]>) {
        self.withheld = Some(carriers);
    }

    fn is_withheld(&self, name: &str) -> bool {
        is_client_credential(name)
            || self.withheld.as_deref().is_some_and(|carriers| {
                carriers
                    .iter()
                    .any(|carrier| carrier.eq_ignore_ascii_case(name))
            })
    }

    #[must_use]
    pub fn method(&self) -> &str {
        match &self.head {
            HttpHead::Parts { method, .. } => method,
            HttpHead::Snapshot(snapshot) => snapshot.method(),
            HttpHead::Text { method, .. } => method,
        }
    }

    #[must_use]
    pub fn path(&self) -> &str {
        match &self.head {
            HttpHead::Parts { uri, .. } => uri.path(),
            HttpHead::Snapshot(snapshot) => snapshot.path(),
            HttpHead::Text { path, .. } => path,
        }
    }

    /// The query the plane may see, without its `?` (empty when the target has none): the query as it arrived
    /// but for every parameter an admitted auth instance declares a carrier ([`DECLARED_QUERY_CARRIERS`]), raw
    /// or form-encoded key alike. Borrowed when it holds none.
    #[must_use]
    pub fn query(&self) -> std::borrow::Cow<'_, str> {
        lent_query(self.arrived_query())
    }

    /// The query as it arrived, carriers included: core's own reads, never lent to a plane.
    fn arrived_query(&self) -> &str {
        match &self.head {
            HttpHead::Parts { uri, .. } => uri.query().unwrap_or_default(),
            HttpHead::Snapshot(snapshot) => snapshot.query(),
            HttpHead::Text { query, .. } => query,
        }
    }

    /// Each header field (name, value) the plane may see, in the order the head holds them: every field but the
    /// withheld credential carriers.
    pub fn each_header<'a>(&'a self, mut field: impl FnMut(&'a str, &'a [u8])) {
        self.each_field(|name, value| {
            if !self.is_withheld(name) {
                field(name, value);
            }
        });
    }

    /// CALLER-KEY rule 5 (designer 2A-sec P1): what a walk of a Caller-source member set holds of this head: for
    /// each of its route's carriers `fields` (lowercase), the line the gate's grammar reads, copied once, here,
    /// into wiped bytes ([`crate::auth_bindings::caller_source::AdmittedHead`]); nothing else is copied. Core's
    /// own read for the one resolution point; never lent to a plane (each declared caller carrier is withheld
    /// from [`Self::each_header`]).
    pub(crate) fn caller_head(
        &self,
        fields: &[Box<str>],
        unit: crate::auth_bindings::caller_source::CallerUnit,
    ) -> crate::auth_bindings::caller_source::AdmittedHead {
        crate::auth_bindings::caller_source::AdmittedHead::capture(fields, unit, |keep| {
            self.each_field(keep);
        })
    }

    /// The first value of head field `name` (ASCII case-insensitive) as it arrived, a carrier
    /// included: core's own read, never lent to a plane.
    fn field(&self, name: &str) -> Option<&[u8]> {
        let mut first = None;
        self.each_field(|field, value| {
            if first.is_none() && field.eq_ignore_ascii_case(name) {
                first = Some(value);
            }
        });
        first
    }

    /// Every header field as it arrived, carriers included: core's own reads, never lent to a plane.
    fn each_field<'a>(&'a self, mut field: impl FnMut(&'a str, &'a [u8])) {
        match &self.head {
            HttpHead::Parts { headers, .. } => {
                for (name, value) in headers {
                    field(name.as_str(), value.as_bytes());
                }
            }
            HttpHead::Snapshot(snapshot) => {
                for (name, value) in snapshot.headers() {
                    field(name, value);
                }
            }
            HttpHead::Text { headers, .. } => {
                for (name, value) in headers {
                    field(name, value);
                }
            }
        }
    }

    /// Whether this head is `snapshot`'s: the same snapshot, or the same method, target and header fields in order.
    fn same_head(
        &self,
        snapshot: &Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>,
    ) -> bool {
        if let HttpHead::Snapshot(own) = &self.head {
            if Arc::ptr_eq(own, snapshot) {
                return true;
            }
        }
        if self.method() != snapshot.method()
            || self.path() != snapshot.path()
            || self.arrived_query() != snapshot.query()
        {
            return false;
        }
        let mut theirs = snapshot.headers();
        let mut same = true;
        self.each_field(|name, value| same &= theirs.next() == Some((name, value)));
        same && theirs.next().is_none()
    }
}

/// The billed unit a request runs as: its money seam and the unit it posts to.
pub struct Unit {
    pub money: PortMoney,
    pub ctx: UnitCtx,
    /// Where the unit's end user goes (`records.user`); `None` keeps none.
    pub journal: Option<Arc<dyn super::HookJournal>>,
}

/// What the route layer hands [`PortDriver::serve`] beside the request.
pub struct ServeIn<'a> {
    /// The original process admission, retained through the whole session even for an empty body.
    pub request: crate::limits::process_admission::RequestLease,
    /// The exact pre-money allocation and one callback; mutually exclusive with `unit`.
    pub admission: Option<Arc<super::port_admission::Pending>>,
    /// Checked root dispatch authority for the exact selected seat, unit and serving generation.
    pub invocation: Option<crate::host_services::InvocationContext>,
    /// The mounted route's id (`PortRoutes`).
    pub route: u32,
    pub http: HttpIn,
    /// What the request carries into admission (§12.11).
    pub creds: Credentials<'a>,
    /// The audience a ticket must match (the config block's `canonical_uri`).
    pub audience: &'a str,
    pub now_s: u64,
    /// The unit the request bills to; `None` = not a billed unit (audit rows only).
    pub unit: Option<Unit>,
    /// The member walk and the far end for a FORWARD; `None` = the route never forwards.
    pub upstream: Option<Arc<dyn PortUpstream>>,
    /// Where the client's items go as they are decided (a streamed reply); `None` = they are collected in [`Ran`].
    pub client: Option<Arc<dyn ClientSink>>,
    /// The seat's channel carrier (`PortSeat::carrier`).
    pub carrier: Option<Arc<PortCarrier>>,
    /// What the plane's intents run against.
    pub intents: Arc<dyn IntentHost>,
    /// The members of the route's walk kind a ROUTE_CATALOG route lists (the principal's granted view,
    /// `endpoints::catalog_names`); empty for any other route.
    pub members: Vec<String>,
    /// The request's own deadline, whatever admitted it (LEDGER S-C7): a LOOKUP's wait and the walk end at it.
    /// A DATA request's binding states one as well; the earlier of the two holds. `None`: the route layer
    /// states none (the request's future is still dropped at whatever bounds it).
    pub deadline: Option<std::time::Instant>,
}

/// How a request ended, for the route layer.
#[expect(
    clippy::large_enum_variant,
    reason = "Ran is owned by value so the finished request reaches the route layer with no allocation"
)]
pub enum Served {
    /// Admission refused it, or the plane refused it: the client items are already rendered.
    Refused(Refused),
    Ran(Ran),
}

/// The decision and the very items rendered for that decision remain together.
pub struct Refused {
    pub decision: ClientRefusal,
    /// A FAILED decision uses a different code vocabulary from REFUSED.
    pub failed: bool,
    pub items: Vec<ToClient>,
}

pub struct NativeServed {
    served: Served,
    retirement: NativeTaskRetirement,
}
impl NativeServed {
    pub fn into_parts(self) -> (Served, NativeTaskRetirement) {
        (self.served, self.retirement)
    }
}

/// Minted only by the original native serving call after its session has ended.
pub struct NativeTaskRetirement {
    pending: Arc<crate::auth::native_data::NativeDataPending>,
    decision: Option<ClientRefusal>,
    refusal: Option<crate::auth::native_data::DataRefusalCustody>,
}
impl NativeTaskRetirement {
    pub(crate) fn unit(&self) -> busbar_contract::UnitKey {
        busbar_contract::UnitKey::new(self.pending.context().unit())
    }
    pub(crate) fn permits_refusal(
        &self,
        binding: &Arc<crate::inbound::native::RequestBinding>,
    ) -> bool {
        self.refusal
            .as_ref()
            .is_some_and(|custody| custody.matches(binding))
            && Arc::ptr_eq(self.pending.binding(), binding)
    }
    pub fn refuse(
        mut self,
    ) -> Result<crate::inbound::native::PhysicalRefusal, crate::auth::native_data::DataRefused>
    {
        let decision = self
            .decision
            .as_ref()
            .ok_or(crate::auth::native_data::DataRefused::Unit)?;
        let (physical, custody) = self.pending.take_refusal(decision)?;
        self.refusal = Some(custody);
        physical
            .refuse_data(self)
            .map_err(|_| crate::auth::native_data::DataRefused::Cancelled)
    }
}

/// Why a request got no answer.
#[derive(Debug)]
pub enum ServeError {
    Invocation(&'static str),
    /// The id names no data or upgrade route of this instance.
    NoRoute,
    Session(SessionError),
    /// The request's task was cancelled.
    Cancelled,
}

/// A plane instance serving one request the native path admitted with no unit ([`PortDriver::admitted_by`]).
pub struct UnbilledServe<'d> {
    driver: &'d PortDriver,
    owner: &'d crate::inbound::native::PhysicalUnbilledExecution,
}

impl UnbilledServe<'_> {
    /// [`PortDriver::serve`], with the request's own admission in hand: a request a core ticket admitted is
    /// handed to its plane as that ticket (its class, identity and record), and nothing is redeemed twice.
    ///
    /// # Errors
    /// [`ServeError`]; a refusal is not an error, it is [`Served::Refused`].
    pub async fn serve(&self, input: ServeIn<'_>) -> Result<Served, ServeError> {
        Box::pin(self.driver.serve_unbilled(input, self.owner)).await
    }
}

/// One request: the admission's refusal, or the session.
enum ServingAdmission {
    Credentials(Result<Admitted, ClientRefusal>),
    Data(Arc<crate::auth::native_data::NativeDataPending>),
}

impl ServingAdmission {
    fn delegated(&self) -> bool {
        match self {
            Self::Data(data) => data.delegated(),
            Self::Credentials(Ok(admitted)) => admitted.delegated,
            Self::Credentials(Err(_)) => false,
        }
    }
}

/// One request's owned inputs, held by its session.
struct Serving {
    request: crate::limits::process_admission::RequestLease,
    route: Arc<Mounted>,
    admission: ServingAdmission,
    admitted_key: Option<Arc<busbar_contract::records::VirtualKey>>,
    /// The request holds its own seat at its instance's ticket desk (an unbilled native admission's).
    own_seat: bool,
    http: HttpIn,
    /// Who the request is served as: the scope of its caller-bound records, its audit rows and its WORK.
    principal: Option<Subject>,
    unit: Option<Unit>,
    upstream: Option<Arc<dyn PortUpstream>>,
    client: Option<Arc<dyn ClientSink>>,
    carrier: Option<Arc<PortCarrier>>,
    intents: Arc<dyn IntentHost>,
    members: Vec<String>,
    invocation: Option<crate::host_services::InvocationContext>,
    pending_admission: Option<Arc<super::port_admission::Pending>>,
    hook_binder: Option<Arc<super::native_hook_bindings::Bindings>>,
    classes: Arc<[busbar_ports::plane::UsageClass]>,
    /// The driver's declared fee units ([`PortDriver::fee_units`]), by their indices in `classes`.
    fee_units: Arc<[u32]>,
    now_s: u64,
    /// [`ServeIn::deadline`].
    deadline: Option<std::time::Instant>,
    /// The plane's root term ([`PortDriver::root_term`]): the kind an issued credential binds its
    /// member under on a scope-none route ([`crate::auth::native_ticket::issued_walk_member`]).
    root_term: Option<Arc<str>>,
}

async fn serve_session(
    port: &dyn PlanePort,
    spans: &super::timing::Spans,
    refusals: &dyn RefusalMap,
    audit: &dyn AuditSink,
    stated: &super::stated_audit::StatedAudits,
    plane: &Arc<str>,
    lines: LineEffects<'_>,
    serving: Serving,
) -> Result<Served, ServeError> {
    let Serving {
        request,
        route,
        admission,
        admitted_key,
        own_seat,
        http,
        principal,
        unit,
        upstream,
        client,
        carrier,
        intents,
        members,
        invocation,
        pending_admission,
        hook_binder,
        classes,
        fee_units,
        now_s,
        deadline,
        root_term,
    } = serving;
    // A catalog renders core's list and runs no session: no hook is bound to a listing, so it
    // needs none of what a hook runs under (`NativeDataRoute::hooks_run`).
    let hook_binder = hook_binder.filter(|binder| binder.active(route.route) && !route.catalog);
    // A verified request on a route that opens no unit is handed its own invocation
    // (`NativeDataRoute::hook_invocation`): the route's hooks run under the request itself.
    let no_unit = invocation
        .as_ref()
        .filter(|context| context.opens_no_unit());
    if hook_binder.is_some()
        && (invocation.is_none()
            || (unit.is_none() && pending_admission.is_none() && no_unit.is_none()))
    {
        return Err(ServeError::Invocation(
            "native hooks need the admitted unit and generation",
        ));
    }
    let hook_unit = unit
        .as_ref()
        .map(|unit| (unit.ctx.key, unit.journal.clone()))
        .or_else(|| {
            pending_admission.as_ref().map(|pending| {
                (
                    busbar_contract::UnitKey::new(pending.context().unit()),
                    pending.journal(),
                )
            })
        })
        // No unit and no journal: the number the request's invocation is registered under.
        .or_else(|| no_unit.map(|context| (busbar_contract::UnitKey::new(context.unit()), None)));
    // Where the hooks' records go when no open unit holds them: a native request's refusal
    // custody, or the custody of a request that opens no unit.
    let hook_records = match &admission {
        ServingAdmission::Data(data) => Some(data.refusal_records()),
        ServingAdmission::Credentials(_) => invocation
            .as_ref()
            .and_then(|context| context.hook_records()),
    };
    let hooks =
        hook_binder
            .zip(hook_unit)
            .map(|(binder, (unit, journal))| super::port_hooks::Invocation {
                binder,
                principal: principal.clone(),
                now_s,
                classes: Arc::clone(&classes),
                journal,
                unit,
                records: hook_records,
            });
    // The request's `busbar::request` summary: `None` below DEBUG, so nothing else is made. A
    // streamed answer's items are watched as they go to the caller.
    let summary = super::timing::UnitSummary::start(plane);
    let client = match (&summary, client) {
        (Some(summary), Some(client)) => Some(summary.watch(client)),
        (_, client) => client,
    };
    // A credential core issued for one member of the route's walk kind (its kind was judged at
    // admission; its member is known only once the plane's FORWARD names it) serves that member
    // and no other: the session refuses any other walk before any upstream byte.
    let issued_member = match &admission {
        ServingAdmission::Data(data) => data.issued_for(),
        ServingAdmission::Credentials(Ok(admitted)) => admitted.issued_for(),
        ServingAdmission::Credentials(Err(_)) => None,
    }
    .and_then(|resource| {
        crate::auth::native_ticket::issued_walk_member(
            resource,
            &route.record.scope,
            root_term.as_deref(),
        )
    })
    .map(Box::from);
    let effects = ServeEffects {
        request: Some(&request),
        admitted_key,
        own_seat,
        delegated: admission.delegated(),
        data: match &admission {
            ServingAdmission::Data(data) => Some(Arc::clone(data)),
            ServingAdmission::Credentials(_) => None,
        },
        admission: pending_admission,
        hooks,
        lines,
        client,
        invocation,
        deadline,
        summary,
        line_key: None,
        issued_member,
        http: Some(&http),
    };
    let headers = lent_headers(&http);
    // `records.user`: a node that keeps the end user asks the plane for its projection (PJ_END_USER).
    let project = effects.hooks.is_some()
        || effects
            .admission
            .as_ref()
            .and_then(|pending| pending.journal())
            .is_some_and(|journal| journal.keeps_end_user())
        || unit
            .as_ref()
            .and_then(|u| u.journal.as_deref())
            .is_some_and(|journal| journal.keeps_end_user());
    // OUTPUT-GATE: only a seat that holds an output gate asks the plane for its output (RQ_OUTPUT); every
    // other unit is today's request, byte for byte.
    let output = effects
        .hooks
        .as_ref()
        .is_some_and(|hooks| hooks.binder.screens_output(route.route));
    let mut flags = 0;
    if project {
        flags |= RQ_PROJECT;
    }
    if output {
        flags |= RQ_OUTPUT;
    }
    let query = http.query();
    let build = one_lifetime(|auth, identity, ticket_record| PlaneIn {
        route: route.route,
        flags,
        auth,
        method: http.method(),
        path: http.path(),
        query: &query,
        headers: &headers,
        identity,
        request_id: http.request_id,
        carrier: 0,
        work: "",
        ticket_record,
    });
    let req = match &admission {
        ServingAdmission::Data(data) => build(
            // A principal's class, or a ticket's with the record its plane stored at the mint.
            data.auth_class(),
            data.identity().identity_records(),
            data.ticket_record(),
        ),
        ServingAdmission::Credentials(Ok(admitted)) => build(
            admitted.auth,
            admitted.identity_records(),
            admitted.ticket_record(),
        ),
        ServingAdmission::Credentials(Err(refusal)) => {
            let lowest = route.effective & route.effective.wrapping_neg();
            let req = build(lowest, &[], &[]);
            return Ok(Served::Refused(Refused {
                items: refuse(port, &req, refusal, &effects),
                decision: refusal.clone(),
                failed: false,
            }));
        }
    };
    if route.catalog {
        // A ROUTE_CATALOG route lists the granted members of its walk kind: the plane renders core's list in its
        // wire format, no session runs. The rendered answer goes where a session's would: to the route
        // layer's client sink when it gave one (it waits for the head there), else into `Ran`.
        let mut names: smallvec::SmallVec<[&str; 32]> = smallvec::SmallVec::new();
        names.extend(members.iter().map(String::as_str));
        return match catalog(port, &req, &names, &effects) {
            Ok(mut client) => {
                hand_out(&effects, &mut client).await;
                Ok(Served::Ran(Ran {
                    client,
                    ..Ran::default()
                }))
            }
            Err(SessionError::Port(error)) => {
                let (decision, items) = port_refused(
                    route.route,
                    port,
                    &req,
                    &http.body,
                    &error,
                    refusals,
                    &effects,
                );
                Ok(Served::Refused(Refused {
                    items,
                    decision,
                    failed: !matches!(error, PortError::Refused { .. }),
                }))
            }
            Err(error) => Err(ServeError::Session(error)),
        };
    }
    Box::pin(drive_session(
        &Driving {
            port,
            spans,
            refusals,
            audit,
            stated,
            effects: &effects,
            intents: &*intents,
            upstream: upstream.as_ref(),
            carrier: carrier.as_ref(),
            fee_units: &fee_units,
        },
        route.route,
        &req,
        &http.body,
        principal.as_ref().map(Subject::as_str),
        unit.as_ref(),
        None,
    ))
    .await
}

/// What a session is driven against: the plane, its refusal map and audit sink, the session's effects, and the
/// seat's intents, walk and carrier.
#[derive(Clone, Copy)]
struct Driving<'a> {
    port: &'a dyn PlanePort,
    spans: &'a super::timing::Spans,
    refusals: &'a dyn RefusalMap,
    audit: &'a dyn AuditSink,
    /// The instance's stated-audit limiter: the session's books are wrapped in it ([`super::stated_audit::Stated`]).
    stated: &'a super::stated_audit::StatedAudits,
    effects: &'a ServeEffects<'a>,
    intents: &'a dyn IntentHost,
    upstream: Option<&'a Arc<dyn PortUpstream>>,
    carrier: Option<&'a Arc<PortCarrier>>,
    /// The driver's declared fee units ([`PortDriver::fee_units`]): the session's resolver routes by them.
    fee_units: &'a [u32],
}

/// One admitted request's whole session, on the caller's task, for every origin (a mounted route, a line, a
/// recovery poll): intents resolved under the verified `principal`, a FORWARD walked over `upstream`, channels over
/// `carrier`, the books (`unit`, else audit rows only). A request the plane refused or failed is rendered by the
/// plane; a broken session charges the image.
async fn drive_session(
    on: &Driving<'_>,
    route: u32,
    req: &PlaneIn<'_>,
    body: &[u8],
    principal: Option<&str>,
    unit: Option<&Unit>,
    line_answer: Option<&LineAnswer>,
) -> Result<Served, ServeError> {
    let Driving {
        port,
        spans,
        refusals,
        audit,
        stated,
        effects,
        intents,
        upstream,
        carrier,
        fee_units,
    } = *on;
    let resolver = match principal {
        Some(subject) => Resolver::new(intents, None).with_principal(subject, req.identity),
        None => Resolver::new(intents, None),
    }
    .with_route(route)
    // A recovery poll (core-built, RQ_RECOVERY) has no caller: a RUN_USAGE it states is checked by
    // instance alone, against the work reference core polled (INTERFACE-MOVE J1, ruling (d)).
    .with_recovery((req.flags & busbar_plugin_sdk::plane::RQ_RECOVERY != 0).then_some(req.work))
    // R13-RUNBILL: the instance's declared fee units, the list its units' fee refunds are drawn from: a
    // RUN_USAGE answer keeps their rows as the request's fee report; a recovery poll states none.
    .with_fee_units(fee_units)
    .with_credential(effects.data.as_deref(), port)
    .with_admission(effects.admission.as_deref())
    // A LOOKUP never waits past the request's own deadline, whatever admitted it.
    .with_deadline(effects.request_deadline())
    // ENTITLE judges a DATA request's principal, an unbilled native admission's, or a line session's, by the key
    // its admission admitted it as (a role-bound principal holds no registry key to be found by its subject).
    .with_admitted_key(
        effects
            .data
            .as_deref()
            .map(crate::auth::native_data::NativeDataPending::admitted_key)
            .or(effects.admitted_key.as_ref())
            .or(effects.line_key),
    )
    // A principal admitted on a delegated token opens no recoverable work (its subject names
    // the root, whose row a recovery binding is captured from).
    .with_delegated(effects.delegated)
    // A credential is issued only for a request holding its own seat at the instance's ticket desk:
    // a DATA request's, or an unbilled native admission's; never a line's, a recovery poll's, or
    // one a ticket admitted, whoever else of its subject is served.
    .with_own_seat(effects.data.as_deref().map_or(
        effects.own_seat,
        crate::auth::native_data::NativeDataPending::issues_as_itself,
    ));
    let session = carrier.map(|carrier| {
        carrier
            .session_with_budget(
                effects
                    .admission
                    .as_ref()
                    .and_then(|pending| pending.channel_budget())
                    .cloned(),
            )
            .with_admission(effects.admission.clone())
    });
    let resolver = match &session {
        Some(session) => resolver.with_channels(&session.host),
        None => resolver,
    };
    let protocol = port.protocols().first().map_or("", |p| &**p);
    // Core's `forward` span: the admitted session runs inside it, beneath the arrival's entry
    // span where there is one, and each attempt's `forward_once` opens beneath it.
    let forward = spans.forward(req.request_id);
    let unit_key = unit.map(|u| u.ctx.key).or_else(|| {
        effects
            .admission
            .as_ref()
            .map(|pending| busbar_contract::UnitKey::new(pending.context().unit()))
    });
    let summary = effects.summary.as_deref();
    let ran = {
        let unit_books = unit.map(|u| {
            UnitBooks::new(&u.money, &u.ctx, principal).with_journal(u.journal.as_deref())
        });
        let audit_books = AuditOnly {
            sink: audit,
            principal,
        };
        let inner: &dyn Books = match (&unit_books, effects.admission.as_deref()) {
            (_, Some(pending)) => pending,
            (Some(books), None) => books,
            (None, None) => &audit_books,
        };
        // Every row the plane states passes its instance's limiter (designer 2, FINISH-g5-agui): a refusal
        // stated before any credential is judged is written once per window, its repeats counted.
        let limited = super::stated_audit::Stated {
            books: inner,
            limiter: stated,
            sink: audit,
            principal,
        };
        let books: &dyn Books = &limited;
        // The session's media rows (opened, refused) go on the same books as its end (`media_session_closed`).
        let resolver = resolver.with_books(books);
        let run = SessionRun {
            port,
            req,
            body,
            resolver: &resolver,
            protocol,
            refusals,
            effects,
            books,
            carrier: session.as_ref(),
            head: effects.http,
        };
        match upstream {
            Some(upstream) => {
                let facts = SessionFacts {
                    unit: unit_key.unwrap_or(const { busbar_contract::UnitKey::new(0) }),
                    pending: effects.admission.clone(),
                    deadline: effects.request_deadline(),
                    log: summary.map(|summary| Arc::clone(summary.log())),
                    // The verified subject a caller-mode member presents the own connection of; the
                    // anonymous subject every open-chain caller shares holds none.
                    subject: principal
                        .filter(|subject| *subject != crate::auth::native_chain::ANONYMOUS)
                        .map(Arc::from),
                };
                upstream.walk(facts, run).instrument(forward.clone()).await
            }
            None => Box::pin(run.alone().instrument(forward.clone())).await,
        }
    };
    if !forward.is_disabled() {
        // The member group the walk resolved for the admitted unit, once the walk has run.
        if let Some(admitted) = effects
            .admission
            .as_deref()
            .and_then(super::port_admission::Pending::admitted)
        {
            // The admission key is plane-qualified (`<plane>\x1f<member set>`); the span carries the
            // member set as the operator named it.
            let qualified = admitted.request.member_set();
            let member_set = member_set_name(qualified);
            if !member_set.is_empty() {
                super::timing::record_member_set(&forward, member_set);
            }
        }
    }
    // How the session ended, read for the summary before the end is rendered.
    let ending = summary.map(|_| session_ending(&ran));
    if ran.is_err() {
        if let Some(line) = line_answer {
            line.discard_unpublished();
        }
    }
    let served = match ran {
        Ok(ran) => Ok(Served::Ran(ran)),
        Err(SessionError::CoreRefused(code)) => {
            let refusal = refusals.for_core(req.route, code);
            Ok(Served::Refused(Refused {
                items: super::port_auth::refuse_request(port, req, body, &refusal, effects),
                failed: false,
                decision: refusal,
            }))
        }
        Err(SessionError::HookRefused(refusal)) => Ok(Served::Refused(Refused {
            items: super::port_auth::refuse_request(port, req, body, &refusal, effects),
            failed: false,
            decision: refusal,
        })),
        Err(SessionError::AdmissionRefused(refusal)) => {
            let mut items = super::port_auth::refuse_request(port, req, body, &refusal, effects);
            super::port_admission::challenge_scope_refusal(&refusal, &mut items);
            Ok(Served::Refused(Refused {
                items,
                failed: false,
                decision: refusal,
            }))
        }
        Err(SessionError::Port(error)) => {
            let (refusal, items) = port_refused(route, port, req, body, &error, refusals, effects);
            Ok(Served::Refused(Refused {
                items,
                failed: !matches!(error, PortError::Refused { .. }),
                decision: refusal,
            }))
        }
        // A request whose own admission has not run (its walk unresolved, no unit opened, nothing
        // charged) is still the caller's to answer: the failure is said here and the request is
        // refused as failed, in the plane's wire format, exactly as an admission refusal is. Without
        // this the native path has neither an execution nor a refusal to settle and closes the
        // connection with no bytes.
        Err(error)
            if effects
                .admission
                .as_deref()
                .is_some_and(|pending| pending.admitted().is_none()) =>
        {
            charge(port, &error);
            tracing::warn!(
                route = req.route,
                ?error,
                "a plane session failed before its request was admitted: answered as failed"
            );
            let refusal = refusal_of(
                req.route,
                &PortError::Failed {
                    code: F_INTERNAL,
                    text: "".into(),
                    retry_after_s: None,
                    backend_status: None,
                    error: None,
                },
                refusals,
            );
            Ok(Served::Refused(Refused {
                items: super::port_auth::refuse_request(port, req, body, &refusal, effects),
                failed: true,
                decision: refusal,
            }))
        }
        Err(error) => {
            charge(port, &error);
            Err(ServeError::Session(error))
        }
    };
    if let Some((summary, ending)) = summary.zip(ending) {
        summarize(
            summary,
            &forward,
            on,
            req.request_id,
            unit_key,
            &ending,
            &served,
        );
    }
    served
}

/// How a session ended, as its unit's summary states it: its outcome, why, and whether its
/// admission refused it.
fn session_ending(ran: &Result<Ran, SessionError>) -> SessionEnding {
    use super::timing::Reason;
    let (outcome, reason) = match ran {
        // MEDIA-ANSWER-FIRST R6: the session answered its caller first and core ended it after (no FORWARD
        // within the window, or a walk that served no member): the delivered answer stays the line's status,
        // the walk's outcome is the unit's, elected once.
        Ok(Ran {
            after_answer: Some(Reason::Refused(code)),
            ..
        }) => ("refused", Some(Reason::Refused(*code))),
        Ok(Ran {
            after_answer: Some(Reason::Failed(code)),
            ..
        }) => ("failed", Some(Reason::Failed(*code))),
        Ok(Ran {
            walk_refusal: Some(code),
            exhausted,
            ..
        }) => (
            if *exhausted { "failed" } else { "refused" },
            Some(Reason::Refused(*code)),
        ),
        // The unit's output gates refused what its member answered (pm/OUTPUT-GATE-DESIGN.md section 3).
        Ok(Ran {
            rejected_by_gate: Some(code),
            ..
        }) => ("rejected_by_gate", Some(Reason::Refused(*code))),
        Ok(_) => ("completed", None),
        Err(SessionError::CoreRefused(code)) => ("refused", Some(Reason::Refused(*code))),
        Err(SessionError::HookRefused(refusal) | SessionError::AdmissionRefused(refusal)) => {
            ("refused", Some(Reason::Refused(refusal.code)))
        }
        Err(SessionError::Port(PortError::Refused { code, .. })) => {
            ("refused", Some(Reason::Refused(*code)))
        }
        Err(SessionError::Port(PortError::Failed { code, .. })) => {
            ("failed", Some(Reason::Failed(*code)))
        }
        Err(_) => ("failed", None),
    };
    SessionEnding {
        outcome,
        reason,
        admission_refused: matches!(ran, Err(SessionError::AdmissionRefused(_))),
    }
}

/// [`session_ending`]'s answer.
struct SessionEnding {
    outcome: &'static str,
    reason: Option<super::timing::Reason>,
    admission_refused: bool,
}

fn member_set_name(qualified: &str) -> &str {
    qualified
        .split_once(crate::telemetry::KEY_SEP)
        .map_or(qualified, |(_, name)| name)
}

/// The status of the first head among `items`.
fn first_status(items: &[ToClient]) -> Option<u16> {
    items.iter().find_map(|item| match item {
        ToClient::Head { status, .. } => Some(*status),
        _ => None,
    })
}

/// THE UNIT'S `busbar::request` SUMMARY (docs/observability.md), emitted once as its session ends,
/// inside its `forward` span, from the facts core holds of it: its admission's (the entry it
/// named, the member set it walked, its key's id, how governance decided), its walk's, and how it ended.
/// The plane's own words (ingress, op) are its label fields on `forward`, never a word of core's.
fn summarize(
    summary: &super::timing::UnitSummary,
    forward: &tracing::Span,
    on: &Driving<'_>,
    request_id: u64,
    unit: Option<busbar_contract::UnitKey>,
    ending: &SessionEnding,
    served: &Result<Served, ServeError>,
) {
    use super::timing::Reason;
    let effects = on.effects;
    let pending = effects.admission.as_deref();
    let admitted = pending
        .and_then(super::port_admission::Pending::admitted)
        .map(|admitted| &admitted.request);
    let governance = match (pending, admitted) {
        (Some(_), Some(request)) if request.downgraded().is_some() => "downgraded",
        (Some(_), Some(_)) => "admitted",
        (Some(_), None) if ending.admission_refused => "refused",
        (Some(_), None) => "not_admitted",
        (None, _) if unit.is_some() => "admitted",
        (None, _) => "off",
    };
    let (status, walk, reason) = match served {
        Ok(Served::Ran(ran)) => (
            first_status(&ran.client),
            if ran.exhausted {
                Some("exhausted")
            } else {
                ran.member.as_ref().map(|_| "done")
            },
            ending.reason,
        ),
        Ok(Served::Refused(refused)) => (
            first_status(&refused.items).or(Some(refused.decision.status)),
            None,
            match ending.reason {
                None if refused.failed => Some(Reason::Failed(refused.decision.code)),
                None if ending.outcome == "refused" => Some(Reason::Refused(refused.decision.code)),
                reason => reason,
            },
        ),
        Err(_) => (None, None, ending.reason),
    };
    forward.in_scope(|| {
        summary.finish(&super::timing::UnitEnd {
            request_id,
            unit_id: unit.map(|key| key.get()),
            requested: admitted.and_then(|request| request.requested()),
            member_set: admitted
                .map(|request| member_set_name(request.member_set()))
                .filter(|member_set| !member_set.is_empty()),
            key_id: admitted.map(|request| request.key().id.as_str()),
            governance,
            downgraded_to: admitted.and_then(|request| request.downgraded()),
            walk,
            outcome: if matches!(served, Ok(Served::Refused(refused)) if refused.failed) {
                "failed"
            } else {
                ending.outcome
            },
            reason,
            status,
        });
    });
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/open_plane_tests.rs"]
mod open_plane_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_input_custody.rs"]
mod input_custody_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_thread_tests.rs"]
mod thread_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/session_ceiling_tests.rs"]
mod session_ceiling_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/serve_deadline_tests.rs"]
mod serve_deadline_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/unkeyed_unit_and_nest_cap.rs"]
mod unkeyed_unit_and_nest_cap;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/strip_declared_carriers.rs"]
mod strip_declared_carriers;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/begin_lent_carriers.rs"]
mod begin_lent_carriers;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/core_names_no_vendor_carrier.rs"]
mod core_names_no_vendor_carrier;

#[cfg(test)]
#[cfg(busbar_unit_tests = "fixtures")]
#[path = "tests/distribution_credentials.rs"]
pub(crate) mod distribution_credentials;

/// THE KERNEL'S `forward` SPAN (docs/observability.md, the request path's spans): every admitted
/// session the driver dispatches opens one, carrying its `request_id`, beneath the arrival's entry
/// span where the route states one and as the root where it states none.
#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod forward_span {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use busbar_contract::kinds::codes::KindCode;
    use busbar_contract::services::Caller;
    use busbar_plugin_sdk::fail::FaultReason;
    use busbar_plugin_sdk::host_side::caller::BoxFut;
    use busbar_plugin_sdk::plane::CALLER_PUBLIC;
    use busbar_ports::plane::{
        HeadSpan, PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
    };
    use busbar_ports::{CallCx, PortError};
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::registry::LookupSpan;

    use super::input_custody_tests::NoIntents;
    use super::{HttpHead, HttpIn, PortDriver, ServeIn};
    use crate::host_services::KernelServices;
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    use crate::plane_driver::port_auth::{Credentials, Principal};
    use crate::refusal::CoreRefusals;

    fn refused() -> PortError {
        PortError::Refused {
            code: 1,
            text: "refused".into(),
            error: None,
        }
    }

    /// A plane with one public route, the entry span it states for it (if any), the head-field
    /// rules it states and the fact keys it declares; it refuses every request, which it renders.
    struct Stub {
        refusal_budget: Option<Arc<ProcessAdmission>>,
        routes: [RouteInfo; 1],
        span: Option<Box<str>>,
        heads: Vec<HeadSpan>,
        fact_keys: Vec<(u32, u32, Box<str>)>,
        /// Every admin call it was made: (op, deadline, the monotonic reading it was handed).
        admin_calls: Mutex<Vec<(u32, std::time::Instant, u64)>>,
    }

    impl Stub {
        fn on(pattern: &str) -> Self {
            Self {
                refusal_budget: None,
                routes: [RouteInfo {
                    route: 1,
                    methods: 1,
                    flags: 0,
                    auth: busbar_ports::plane::route_who::PUBLIC,
                    pattern: pattern.into(),
                    cred_header: None,
                    resource_kinds: Default::default(),
                }],
                span: None,
                heads: Vec::new(),
                fact_keys: Vec::new(),
                admin_calls: Mutex::default(),
            }
        }
    }

    impl PlanePort for Stub {
        fn route_admission(&self, _: u32) -> Option<(u32, u32, u32, &str)> {
            use busbar_plugin_sdk::plane::{CALLERS_SHARED, MONEY_NONE, SCOPE_NONE};
            Some((SCOPE_NONE, MONEY_NONE, CALLERS_SHARED, ""))
        }
        fn route_caller(&self, route: u32) -> Option<u32> {
            (route == 1).then_some(CALLER_PUBLIC)
        }
        fn route_span(&self, route: u32) -> Option<&str> {
            (route == 1).then_some(self.span.as_deref()).flatten()
        }
        fn head_spans(&self) -> &[HeadSpan] {
            &self.heads
        }
        fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
            &self.fact_keys
        }
        fn routes(&self) -> &[RouteInfo] {
            &self.routes
        }
        fn protocols(&self) -> &[Box<str>] {
            &[]
        }
        fn usage_classes(&self) -> &[UsageClass] {
            &[]
        }
        fn usage_shared(&self) -> Arc<[UsageClass]> {
            Default::default()
        }
        fn facts(&self) -> u64 {
            0
        }
        fn tick_s(&self) -> Option<u64> {
            None
        }
        fn admin_openapi(&self) -> Option<&str> {
            None
        }
        fn charge(&self, _: FaultReason) {}
        fn request(
            &self,
            req: &PlaneIn<'_>,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            if req.flags & busbar_plugin_sdk::plane::RQ_RECOVERY != 0 {
                return Err(PortError::Failed {
                    code: busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
                    text: "unavailable".into(),
                    retry_after_s: None,
                    backend_status: None,
                    error: None,
                });
            }
            Err(refused())
        }
        fn upstream(
            &self,
            _: &mut PlaneSession,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn piece(
            &self,
            _: &mut PlaneSession,
            _: u32,
            _: u32,
            _: u32,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn rewrite(
            &self,
            _: &mut PlaneSession,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn end(&self, _: PlaneSession, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
            Err(refused())
        }
        fn render(
            &self,
            _: &PlaneIn<'_>,
            _: u32,
            _: &[u8],
            sink: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            sink(PlaneOut::Respond { status: 503 });
            if let Some(budget) = &self.refusal_budget {
                assert_eq!(
                    budget.used(),
                    (0, 0),
                    "unpublished bytes retired before render"
                );
                sink(PlaneOut::Body(b"replacement refusal"));
            }
            sink(PlaneOut::End);
            Ok(())
        }
        fn probe(
            &self,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            Err(refused())
        }
        fn demux(
            &self,
            _: &str,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn admin<'a>(
            &'a self,
            cx: CallCx,
            op: u32,
            _: &'a [u8],
        ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
            self.admin_calls
                .lock()
                .unwrap()
                .push((op, cx.deadline, cx.mono_ns));
            Box::pin(async { Err(refused()) })
        }
    }

    type Fields = BTreeMap<String, String>;

    struct Values<'a>(&'a mut Fields);

    impl tracing::field::Visit for Values<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().into(), format!("{value:?}"));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().into(), value.into());
        }
    }

    /// One closed span: its name, its parent's name, its recorded fields and the names of every
    /// field its callsite declares.
    type Closed = (String, Option<String>, Fields, Vec<String>);

    /// The field names a span's callsite declares, kept as the span opens.
    struct Declared(Vec<String>);

    /// Every span closed while the layer was the default, in close order.
    #[derive(Clone, Default)]
    struct Seen(Arc<Mutex<Vec<Closed>>>);

    impl<S: tracing::Subscriber + for<'a> LookupSpan<'a>> tracing_subscriber::Layer<S> for Seen {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            id: &tracing::Id,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = Fields::new();
            attrs.record(&mut Values(&mut fields));
            let declared = Declared(
                attrs
                    .metadata()
                    .fields()
                    .iter()
                    .map(|field| field.name().to_string())
                    .collect(),
            );
            let span = ctx.span(id).unwrap();
            let mut ext = span.extensions_mut();
            ext.insert(fields);
            ext.insert(declared);
        }

        fn on_record(
            &self,
            id: &tracing::Id,
            values: &tracing::span::Record<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let span = ctx.span(id).unwrap();
            let mut ext = span.extensions_mut();
            values.record(&mut Values(ext.get_mut::<Fields>().unwrap()));
        }

        fn on_close(&self, id: tracing::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
            let span = ctx.span(&id).unwrap();
            let ext = span.extensions();
            self.0.lock().unwrap().push((
                span.name().into(),
                span.parent().map(|parent| parent.name().into()),
                ext.get::<Fields>().unwrap().clone(),
                ext.get::<Declared>().unwrap().0.clone(),
            ));
        }
    }

    /// `plane`, bound.
    fn driver_of(plane: Arc<dyn PlanePort>) -> PortDriver {
        crate::test_hooks::bind_metric_words_plane_as("forward-span");
        PortDriver::new(
            plane,
            Arc::new(KernelServices::new()),
            Caller::for_test(Arc::from("forward-span"), KindCode::Plane),
            Arc::new(CoreRefusals::new()),
            &|_| None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_failed_recovery_poll_reports_undelivered_work() {
        let driver = driver_of(Arc::new(Stub::on("/work")));
        let seated = super::Seated {
            port: &*driver.port,
            spans: &driver.spans,
            refusals: &*driver.refusals,
            audit: &*driver.audit,
            stated: &driver.stated,
            services: &driver.services,
            owner: driver.caller.incarnation(),
            intents: &NoIntents,
            upstream: None,
            carrier: None,
            fee_units: &driver.fee_units,
        };
        let result =
            super::recover_session(&seated, &driver.mounted[&1], "work", "owner", "/work", 7).await;
        let Err(super::RecoverRefused::Refused(decision)) = result else {
            panic!("a poll refused by the plane was reported as delivered");
        };
        assert_eq!(
            (decision.status, decision.code),
            (502, busbar_plugin_sdk::fail::failed::F_UNAVAILABLE)
        );
    }

    #[tokio::test]
    async fn a_line_retires_its_partial_answer_before_rendering_a_replacement() {
        use crate::plane_driver::port_session::{ClientSink, ToClient};

        let budget = ProcessAdmission::with_limits(2, 64, 8);
        let request = budget.try_enter(AdmissionClass::Data).unwrap();
        let mut stub = Stub::on("/line");
        stub.refusal_budget = Some(budget.clone());
        let driver = driver_of(Arc::new(stub));
        let seated = super::Seated {
            port: &*driver.port,
            spans: &driver.spans,
            refusals: &*driver.refusals,
            audit: &*driver.audit,
            stated: &driver.stated,
            services: &driver.services,
            owner: driver.caller.incarnation(),
            intents: &NoIntents,
            upstream: None,
            carrier: None,
            fee_units: &driver.fee_units,
        };
        let mut effects = seated.effects();
        effects.request = Some(&request);
        let (ready, receiver) = tokio::sync::oneshot::channel();
        let sink = Arc::new(super::LineAnswer::new(
            ready,
            super::LineBody::empty(Some(&request)).unwrap(),
        ));
        effects.client = Some(sink.clone());
        let mut partial = vec![ToClient::Body(bytes::Bytes::from(vec![b'p'; 48]))];
        assert!(std::future::poll_fn(|cx| sink.poll_items(cx, &mut partial)).await);
        assert_eq!(budget.used(), (48, 48));
        let req = PlaneIn {
            route: 1,
            flags: 0,
            auth: CALLER_PUBLIC,
            method: "POST",
            path: "/line",
            query: "",
            headers: &[],
            identity: &[],
            request_id: 7,
            carrier: 1,
            work: "",
            ticket_record: &[],
        };
        let served = super::drive_session(
            &seated.driving(&effects),
            1,
            &req,
            b"input",
            None,
            None,
            Some(&sink),
        )
        .await;
        let Ok(super::Served::Refused(refused)) = served else {
            panic!("expected a replacement refusal");
        };
        let owed = sink.close().unwrap().unwrap();
        assert!(
            receiver.await.is_err(),
            "the partial line was not published"
        );
        drop(owed);
        let line = super::LineBody::empty(Some(&request))
            .unwrap()
            .finish(refused.items)
            .unwrap();
        assert_eq!(line.as_ref(), b"replacement refusal");
    }

    /// Serves one public request (`request_id` 7) to `path` on route 1 of `plane` with `seen` the
    /// default subscriber, on one current-thread core as the data listener runs it.
    fn serve_seen(plane: Arc<dyn PlanePort>, path: &str, seen: &Seen) {
        serve_headed(plane, path, &[], seen);
    }

    /// [`serve_seen`], the request carrying `headers` (name, value), in order.
    fn serve_headed(plane: Arc<dyn PlanePort>, path: &str, headers: &[(&str, &str)], seen: &Seen) {
        serve_under(
            plane,
            path,
            headers,
            tracing_subscriber::registry().with(seen.clone()),
        );
    }

    /// [`serve_headed`] with `subscriber` the default.
    fn serve_under<S>(
        plane: Arc<dyn PlanePort>,
        path: &str,
        headers: &[(&str, &str)],
        subscriber: S,
    ) -> super::Served
    where
        S: tracing::Subscriber + Send + Sync + 'static,
    {
        let driver = driver_of(plane);
        let budget = ProcessAdmission::with_limits(2, 64, 8);
        let input = ServeIn {
            invocation: None,
            request: budget.try_enter(AdmissionClass::Data).unwrap(),
            admission: None,
            route: 1,
            http: HttpIn::new(
                HttpHead::Text {
                    method: "POST".into(),
                    path: path.into(),
                    query: String::new(),
                    headers: headers
                        .iter()
                        .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
                        .collect(),
                },
                bytes::Bytes::new(),
                7,
            ),
            creds: Credentials {
                bearer: None,
                principal: Principal::Anonymous,
                operator: false,
                signed: None,
            },
            audience: "",
            now_s: 0,
            unit: None,
            upstream: None,
            client: None,
            carrier: None,
            intents: Arc::new(NoIntents),
            members: Vec::new(),
            deadline: None,
        };
        tracing::subscriber::with_default(subscriber, || {
            let core = crate::rt::current_thread().enable_all().build().unwrap();
            core.block_on(driver.serve(input)).unwrap()
        })
    }

    /// The closed spans named `name`.
    fn named<'a>(closed: &'a [Closed], name: &str) -> Vec<&'a Closed> {
        closed.iter().filter(|(n, ..)| n == name).collect()
    }

    #[test]
    fn a_route_with_no_span_opens_forward_alone() {
        let plane = Arc::new(Stub::on("/forward"));
        let seen = Seen::default();
        serve_seen(plane, "/forward", &seen);
        let closed = seen.0.lock().unwrap();
        let forward = named(&closed, "forward");
        assert_eq!(
            forward.len(),
            1,
            "one forward span per dispatched session: {closed:?}"
        );
        let (_, parent, fields, _) = forward[0];
        assert_eq!(
            *parent, None,
            "a route that states no entry span opens forward as the root"
        );
        assert_eq!(fields.get("request_id").map(String::as_str), Some("7"));
        assert_eq!(
            fields.get("pool"),
            None,
            "a session that walked no pool records none"
        );
    }

    /// A head-field rule (D_HEAD_SPAN) read on route 1: the field, the value's first bytes, the
    /// span it opens, and whether route 1 keeps its own span under it.
    fn head(field: &str, prefix: Option<&str>, span: Option<&str>, own: bool) -> HeadSpan {
        HeadSpan {
            field: field.into(),
            prefix: prefix.map(Into::into),
            span: span.map(Into::into),
            routes: vec![(1, own)].into(),
        }
    }

    /// The names of the closed spans that are not core's own, and the name of `forward`'s parent.
    fn entry_and_parent(closed: &[Closed]) -> (Vec<String>, Option<String>) {
        let entries = closed
            .iter()
            .filter(|(name, ..)| !["forward", "forward_once"].contains(&name.as_str()))
            .map(|(name, ..)| name.clone())
            .collect();
        let forward = named(closed, "forward");
        assert_eq!(forward.len(), 1, "one forward span: {closed:?}");
        (entries, forward[0].1.clone())
    }

    /// OBS-HEADER-ENTRY (docs/observability.md, the request path's spans: "the entry is chosen by
    /// head fields first, then the path"; PROOF-093 E:42, a key-header chat arrival): a head
    /// field the plane's rule names opens that rule's span on a route that states none, with no
    /// field and `forward` beneath it; the same arrival without the field opens none.
    #[test]
    fn a_head_field_opens_its_rules_span_on_a_route_that_states_none() {
        let mut stub = Stub::on("/v1/alpha/chat");
        stub.heads = vec![head("x-goog-api-key", None, Some("alpha_ingress"), false)];
        let plane: Arc<dyn PlanePort> = Arc::new(stub);
        let seen = Seen::default();
        serve_headed(
            Arc::clone(&plane),
            "/v1/alpha/chat",
            &[("X-Goog-Api-Key", "k")],
            &seen,
        );
        {
            let closed = seen.0.lock().unwrap();
            assert_eq!(
                entry_and_parent(&closed),
                (
                    vec!["alpha_ingress".to_owned()],
                    Some("alpha_ingress".into())
                ),
                "the head field decides the entry span, and forward opens beneath it"
            );
            let (_, _, fields, declared) = named(&closed, "alpha_ingress")[0];
            assert!(
                declared.is_empty() && fields.is_empty(),
                "a head rule's span records no field: {closed:?}"
            );
        }
        let seen = Seen::default();
        serve_seen(plane, "/v1/alpha/chat", &seen);
        let closed = seen.0.lock().unwrap();
        assert_eq!(entry_and_parent(&closed), (Vec::new(), None));
    }

    /// OBS-HEADER-ENTRY (PROOF-093 E:42, an `x-example-version` arrival on another route's path): a head
    /// field whose rule names no span opens none, over the span the route states; without the
    /// field the route's own span opens.
    #[test]
    fn a_head_field_whose_rule_names_no_span_opens_none_over_the_routes_own() {
        let mut stub = Stub::on("/v1beta/models/{*rest}");
        stub.span = Some("alpha_ingress".into());
        stub.heads = vec![head("x-example-version", None, None, false)];
        let plane: Arc<dyn PlanePort> = Arc::new(stub);
        let path = "/v1beta/models/m:generateContent";
        let seen = Seen::default();
        serve_headed(
            Arc::clone(&plane),
            path,
            &[("x-example-version", "2023-06-01")],
            &seen,
        );
        assert_eq!(
            entry_and_parent(&seen.0.lock().unwrap()),
            (Vec::new(), None),
            "the head field decides: no entry span, forward the root"
        );
        let seen = Seen::default();
        serve_seen(plane, path, &seen);
        let closed = seen.0.lock().unwrap();
        assert_eq!(
            entry_and_parent(&closed).0,
            ["alpha_ingress"],
            "no head rule deciding, the route's own span: {closed:?}"
        );
    }

    /// OBS-HEADER-ENTRY: the rules are read in order and the first whose field the arrival carries,
    /// its value starting with the rule's prefix, decides; a rule that keeps the route's own span
    /// decides that span (a signed `authorization` on a chat route before `x-example-version`),
    /// and a value off the prefix leaves the next rule to decide.
    #[test]
    fn the_first_rule_whose_field_and_prefix_match_decides_and_may_keep_the_routes_own() {
        let mut stub = Stub::on("/model/{model}/alpha-chat");
        stub.span = Some("alpha_chat".into());
        stub.heads = vec![
            head("authorization", Some("alpha-sig"), None, true),
            head("x-example-version", None, None, false),
        ];
        let plane: Arc<dyn PlanePort> = Arc::new(stub);
        let path = "/model/m/alpha-chat";
        let seen = Seen::default();
        serve_headed(
            Arc::clone(&plane),
            path,
            &[
                ("x-example-version", "2023-06-01"),
                ("authorization", "alpha-sig Credential=x"),
            ],
            &seen,
        );
        assert_eq!(
            entry_and_parent(&seen.0.lock().unwrap()),
            (vec!["alpha_chat".to_owned()], Some("alpha_chat".into())),
            "the first rule decides, keeping the route's own span"
        );
        let seen = Seen::default();
        serve_headed(
            plane,
            path,
            &[
                ("authorization", "Bearer k"),
                ("x-example-version", "2023-06-01"),
            ],
            &seen,
        );
        assert_eq!(
            entry_and_parent(&seen.0.lock().unwrap()),
            (Vec::new(), None),
            "a value off the prefix: the next rule decides, no entry span"
        );
    }

    /// PROOF-093-F row 388 (DESIGN-REFINE section 14): a route that states D_ROUTE_SPAN opens that
    /// span around its arrival, carrying no field (the route pattern's placeholders are not the span's);
    /// the unit's `forward` opens beneath it and declares a field per FK_LABEL fact the
    /// plane declared (an unlabelled fact key is not one).
    #[test]
    fn an_arrival_opens_its_claims_span_with_the_units_forward_span_beneath_it() {
        use busbar_plugin_sdk::plane::{FK_LABEL, FK_TEXT};
        let mut stub = Stub::on("/{pool}/v1/messages");
        stub.span = Some("named".into());
        stub.fact_keys = vec![
            (0x300, FK_TEXT | FK_LABEL, "ingress".into()),
            (0x301, FK_TEXT, "unlabelled".into()),
        ];
        let seen = Seen::default();
        serve_seen(Arc::new(stub), "/p1/v1/messages", &seen);
        let closed = seen.0.lock().unwrap();
        let entry = named(&closed, "named");
        assert_eq!(entry.len(), 1, "one entry span per arrival: {closed:?}");
        let (_, parent, fields, declared) = entry[0];
        assert_eq!(*parent, None, "the entry span is the arrival's root");
        assert!(
            declared.is_empty() && fields.is_empty(),
            "the entry span carries no field, not the pattern's placeholder: {declared:?} {fields:?}"
        );
        let forward = named(&closed, "forward");
        assert_eq!(forward.len(), 1, "one forward span: {closed:?}");
        let (_, parent, fields, declared) = forward[0];
        assert_eq!(
            parent.as_deref(),
            Some("named"),
            "forward opens beneath the arrival's entry span"
        );
        assert_eq!(fields.get("request_id").map(String::as_str), Some("7"));
        assert_eq!(
            fields.get("pool"),
            None,
            "forward's pool is the walked member group, never the path's word"
        );
        assert_eq!(
            declared,
            &["pool", "request_id", "ingress"],
            "core's two fields, then one per declared label fact"
        );
    }

    /// A label fact the plane's request answer states fills its field on the session's `forward`
    /// (`timing::record_labels`, as `Task::begin` calls it inside the span); an unlabelled fact,
    /// or a label under a name of core's own fields, fills none.
    #[test]
    fn the_request_answers_label_facts_fill_forward() {
        use busbar_plugin_sdk::plane::{FK_LABEL, FK_TEXT};
        use busbar_ports::FactVal;
        let mut stub = Stub::on("/forward");
        stub.fact_keys = vec![
            (0x300, FK_TEXT | FK_LABEL, "ingress".into()),
            (0x301, FK_TEXT, "unlabelled".into()),
            (0x302, FK_LABEL, "op".into()),
            (0x303, FK_TEXT | FK_LABEL, "pool".into()),
        ];
        let keys = stub.fact_keys.clone();
        let driver = driver_of(Arc::new(stub));
        let seen = Seen::default();
        let subscriber = tracing_subscriber::registry().with(seen.clone());
        tracing::subscriber::with_default(subscriber, || {
            let forward = driver.spans.forward(7);
            let _inside = forward.enter();
            super::super::timing::record_labels(
                &keys,
                &[
                    (0x300, FactVal::Text("alpha".into())),
                    (0x301, FactVal::Text("unlabelled-value".into())),
                    (0x302, FactVal::U(3)),
                    (0x303, FactVal::Text("not-the-walk".into())),
                ],
            );
        });
        let closed = seen.0.lock().unwrap();
        let forward = named(&closed, "forward");
        assert_eq!(forward.len(), 1, "one forward span: {closed:?}");
        let (_, _, fields, declared) = forward[0];
        assert_eq!(declared, &["pool", "request_id", "ingress", "op"]);
        assert_eq!(fields.get("ingress").map(String::as_str), Some("alpha"));
        assert_eq!(fields.get("op").map(String::as_str), Some("3"));
        assert_eq!(
            fields.get("pool"),
            None,
            "a label never fills core's own pool"
        );
        assert!(!fields.contains_key("unlabelled"));
    }

    /// Below the hot-path level neither span is built: both are disabled.
    #[test]
    fn below_the_hot_path_level_no_span_is_built() {
        use tracing_subscriber::layer::Layer as _;
        let mut stub = Stub::on("/{pool}/v1/messages");
        stub.span = Some("named".into());
        let driver = driver_of(Arc::new(stub));
        let seen = Seen::default();
        let subscriber = tracing_subscriber::registry().with(
            seen.clone()
                .with_filter(tracing::level_filters::LevelFilter::INFO),
        );
        tracing::subscriber::with_default(subscriber, || {
            assert!(driver.spans.entry(1, |_| None).is_disabled());
            assert!(driver.spans.forward(7).is_disabled());
        });
        assert!(seen.0.lock().unwrap().is_empty());
    }

    type SummaryLog = Vec<(Option<String>, Fields)>;

    /// Every `busbar::request` event: the name of the span it was emitted in, and its fields.
    #[derive(Clone, Default)]
    struct Summaries(Arc<Mutex<SummaryLog>>);

    impl<S: tracing::Subscriber + for<'a> LookupSpan<'a>> tracing_subscriber::Layer<S> for Summaries {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target() == "busbar::request" {
                let mut fields = Fields::new();
                event.record(&mut Values(&mut fields));
                let within = ctx.event_span(event).map(|span| span.name().to_string());
                self.0.lock().unwrap().push((within, fields));
            }
        }
    }

    /// docs/observability.md, "The per-request summary: `busbar::request`": a unit its plane
    /// refused ends with exactly one `request finished` event at DEBUG, inside the unit's `forward`
    /// span (whose label fields are the plane's words), carrying the unit's own facts: its request
    /// id, its plane, how governance and the session ended, why, the status the caller was
    /// answered with and its latency. A fact the unit does not have is omitted, never invented.
    #[test]
    fn request_summary_a_refused_unit_states_one_summary_with_its_outcome_and_reason() {
        let summaries = Summaries::default();
        let served = serve_under(
            Arc::new(Stub::on("/forward")),
            "/forward",
            &[],
            tracing_subscriber::registry().with(summaries.clone()),
        );
        let seen = summaries.0.lock().unwrap();
        assert_eq!(seen.len(), 1, "one summary per unit: {seen:?}");
        let (within, fields) = &seen[0];
        assert_eq!(
            within.as_deref(),
            Some("forward"),
            "emitted inside the unit's forward span: {fields:?}"
        );
        let field = |name: &str| fields.get(name).map(String::as_str);
        assert_eq!(field("message"), Some("request finished"), "{fields:?}");
        assert_eq!(field("request_id"), Some("7"), "{fields:?}");
        assert_eq!(field("plane"), Some("forward-span"), "{fields:?}");
        assert_eq!(
            field("governance"),
            Some("off"),
            "no admission ran: {fields:?}"
        );
        assert_eq!(field("outcome"), Some("refused"), "{fields:?}");
        assert_eq!(
            field("reason"),
            Some("unsupported"),
            "the plane's refusal code, by its name: {fields:?}"
        );
        assert_eq!(field("attempts"), Some("0"), "{fields:?}");
        assert_eq!(field("tried"), Some("-"), "{fields:?}");
        assert_eq!(field("streamed"), Some("false"), "{fields:?}");
        assert_eq!(field("cut"), Some("false"), "{fields:?}");
        let status: u16 = field("status")
            .and_then(|status| status.parse().ok())
            .unwrap_or_else(|| panic!("the status the caller was answered with: {fields:?}"));
        let super::Served::Refused(refused) = served else {
            panic!("expected the plane's refusal");
        };
        assert_eq!(Some(status), super::first_status(&refused.items));
        let latency_us: u64 = field("latency_us").unwrap().parse().unwrap();
        let latency_ms: u64 = field("latency_ms").unwrap().parse().unwrap();
        assert_eq!(latency_ms, latency_us / 1000, "{fields:?}");
        for unknown in [
            "unit_id",
            "key_id",
            "pool",
            "requested",
            "downgraded_to",
            "lane",
            "provider",
            "walk",
            "step",
        ] {
            assert!(
                !fields.contains_key(unknown),
                "{unknown} is not a fact of this unit: {fields:?}"
            );
        }
    }

    /// Below DEBUG the summary is off: nothing is emitted, at INFO or anywhere.
    #[test]
    fn request_summary_below_debug_states_nothing() {
        use tracing_subscriber::layer::Layer as _;
        let summaries = Summaries::default();
        serve_under(
            Arc::new(Stub::on("/forward")),
            "/forward",
            &[],
            tracing_subscriber::registry().with(
                summaries
                    .clone()
                    .with_filter(tracing::level_filters::LevelFilter::INFO),
            ),
        );
        assert!(summaries.0.lock().unwrap().is_empty());
    }

    /// CARRIER_END_GRACE is 5 s: the plane is told a carrier ended once, by `admin(ADMIN_CARRIER_END)`
    /// naming the carrier, with a deadline exactly 5 s after the one monotonic reading it is handed
    /// (not 4 s, not 6 s).
    #[tokio::test]
    async fn carrier_end_grace_fires_at_its_published_value() {
        assert_eq!(super::CARRIER_END_GRACE, std::time::Duration::from_secs(5));
        let stub = Arc::new(Stub::on("/line"));
        let driver = driver_of(Arc::clone(&stub) as Arc<dyn PlanePort>);
        let carrier = std::num::NonZeroU64::new(9).expect("nonzero");
        driver.carrier_ended(carrier).await;
        let calls = stub.admin_calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "told once: {calls:?}");
        let (op, deadline, mono_ns) = calls[0];
        assert_eq!(op, busbar_plugin_sdk::plane::ADMIN_CARRIER_END);
        let read = busbar_contract::mono_instant::instant_at(mono_ns);
        assert_eq!(deadline, read + std::time::Duration::from_secs(5));
        assert!(deadline > read + std::time::Duration::from_secs(4));
        assert!(deadline < read + std::time::Duration::from_secs(6));
    }

    /// FORWARD_LABELS_MAX is 28: a plane declaring 28 label facts gets a `forward` callsite with
    /// core's two fields and all 28 labels; one declaring 29 gets the first 28 (describe order) and
    /// the 29th is not a field.
    #[test]
    fn forward_labels_max_admits_n_and_refuses_n_plus_one() {
        use crate::plane_driver::timing::{FORWARD_LABELS_MAX, SPAN_FIELDS_MAX};
        use busbar_plugin_sdk::plane::{FK_LABEL, FK_TEXT};
        assert_eq!(FORWARD_LABELS_MAX, 28);
        let forward_fields = |labels: usize, prefix: &str| -> Vec<String> {
            let mut stub = Stub::on("/forward");
            stub.fact_keys = (0..labels)
                .map(|i| {
                    (
                        0x300 + u32::try_from(i).expect("small"),
                        FK_TEXT | FK_LABEL,
                        format!("{prefix}{i}").into(),
                    )
                })
                .collect();
            let driver = driver_of(Arc::new(stub));
            let meta = driver
                .spans
                .forward
                .meta
                .get()
                .expect("forward's callsite is built at bind");
            meta.fields().iter().map(|f| f.name().to_owned()).collect()
        };
        let at = forward_fields(28, "at");
        assert_eq!(
            at.len(),
            2 + 28,
            "core's two fields and all 28 labels: {at:?}"
        );
        assert!(at.contains(&"at27".to_owned()));
        let over = forward_fields(29, "over");
        assert_eq!(
            over.len(),
            2 + 28,
            "the 29th label is not a field: {over:?}"
        );
        assert!(over.contains(&"over27".to_owned()));
        assert!(!over.contains(&"over28".to_owned()));
        assert!(over.len() <= SPAN_FIELDS_MAX);
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_limits_tests.rs"]
mod limits_tests;
