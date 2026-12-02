// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Physical request custody for the native listener. Arrival alone grants no execution;
//! final data transitions consume the actual authorization and allocation proofs.

use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Instant;

use busbar_contract::route::RouteAuth;
use busbar_contract::secure::SecureVec;
use busbar_contract::services::Caller;
use busbar_contract::storage::{StorageCredit, StorageDenied, StorageSource};
use busbar_contract::transport::wire::PeerCertificate;
use busbar_ports::transport::TransportPort;
use foldhash::HashMap;
use tokio_util::sync::CancellationToken;

use super::request_snapshot::{ChargedRequestSnapshot, SnapshotError, SnapshotInput};
use super::Head;
use crate::auth::native_admin::ExecutionAdmission;
use crate::auth::native_data::{DataAuthorization, DataExecutionAdmission};
use crate::governance::revocation::{RevocationCut, RevocationWatch};
use crate::guest::{Claimant, GuestList, Line, Matched};
use crate::limits::process_admission::{AdmissionClass, ByteCredit, RequestLease};
use crate::plane_driver::port_routes::Mounted;
use crate::router::PreparedListener;
use crate::state::{AdmissionLease, App, AppHandle, InvocationId};

#[path = "native_refusal.rs"]
mod refusal;
use refusal::PreparationState;
#[path = "native_unbilled.rs"]
mod unbilled;
pub use refusal::{
    DataPreparation, DataPreparationDenied, DataPreparationSuccess, PhysicalRefusal,
    PhysicalUpgrade,
};
pub use unbilled::{
    CoreKeyAuthorization, PhysicalGateRefusal, PhysicalKeyExecution, PhysicalKeyRefusal,
    PhysicalUnbilledExecution,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindError {
    Missing,
    Generation,
    Slot,
    Transport,
    Routes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrivalRefusal {
    Binding(BindError),
    NoRoute,
    Method,
    DuplicateStream,
    InvalidStream,
    Class,
    Capacity,
    Deadline,
    Cancelled,
    BodyIncomplete,
    BodyTooLarge,
    ForeignInput,
}

/// Full native class metadata beside the exact opened plane Caller. A GuestList's
/// LineAuth projection cannot replace the route's effective class or credential header.
pub struct NativeTarget {
    pub(crate) caller: Caller,
    pub(crate) mounted: Mounted,
    pub(crate) auth_instances: Box<[Box<str>]>,
}
impl NativeTarget {
    pub fn caller(&self) -> &Caller {
        &self.caller
    }
    pub fn mounted(&self) -> &Mounted {
        &self.mounted
    }
    pub fn auth_instances(&self) -> &[Box<str>] {
        &self.auth_instances
    }
}

pub enum RouteTarget {
    Plane(NativeTarget),
    Core(RouteAuth),
    /// No sealed line matched the head ([`PhysicalPlan::with_unrouted`]): the request is answered as
    /// an unauthenticated one, never served.
    Unrouted,
}

/// The claimant word of the unrouted binding's line (a line no head matches: it has no path form).
pub const UNROUTED: &str = "core/unrouted";

/// Opaque token for one sealed route. Equality of paths or wire route numbers is not
/// equality of this binding; final completion retains this exact Arc.
pub struct RouteBinding {
    pub(crate) line: Line,
    pub(crate) target: RouteTarget,
}
impl RouteBinding {
    /// Core routes keep their actual route authentication class, including admin. This
    /// constructor grants no native data authority to a core/admin route.
    pub fn core(line: Line, auth: RouteAuth) -> Result<Self, BindError> {
        if !matches!(&line.claimant, Claimant::Clean(_)) {
            return Err(BindError::Routes);
        }
        Ok(Self {
            line,
            target: RouteTarget::Core(auth),
        })
    }
    /// The binding of a head no sealed line matched. Its line matches nothing (no methods, no path
    /// form); only [`PhysicalPlan::with_unrouted`] hands it out.
    fn unrouted() -> Self {
        Self {
            line: Line {
                route: crate::guest::Route {
                    methods: 0,
                    path_form: 0,
                    path: String::new(),
                    fields: Vec::new(),
                    rung: 0,
                },
                claimant: Claimant::Clean(UNROUTED.into()),
                auth: crate::guest::LineAuth::None,
                upgrade: None,
                offered: Default::default(),
            },
            target: RouteTarget::Unrouted,
        }
    }
    pub fn line(&self) -> &Line {
        &self.line
    }
    pub fn target(&self) -> &RouteTarget {
        &self.target
    }
}

/// Constructed with the candidate's actual immutable route and transport owners. This
/// contains no App reference: an App may own its PreparedListener without a cycle.
pub struct PhysicalPlan {
    pub(crate) slot: Box<str>,
    pub(crate) transport: Arc<dyn TransportPort>,
    pub(crate) guests: GuestList,
    pub(crate) routes: Box<[Arc<RouteBinding>]>,
    /// Where a head no line matches is bound ([`Self::with_unrouted`]); `None` = refused at arrival.
    pub(crate) unrouted: Option<Arc<RouteBinding>>,
}
impl PhysicalPlan {
    /// Bind a head no sealed line matches (no route, or a route without that method) to one
    /// unrouted binding, answered as an unauthenticated request is: a caller that has not
    /// authenticated cannot tell a missing route from a gated one. The binding is kept by the plan.
    #[must_use]
    pub fn with_unrouted(mut self) -> Self {
        self.unrouted = Some(Arc::new(RouteBinding::unrouted()));
        self
    }
    /// Candidate assembly uses these same tokens to attach its actual native data plans.
    pub fn routes(&self) -> &[Arc<RouteBinding>] {
        &self.routes
    }
    fn route(&self, head: &Head, app: &App) -> Result<Arc<RouteBinding>, ArrivalRefusal> {
        // The head's fields as borrowed pairs, on the stack for any ordinary head (as the framed
        // path lends them): the route match reads them and keeps nothing.
        let mut fields: smallvec::SmallVec<[(&str, &[u8]); 32]> = smallvec::SmallVec::new();
        fields.extend(head.fields.iter());
        let line = match self.guests.matched(&head.method, &head.target, &fields) {
            Matched::Line(line) => line,
            Matched::MethodMiss(_) | Matched::NoRoute if self.unrouted.is_some() => {
                return self
                    .unrouted
                    .clone()
                    .ok_or(ArrivalRefusal::Binding(BindError::Routes));
            }
            Matched::MethodMiss(_) => return Err(ArrivalRefusal::Method),
            Matched::NoRoute => return Err(ArrivalRefusal::NoRoute),
        };
        let binding = self
            .guests
            .lines()
            .iter()
            .position(|candidate| std::ptr::eq(candidate, line))
            .and_then(|at| self.routes.get(at))
            .cloned()
            .ok_or(ArrivalRefusal::Binding(BindError::Routes))?;
        // The issuer's routes are mounted at fixed paths on every boot. Where this generation's
        // issuer serves nothing at a path, the head is bound as no route: judged as an unknown
        // path is (the one 401 to a caller that has not authenticated), so the route table tells
        // nobody which paths are the issuer's.
        if let (RouteTarget::Core(_), Some(unrouted)) = (binding.target(), &self.unrouted) {
            if crate::issuer::seam::no_route(app.issuer(), &binding.line.route.path) {
                return Ok(Arc::clone(unrouted));
            }
        }
        Ok(binding)
    }
}

impl PreparedListener {
    pub fn with_physical(mut self, plan: PhysicalPlan) -> Result<Self, BindError> {
        if self.physical.is_some() {
            return Err(BindError::Routes);
        }
        self.physical = Some(Arc::new(plan));
        Ok(self)
    }
}

/// The composition root's canonical App -> slot -> PreparedListener lookup. This
/// resolves route ownership only; it does not perform or assert authentication.
pub type SelectListener = Arc<dyn Fn(&App, &str) -> Option<Arc<PreparedListener>> + Send + Sync>;

/// One prepared generation's router bound to its listener's handle: the stateful router every
/// core request of that generation on that listener executes against. Built by the first such
/// request; the identities say whose it is (the `Weak`s keep the allocations, so an address is
/// never reused while this is held). It lives with the listener, never inside the generation: the
/// bound router holds the handle, and the handle holds the current generation.
struct BoundRouter {
    prepared: Weak<PreparedListener>,
    handle: Weak<AppHandle>,
    router: axum::Router,
}

/// The listener's bound router of the generation its requests last executed against; every
/// connection of the listener shares it.
type BoundSlot = arc_swap::ArcSwapOption<BoundRouter>;

pub struct PhysicalListener {
    handle: Arc<AppHandle>,
    slot: Box<str>,
    transport: Arc<dyn TransportPort>,
    class: AdmissionClass,
    select: SelectListener,
    bound: Arc<BoundSlot>,
}
impl PhysicalListener {
    pub fn new(
        handle: Arc<AppHandle>,
        slot: Box<str>,
        transport: Arc<dyn TransportPort>,
        class: AdmissionClass,
        select: SelectListener,
    ) -> Result<Self, BindError> {
        let listener = Self {
            handle,
            slot,
            transport,
            class,
            select,
            bound: Arc::default(),
        };
        listener.selected()?;
        Ok(listener)
    }

    fn selected(&self) -> Result<(Arc<App>, Arc<PreparedListener>), BindError> {
        let app = self.handle.load();
        let prepared = (self.select)(&app, &self.slot).ok_or(BindError::Missing)?;
        let plan = prepared.physical.as_ref().ok_or(BindError::Missing)?;
        if plan.slot != self.slot {
            return Err(BindError::Slot);
        }
        if !Arc::ptr_eq(&plan.transport, &self.transport) {
            return Err(BindError::Transport);
        }
        Ok((app, prepared))
    }

    /// Root calls this for the accepted, secured socket using the exact selected framer.
    /// Connection identity is a fresh host allocation, never the plugin's session number.
    pub fn connect(&self, facts: AcceptedConnection) -> PhysicalConnection {
        PhysicalConnection {
            listener: Self {
                handle: self.handle.clone(),
                slot: self.slot.clone(),
                transport: self.transport.clone(),
                class: self.class,
                select: self.select.clone(),
                bound: self.bound.clone(),
            },
            facts: Arc::new(facts),
            flows: Arc::new(Mutex::new(HashMap::default())),
            revocation: Arc::default(),
        }
    }
}

/// Root-owned socket facts, frozen before the framer receives any application bytes.
pub struct AcceptedConnection {
    tls: bool,
    peer: String,
    local: String,
    alpn: String,
    sni: String,
    // Charged to the connection's account by whoever captured it; it holds its own credit.
    peer_certificate: PeerCertificate,
    // Backing fields drop first. The same facts Arc may outlive both socket and connection task.
    _credit: StorageCredit,
}
impl AcceptedConnection {
    /// Capture actual accepted socket/security metadata against its original trusted account.
    /// All separately allocated backing is reserved before any copy; no request is admitted here.
    pub fn capture(
        source: &StorageSource,
        peer: &str,
        local: &str,
        alpn: &str,
        peer_certificate: &[u8],
    ) -> Result<Self, StorageDenied> {
        let mut credit = source.try_reserve(
            text_bytes(peer, local, alpn, "")?
                .checked_add(peer_certificate.len())
                .ok_or(StorageDenied)?,
        )?;
        let certificate =
            PeerCertificate::charged(credit.split(peer_certificate.len())?, peer_certificate)?;
        Self::capture_metadata(credit, peer, local, alpn, certificate, None)
    }

    /// Preserve security facts from the actual socket wrapper, including TLS without SNI
    /// or a client certificate. Request fields never supply these facts. The wrapper's
    /// certificate is taken by move, already charged: it is neither reserved nor copied again.
    pub fn capture_secured(
        handshake: Option<&busbar_contract::transport::wire::HandshakeInfo>,
        peer_certificate: PeerCertificate,
        source: &StorageSource,
        peer: &str,
        local: &str,
    ) -> Result<Self, StorageDenied> {
        let alpn = handshake
            .and_then(|info| info.alpn())
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| StorageDenied)?
            .unwrap_or("");
        let sni = handshake.map(|info| info.server_name().unwrap_or(""));
        let credit = source.try_reserve(text_bytes(peer, local, alpn, sni.unwrap_or(""))?)?;
        Self::capture_metadata(credit, peer, local, alpn, peer_certificate, sni)
    }

    fn capture_metadata(
        credit: StorageCredit,
        peer: &str,
        local: &str,
        alpn: &str,
        peer_certificate: PeerCertificate,
        tls_sni: Option<&str>,
    ) -> Result<Self, StorageDenied> {
        let sni = tls_sni.unwrap_or("");
        let peer = accepted_text(peer)?;
        let local = accepted_text(local)?;
        let alpn = accepted_text(alpn)?;
        let sni = accepted_text(sni)?;
        Ok(Self {
            tls: tls_sni.is_some(),
            peer,
            local,
            alpn,
            sni,
            peer_certificate,
            _credit: credit,
        })
    }
    /// Whether a caller-facing bearer can be returned on this accepted socket.
    pub(crate) fn permits_credential(&self) -> bool {
        self.tls
            || self
                .peer
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|addr| addr.ip().is_loopback())
            || self
                .peer
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }
    /// Whether the socket was accepted through TLS (its handshake was captured), from the socket
    /// wrapper's own facts, never from a request field.
    pub fn tls(&self) -> bool {
        self.tls
    }
    pub fn peer(&self) -> &str {
        &self.peer
    }
    pub fn local(&self) -> &str {
        &self.local
    }
    pub fn alpn(&self) -> &str {
        &self.alpn
    }
    pub fn sni(&self) -> &str {
        &self.sni
    }
    pub fn peer_certificate(&self) -> &[u8] {
        self.peer_certificate.as_slice()
    }
}

fn text_bytes(peer: &str, local: &str, alpn: &str, sni: &str) -> Result<usize, StorageDenied> {
    peer.len()
        .checked_add(local.len())
        .and_then(|n| n.checked_add(alpn.len()))
        .and_then(|n| n.checked_add(sni.len()))
        .ok_or(StorageDenied)
}

fn accepted_text(text: &str) -> Result<String, StorageDenied> {
    let owned = crate::fallible::string_exact(text).map_err(|_| StorageDenied)?;
    if owned.capacity() > text.len() {
        return Err(StorageDenied);
    }
    Ok(owned)
}

type Flows = Arc<Mutex<HashMap<u64, Weak<StreamState>>>>;

/// A request's arrival: the ONE monotonic clock reading its admission made, and the deadline
/// derived from that same reading. The binding records both, so nothing on the request path reads
/// the clock again to learn when the request arrived.
#[derive(Clone, Copy, Debug)]
pub struct Arrival {
    mono_ns: u64,
    /// The deadline on the arrival's own clock (`store::monotonic_ns`). Admission judges expiry
    /// here, on the clock that took the reading, with no conversion between the two.
    deadline_ns: u64,
    deadline: Instant,
}
impl Arrival {
    /// The arrival at `mono_ns` (one reading of `store::monotonic_ns`), due `timeout` after it.
    /// `None` when that deadline lies beyond the clock's range.
    pub fn at(mono_ns: u64, timeout: std::time::Duration) -> Option<Arrival> {
        let deadline_ns = mono_ns.checked_add(u64::try_from(timeout.as_nanos()).ok()?)?;
        busbar_contract::mono_instant::instant_at(mono_ns)
            .checked_add(timeout)
            .map(|deadline| Arrival {
                mono_ns,
                deadline_ns,
                deadline,
            })
    }
    /// Whether the deadline has passed at `now_ns`, a reading of the same clock as `mono_ns`.
    fn expired_at(&self, now_ns: u64) -> bool {
        now_ns >= self.deadline_ns
    }
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
}

pub struct PhysicalConnection {
    listener: PhysicalListener,
    facts: Arc<AcceptedConnection>,
    flows: Flows,
    /// Fired when a credential or grant a live request of this connection was admitted on is
    /// revoked ([`RequestBinding::watch_revocation`]).
    revocation: Arc<RevocationCut>,
}
impl PhysicalConnection {
    /// The connection's frozen socket and security facts, lent for as long as the borrow.
    pub fn facts(&self) -> &AcceptedConnection {
        &self.facts
    }

    /// The connection's revocation cut: its supervisor waits on it and ends the connection with
    /// `CR_REVOKED` once it fires.
    pub fn revocation(&self) -> Arc<RevocationCut> {
        Arc::clone(&self.revocation)
    }

    pub fn head(
        &self,
        stream: u64,
        head: Head,
        request: RequestLease,
        arrival: Option<Arrival>,
    ) -> Result<(PhysicalRequest, StreamOwner), ArrivalRefusal> {
        let deadline = arrival.map(|arrival| arrival.deadline);
        if stream == 0 {
            return Err(ArrivalRefusal::InvalidStream);
        }
        if request.class() != self.listener.class {
            return Err(ArrivalRefusal::Class);
        }
        // Expiry is judged on the arrival's own clock: a head due at or before this reading is
        // refused before any stream, route or credit exists.
        if arrival.is_some_and(|arrival| arrival.expired_at(crate::store::monotonic_ns())) {
            return Err(ArrivalRefusal::Deadline);
        }
        let (app, prepared) = self.listener.selected().map_err(ArrivalRefusal::Binding)?;
        let plan = prepared
            .physical
            .as_ref()
            .ok_or(ArrivalRefusal::Binding(BindError::Missing))?;
        let route = plan.route(&head, &app)?;
        let bytes = head_size(&head).ok_or(ArrivalRefusal::Capacity)?;
        let credit = request
            .try_reserve(bytes)
            .map_err(|_| ArrivalRefusal::Capacity)?;
        let invocation = std::num::NonZeroU64::new(app.next_request_id())
            .map(InvocationId::from_request_id)
            .ok_or(ArrivalRefusal::Capacity)?;
        let state = Arc::new(StreamState {
            phase: Mutex::new(Phase::Pending),
            preparation: Mutex::new(PreparationState::Unused),
            cancelled: CancellationToken::new(),
            ending: tokio::sync::watch::Sender::new(None),
            revocation: Mutex::new(None),
            answer_ended: std::sync::atomic::AtomicBool::new(false),
            media_owned: std::sync::atomic::AtomicBool::new(false),
            _request: request.clone(),
        });
        {
            let mut flows = self.flows.lock().unwrap_or_else(PoisonError::into_inner);
            if flows.get(&stream).and_then(Weak::upgrade).is_some() {
                return Err(ArrivalRefusal::DuplicateStream);
            }
            flows.insert(stream, Arc::downgrade(&state));
        }
        let binding = Arc::new(RequestBinding {
            handle: self.listener.handle.clone(),
            app,
            prepared,
            route,
            invocation,
            head,
            request,
            _head_credit: credit,
            deadline,
            mono_ns: arrival.map(|arrival| arrival.mono_ns),
            facts: self.facts.clone(),
            revocation: self.revocation.clone(),
            state: state.clone(),
            stream,
            body: OnceLock::new(),
            snapshot: Mutex::new(None),
            bound: self.listener.bound.clone(),
            stamp: OnceLock::new(),
        });
        Ok((
            PhysicalRequest {
                binding,
                cancel_on_drop: true,
            },
            StreamOwner {
                stream,
                state,
                flows: self.flows.clone(),
                transport: Mutex::default(),
            },
        ))
    }

    /// Consume cancellation only through this connection's exact live stream owner.
    /// The bridge resolves numeric input events to these owners before starting async work.
    pub fn cancel(&self, owner: &StreamOwner) -> bool {
        if !Arc::ptr_eq(&self.flows, &owner.flows) {
            return false;
        }
        owner.retire()
    }

    /// THE CALLER'S CONNECTION ENDED (UNIT-COMPLETED-SEAL): each of its streams is cut as
    /// [`Self::cancel`] cuts it, except one whose answer has ended ([`StreamOwner::answer_ended`]):
    /// its caller has the whole answer, so a close at its last byte is not a client gone, and its
    /// unit finishes (its plane's end, its settlement) and seals what it served. `true`: the
    /// stream was left running; the caller bounds it (its own owner's retirement, its deadline and
    /// a cut of its own still cancel it through [`Self::cancel`]).
    pub fn connection_ended(&self, owner: &StreamOwner) -> bool {
        if Arc::ptr_eq(&self.flows, &owner.flows) && owner.state.answered() {
            return true;
        }
        self.cancel(owner);
        false
    }

    /// MEDIA-OWNED (r3): core ends a media-owned call for `reason` (a plane
    /// END_* word: END_REVOKED, END_DRAINING) by its request's ending, which its held session reads
    /// before any bare cut: its media sessions close with that reason, its plane is told why and
    /// its last answer is driven. Nothing is cancelled here: the caller bounds what follows.
    /// A call is told once (r4): one already told keeps its end, so a caller may ask again on
    /// every pass and only a call media-owned since is told; save that a revocation outranks a
    /// drain (r5): END_DRAINING is replaced by END_REVOKED, never the reverse.
    /// `true`: the stream is this connection's and media-owned, and was told now.
    pub fn end_media_owned(
        &self,
        owner: &StreamOwner,
        reason: u32,
        remaining: std::time::Duration,
    ) -> bool {
        if !Arc::ptr_eq(&self.flows, &owner.flows) || !owner.state.media_owned() {
            return false;
        }
        owner.state.ending.send_if_modified(|ending| {
            // r5 (2A-sec): a revocation outranks a drain per call: a call told END_DRAINING is told
            // END_REVOKED (with the time given, zero) when its key is revoked; never the reverse.
            let upgrade = reason == busbar_plugin_sdk::plane::END_REVOKED
                && (*ending)
                    .is_some_and(|told| told.reason == busbar_plugin_sdk::plane::END_DRAINING);
            if ending.is_some() && !upgrade {
                return false;
            }
            *ending = Some(crate::plane_driver::port_session::SessionEnding { reason, remaining });
            true
        })
    }
}
impl Drop for PhysicalConnection {
    fn drop(&mut self) {
        let flows = std::mem::take(&mut *self.flows.lock().unwrap_or_else(PoisonError::into_inner));
        for state in flows.into_values().filter_map(|state| state.upgrade()) {
            state.cancel();
        }
    }
}

fn head_size(head: &Head) -> Option<usize> {
    // Retain allocation debt, including unused capacity and the header descriptor array.
    // Logical lengths alone would refund backing that this immutable Head still owns.
    let bytes = head
        .method
        .capacity()
        .checked_add(head.target.capacity())?
        .checked_add(head.authority.capacity())?
        .checked_add(head.query.as_ref().map_or(0, String::capacity))?
        // The field lines: their one allocation, charged as when each line was its own (HEADER-COPY).
        .checked_add(head.fields.charge()?)?;
    Some(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Pending,
    Completing,
    Admitted,
    Refusing,
    Executing { deadline: Option<Instant> },
    Cancelled,
}
struct StreamState {
    phase: Mutex<Phase>,
    preparation: Mutex<PreparationState>,
    cancelled: CancellationToken,
    ending: tokio::sync::watch::Sender<Option<crate::plane_driver::port_session::SessionEnding>>,
    /// The watch on the revocation of the subject this request was admitted on, held while the
    /// request is live: a cancelled or retired request no longer cuts its connection.
    revocation: Mutex<Option<RevocationWatch>>,
    /// The answer's last piece (its END) is being handed to the transport
    /// ([`StreamOwner::answer_ended`]): its connection's end no longer cuts this request
    /// ([`PhysicalConnection::connection_ended`]).
    answer_ended: std::sync::atomic::AtomicBool,
    /// MEDIA-OWNED: the request answered its caller first and its session
    /// holds an accepted media session ([`RequestBinding::media_owns`]): from its answer on, the
    /// call's life is that media session's. Neither its connection's end nor its deadline cuts it;
    /// a cancel (revocation, drain, reset, its owner's retirement) still does.
    media_owned: std::sync::atomic::AtomicBool,
    // The response/feed owner may outlive both the Router call and all input backing.
    _request: RequestLease,
}
impl StreamState {
    fn answered(&self) -> bool {
        self.answer_ended.load(std::sync::atomic::Ordering::Acquire)
    }
    fn media_owned(&self) -> bool {
        self.media_owned.load(std::sync::atomic::Ordering::Acquire)
    }
    fn cancel(&self) {
        *self.phase.lock().unwrap_or_else(PoisonError::into_inner) = Phase::Cancelled;
        self.cancelled.cancel();
        drop(
            self.revocation
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }
}

/// Actual task/response custody. Retain it until terminal response/upgrade retirement;
/// request-body EOS is not a reason to drop it.
pub struct StreamOwner {
    transport: Mutex<axum::http::Extensions>,
    stream: u64,
    state: Arc<StreamState>,
    flows: Flows,
}
impl StreamOwner {
    /// Listener transport state whose lifetime and identity are those of this stream.
    pub fn transport_extensions(&self) -> std::sync::MutexGuard<'_, axum::http::Extensions> {
        self.transport
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn retire(&self) -> bool {
        let removed = {
            let mut flows = self.flows.lock().unwrap_or_else(PoisonError::into_inner);
            let same = flows
                .get(&self.stream)
                .is_some_and(|current| Weak::ptr_eq(current, &Arc::downgrade(&self.state)));
            if same {
                flows.remove(&self.stream);
            }
            same
        };
        self.state.cancel();
        removed
    }
    pub fn stream(&self) -> u64 {
        self.stream
    }

    /// THE ANSWER ENDED (UNIT-COMPLETED-SEAL): the delivery hands the answer's last piece, its END,
    /// to the transport after this, so no caller can read that piece before it is marked. A caller
    /// that then closes its connection is not a client gone: its connection's end leaves the
    /// request running ([`PhysicalConnection::connection_ended`]) and its unit seals what it served.
    /// A delivery that still fails after this is the settlement's to read: its failed verdict cuts
    /// the unit's session itself.
    pub fn answer_ended(&self) {
        self.state
            .answer_ended
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// MEDIA-OWNED: the stream's request is a call whose life is its media session's
    /// ([`RequestBinding::media_owns`]): the listener neither bounds it by its deadline nor by the
    /// drain grace after its connection's end.
    pub fn media_owned(&self) -> bool {
        self.state.media_owned()
    }
}
impl Drop for StreamOwner {
    fn drop(&mut self) {
        self.retire();
    }
}

/// Immutable physical input identity retained by native preparation and completed proofs.
/// Public accessors project facts only; none constructs execution authority.
pub struct RequestBinding {
    handle: Arc<AppHandle>,
    app: Arc<App>,
    prepared: Arc<PreparedListener>,
    route: Arc<RouteBinding>,
    invocation: InvocationId,
    head: Head,
    request: RequestLease,
    _head_credit: ByteCredit,
    deadline: Option<Instant>,
    /// The arrival's one monotonic reading (`Arrival`), the one `deadline` was derived from.
    mono_ns: Option<u64>,
    facts: Arc<AcceptedConnection>,
    /// The connection's revocation cut ([`PhysicalConnection::revocation`]).
    revocation: Arc<RevocationCut>,
    state: Arc<StreamState>,
    stream: u64,
    body: OnceLock<PhysicalBody>,
    snapshot: Mutex<Option<Arc<ChargedRequestSnapshot>>>,
    /// The listener's bound router slot ([`RequestBinding::prepared_router`] reads it).
    bound: Arc<BoundSlot>,
    /// A4: what the listener data chain's responders said for this request, written once when they ran
    /// ([`RequestBinding::respond`]); delivery writes its fields onto the answer's head.
    stamp: OnceLock<crate::auth::native_chain::Stamp>,
}

struct PhysicalBody {
    // Field drop order: wipe backing before retiring its original count/byte custody.
    bytes: SecureVec,
    credit: ByteCredit,
}
impl RequestBinding {
    /// Tie this admitted request to the standing of `key`, the governed key its credential earned
    /// or the issuer key of the ticket (grant) that admitted it: while the request is live, a
    /// revocation of that key, or its row published disabled, rotated or deleted, here or on a
    /// peer, fires its connection's cut, as does `until` (the admitted standing's expiry, Unix
    /// seconds) passing. Called once the request is admitted; a request already cancelled is not
    /// watched.
    pub(crate) fn watch_revocation(
        &self,
        key: &Arc<busbar_contract::records::VirtualKey>,
        until: Option<u64>,
        delegate: Option<&crate::governance::delegate_token::DelegateClaims>,
    ) {
        let Some(governance) = self.app.governance.as_deref() else {
            return;
        };
        let mut held = self
            .state
            .revocation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *self
            .state
            .phase
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            == Phase::Cancelled
        {
            return;
        }
        *held = Some(governance.watch_revocation(key, until, delegate, &self.revocation));
    }

    /// Hold on this request's revocation watch the scope its plane admitted it on (known only
    /// once the plane resolved its domain, after [`Self::watch_revocation`]): a later publication
    /// of the key row that no longer grants it cuts the connection. A request no longer watched
    /// (cancelled, retired) holds nothing.
    pub(crate) fn hold_admitted_scope(
        &self,
        scope: crate::plane_driver::request_admission::AdmittedScope,
    ) {
        if let Some(watch) = self
            .state
            .revocation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            watch.hold_scope(scope);
        }
    }

    /// This request's own retained prepared generation, bound to its own handle: the one router a
    /// core execution of it runs. The listener's bound router is taken only when it was built from
    /// exactly this prepared generation and this handle; otherwise the router is bound here from
    /// them, and becomes the listener's. Nothing a caller supplies chooses it.
    pub(crate) fn prepared_router(&self) -> axum::Router {
        let held = self.bound.load();
        if let Some(bound) = held.as_deref().filter(|bound| {
            std::ptr::eq(bound.prepared.as_ptr(), Arc::as_ptr(&self.prepared))
                && std::ptr::eq(bound.handle.as_ptr(), Arc::as_ptr(&self.handle))
        }) {
            return bound.router.clone();
        }
        drop(held);
        // Native core execution bypasses the legacy common layers. Keep the handler's unwind
        // inside this router, while the caller still holds its physical execution authority.
        let router = (self.prepared.dispatch_layer)(self.prepared.router.clone())
            .with_state(self.handle.clone());
        // `Server-Timing` on a core answer (`/healthz`, `/stats`, a plugin's route) as the common
        // layers stamp it, when the setting is on; a plane's answer is stamped by its listener.
        let router = if crate::router::server_timing_on() {
            router.layer(axum::middleware::from_fn(crate::router::server_timing))
        } else {
            router
        };
        let router = router.layer(crate::router::CatchPanicLayer::new(self.handle.clone()));
        self.bound.store(Some(Arc::new(BoundRouter {
            prepared: Arc::downgrade(&self.prepared),
            handle: Arc::downgrade(&self.handle),
            router: router.clone(),
        })));
        router
    }

    /// Compare the exact retained physical owner, including after cancellation or retirement.
    /// An equal wire stream number on another connection conveys no matching authority.
    pub fn owns_stream(&self, owner: &StreamOwner) -> bool {
        self.stream == owner.stream && Arc::ptr_eq(&self.state, &owner.state)
    }

    /// The originating publication handle; an equal App in another handle is not equivalent.
    pub fn handle(&self) -> &Arc<AppHandle> {
        &self.handle
    }
    pub fn app(&self) -> &Arc<App> {
        &self.app
    }
    pub fn prepared(&self) -> &Arc<PreparedListener> {
        &self.prepared
    }
    pub fn slot(&self) -> &str {
        &self
            .prepared
            .physical
            .as_ref()
            .expect("physical arrival retains its prepared plan")
            .slot
    }
    pub fn route(&self) -> &Arc<RouteBinding> {
        &self.route
    }
    pub fn invocation(&self) -> InvocationId {
        self.invocation
    }
    pub fn head(&self) -> &Head {
        &self.head
    }
    pub fn request(&self) -> &RequestLease {
        &self.request
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
    /// The one monotonic clock reading this request's admission made, in nanoseconds on the
    /// node's monotonic clock (`store::monotonic_ns`); its deadline was derived from it. Every
    /// call made for this request is handed this reading; none reads the clock again for it.
    pub fn mono_ns(&self) -> Option<u64> {
        self.mono_ns
    }
    pub fn connection(&self) -> &AcceptedConnection {
        &self.facts
    }
    pub fn stream(&self) -> u64 {
        self.stream
    }
    pub fn body(&self) -> Option<&[u8]> {
        self.body.get().map(|body| body.bytes.as_slice())
    }

    /// A4: the stamp the listener data chain's responders gave this request, once they ran. `None` when
    /// they did not run for it (no responder in the chain, a route class core keeps for itself, or an answer
    /// made before the chain runs): such an answer carries no stamp.
    pub fn stamp(&self) -> Option<&crate::auth::native_chain::Stamp> {
        self.stamp.get()
    }

    /// A4 design 3: run `chain`'s responders on this request, once per request, before any verifier judges
    /// it or any route is decided, and keep their stamp on the binding. A second call reads the first one's
    /// stamp and asks nobody again. Answers the status a responder named (200..=299) for core to answer
    /// instead of routing. A request whose head core cannot read is asked of nobody and carries no stamp
    /// (the closed outcome: a stamp only loosens what a browser may read).
    pub async fn respond(
        &self,
        chain: &crate::auth::native_chain::NativeChain,
        cx: busbar_ports::CallCx,
    ) -> Option<u16> {
        if let Some(stamp) = self.stamp.get() {
            return stamp.status();
        }
        if !chain.has_responders() {
            return None;
        }
        let snapshot = self.snapshot().ok()?;
        let said = chain.respond(cx, &snapshot).await;
        // Two runs for one request cannot both write: the first one written is the request's stamp.
        let _ = self.stamp.set(said);
        self.stamp.get().and_then(|stamp| stamp.status())
    }
    /// Capture the original physical facts once. Shared budget lineage alone cannot attest
    /// a caller's fields, so no external snapshot can be attached to this binding.
    pub fn snapshot(&self) -> Result<Arc<ChargedRequestSnapshot>, SnapshotError> {
        let body = self.body().ok_or(SnapshotError::Invalid)?;
        let mut saved = self.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(snapshot) = saved.as_ref() {
            return Ok(snapshot.clone());
        }
        let snapshot = ChargedRequestSnapshot::capture(
            SnapshotInput {
                method: &self.head.method,
                path: &self.head.target,
                query: self.head.query.as_deref().unwrap_or_default(),
                query_present: self.head.query.is_some(),
                authority: &self.head.authority,
                headers: self.head.fields.iter(),
                peer: &self.facts.peer,
                tls_peer_cert: self.facts.peer_certificate(),
                body,
                now_s: crate::store::now(),
            },
            &self.request,
        )?;
        *saved = Some(snapshot.clone());
        Ok(snapshot)
    }
    /// The retained core end, observed by the request's plane session.
    pub fn ending(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<crate::plane_driver::port_session::SessionEnding>>
    {
        self.state.ending.subscribe()
    }
    pub async fn cancelled(&self) {
        self.state.cancelled.cancelled().await;
    }
    /// The request's cancellation, for a task that outlives this borrow (its plane session): fired
    /// at the same moment [`Self::cancelled`] wakes. Observing it grants nothing.
    pub fn cancellation(&self) -> CancellationToken {
        self.state.cancelled.clone()
    }
    /// Neither cancelled nor refusing, under the phase lock.
    fn check_not_cancelled(&self) -> Result<(), ArrivalRefusal> {
        if matches!(
            *self
                .state
                .phase
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            Phase::Cancelled | Phase::Refusing
        ) {
            return Err(ArrivalRefusal::Cancelled);
        }
        Ok(())
    }
    /// MEDIA-OWNED: this request answered its caller first and its session
    /// holds an accepted media session, so from here the call's life is that media session's:
    /// its connection's end and its deadline no longer cut it (the deadline bounds the request,
    /// and the request is over). What still cuts it is a cancel: a revocation, a drain, a reset,
    /// its owner's retirement; the held session's own bounds (its ceiling, the carrier's silence
    /// and hold bounds, a dried budget) end it in-session. Marked by the session before its END
    /// reaches the caller (the session task's check of that answer, `port_session`).
    pub fn media_owns(&self) {
        self.state
            .media_owned
            .store(true, std::sync::atomic::Ordering::Release);
    }
    /// Whether [`Self::media_owns`] marked this request.
    pub fn media_owned(&self) -> bool {
        self.state.media_owned()
    }
    /// The deadline this request is judged by now: none once its call is media-owned.
    fn live_deadline(&self) -> Option<Instant> {
        self.deadline.filter(|_| !self.state.media_owned())
    }
    pub fn check_live(&self) -> Result<(), ArrivalRefusal> {
        self.check_not_cancelled()?;
        if self.live_deadline().is_some_and(|at| {
            busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns()) >= at
        }) {
            return Err(ArrivalRefusal::Deadline);
        }
        Ok(())
    }
    /// [`Self::check_live`], answering the reading it judged the deadline at: taken after the
    /// phase lock, as `check_live`'s is. A caller with a deadline of its own to judge in the same
    /// step judges it at this reading instead of reading again. It is good for that step only:
    /// never across an await, and never for a check that sits behind a lock or other work.
    pub fn check_live_now(&self) -> Result<Instant, ArrivalRefusal> {
        self.check_not_cancelled()?;
        let now = busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns());
        if self.live_deadline().is_some_and(|at| now >= at) {
            return Err(ArrivalRefusal::Deadline);
        }
        Ok(now)
    }
    /// The effect gate requires the final physical execution transition, not mere liveness.
    pub fn check_executing(&self) -> Result<(), ArrivalRefusal> {
        let phase = self
            .state
            .phase
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Phase::Executing { deadline } = *phase else {
            return Err(ArrivalRefusal::Cancelled);
        };
        if deadline
            .filter(|_| !self.state.media_owned())
            .is_some_and(|at| {
                busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns()) >= at
            })
        {
            return Err(ArrivalRefusal::Deadline);
        }
        Ok(())
    }
}

/// Move-only arrival. Abandoning it cancels this exact request even if a verifier retained
/// read-only input. Starting completion is not authentication or permission to execute.
pub struct PhysicalRequest {
    binding: Arc<RequestBinding>,
    cancel_on_drop: bool,
}
impl PhysicalRequest {
    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }
    /// Transfer the complete decoded body and its pre-existing credit exactly once.
    /// This adds no charge and never releases an independently retained input's backing.
    pub fn finish_input(self, body: SecureVec, credit: ByteCredit) -> Result<Self, ArrivalRefusal> {
        // Bundle before any refusal so every exit wipes backing before refunding its credit.
        let body = PhysicalBody {
            bytes: body,
            credit,
        };
        let binding = self.binding();
        binding.check_live()?;
        if body.credit.len() != body.bytes.capacity()
            || !binding.request.same_request(body.credit.request())
        {
            return Err(ArrivalRefusal::ForeignInput);
        }
        let limit = binding.app.limits.as_ref().map_or(
            crate::config::limits::DEFAULT_REQUEST_BODY_MAX_BYTES,
            |limits| limits.request_body_max_bytes,
        );
        if body.bytes.len() > limit {
            return Err(ArrivalRefusal::BodyTooLarge);
        }
        let phase = binding
            .state
            .phase
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *phase != Phase::Pending {
            return Err(ArrivalRefusal::Cancelled);
        }
        binding
            .body
            .set(body)
            .map_err(|_| ArrivalRefusal::ForeignInput)?;
        // Retain the state guard through the one-time body publication. No await or callback.
        drop(phase);
        Ok(self)
    }
    pub fn begin_completion(mut self) -> Result<CompletingPhysicalRequest, ArrivalRefusal> {
        let binding = self.binding();
        binding.check_live()?;
        if binding.body.get().is_none() {
            return Err(ArrivalRefusal::BodyIncomplete);
        }
        {
            let mut phase = binding
                .state
                .phase
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *phase != Phase::Pending {
                return Err(ArrivalRefusal::Cancelled);
            }
            *phase = Phase::Completing;
        }
        self.cancel_on_drop = false;
        Ok(CompletingPhysicalRequest {
            binding: self.binding.clone(),
            cancel_on_drop: true,
        })
    }
}
impl Drop for PhysicalRequest {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.binding.state.cancel();
        }
    }
}

/// Consumed by the actual final native authorization owner. It cannot be cloned or
/// converted back to arrival. Drop during verification/replay cancels the pending request.
pub struct CompletingPhysicalRequest {
    pub(crate) binding: Arc<RequestBinding>,
    cancel_on_drop: bool,
}
impl CompletingPhysicalRequest {
    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }

    /// Complete only a canonical core route explicitly declared unauthenticated. The actual
    /// publication gate still decides which generation owns this operation; no plane class
    /// or absent credential can enter this path.
    pub fn complete_public(mut self) -> Result<PhysicalPublicExecution, ArrivalRefusal> {
        if !matches!(
            self.binding.route.target(),
            RouteTarget::Core(RouteAuth::None)
        ) {
            return Err(ArrivalRefusal::Class);
        }
        self.binding.check_live()?;
        let lease = self
            .binding
            .handle
            .admit_current(self.binding.app(), self.binding.invocation(), |_| {
                Ok::<(), std::convert::Infallible>(())
            })
            .map_err(|_| ArrivalRefusal::Binding(BindError::Generation))?;
        {
            let mut phase = self
                .binding
                .state
                .phase
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *phase != Phase::Completing {
                return Err(ArrivalRefusal::Cancelled);
            }
            if self.binding.deadline.is_some_and(|at| {
                busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns()) >= at
            }) {
                return Err(ArrivalRefusal::Deadline);
            }
            *phase = Phase::Executing {
                deadline: self.binding.deadline,
            };
        }
        self.cancel_on_drop = false;
        Ok(PhysicalPublicExecution {
            binding: self.binding.clone(),
            lease,
        })
    }

    fn check_admin_route(&self) -> Result<(), ArrivalRefusal> {
        if self.binding.request.class() != AdmissionClass::Operator
            || !matches!(
                self.binding.route.target(),
                RouteTarget::Core(RouteAuth::Admin)
            )
        {
            return Err(ArrivalRefusal::Class);
        }
        self.binding.check_live()
    }

    /// HTTP extensions can clone custody, but can extract this completion right only once.
    pub fn into_admin(self) -> Result<AdminPhysicalRequest, ArrivalRefusal> {
        self.check_admin_route()?;
        Ok(AdminPhysicalRequest {
            binding: self.binding.clone(),
            pending: Arc::new(Mutex::new(AdminCarrierState::Pending(self))),
        })
    }

    /// Join the existing final operator proof without another verifier or replay call.
    pub fn complete_admin(
        mut self,
        admission: Arc<ExecutionAdmission>,
    ) -> Result<PhysicalAdminExecution, ArrivalRefusal> {
        self.check_admin_route()?;
        let (lease, prepared) = admission.native().ok_or(ArrivalRefusal::ForeignInput)?;
        let (handle, cx) = admission
            .native_origin()
            .ok_or(ArrivalRefusal::ForeignInput)?;
        let original = self
            .binding
            .snapshot()
            .map_err(|_| ArrivalRefusal::Capacity)?;
        if !Arc::ptr_eq(handle, self.binding.handle())
            || !Arc::ptr_eq(lease.generation(), self.binding.app())
            || lease.invocation() != self.binding.invocation()
            || cx.request_id != self.binding.invocation().request_id().get()
            || !Arc::ptr_eq(&original, prepared.request())
        {
            return Err(ArrivalRefusal::ForeignInput);
        }
        let deadline = self
            .binding
            .deadline
            .map_or(cx.deadline, |at| at.min(cx.deadline));
        {
            let mut phase = self
                .binding
                .state
                .phase
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *phase != Phase::Completing {
                return Err(ArrivalRefusal::Cancelled);
            }
            if busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns()) >= deadline {
                return Err(ArrivalRefusal::Deadline);
            }
            *phase = Phase::Executing {
                deadline: Some(deadline),
            };
        }
        self.cancel_on_drop = false;
        Ok(PhysicalAdminExecution {
            binding: self.binding.clone(),
            admission,
        })
    }

    /// Join the real final data policy result to this exact physical arrival once.
    pub fn complete(
        mut self,
        authorization: DataAuthorization,
    ) -> Result<AuthorizedPhysicalData, ArrivalRefusal> {
        if !Arc::ptr_eq(&self.binding, authorization.binding()) {
            return Err(ArrivalRefusal::ForeignInput);
        }
        if !Arc::ptr_eq(&self.binding, authorization.preparation().binding()) {
            return Err(ArrivalRefusal::ForeignInput);
        }
        {
            let mut phase = self
                .binding
                .state
                .phase
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *phase != Phase::Completing {
                return Err(ArrivalRefusal::Cancelled);
            }
            if *self
                .binding
                .state
                .preparation
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                != PreparationState::Authorized
            {
                return Err(ArrivalRefusal::Cancelled);
            }
            if self.binding.deadline.is_some_and(|at| {
                busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns()) >= at
            }) {
                return Err(ArrivalRefusal::Deadline);
            }
            *phase = Phase::Admitted;
        }
        self.binding.watch_revocation(
            authorization.key(),
            authorization.standing_until(),
            authorization.delegate(),
        );
        self.cancel_on_drop = false;
        Ok(AuthorizedPhysicalData {
            authorization,
            physical: PhysicalExecutionOwner {
                binding: self.binding.clone(),
            },
        })
    }
}
impl Drop for CompletingPhysicalRequest {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.binding.state.cancel();
        }
    }
}

/// Cloneable transport for the single pending operator right in HTTP extensions.
#[derive(Clone)]
pub struct AdminPhysicalRequest {
    binding: Arc<RequestBinding>,
    pending: Arc<Mutex<AdminCarrierState>>,
}
enum AdminCarrierState {
    Pending(CompletingPhysicalRequest),
    Taken,
    Refused(PhysicalRefusal),
    Spent,
}

/// A denial reuses its original Admin extension allocation, with one final extraction.
#[derive(Clone)]
pub struct PhysicalRefusalCarrier {
    original: AdminPhysicalRequest,
}
impl PhysicalRefusalCarrier {
    pub fn take(&self) -> Result<PhysicalRefusal, ArrivalRefusal> {
        let mut state = self
            .original
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match std::mem::replace(&mut *state, AdminCarrierState::Spent) {
            AdminCarrierState::Refused(refusal) => Ok(refusal),
            other => {
                *state = other;
                Err(ArrivalRefusal::ForeignInput)
            }
        }
    }
}
impl AdminPhysicalRequest {
    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }
    pub fn take(&self) -> Result<CompletingPhysicalRequest, ArrivalRefusal> {
        let request = {
            let mut state = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut *state, AdminCarrierState::Taken) {
                AdminCarrierState::Pending(request) => request,
                other => {
                    *state = other;
                    return Err(ArrivalRefusal::ForeignInput);
                }
            }
        };
        request.check_admin_route()?;
        Ok(request)
    }

    pub fn retain_refusal(
        self,
        refusal: PhysicalRefusal,
    ) -> Result<PhysicalRefusalCarrier, ArrivalRefusal> {
        if !Arc::ptr_eq(&self.binding, refusal.binding()) {
            return Err(ArrivalRefusal::ForeignInput);
        }
        {
            let mut state = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if !matches!(*state, AdminCarrierState::Taken) {
                return Err(ArrivalRefusal::ForeignInput);
            }
            *state = AdminCarrierState::Refused(refusal);
        }
        Ok(PhysicalRefusalCarrier { original: self })
    }
}

/// A native admin request the kernel's admin middleware refused, on its way back to root.
///
/// The middleware takes the request's pending physical owner before it judges the credential. On
/// a refusal it has no admin unit to record the refusal under, and a refusal is output authority
/// only once it is recorded ([`CompletingPhysicalRequest::refuse_admin`]). So the unspent owner
/// and its carrier ride the refusing answer's extensions in this cell; root records the refusal
/// as the request's own unit and then makes it the answer's authority. Dropped untaken, the owner
/// cancels its request as it always did.
#[derive(Clone, Default)]
pub struct AdminDenialReturn {
    held: Arc<Mutex<Option<(CompletingPhysicalRequest, AdminPhysicalRequest)>>>,
}
impl AdminDenialReturn {
    /// The unspent owner and its carrier, once.
    pub fn take(&self) -> Option<(CompletingPhysicalRequest, AdminPhysicalRequest)> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Put this cell in `response`'s extensions if it holds a refused request's owner.
    pub(crate) fn ride(&self, response: &mut axum::response::Response) {
        let holds = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        if holds {
            response.extensions_mut().insert(self.clone());
        }
    }
}

/// The admin middleware's hold on a native request's pending owner. It reads as the
/// `Option<CompletingPhysicalRequest>` it holds. Dropped with the owner still unspent (every
/// refusing return of the middleware), it moves owner and carrier into its [`AdminDenialReturn`]
/// instead of dropping, and so cancelling, the request. A request that carries no pending owner (every
/// request that is not a native admin one) has no return cell: nothing is allocated for it.
pub(crate) struct HeldAdminPending {
    pending: Option<CompletingPhysicalRequest>,
    carrier: Option<AdminPhysicalRequest>,
    back: Option<AdminDenialReturn>,
}
impl HeldAdminPending {
    /// Take the pending owner out of `carrier`, if the request carries one, with the cell an
    /// unspent owner returns in.
    pub(crate) fn take_from(
        carrier: Option<AdminPhysicalRequest>,
    ) -> Result<(Self, Option<AdminDenialReturn>), ArrivalRefusal> {
        let pending = carrier
            .as_ref()
            .map(AdminPhysicalRequest::take)
            .transpose()?;
        let back = pending.as_ref().map(|_| AdminDenialReturn::default());
        Ok((
            Self {
                pending,
                carrier,
                back: back.clone(),
            },
            back,
        ))
    }
}
impl std::ops::Deref for HeldAdminPending {
    type Target = Option<CompletingPhysicalRequest>;
    fn deref(&self) -> &Self::Target {
        &self.pending
    }
}
impl std::ops::DerefMut for HeldAdminPending {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.pending
    }
}
impl Drop for HeldAdminPending {
    fn drop(&mut self) {
        if let (Some(pending), Some(carrier), Some(back)) =
            (self.pending.take(), self.carrier.take(), self.back.as_ref())
        {
            *back.held.lock().unwrap_or_else(PoisonError::into_inner) = Some((pending, carrier));
        }
    }
}

/// Actual operator execution custody. Keep an Arc of this owner through handler/response work;
/// retaining only the projected auth proof does not retain physical execution authority.
pub struct PhysicalAdminExecution {
    binding: Arc<RequestBinding>,
    admission: Arc<ExecutionAdmission>,
}
impl PhysicalAdminExecution {
    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }
    pub fn admission(&self) -> &Arc<ExecutionAdmission> {
        &self.admission
    }
    pub fn check_executing(&self) -> Result<(), ArrivalRefusal> {
        self.binding.check_executing()
    }
}
impl Drop for PhysicalAdminExecution {
    fn drop(&mut self) {
        self.binding.state.cancel();
    }
}

/// A public core operation's actual physical/publication custody; no principal or plane proof.
pub struct PhysicalPublicExecution {
    binding: Arc<RequestBinding>,
    lease: AdmissionLease,
}
impl PhysicalPublicExecution {
    /// Execute only the original public core request against its retained prepared generation.
    /// No caller-supplied URI, router or replacement request can borrow this execution right.
    pub async fn http_response(&self) -> Result<axum::response::Response, ArrivalRefusal> {
        use tower::ServiceExt;
        self.check_executing()?;
        let snapshot = self
            .binding
            .snapshot()
            .map_err(|_| ArrivalRefusal::Capacity)?;
        let mut request = super::http_projection::HttpProjection::from_snapshot(snapshot.clone())
            .map_err(|_| ArrivalRefusal::Capacity)?
            .into_request(axum::body::Body::from(snapshot.body_bytes()));
        request.extensions_mut().insert(self.binding.app.clone());
        request.extensions_mut().insert(snapshot);
        Ok(self
            .binding
            .prepared_router()
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {}))
    }

    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }
    pub fn lease(&self) -> &AdmissionLease {
        &self.lease
    }
    pub fn check_executing(&self) -> Result<(), ArrivalRefusal> {
        self.binding.check_executing()
    }
}
impl Drop for PhysicalPublicExecution {
    fn drop(&mut self) {
        self.binding.state.cancel();
    }
}

/// Move-only handoff to native allocation. Neither component is publicly constructible.
pub struct AuthorizedPhysicalData {
    authorization: DataAuthorization,
    physical: PhysicalExecutionOwner,
}
impl AuthorizedPhysicalData {
    pub fn binding(&self) -> &Arc<RequestBinding> {
        self.physical.binding()
    }
    pub(crate) fn into_parts(self) -> (DataAuthorization, PhysicalExecutionOwner) {
        (self.authorization, self.physical)
    }
}

/// Retained by final native data execution through its effects. Dropping the owner closes
/// the same state read by the effect gate, even if other code retains input projections.
pub struct PhysicalExecutionOwner {
    binding: Arc<RequestBinding>,
}
impl PhysicalExecutionOwner {
    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }

    /// Start once with the exact final allocation/money proof. Reset and this transition
    /// arbitrate under one lock; a reset that wins cannot be followed by execution.
    pub fn start_execution(
        &self,
        admission: &DataExecutionAdmission,
    ) -> Result<(), ArrivalRefusal> {
        if !Arc::ptr_eq(&self.binding, admission.binding()) {
            return Err(ArrivalRefusal::ForeignInput);
        }
        let mut phase = self
            .binding
            .state
            .phase
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *phase != Phase::Admitted {
            return Err(ArrivalRefusal::Cancelled);
        }
        if self.binding.deadline.is_some_and(|at| {
            busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns()) >= at
        }) {
            return Err(ArrivalRefusal::Deadline);
        }
        *phase = Phase::Executing {
            deadline: self.binding.deadline,
        };
        Ok(())
    }
}
impl Drop for PhysicalExecutionOwner {
    fn drop(&mut self) {
        self.binding.state.cancel();
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "fixtures")]
#[path = "../tests/native_physical_admission.rs"]
pub(crate) mod tests;
