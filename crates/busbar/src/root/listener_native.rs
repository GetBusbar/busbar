// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native listener ownership over the selected TransportPort and canonical physical routes.

use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::secure::SecureVec;
use busbar_contract::transport::wire::SecuredIo;
use busbar_core_connector::framed_stream::session::{Inbound, TransportConn};
use busbar_core_connector::raw_progress::{self, SessionIo, TcpCarrier};
use busbar_core_connector::response_delivery::DeliveryLedger;
use busbar_core_connector::tls::{Secured, Security};
use busbar_kernel::inbound::native::{
    AcceptedConnection, ArrivalRefusal, CompletingPhysicalRequest, PhysicalConnection,
    PhysicalListener, PhysicalRequest, StreamOwner,
};
use busbar_kernel::inbound::{Fields, Head};
use busbar_kernel::limits::process_admission::{
    AdmissionClass, ByteCredit, ProcessAdmission, RequestLease,
};
use busbar_plugin_sdk::records::{tag, Records};
use busbar_ports::transport::{ConnIn, TransportPort};

#[path = "listener_native_answer.rs"]
mod answer;
#[path = "listener_native_corekey.rs"]
mod corekey;
#[path = "listener_native_data.rs"]
mod data;
#[path = "listener_native_delivery.rs"]
mod delivery;
#[path = "listener_native_dispatch.rs"]
mod dispatch;
#[path = "listener_native_handover.rs"]
mod handover;
#[path = "listener_native_response.rs"]
mod response;
#[path = "listener_native_serve.rs"]
mod serving;
#[path = "listener_native_unbilled.rs"]
mod unbilled;
#[path = "listener_native_unrouted.rs"]
mod unrouted;
#[path = "listener_native_upgrade.rs"]
mod upgrade;
pub(crate) use delivery::RegisteredDelivery;
pub(crate) use serving::{serve_admitted, NativeCarrierRetired};

pub(crate) type SelectNativeSlot = Arc<
    dyn Fn(&busbar_kernel::state::App, &str) -> Option<Arc<super::min3_physical::NativeSlot>>
        + Send
        + Sync,
>;

/// Whether a request's head can be verified at all: `true` when its route requires a credential
/// and the head presents none its chain could read. Such a request is answered on its head; the
/// screen judges nothing else, and a head that presents any credential is verified by the chain
/// as before.
pub(crate) type HeadScreen =
    Arc<dyn Fn(&busbar_kernel::inbound::native::RequestBinding) -> bool + Send + Sync>;

/// The most body bytes a request on this route may bring, where its route states a bound of its
/// own (a signed route: `NativeSignedRoute::bound`). `None`: the listener's cap alone.
pub(crate) type BodyBound =
    Arc<dyn Fn(&busbar_kernel::inbound::native::RequestBinding) -> Option<usize> + Send + Sync>;

pub(crate) struct NativeLimits {
    pub(crate) max_connections: usize,
    pub(crate) body_bytes: usize,
    pub(crate) stall_ms: Option<u32>,
    pub(crate) handshake_timeout: Duration,
    pub(crate) request_timeout: Duration,
    pub(crate) write_timeout: Duration,
    pub(crate) drain_grace: Duration,
}

/// The selected native supplier and physical authority are captured together before accepting IO.
pub(crate) struct NativeListener {
    slot: Box<str>,
    port: Arc<dyn TransportPort>,
    physical: PhysicalListener,
    budget: Arc<ProcessAdmission>,
    class: AdmissionClass,
    limits: NativeLimits,
    select: SelectNativeSlot,
    admin: Option<axum::Router>,
}

pub(crate) struct OpenedConnection {
    pub(crate) ingress: NativeIngress,
    pub(crate) conn: TransportConn,
    /// When the connection's first request head is due (`limits.request_body_read_timeout_secs`
    /// after it was opened): until a head arrives, the connection is held to this one deadline.
    pub(crate) first_head_due: Instant,
    pub(crate) io: SessionIo,
    pub(crate) progress: Arc<dyn busbar_contract::response_delivery::CarrierProgressReader>,
    pub(crate) delivery: DeliveryLedger,
}

/// What admits a native listener's requests: the process budget and the class they are counted under.
pub(crate) struct NativeAdmission {
    pub(crate) budget: Arc<ProcessAdmission>,
    pub(crate) class: AdmissionClass,
}

impl NativeListener {
    pub(crate) fn new(
        handle: Arc<busbar_kernel::state::AppHandle>,
        slot: Box<str>,
        port: Arc<dyn TransportPort>,
        admission: NativeAdmission,
        select: SelectNativeSlot,
        limits: NativeLimits,
        admin: Option<axum::Router>,
    ) -> Result<Self, InputError> {
        use busbar_plugin_sdk::transport::{FB_DATAGRAM, FB_SERVER};
        let NativeAdmission { budget, class } = admission;
        if !port
            .listener_slots()
            .iter()
            .any(|name| name.as_ref() == slot.as_ref())
            || port.facts() & FB_SERVER != FB_SERVER
            || port.facts() & FB_DATAGRAM != 0
            || limits.max_connections == 0
        {
            return Err(InputError::Invalid);
        }
        let select_physical = select.clone();
        let physical = PhysicalListener::new(
            handle,
            slot.clone(),
            port.clone(),
            class,
            Arc::new(move |app, slot| {
                select_physical(app, slot).map(|selected| selected.prepared().clone())
            }),
        )
        .map_err(|error| InputError::Arrival(ArrivalRefusal::Binding(error)))?;
        Ok(Self {
            slot,
            port,
            physical,
            budget,
            class,
            limits,
            select,
            admin,
        })
    }

    /// The screen every connection of this listener judges its heads with.
    fn head_screen(&self) -> HeadScreen {
        let (select, slot) = (self.select.clone(), self.slot.clone());
        Arc::new(move |binding| {
            if !matches!(
                binding.route().target(),
                busbar_kernel::inbound::native::RouteTarget::Plane(_)
            ) {
                return false;
            }
            let Some(slot) = select(binding.app(), &slot) else {
                return false;
            };
            let Ok(route) = slot.data_for(binding) else {
                return false;
            };
            route.requires_credential() && !answer::presented(binding, route.withheld())
        })
    }

    /// The body bound every connection of this listener holds a signed route's request to: the
    /// route's own (its verifier's), so a longer body is refused unread at that bound and never
    /// buffered up to the listener's cap first.
    fn body_bound(&self) -> BodyBound {
        let (select, slot) = (self.select.clone(), self.slot.clone());
        Arc::new(move |binding| {
            let slot = select(binding.app(), &slot)?;
            let route = slot.signed_for(binding).ok()?;
            Some(usize::try_from(route.bound()).unwrap_or(usize::MAX))
        })
    }

    /// Observe the actual unbuffered socket before security wrapping and preserve its trusted
    /// storage origin through the handshake, callback copies and physical request facts.
    pub(crate) async fn accepted(
        &self,
        stream: tokio::net::TcpStream,
        security: Option<&Security<TcpCarrier>>,
        accepted_at: Instant,
    ) -> Result<OpenedConnection, InputError> {
        let Some(security) = security else {
            return self.plain(stream, accepted_at);
        };
        let peer = Address::capture(stream.peer_addr().map_err(InputError::Io)?)?;
        let local = Address::capture(stream.local_addr().map_err(InputError::Io)?)?;
        // A TLS peer speaks first (its ClientHello): nothing of the handshake (the connection's
        // storage account, the rustls session and its buffers) is made until its first byte
        // arrives, inside the same handshake bound a silent peer was always held to. The byte is
        // peeked, not the socket's readiness awaited: readiness may be reported before any byte
        // (tokio starts an accepted socket as readable), and a peek waits past it to the byte.
        let handshake_due = accepted_at
            .checked_add(self.limits.handshake_timeout)
            .ok_or(InputError::Capacity)?;
        let handshake_due = tokio::time::Instant::from_std(handshake_due);
        if tokio::time::Instant::now() >= handshake_due {
            return Err(InputError::Io(std::io::ErrorKind::TimedOut.into()));
        }
        let mut secured = tokio::time::timeout_at(handshake_due, async {
            stream.peek(&mut [0_u8; 1]).await?;
            security.wrap(self.raw(stream)).await
        })
        .await
        .map_err(|_| InputError::Io(std::io::ErrorKind::TimedOut.into()))?
        .map_err(InputError::Io)?;
        // The first head is still due from handshake completion. Until the next readable
        // record, retain only the funded TLS stream, not a transport, ingress or supervisor.
        // rustls may already hold plaintext from the handshake's final socket read.
        let opened = Instant::now();
        let due = opened
            .checked_add(self.limits.request_timeout)
            .ok_or(InputError::Capacity)?;
        tokio::time::timeout_at(tokio::time::Instant::from_std(due), secured.io.readable())
            .await
            .map_err(|_| {
                InputError::Delivery(busbar_contract::response_delivery::ResponseStop::Deadline)
            })?
            .map_err(InputError::Io)?;
        self.open(secured, peer.as_str(), local.as_str(), opened)
    }

    /// A plain peer's first byte, awaited before anything of its connection is made: until it
    /// arrives the connection holds its socket and this wait, not its storage account, transport
    /// session, ingress or supervisor (as a TLS peer holds nothing of its handshake before its
    /// ClientHello). `opened` is the connection's one opening reading, taken at accept: a peer that
    /// sends nothing is closed when its first head falls due (`opened` plus the request bound), as
    /// the supervisor would close it. `Ok(false)`: the listener stopped first, and the connection
    /// ends as a drained one does, having sent and been sent nothing.
    pub(crate) async fn first_byte(
        &self,
        stream: &tokio::net::TcpStream,
        opened: Instant,
        stopped: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<bool, InputError> {
        let due = opened
            .checked_add(self.limits.request_timeout)
            .ok_or(InputError::Capacity)?;
        let due = tokio::time::Instant::from_std(due);
        if tokio::time::Instant::now() >= due {
            return Err(InputError::Delivery(
                busbar_contract::response_delivery::ResponseStop::Deadline,
            ));
        }
        let mut due = std::pin::pin!(tokio::time::sleep_until(due));
        // The byte is peeked (left for the session to read), not readiness awaited: readiness can
        // be reported before the peer sent anything, and a peek waits past it to the byte.
        let mut probe = [0_u8; 1];
        loop {
            if *stopped.borrow() {
                return Ok(false);
            }
            tokio::select! {
                biased;
                () = due.as_mut() => {
                    return Err(InputError::Delivery(
                        busbar_contract::response_delivery::ResponseStop::Deadline,
                    ));
                },
                peeked = stream.peek(&mut probe) => {
                    return peeked.map(|_| true).map_err(InputError::Io);
                },
                changed = stopped.changed() => {
                    if changed.is_err() {
                        return Ok(false);
                    }
                },
            }
        }
    }

    /// The plain connection, opened at `opened` (its accept): the socket under its storage account,
    /// observed unbuffered.
    pub(crate) fn plain(
        &self,
        stream: tokio::net::TcpStream,
        opened: Instant,
    ) -> Result<OpenedConnection, InputError> {
        let peer = Address::capture(stream.peer_addr().map_err(InputError::Io)?)?;
        let local = Address::capture(stream.local_addr().map_err(InputError::Io)?)?;
        self.open(
            Secured::plain(self.raw(stream)),
            peer.as_str(),
            local.as_str(),
            opened,
        )
    }

    /// The accepted socket under the connection's own storage account, observed unbuffered.
    fn raw(
        &self,
        stream: tokio::net::TcpStream,
    ) -> busbar_contract::transport::ConnectionIo<TcpCarrier> {
        raw_progress::connection(
            raw_progress::tcp(stream),
            self.budget.connection_storage(self.class),
        )
    }

    fn open(
        &self,
        mut io: SecuredIo<Secured<TcpCarrier>>,
        peer: &str,
        local: &str,
        opened: Instant,
    ) -> Result<OpenedConnection, InputError> {
        let alpn = io.tls_handshake.as_ref().and_then(|info| info.alpn());
        let alpn = alpn
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| InputError::Invalid)?;
        if alpn.is_some_and(|protocol| {
            !self
                .port
                .alpn(busbar_plugin_sdk::transport::ROLE_SERVER)
                .iter()
                .any(|offered| offered.as_ref() == protocol)
        }) {
            return Err(InputError::Invalid);
        }
        let sni = io
            .tls_handshake
            .as_ref()
            .and_then(|info| info.server_name())
            .unwrap_or("");
        // The wrap's charged certificate moves into the facts; the transport is lent it there.
        let facts = AcceptedConnection::capture_secured(
            io.tls_handshake.as_ref(),
            std::mem::take(&mut io.peer_certificate),
            &io.storage,
            peer,
            local,
        )
        .map_err(|_| InputError::Capacity)?;
        let ingress = NativeIngress::new(
            self.physical.connect(facts),
            self.budget.clone(),
            self.class,
            self.limits.body_bytes,
            Some(self.head_screen()),
            Some(self.body_bound()),
        );
        // Empty: its arrays and its wake cell are made with the first response (allocation ruling).
        let delivery = DeliveryLedger::default();
        // `opened`, the connection's one opening reading: the transport's clock starts at it, and
        // the first head is due by it plus the request bound (a connection that sends nothing is
        // closed then).
        let first_head_due = opened
            .checked_add(self.limits.request_timeout)
            .ok_or(InputError::Capacity)?;
        let conn = TransportConn::begin(
            self.port.clone(),
            &ConnIn {
                role: busbar_plugin_sdk::transport::ROLE_SERVER,
                flags: busbar_plugin_sdk::transport::CONN_ACCEPT,
                alpn: alpn.unwrap_or(""),
                sni,
                peer,
                local,
                tls_peer_cert: ingress.connection.facts().peer_certificate(),
                leftover: &[],
                head: &[],
                local_fingerprint: "",
                // The host clock the plugin's Host::mono_ns and WAKE_AT are stated on.
                mono_ns: busbar_plugin_sdk::host_side::host_vt::vt::mono(),
            },
            self.limits.stall_ms,
            opened,
            io.storage.clone(),
        )
        .map_err(InputError::Transport)?;
        let progress = io.progress.clone();
        Ok(OpenedConnection {
            ingress,
            conn,
            first_head_due,
            io: raw_progress::session(io),
            progress,
            delivery,
        })
    }
}

// SocketAddr formatting has a fixed maximum extent; avoid an uncharged temporary String.
struct Address {
    bytes: [u8; 64],
    len: usize,
}
impl Address {
    fn capture(address: std::net::SocketAddr) -> Result<Self, InputError> {
        use std::fmt::Write;
        let mut value = Self {
            bytes: [0; 64],
            len: 0,
        };
        write!(&mut value, "{address}").map_err(|_| InputError::Invalid)?;
        Ok(value)
    }
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("SocketAddr is ASCII")
    }
}
impl std::fmt::Write for Address {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        let end = self
            .len
            .checked_add(value.len())
            .filter(|end| *end <= self.bytes.len())
            .ok_or(std::fmt::Error)?;
        self.bytes[self.len..end].copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }
}

const PLAINTEXT_WINDOW: usize = 256 * 1024;

#[derive(Debug)]
pub(crate) enum InputError {
    Invalid,
    Capacity,
    TooLarge,
    /// The head the transport decoded is past core's head caps ([`MAX_HEAD_BYTES`],
    /// [`MAX_HEAD_FIELDS`], [`MAX_REQUEST_TARGET_BYTES`]): refused before anything is charged or
    /// copied. A transport answers an oversize head itself; one past these caps reaching core is
    /// the transport's breach, so the connection stops, as on [`Self::Invalid`].
    HeadTooLarge,
    /// The request carried trailers: refused 400 (the snapshot has no trailer authority field,
    /// and a trailer is never reinterpreted as a head field).
    Trailers,
    Arrival(ArrivalRefusal),
    Io(std::io::Error),
    Transport(busbar_core_connector::framed_stream::session::Ended),
    Body(axum::Error),
    FinalIntent(super::durability::response_intent::FinalIntentError),
    Delivery(busbar_contract::response_delivery::ResponseStop),
    /// The unit's one audit line was refused at its terminal stage (the journal took no line): its
    /// finish failed. Its money and line custody stay on the Node entry for the Node pulse.
    TerminalStage,
    /// The request could not pay for its credential lines (CRED-ONCE): it ends with no answer, and
    /// its connection counts it once in its core's refusal counts (`credential_budget`).
    UnpaidCredentials,
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid native listener input"),
            Self::Capacity => f.write_str("native listener capacity exhausted"),
            Self::TooLarge => f.write_str("native request exceeds its body limit"),
            Self::HeadTooLarge => f.write_str("native request head exceeds its caps"),
            Self::Trailers => f.write_str("native request carried trailers"),
            Self::Arrival(reason) => write!(f, "native physical arrival refused: {reason:?}"),
            Self::Io(error) => write!(f, "native carrier failed: {error}"),
            Self::Transport(reason) => write!(f, "native transport ended: {reason:?}"),
            Self::Body(error) => write!(f, "native response body failed: {error}"),
            Self::FinalIntent(error) => write!(f, "native response intent failed: {error}"),
            Self::Delivery(reason) => write!(f, "native response delivery stopped: {reason:?}"),
            Self::TerminalStage => f.write_str("native unit terminal stage refused"),
            Self::UnpaidCredentials => {
                f.write_str("native request could not pay for its credential lines")
            }
        }
    }
}
impl std::error::Error for InputError {}

impl InputError {
    /// The row of the refusal table an input failure is answered by, where it is the request's
    /// own doing: a full gateway (row 1), a body over the cap (row 6), request trailers (row 8).
    /// `None`: the connection's failure, or the engine's; there is no client to answer. The
    /// supervisor answers a row on the request's own stream and keeps the connection (an
    /// HTTP/2 connection's other requests are untouched); it stops the connection only on `None`.
    pub(crate) fn refusal(&self) -> Option<busbar_kernel::auth::admission_table::Refusal> {
        use busbar_kernel::auth::admission_table::Refusal;
        match self {
            Self::Capacity => Some(Refusal::GatewayFull),
            Self::TooLarge => Some(Refusal::BodyTooLarge),
            Self::Trailers => Some(Refusal::Trailers),
            Self::Invalid
            | Self::HeadTooLarge
            | Self::Arrival(_)
            | Self::Io(_)
            | Self::Transport(_)
            | Self::Body(_)
            | Self::FinalIntent(_)
            | Self::UnpaidCredentials
            | Self::Delivery(_)
            | Self::TerminalStage => None,
        }
    }
}

impl From<ArrivalRefusal> for InputError {
    fn from(error: ArrivalRefusal) -> Self {
        Self::Arrival(error)
    }
}

struct InputSlot {
    stream: u64,
    deadline: Option<Instant>,
    body_started: tokio::time::Instant,
    body_deadline: Instant,
    pending: Option<PhysicalRequest>,
    body: Option<InputBody>,
    // The same owner also accompanies completion. A reset can still reach it after input EOS.
    owner: Arc<StreamOwner>,
    node: Option<crate::root::plane_node::NativeNodeHandle>,
    carrier_reported: bool,
    /// The request's own input refused it (a body over the cap, request trailers): the rest of
    /// its body is discarded unbuffered, and at its end the request is answered with this row
    /// instead of being served. The connection, and its other requests, are untouched.
    refused: Option<busbar_kernel::auth::admission_table::Refusal>,
    /// The request was answered on its head ([`HeadScreen`]): its input was completed empty,
    /// and whatever body its client still sends is discarded as it arrives.
    answered_at_head: bool,
}
impl InputSlot {
    fn next_deadline(&self) -> Option<Instant> {
        if self.pending.is_some() {
            Some(
                self.deadline
                    .map_or(self.body_deadline, |at| at.min(self.body_deadline)),
            )
        } else {
            // MEDIA-OWNED: a call whose life is its media session's is past its
            // request: its deadline no longer bounds it (a cancel still ends it).
            self.deadline.filter(|_| !self.owner.media_owned())
        }
    }
    fn body_bounds_exceeded(&self) -> bool {
        let elapsed = u64::try_from(self.body_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let bytes = self.body.as_ref().map_or(0, |body| body.bytes.len() as u64);
        crate::root::listener::check_body_bounds(0, elapsed, bytes).is_some()
    }
}

/// PLACE (PT1, the sustained-load 503): THE SLOT IS ITS UNIT'S CARRIER GUARD. A unit's admission
/// place goes back when its terminal is elected and its carrier is retired
/// (`plane_node::NativeNodeHandle`: `end_flight`). The carrier's half is this slot's receipt: the
/// supervisor sends it for every slot holding the unit's node handle once its driver is done; a
/// slot let go before that sends it here, once. That is a slot retired after its writer and input
/// lifecycle retired ([`NativeIngress::retire`]), and every slot of a supervisor dropped before its
/// driver was done (a panic outside its in-place catch, its task aborted or dropped at a runtime's
/// end), whose driver and writer go with it. Without it the place and the book entry were held for
/// ever. A receipt already sent is not sent again (`carrier_reported`), and the entry keeps the
/// first it holds, so the place goes back once. No await, no store; the entry's own lock only,
/// as the supervisor's loop takes it.
impl Drop for InputSlot {
    fn drop(&mut self) {
        if std::mem::replace(&mut self.carrier_reported, true) {
            return;
        }
        let Some(handle) = self.node.take() else {
            return;
        };
        if let Err(error) = handle.carrier_retired(NativeCarrierRetired::of_dropped_slot(
            Arc::clone(&self.owner),
        )) {
            // The entry is gone (a delivered unit may have retired whole before its slot) or is
            // another call's: it holds nothing of this slot's, so this is no failure.
            tracing::debug!(
                stream = self.stream,
                error = %error,
                "a dropped connection slot found no unit entry to retire its carrier on"
            );
        }
    }
}

pub(crate) struct ReadyInput {
    pub(crate) request: CompletingPhysicalRequest,
    pub(crate) owner: Arc<StreamOwner>,
    /// The request's own input refused it ([`InputError::refusal`]): dispatch verifies the caller
    /// as for any request, then answers this row. `None`: serve it.
    pub(crate) refused: Option<busbar_kernel::auth::admission_table::Refusal>,
}

/// The actual native stream event consumer. EOF completes input only; the physical owner stays
/// in this connection until the response lifecycle retires, or the real connection is dropped.
///
/// Its input slots start empty and grow with the requests (allocation ruling): no fixed capacity
/// and no refusal of its own. What bounds them is each head's own admission (`try_enter`).
pub(crate) struct NativeIngress {
    connection: PhysicalConnection,
    budget: Arc<ProcessAdmission>,
    class: AdmissionClass,
    slots: Vec<InputSlot>,
    last_head: u64,
    body_limit: usize,
    /// Whether a head can be verified at all ([`HeadScreen`]). `None`: every head is taken whole.
    screen: Option<HeadScreen>,
    /// A route's own body bound under the listener's cap ([`BodyBound`]). `None`: the cap alone.
    bound: Option<BodyBound>,
}

impl NativeIngress {
    pub(crate) fn new(
        connection: PhysicalConnection,
        budget: Arc<ProcessAdmission>,
        class: AdmissionClass,
        body_limit: usize,
        screen: Option<HeadScreen>,
        bound: Option<BodyBound>,
    ) -> Self {
        Self {
            connection,
            budget,
            class,
            slots: Vec::new(),
            last_head: 0,
            body_limit,
            screen,
            bound,
        }
    }

    /// The body limit of `binding`'s request: the listener's cap, or its route's own bound where
    /// that is lower.
    /// Takes the two fields it reads, not `&self`, so it can be called while a slot is borrowed.
    fn body_limit_of(
        body_limit: usize,
        bound: Option<&BodyBound>,
        binding: &busbar_kernel::inbound::native::RequestBinding,
    ) -> usize {
        let limit = binding
            .app()
            .limits
            .as_ref()
            .map_or(body_limit, |limits| limits.request_body_max_bytes);
        bound
            .and_then(|bound| bound(binding))
            .map_or(limit, |route| route.min(limit))
    }

    pub(crate) fn accept(
        &mut self,
        input: Inbound,
        arrival: Option<busbar_kernel::inbound::native::Arrival>,
    ) -> Result<Option<ReadyInput>, InputError> {
        match input {
            Inbound::Head {
                stream,
                end_stream,
                head,
            } => {
                let body_started = tokio::time::Instant::now();
                let total_deadline = Instant::now()
                    .checked_add(crate::root::listener::total_body_deadline())
                    .ok_or(InputError::Capacity)?;
                // Host stream identities are monotone and never recycled, including refused heads.
                if stream <= self.last_head {
                    return Err(InputError::Invalid);
                }
                self.last_head = stream;
                // A full gateway answers (refusal row 1): the head is taken under a lease that
                // holds no place in the process count and room for one head only, the request is
                // answered 503 on its own stream, and the connection and its other requests go on.
                // Held audit evidence past its byte bound is backpressure too (PERF-1-AUDIT C.2,
                // I4): a new unit is refused before it acts, so no unit row is ever dropped.
                let entered = if busbar_kernel::audit::auditlog::audit_backpressured() {
                    Err(())
                } else {
                    self.budget.try_enter(self.class).map_err(|_| ())
                };
                let (request, shed) = match entered {
                    Ok(request) => (request, false),
                    Err(()) => (
                        self.budget
                            .shed_lease(self.class)
                            .map_err(|_| InputError::Capacity)?,
                        true,
                    ),
                };
                let DecodedHead {
                    head: decoded,
                    credit,
                } = decode_head(head.as_slice(), &request)?;
                let (pending, owner) =
                    self.connection
                        .head(stream, decoded, request.clone(), arrival)?;
                // PhysicalRequest now holds its own full head backing reservation.
                drop(credit);
                let body = InputBody::new(&request)?;
                // A head that presents no credential its route could read cannot be verified:
                // it is answered now, on the head, and none of its body is taken into memory.
                let unverifiable = !shed
                    && !end_stream
                    && self
                        .screen
                        .as_ref()
                        .is_some_and(|screen| screen(pending.binding()));
                // A declared length over the cap is refused unread (refusal row 6): the request
                // is completed on its head and its caller judged, so an unverified one still
                // receives the one 401 and a verified one 413; none of the body is buffered.
                let declared_over = !shed && !end_stream && {
                    let binding = pending.binding();
                    let limit = Self::body_limit_of(self.body_limit, self.bound.as_ref(), binding);
                    binding.head().fields.iter().any(|(name, value)| {
                        name.eq_ignore_ascii_case("content-length")
                            && std::str::from_utf8(value)
                                .ok()
                                .and_then(|text| text.trim().parse::<u64>().ok())
                                .is_some_and(|declared| {
                                    u64::try_from(limit).is_ok_and(|limit| declared > limit)
                                })
                    })
                };
                // A head the admin surface serves nothing at is a route miss known now (refusal row 4):
                // it is completed on its head and its caller judged by the operator chain, so a
                // verified operator receives the surface's 404 and an unverified caller the one 401,
                // as on any admin route; none of its body is taken into memory.
                let unserved = !shed && !end_stream && !declared_over && {
                    let binding = pending.binding();
                    matches!(
                        binding.route().target(),
                        busbar_kernel::inbound::native::RouteTarget::Core(
                            busbar_contract::route::RouteAuth::Admin
                        )
                    ) && busbar_core_admin::transport::misses(
                        &binding.app().port_seats,
                        &binding.route().line().route.path,
                        &binding.head().method,
                        &binding.head().target,
                    )
                };
                self.slots.push(InputSlot {
                    stream,
                    deadline: arrival.map(|arrival| arrival.deadline()),
                    body_started,
                    body_deadline: total_deadline,
                    pending: Some(pending),
                    body: Some(body),
                    owner: Arc::new(owner),
                    node: None,
                    carrier_reported: false,
                    refused: if shed {
                        Some(busbar_kernel::auth::admission_table::Refusal::GatewayFull)
                    } else if unverifiable {
                        Some(busbar_kernel::auth::admission_table::Refusal::Unverified {
                            presented: false,
                        })
                    } else if declared_over {
                        Some(busbar_kernel::auth::admission_table::Refusal::BodyTooLarge)
                    } else if unserved {
                        Some(busbar_kernel::auth::admission_table::Refusal::NoRoute)
                    } else {
                        None
                    },
                    answered_at_head: unverifiable || shed || declared_over || unserved,
                });
                if end_stream || unverifiable || shed || declared_over || unserved {
                    self.end(stream).map(Some)
                } else {
                    Ok(None)
                }
            }
            Inbound::Body {
                stream,
                flags,
                bytes,
            } => {
                if flags != 0 {
                    return Err(InputError::Invalid);
                }
                let slot = self
                    .slots
                    .iter_mut()
                    .find(|slot| slot.stream == stream)
                    .ok_or(InputError::Invalid)?;
                if slot.answered_at_head {
                    return Ok(None);
                }
                let pending = slot.pending.as_ref().ok_or(InputError::Invalid)?;
                pending.binding().check_live()?;
                let limit =
                    Self::body_limit_of(self.body_limit, self.bound.as_ref(), pending.binding());
                // A request its own input already refused takes no more of its body into memory.
                if slot.refused.is_some() {
                    return Ok(None);
                }
                let request = pending.binding().request().clone();
                match slot.body.as_mut().ok_or(InputError::Invalid)?.append(
                    &request,
                    bytes.as_slice(),
                    limit,
                ) {
                    Ok(()) => {}
                    // Over the cap: what was read is released now, the rest is discarded as it
                    // arrives, and the request is answered 413 at its end (refusal row 6).
                    Err(InputError::TooLarge) => {
                        slot.body = Some(InputBody::new(&request)?);
                        slot.refused = InputError::TooLarge.refusal();
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
                if slot.body_bounds_exceeded() {
                    self.connection.cancel(&slot.owner);
                    slot.pending.take();
                    slot.body.take();
                    return Err(InputError::Delivery(
                        busbar_contract::response_delivery::ResponseStop::Deadline,
                    ));
                }
                Ok(None)
            }
            Inbound::End(stream) => {
                // A request answered on its head completed its input then.
                if self
                    .slots
                    .iter()
                    .any(|slot| slot.stream == stream && slot.answered_at_head)
                {
                    return Ok(None);
                }
                self.end(stream).map(Some)
            }
            Inbound::Reset { stream, .. } | Inbound::Stalled(stream) => {
                let slot = self
                    .slots
                    .iter_mut()
                    .find(|slot| slot.stream == stream)
                    .ok_or(InputError::Invalid)?;
                self.connection.cancel(&slot.owner);
                slot.pending.take();
                slot.body.take();
                Ok(None)
            }
            // The immutable request snapshot currently has no trailer authority field. Do not
            // silently discard or reinterpret trailer credentials as original head fields.
            // The request is answered 400 at its end (refusal row 8); its connection is kept.
            Inbound::Trailers { stream, .. } => {
                let slot = self
                    .slots
                    .iter_mut()
                    .find(|slot| slot.stream == stream)
                    .ok_or(InputError::Invalid)?;
                if slot.answered_at_head {
                    return Ok(None);
                }
                if slot.refused.is_none() {
                    slot.refused = InputError::Trailers.refusal();
                }
                Ok(None)
            }
        }
    }

    fn end(&mut self, stream: u64) -> Result<ReadyInput, InputError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.stream == stream)
            .ok_or(InputError::Invalid)?;
        if slot.body_bounds_exceeded() {
            self.connection.cancel(&slot.owner);
            slot.pending.take();
            slot.body.take();
            return Err(InputError::Delivery(
                busbar_contract::response_delivery::ResponseStop::Deadline,
            ));
        }
        let pending = slot.pending.take().ok_or(InputError::Invalid)?;
        let InputBody { bytes, credit } = slot.body.take().ok_or(InputError::Invalid)?;
        let request = pending.finish_input(bytes, credit)?.begin_completion()?;
        Ok(ReadyInput {
            request,
            owner: Arc::clone(&slot.owner),
            refused: slot.refused.take(),
        })
    }

    /// Called only after the corresponding writer and input lifecycle have actually retired. The
    /// slots' array goes with the last of them: a connection between requests holds none.
    pub(crate) fn retire(&mut self, owner: &Arc<StreamOwner>) -> Result<(), InputError> {
        let index = self
            .slots
            .iter()
            .position(|slot| Arc::ptr_eq(&slot.owner, owner))
            .ok_or(InputError::Invalid)?;
        self.slots.swap_remove(index);
        if self.slots.is_empty() {
            self.slots = Vec::new();
        }
        Ok(())
    }
}

struct DecodedHead {
    head: Head,
    // Retain the provisional full allocation until PhysicalConnection::head reserves its owner.
    credit: ByteCredit,
}

fn add(left: usize, right: usize) -> Result<usize, InputError> {
    left.checked_add(right).ok_or(InputError::Capacity)
}

fn text_copy(text: &str) -> Result<String, InputError> {
    let mut copied = String::new();
    copied
        .try_reserve_exact(text.len())
        .map_err(|_| InputError::Capacity)?;
    if copied.capacity() > text.len() {
        return Err(InputError::Capacity);
    }
    copied.push_str(text);
    Ok(copied)
}

/// The most encoded head records (method, target, authority, scheme and every field line, as the
/// transport handed them) core takes for one request. Checked first, before any record is read.
pub(crate) const MAX_HEAD_BYTES: usize = 64 * 1024;
/// The most field lines core takes in one request head. Checked while counting, before the one
/// field allocation is taken; it bounds every per-line collection made from the head after it.
pub(crate) const MAX_HEAD_FIELDS: usize = 256;
/// The longest request target (H_PATH: the path and its query, as received) core takes. Checked
/// before the target is copied.
pub(crate) const MAX_REQUEST_TARGET_BYTES: usize = 16 * 1024;

/// Validate borrowed records and quote every destination allocation before copying any field.
fn decode_head(bytes: &[u8], request: &RequestLease) -> Result<DecodedHead, InputError> {
    if bytes.len() > MAX_HEAD_BYTES {
        return Err(InputError::HeadTooLarge);
    }
    let (mut method, mut path, mut authority, mut scheme) = (None, None, None, None);
    let mut fields = 0usize;
    let mut field_bytes = 0usize;
    for record in Records::new(bytes) {
        let record = record.map_err(|_| InputError::Invalid)?;
        match record.tag {
            tag::H_METHOD | tag::H_PATH | tag::H_AUTHORITY | tag::H_SCHEME => {
                let text = record.text().map_err(|_| InputError::Invalid)?;
                let destination = match record.tag {
                    tag::H_METHOD => &mut method,
                    tag::H_PATH => &mut path,
                    tag::H_AUTHORITY => &mut authority,
                    _ => &mut scheme,
                };
                if destination.replace(text).is_some() {
                    return Err(InputError::Invalid);
                }
                if record.tag == tag::H_PATH && text.len() > MAX_REQUEST_TARGET_BYTES {
                    return Err(InputError::HeadTooLarge);
                }
            }
            tag::PAIR => {
                let (name, value) = record.pair().map_err(|_| InputError::Invalid)?;
                fields = add(fields, 1)?;
                if fields > MAX_HEAD_FIELDS {
                    return Err(InputError::HeadTooLarge);
                }
                field_bytes = add(add(field_bytes, name.len())?, value.len())?;
            }
            _ => return Err(InputError::Invalid),
        }
    }
    let method = method
        .filter(|method| !method.is_empty())
        .ok_or(InputError::Invalid)?;
    let path = path
        .filter(|path| !path.is_empty())
        .ok_or(InputError::Invalid)?;
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(path, query)| (path, Some(query)));
    let authority = authority.unwrap_or_default();
    let descriptors = fields
        .checked_mul(std::mem::size_of::<(String, Vec<u8>)>())
        .ok_or(InputError::Capacity)?;
    let extent = add(
        add(
            add(
                add(add(method.len(), path.len())?, query.map_or(0, str::len))?,
                authority.len(),
            )?,
            field_bytes,
        )?,
        descriptors,
    )?;
    let credit = request
        .try_reserve(extent)
        .map_err(|_| InputError::Capacity)?;
    let mut head = Head::default();
    head.method = text_copy(method)?;
    head.target = text_copy(path)?;
    head.query = query.map(text_copy).transpose()?;
    head.authority = text_copy(authority)?;
    // Every field line is copied once, into one allocation (HEADER-COPY), inside the charge above.
    head.fields = Fields::with_room(fields, field_bytes).ok_or(InputError::Capacity)?;
    for record in Records::new(bytes) {
        let record = record.map_err(|_| InputError::Invalid)?;
        if record.tag == tag::PAIR {
            let (name, value) = record.pair().map_err(|_| InputError::Invalid)?;
            head.fields.push(name, value).ok_or(InputError::Capacity)?;
        }
    }
    // H_SCHEME is validated text only; physical security comes from the accepted socket.
    Ok(DecodedHead { head, credit })
}

struct InputBody {
    bytes: SecureVec,
    credit: ByteCredit,
}
impl InputBody {
    fn new(request: &RequestLease) -> Result<Self, InputError> {
        let credit = request.try_reserve(0).map_err(|_| InputError::Capacity)?;
        Ok(Self {
            bytes: SecureVec::new(),
            credit,
        })
    }
    fn append(
        &mut self,
        request: &RequestLease,
        bytes: &[u8],
        max: usize,
    ) -> Result<(), InputError> {
        if !self.credit.request().same_request(request) {
            return Err(InputError::Invalid);
        }
        let length = add(self.bytes.len(), bytes.len())?;
        if length > max {
            return Err(InputError::TooLarge);
        }
        if length <= self.bytes.capacity() {
            return self.bytes.extend(bytes).map_err(|_| InputError::Capacity);
        }
        // Full replacement overlaps the old request allocation and the original callback owner.
        let preferred = length.max(self.bytes.capacity().saturating_mul(2).min(max));
        // Under quota pressure back off the spare capacity before refusing the required bytes.
        let mut extent = preferred;
        let credit = loop {
            match request.try_reserve(extent) {
                Ok(credit) => break credit,
                Err(_) if extent > length => extent = length + (extent - length) / 2,
                Err(_) => return Err(InputError::Capacity),
            }
        };
        let mut replacement =
            SecureVec::with_capacity(credit.len()).map_err(|_| InputError::Capacity)?;
        if replacement.capacity() > credit.len() {
            return Err(InputError::Capacity);
        }
        replacement
            .extend(self.bytes.as_slice())
            .map_err(|_| InputError::Capacity)?;
        replacement
            .extend(bytes)
            .map_err(|_| InputError::Capacity)?;
        let old_bytes = std::mem::replace(&mut self.bytes, replacement);
        let old_credit = std::mem::replace(&mut self.credit, credit);
        drop(old_bytes);
        drop(old_credit);
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/listener_native.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/listener_native_auth.rs"]
mod auth_tests;

#[cfg(test)]
#[path = "tests/listener_native_framed.rs"]
mod framed_tests;

/// CUSTODY-NEVER-RETURNS: an ordinary request gives its usage custody back, on the fixture.
#[cfg(all(test, distribution_root, unix))]
#[path = "tests/listener_native_custody.rs"]
mod custody_tests;
