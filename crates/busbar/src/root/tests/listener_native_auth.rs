// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NATIVE LISTENER'S AUTHENTICATION, over the application Store (OWED-095 P095-14).
//!
//! The fixture is the data listener's own assembly and admission, in-process: the App is built
//! over the application Store (a MIN-3 image) with `auth.chain: [cors-stub, keys]`; two plane seats
//! are mounted through `serve::data_mounts` and `min3_physical::assemble_slot` exactly as the boot's
//! listener plan mounts them (the opened responder `cors-stub`, then the built-in `keys` member);
//! the slot is installed on the published App and selected by a `PhysicalListener`. Every request
//! is a real physical arrival (`PhysicalConnection::head`, its body, its completion latch), is
//! verified by the slot's own data completion (`NativeSlot::data_for`, `prepare`, `complete`) as
//! `listener_native_data::prepare_for` verifies it, and is answered, when refused, by the
//! listener's own refusal writer (`listener_native_data::refuse_prepared`, `corekey::prepare`,
//! `unrouted::prepare`). Keys are minted, revoked and rotated by the Store's own governance.
//!
//! Core authenticates and plugins never see each other: the planes here are kind-neutral fakes
//! that state routes; every judgement under test is core's.

use std::collections::BTreeMap;

use super::*;

use busbar_contract::kinds::codes::KindCode;
use busbar_contract::route::{RouteAuth, METHOD_POST};
use busbar_contract::services::Caller;
use busbar_kernel::auth::native_data::{DataAuthorization, DataPreparationFailed, DataRefused};
use busbar_kernel::auth::native_ticket::{
    IssuerBound, Issuers, TicketDesk, TicketDoor, TICKET_DOOR,
};
use busbar_kernel::governance::{GovState, NewKeySpec};
use busbar_kernel::host_services::{KernelServices, NativeInvocationAdmission};
use busbar_kernel::inbound::native::{Arrival, RouteTarget};
use busbar_kernel::plane_driver::port::{PortDriver, PortSeat};
use busbar_kernel::plane_driver::port_intents::{IntentHost, Looked, Namespace};
use busbar_kernel::plane_grants::{SealedTickets, TicketMint, Tickets};
use busbar_kernel::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope, StoreRecords};
use busbar_kernel::state::{App, AppHandle};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::plane::route_who::PRINCIPAL as AUTH_PRINCIPAL;
use busbar_ports::plane::{
    PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
};
use busbar_ports::{CallCx, PortError};

use crate::root::min3_physical::{assemble_slot, NativeSlot, SlotOwners};
use crate::root::serve::Served;

#[path = "listener_native_cors_stub.rs"]
mod cors_stub;
use cors_stub::{cors_stub, APP_ORIGIN, CORS_STUB};

/// The deployment's `public_url` in `min3_auth::tests::store_app`.
const PUBLIC_URL: &str = "https://gw.example";
/// The audience-bound plane's `canonical_uri` (RFC 8707), its route and its declared challenge.
const AUDIENCE: &str = "https://gw.example/aud";
const AUDIENCE_PATH: &str = "/aud/messages";
const AUDIENCE_CHALLENGE: &str =
    "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource/aud\"";
/// The plane bound to no audience: a principal route that opens a unit, and a holder route that
/// also takes a credential core issued for its plane's root term (E01: an issued credential is a
/// step of a holder route's chain, never a route bit of its own).
const KEYED: &str = "/v1/messages";
const TICKETED: &str = "/v1/realtime";
/// The plane's root term (D_ROOT_TERM): the kind a credential issued for a scope-none route names.
const ROOT_TERM: &str = "rooms";
/// The keyed plane's exact claim under the `/api/` root (the operator's prefix).
const CLAIMED_UNDER_API: &str = "/api/door-route-test/evaluate";
/// A path no route mounts.
const UNROUTED: &str = "/no/such/route";
/// The ticket store's host key input, as `min3_boot::ticket_store` derives it from a signing key.
const SIGNING: [u8; 32] = [7u8; 32];

fn refused() -> PortError {
    PortError::Call(busbar_plugin_sdk::fail::CallError::NotDeclared)
}

/// A plane that states routes and serves nothing: what is under test is core's admission.
struct StatedPlane {
    routes: Vec<RouteInfo>,
    challenge: Option<&'static str>,
}

impl PlanePort for StatedPlane {
    fn route_admission(&self, _: u32) -> Option<(u32, u32, u32, &str)> {
        use busbar_plugin_sdk::plane::{CALLERS_SHARED, MONEY_UNIT, SCOPE_NONE};
        Some((SCOPE_NONE, MONEY_UNIT, CALLERS_SHARED, ""))
    }
    fn route_challenge(&self, _: u32) -> Option<&str> {
        self.challenge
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
    fn resource_facts(
        &self,
        _: u32,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: usize,
    ) -> Result<Vec<u8>, PortError> {
        Err(refused())
    }
    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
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
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn probe(
        &self,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        Err(refused())
    }
    fn demux(&self, _: &str, _: &[u8], _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(refused())
    }
    fn admin<'a>(
        &'a self,
        _: CallCx,
        _: u32,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
        Box::pin(async { Err(refused()) })
    }
}

struct NoIntents;

impl IntentHost for NoIntents {
    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn store<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u64,
        _: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn commit<'a>(
        &'a self,
        _: Scope,
        _: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
}

fn route(route: u32, auth: u32, pattern: &str) -> RouteInfo {
    RouteInfo {
        route,
        methods: METHOD_POST,
        flags: 0,
        auth,
        pattern: pattern.into(),
        cred_header: None,
        resource_kinds: Default::default(),
    }
}

/// One plane seat over the generation's one core, as `min3_boot` composes it: its driver, its
/// stated routes, its audience and, where the ticket store is open, its desk.
fn seat(
    core: &Arc<KernelServices>,
    name: &str,
    instance: u64,
    routes: Vec<RouteInfo>,
    audience: Option<&str>,
    challenge: Option<&'static str>,
    desk: Option<(Arc<TicketDoor>, Arc<Issuers>)>,
) -> (PortSeat, NativeInvocationAdmission) {
    let caller = Caller::issue(
        &busbar_kernel::seal::acquire(),
        Arc::from(name),
        KindCode::Plane,
    );
    let admission = core
        .admit_native_invocation(&caller)
        .expect("the seat's native invocation is admitted");
    let who = Namespace {
        plugin: Arc::from(name),
        name: Arc::from(name),
        instance,
        slot: 1,
    };
    let mut driver = PortDriver::new(
        Arc::new(StatedPlane { routes, challenge }),
        Arc::clone(core),
        caller,
        Arc::new(busbar_kernel::refusal::CoreRefusals::new()),
        &|_| None,
    )
    .expect("the stated routes mount");
    if let Some((door, issuers)) = desk {
        driver = driver
            .with_root_term(Some(ROOT_TERM))
            .with_ticket_desk(TicketDesk::new(door, who.clone(), issuers));
    }
    let seat = PortSeat {
        public_url: Some(PUBLIC_URL.into()),
        image: Arc::new(
            busbar_kernel::plane_driver::image_identity::PlaneImageIdentity::new(name.into(), None)
                .expect("the plane image identity"),
        ),
        instance: name.into(),
        lane: PortSeat::instance_lane(name),
        request_routes: Arc::new(
            busbar_kernel::plane_driver::request_admission::RequestRoutes::new(
                name, None, None, None,
            )
            .expect("the seat's request routes"),
        ),
        channel_budget: busbar_kernel::channels::budget::ChannelBudget::new().instance(),
        driver: Arc::new(driver),
        audience: audience.map(Into::into),
        intents: Arc::new(NoIntents),
        who,
        upstream: None,
        carrier: None,
    };
    (seat, admission)
}

/// An answer as the caller receives it: status, header lines and body bytes.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Answer {
    async fn of(response: axum::response::Response) -> Self {
        let status = response.status().as_u16();
        let mut headers: Vec<(String, Vec<u8>)> = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("the refusal body reads")
            .to_vec();
        // A framed answer carries `content-length`; when present it must be exactly the body's
        // length (RFC 9110 §8.6). It is framing, not part of the answer's identity, so it is
        // checked here and removed from the compared headers.
        if let Some(at) = headers
            .iter()
            .position(|(name, _)| name == "content-length")
        {
            let (_, value) = headers.remove(at);
            assert_eq!(
                value,
                body.len().to_string().into_bytes(),
                "content-length must equal the body length"
            );
        }
        Self {
            status,
            headers,
            body,
        }
    }

    fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }
}

fn bearer(token: &str) -> Vec<(String, Vec<u8>)> {
    vec![(
        "authorization".to_owned(),
        format!("Bearer {token}").into_bytes(),
    )]
}

/// What a completed admission was, read before its physical join consumed it.
struct Admitted {
    key: String,
    subject: String,
    withheld: Vec<Box<str>>,
    ticket_record: Option<Vec<u8>>,
}

/// What a route of this rig withholds from its plane: what its seat's gate consumes, once each
/// (BYOK-MODEL B4/B5 as ruled, `native_data::gate_consumed`). `authorization` (the `keys`
/// member's carrier), `cookie` (the `cors-stub` responder declares no carrier, so its position is
/// taken to read `authorization` and `cookie`: fail closed), and the proof-of-possession field when
/// this build links an issuer owner. Nothing else of the request.
fn withheld_by_the_gate() -> Vec<Box<str>> {
    let mut consumed: Vec<Box<str>> = vec!["authorization".into(), "cookie".into()];
    consumed.extend(busbar_kernel::issuer::seam::proof_field().map(Box::<str>::from));
    consumed
}

/// The listener's assembly over one App: the data mounts and the slot, as the plan assembles them,
/// installed on a candidate of `base`.
fn assemble(
    base: &App,
    served: &Served,
    owners_of: &dyn Fn(&App) -> SlotOwners,
    transport: &Arc<dyn TransportPort>,
) -> Arc<App> {
    let mut app = base.clone();
    let mut config = app
        .config_projection
        .as_ref()
        .and_then(|value| value.downcast_ref::<crate::root::door_steps::DoorConfig>())
        .expect("the fixture has its root configuration")
        .clone();
    // The slot's listener-wide chain comes from the candidate configuration, independently of
    // the plane mounts below. Both must describe the same configured responder and verifier.
    config.data_chain = vec![CORS_STUB.to_owned(), "keys".to_owned()];
    app.config_projection = Some(Arc::new(config));
    let owners = owners_of(&app);
    // The configured chain (`[cors-stub, keys]`): the opened responder instance `cors-stub`, then
    // the built-in member `keys`.
    let mounts = crate::root::serve::data_mounts(
        served.clone(),
        &[(
            CORS_STUB.to_owned(),
            busbar_contract::route::AuthPoints::HEAD,
        )],
        &["keys".to_owned()],
        &Default::default(),
        &owners.core,
        &[],
    )
    .expect("the data mounts seal");
    let guests = mounts.data.guests.clone();
    let slot = assemble_slot(
        &app,
        "listen",
        Arc::clone(transport),
        guests,
        mounts,
        &owners,
        None,
    )
    .expect("the data slot assembles over the stated routes");
    crate::root::serve::install_native_slots(
        &mut app,
        BTreeMap::from([("listen".to_owned(), slot)]),
    )
    .expect("the slot installs");
    Arc::new(app)
}

struct Rig {
    handle: Arc<AppHandle>,
    /// The one framer every slot of the rig is planned on (the listener's selected transport).
    transport: Arc<dyn TransportPort>,
    listener: PhysicalListener,
    connection: PhysicalConnection,
    budget: Arc<ProcessAdmission>,
    gov: Arc<GovState>,
    served: Served,
    owners_of: Box<dyn Fn(&App) -> SlotOwners>,
    /// The ticket store the keyed plane's desk redeems at, its issuers and its namespace.
    tickets: Arc<IssuerBound<SealedTickets<StoreRecords>>>,
    ticket_who: Namespace,
    _admissions: Vec<NativeInvocationAdmission>,
}

impl Rig {
    async fn new() -> Self {
        busbar_core_admin::install();
        let mut base = crate::root::min3_auth::tests::physical_app().await;
        // Unrouted heads use the configured listener chain, so it must name the same
        // responder and verifier that assemble() mounts for routed heads.
        let mut config = base
            .config_projection
            .as_ref()
            .and_then(|value| value.downcast_ref::<crate::root::door_steps::DoorConfig>())
            .expect("the fixture's root configuration projection")
            .clone();
        config.data_chain = vec![CORS_STUB.to_owned(), "keys".to_owned()];
        Arc::make_mut(&mut base).config_projection = Some(Arc::new(config));
        let gov = base
            .governance
            .clone()
            .expect("the application Store governs keys");
        // The ticket store as `min3_boot::ticket_store` builds it: sealed under a key derived
        // from the signing key, bound to its issuers and to the generation's standing re-check.
        let mut host_key = SecureVec::zeroed(32);
        busbar_contract::crypto::hkdf_sha256(
            b"busbar.ticket-host.v1",
            &SIGNING,
            b"host-key",
            &mut host_key[..],
        )
        .expect("the ticket host key derives");
        let sealed = SealedTickets::new(
            StoreRecords::new(crate::root::real_store::core().await),
            &host_key[..],
            busbar_kernel::store::now,
        )
        .expect("the ticket store opens");
        let issuers = Issuers::new();
        let tickets = Arc::new(IssuerBound::new(
            sealed,
            Arc::clone(&issuers),
            busbar_kernel::plane_driver::policy_standing(
                base.governance.clone(),
                base.role_bindings().clone(),
            ),
            busbar_kernel::store::now,
        ));
        let core = Arc::new(KernelServices::new());
        let (bound, bound_admission) = seat(
            &core,
            "plane-aud",
            11,
            vec![route(1, AUTH_PRINCIPAL, AUDIENCE_PATH)],
            Some(AUDIENCE),
            Some(AUDIENCE_CHALLENGE),
            None,
        );
        let (keyed, keyed_admission) = seat(
            &core,
            "plane-keyed",
            12,
            vec![
                route(1, AUTH_PRINCIPAL, KEYED),
                route(2, AUTH_PRINCIPAL, TICKETED),
                route(3, AUTH_PRINCIPAL, CLAIMED_UNDER_API),
            ],
            None,
            None,
            Some((
                Arc::clone(&tickets) as Arc<TicketDoor>,
                Arc::clone(&issuers),
            )),
        );
        let ticket_who = keyed.who.clone();
        let served = Served {
            ports: vec![bound, keyed],
            ..Default::default()
        };
        let (_directory, holds, _refresh) = busbar_kernel::directory::KernelDirectory::prepare(
            crate::root::real_store::core().await,
            Arc::new(busbar_kernel::directory::LogEvents),
            Vec::new(),
        )
        .await
        .expect("the directory prepares");
        let auth_owners = crate::root::min3_admin_auth::owners(
            &base,
            &busbar_kernel::config::min3::Min3Config::default(),
            &[],
            Arc::new(StoreRecords::new(crate::root::real_store::core().await)),
        )
        .expect("the Store-backed credential and replay owners");
        let auth = Arc::new(
            crate::root::min3_auth::AuthSet::new(
                vec![cors_stub()],
                &holds,
                auth_owners,
                Duration::from_secs(30),
            )
            .expect("the candidate's auth set"),
        );
        let keys = Arc::new(busbar_kernel::door::UnitKeyMint::default());
        let lines_served = served.clone();
        let owners_of: Box<dyn Fn(&App) -> SlotOwners> = Box::new(move |app: &App| SlotOwners {
            auth: Arc::clone(&auth),
            epoch: app
                .config_generation
                .load(std::sync::atomic::Ordering::Acquire),
            inventories: Arc::default(),
            keys: Arc::clone(&keys),
            core: crate::root::min3_listener_plan::core_lines(app, &lines_served).into(),
        });
        let transport = crate::root::min3_boot::transports::tests::framer(&["http"]);
        let first = assemble(&base, &served, &*owners_of, &transport);
        let handle = Arc::new(AppHandle::new(first));
        let listener = PhysicalListener::new(
            Arc::clone(&handle),
            "listen".into(),
            Arc::clone(&transport),
            AdmissionClass::Data,
            Arc::new(|app, name| {
                crate::root::serve::native_slot(app, name).map(|slot| slot.prepared().clone())
            }),
        )
        .expect("the listener selects the installed slot");
        // A Data listener only: no Operator reserve, so every byte of the budget is Data's (an
        // Operator reserve equal to the whole budget would leave Data none and deny the connection).
        let budget = ProcessAdmission::with_limits(64, 1 << 22, 0);
        let connection = Self::connect_on(&listener, &budget);
        Self {
            handle,
            transport,
            listener,
            connection,
            budget,
            gov,
            served,
            owners_of,
            tickets,
            ticket_who,
            _admissions: vec![bound_admission, keyed_admission],
        }
    }

    fn connect_on(
        listener: &PhysicalListener,
        budget: &Arc<ProcessAdmission>,
    ) -> PhysicalConnection {
        listener.connect(
            AcceptedConnection::capture(
                &budget.connection_storage(AdmissionClass::Data),
                "192.0.2.1",
                "192.0.2.2",
                "http/1.1",
                &[],
            )
            .expect("the connection facts are captured"),
        )
    }

    /// A second accepted connection on the same listener.
    fn connect(&self) -> PhysicalConnection {
        Self::connect_on(&self.listener, &self.budget)
    }

    /// A reload: the next generation, its slot assembled and installed, published on the handle.
    async fn reload(&self) -> Arc<App> {
        let base = (*self.handle.load()).clone();
        let next = assemble(&base, &self.served, &*self.owners_of, &self.transport);
        self.handle.swap(Arc::clone(&next)).await;
        next
    }

    async fn mint(&self, name: &str) -> (busbar_contract::records::VirtualKey, String) {
        let now = busbar_kernel::store::now();
        let (key, token) = self
            .gov
            .mint_signed_async(
                NewKeySpec {
                    name: name.into(),
                    ..Default::default()
                },
                now + 3600,
                now,
            )
            .await
            .expect("the application Store mints the key");
        let token = token.expose(&busbar_kernel::seal::lend()).clone();
        (key, token)
    }

    /// One physical arrival on `connection`: its head, its body, and its completion latch.
    fn arrive_on(
        &self,
        connection: &PhysicalConnection,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (CompletingPhysicalRequest, StreamOwner) {
        Self::arrive_classed(
            connection,
            &self.budget,
            AdmissionClass::Data,
            stream,
            path,
            fields,
        )
    }

    /// One physical arrival on `connection`, admitted to `budget` under `class` (the class of the
    /// listener the connection was accepted on).
    fn arrive_classed(
        connection: &PhysicalConnection,
        budget: &Arc<ProcessAdmission>,
        class: AdmissionClass,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (CompletingPhysicalRequest, StreamOwner) {
        let arrival = Arrival::at(
            busbar_kernel::store::monotonic_ns(),
            Duration::from_secs(30),
        )
        .expect("the arrival's deadline");
        let mut head = Head::default();
        head.method = "POST".into();
        head.target = path.into();
        head.fields = fields.into();
        let (request, owner) = connection
            .head(
                stream,
                head,
                budget
                    .try_enter(class)
                    .expect("the request is admitted to the process"),
                Some(arrival),
            )
            .expect("the head is bound to its route");
        let body: &[u8] = b"{}";
        let credit = request
            .binding()
            .request()
            .try_reserve(body.len())
            .expect("the body is charged");
        let request = request
            .finish_input(SecureVec::from(body), credit)
            .expect("the body is retained")
            .begin_completion()
            .expect("the request completes its input");
        (request, owner)
    }

    fn arrive(
        &self,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (CompletingPhysicalRequest, StreamOwner) {
        self.arrive_on(&self.connection, stream, path, fields)
    }

    /// The seat whose plane owns the request's route.
    fn seat_of(&self, request: &CompletingPhysicalRequest) -> &PortSeat {
        let RouteTarget::Plane(target) = request.binding().route().target() else {
            panic!("the request is on no plane route")
        };
        self.served
            .ports
            .iter()
            .find(|seat| seat.driver.caller().same_incarnation(target.caller()))
            .expect("the route's seat")
    }
}

/// The slot the listener selects for the request: the one installed on the App it arrived on.
fn slot_of(request: &CompletingPhysicalRequest) -> Arc<NativeSlot> {
    crate::root::serve::native_slot(request.binding().app(), "listen")
        .expect("the request's App has its data slot")
}

/// The request's route verified as `listener_native_data::prepare_for` verifies it: the route's
/// data completion prepares on the original latch, then completes at the publication gate.
async fn verify(
    request: &mut CompletingPhysicalRequest,
) -> Result<DataAuthorization, DataPreparationFailed> {
    let binding = request.binding().clone();
    let route = slot_of(request)
        .data_for(&binding)
        .expect("the route has its data completion");
    let preparation = request
        .begin_data_preparation()
        .expect("the preparation latch is spent once");
    let cx = CallCx {
        deadline: binding.deadline().expect("the arrival deadline"),
        request_id: binding.invocation().request_id().get(),
        stack: Default::default(),
        mono_ns: binding.mono_ns().expect("the arrival reading"),
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    match route.prepare(preparation, cx).await {
        Ok(pending) => pending.complete().await,
        Err(failed) => Err(failed),
    }
}

impl Rig {
    /// A request the route admits, joined to its physical arrival as the listener joins it.
    async fn admitted(&self, stream: u64, path: &str, fields: Vec<(String, Vec<u8>)>) -> Admitted {
        let (mut request, _owner) = self.arrive(stream, path, fields);
        let authorization = match verify(&mut request).await {
            Ok(authorization) => authorization,
            Err(failed) => panic!("{path} (stream {stream}) was refused: {failed:?}"),
        };
        let admitted = Admitted {
            key: authorization.key().id.clone(),
            subject: authorization.identity().subject().to_owned(),
            withheld: authorization.route().withheld().to_vec(),
            ticket_record: authorization.ticket_record().map(<[u8]>::to_vec),
        };
        assert!(
            request.complete(authorization).is_ok(),
            "{path}: the authorization joins its own physical arrival"
        );
        admitted
    }

    /// A request the route refuses, answered by the listener's refusal writer.
    async fn refused(
        &self,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (DataRefused, Answer) {
        let (mut request, _owner) = self.arrive(stream, path, fields);
        let failed = match verify(&mut request).await {
            Ok(_) => panic!("{path} (stream {stream}) was admitted"),
            Err(failed) => failed,
        };
        let reason = failed.reason();
        let route = slot_of(&request)
            .data_for(request.binding())
            .expect("the route has its data completion");
        let seat = self.seat_of(&request).clone();
        let Ok((response, _refusal)) = super::data::refuse_prepared(request, failed, &route, &seat)
        else {
            panic!("{path}: a denial has its answer")
        };
        (reason, Answer::of(response).await)
    }

    /// The one unverified answer: 401, never a word about why.
    async fn unverified(&self, stream: u64, path: &str, fields: Vec<(String, Vec<u8>)>) -> Answer {
        let (reason, answer) = self.refused(stream, path, fields).await;
        assert!(!reason.after_verification(), "{path}: {reason:?}");
        assert_eq!(answer.status, 401, "{path}: {reason:?}");
        answer
    }

    /// The listener's answer on core's keyed route (`/stats`): served or the one 401.
    async fn core_key(&self, stream: u64, fields: Vec<(String, Vec<u8>)>) -> Answer {
        let (path, _, _) = self.keyed_core();
        let (request, _owner) = self.arrive_get(stream, &path, fields);
        let slot = slot_of(&request);
        let Ok(answered) = super::corekey::prepare(request, Some(slot)).await else {
            panic!("{path}: the keyed core route answers")
        };
        match answered {
            super::corekey::KeyAnswered::Served(response, _) => Answer::of(response).await,
            super::corekey::KeyAnswered::Refused(response, _) => Answer::of(response).await,
        }
    }

    /// The listener's answer to a path no route mounts.
    async fn unrouted(&self, stream: u64, path: &str, fields: Vec<(String, Vec<u8>)>) -> Answer {
        let (request, _owner) = self.arrive(stream, path, fields);
        let slot = slot_of(&request);
        let Ok((response, _refusal)) = super::unrouted::prepare(request, Some(slot)).await else {
            panic!("{path}: an unrouted request is answered")
        };
        Answer::of(response).await
    }

    /// Core's keyed data route, as the generation declares it.
    fn keyed_core(&self) -> (String, busbar_contract::route::RouteMethod, RouteAuth) {
        crate::root::min3_listener_plan::core_lines(&self.handle.load(), &self.served)
            .into_iter()
            .find(|(_, _, auth)| *auth == RouteAuth::Key)
            .expect("the data listener declares a keyed core route")
    }

    fn arrive_get(
        &self,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (CompletingPhysicalRequest, StreamOwner) {
        let (_, method, _) = self.keyed_core();
        let arrival = Arrival::at(
            busbar_kernel::store::monotonic_ns(),
            Duration::from_secs(30),
        )
        .expect("the arrival's deadline");
        let mut head = Head::default();
        head.method = method.as_str().into();
        head.target = path.into();
        head.fields = fields.into();
        let (request, owner) = self
            .connection
            .head(
                stream,
                head,
                self.budget
                    .try_enter(AdmissionClass::Data)
                    .expect("the request is admitted to the process"),
                Some(arrival),
            )
            .expect("the head is bound to its route");
        let credit = request
            .binding()
            .request()
            .try_reserve(0)
            .expect("the empty body is charged");
        let request = request
            .finish_input(SecureVec::new(), credit)
            .expect("the body is retained")
            .begin_completion()
            .expect("the request completes its input");
        (request, owner)
    }
}

/// OWED-095 G:129 (SECURITY-OWED row 28). At the native listener a key the Store minted resolves
/// to itself; a revoked key is refused with the one 401; rotation admits the replacement and
/// retires the old token; a revocation that lands between verification and the publication gate
/// is refused at the gate; and what the gate consumes is withheld from the plane, alone.
#[tokio::test]
async fn actual_inbound_keys_preserve_resolution_revocation_rotation_and_carrier_custody() {
    let rig = Rig::new().await;
    let nobody = rig.unverified(1, KEYED, Vec::new()).await;

    let (key, token) = rig.mint("inbound-custody").await;
    let admitted = rig.admitted(3, KEYED, bearer(&token)).await;
    assert_eq!(admitted.key, key.id, "the minted key resolves to itself");
    assert_eq!(
        admitted.withheld,
        withheld_by_the_gate(),
        "what the gate consumes, and only it, is withheld from the plane"
    );

    rig.gov
        .revoke_async(&key.id, "actual inbound revoke")
        .await
        .expect("the application Store revokes");
    // A rejected credential is told what any rejected credential is (RFC 6750 §3.1
    // `invalid_token`), never which check rejected it.
    let rejected = rejected_401();
    assert_eq!(
        (
            nobody.status,
            &nobody.body,
            nobody.header("www-authenticate")
        ),
        (rejected.status, &rejected.body, Some(&b"Bearer"[..])),
        "a caller with no credential is told the one 401 and no error"
    );
    assert_eq!(
        rig.unverified(5, KEYED, bearer(&token)).await,
        rejected,
        "a revoked key is told what any rejected credential is told"
    );

    let (key, old) = rig.mint("inbound-rotate").await;
    assert_eq!(rig.admitted(7, KEYED, bearer(&old)).await.key, key.id);
    let now = busbar_kernel::store::now();
    let new = rig
        .gov
        .rotate_key_outcome_async(&key.id, now + 3600)
        .await
        .expect("the application Store rotates")
        .expect("the key had a credential to rotate");
    let new = new.token.expose(&busbar_kernel::seal::lend()).clone();
    assert_eq!(
        rig.unverified(9, KEYED, bearer(&old)).await,
        rejected,
        "rotation retires the old token"
    );
    assert_eq!(
        rig.admitted(11, KEYED, bearer(&new)).await.key,
        key.id,
        "rotation admits its replacement under the same key"
    );

    let (_, expired) = rig
        .gov
        .mint_signed_async(
            NewKeySpec {
                name: "inbound-expired".into(),
                ..Default::default()
            },
            now - 60,
            now - 3600,
        )
        .await
        .expect("the application Store mints the expired key");
    let expired = expired.expose(&busbar_kernel::seal::lend()).clone();
    assert_eq!(rig.unverified(13, KEYED, bearer(&expired)).await, rejected);
    assert_eq!(
        rig.unverified(15, KEYED, bearer("bbk_not-a-key")).await,
        rejected
    );
    assert_eq!(
        rig.unverified(
            17,
            KEYED,
            vec![("x-api-key".into(), new.clone().into_bytes())]
        )
        .await,
        nobody,
        "a token on a carrier the route does not read is no credential"
    );

    // Verified on the head, revoked before the gate: the gate re-judges the key as it stands.
    let (key, token) = rig.mint("inbound-gate").await;
    let (mut request, _owner) = rig.arrive(19, KEYED, bearer(&token));
    let binding = request.binding().clone();
    let route = slot_of(&request)
        .data_for(&binding)
        .expect("data completion");
    let preparation = request.begin_data_preparation().expect("the latch");
    let pending = match route
        .prepare(
            preparation,
            CallCx {
                deadline: binding.deadline().expect("deadline"),
                request_id: binding.invocation().request_id().get(),
                stack: Default::default(),
                mono_ns: binding.mono_ns().expect("reading"),
                ledger: busbar_ports::ledger::LedgerKey::NONE,
            },
        )
        .await
    {
        Ok(pending) => pending,
        Err(failed) => panic!("the minted key verifies on the head: {failed:?}"),
    };
    rig.gov
        .revoke_async(&key.id, "revoked between verification and the gate")
        .await
        .expect("the application Store revokes");
    let Err(failed) = pending.complete().await else {
        panic!("a key revoked before the gate was admitted")
    };
    assert!(
        !failed.reason().after_verification(),
        "the revoked key is refused as unverified: {:?}",
        failed.reason()
    );
}

/// OWED-095 G:128 (SECURITY-OWED row 27). At the native listener a ticket is spent only by the
/// admission that verifies it at its route's desk: a ticket refused before that point (beside
/// another credential, on a route that takes no ticket) is left unspent and still admits once
/// alone, as its issuer; the second presentation is refused. A credential whose prefix is not a
/// ticket prefix, or whose seal does not open, is refused and never admits.
#[tokio::test]
async fn actual_ticket_preflight_preserves_unspent_custody_and_invalid_prefix_refusal() {
    let rig = Rig::new().await;
    let nobody = rig.unverified(1, TICKETED, Vec::new()).await;
    let (key, token) = rig.mint("ticket-issuer").await;

    // Issuance is an authenticated act: the ticket is minted while the issuer's verified request
    // on the instance is being served.
    let (mut request, _owner) = rig.arrive(3, TICKETED, bearer(&token));
    let authorization = match verify(&mut request).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("the issuer's key is verified on the ticket route: {failed:?}"),
    };
    assert_eq!(authorization.key().id, key.id);
    let subject = authorization.identity().subject().to_owned();
    let (ticket, _) = rig
        .tickets
        .mint(
            &rig.ticket_who.caller(),
            TicketMint {
                subject: &subject,
                scope: "rooms:room-1",
                audience: TICKET_DOOR,
                ttl_s: 60,
                once: false,
                prefix: "ek_",
                record: b"session-config",
            },
        )
        .await
        .expect("a served principal mints a ticket");
    let ticket: String = ticket.into();
    assert!(request.complete(authorization).is_ok());

    // Refused before its desk: beside another credential, and on a route that takes no ticket (a
    // seat with no desk: since E01 every holder route of a desk's seat takes an issued credential
    // for its resource). Each is a presented credential that is rejected: RFC 6750 §3.1
    // `invalid_token`, the status and body a caller with no credential is told.
    let rejected = rejected_401();
    assert_eq!(
        (
            nobody.status,
            &nobody.body,
            nobody.header("www-authenticate")
        ),
        (rejected.status, &rejected.body, Some(&b"Bearer"[..]))
    );
    let mut beside = bearer(&ticket);
    beside.extend(bearer(&token));
    assert_eq!(rig.unverified(5, TICKETED, beside).await, rejected);
    let keyed_nobody = rig.unverified(7, KEYED, Vec::new()).await;
    assert_eq!(keyed_nobody, nobody);
    let elsewhere = rig.unverified(9, AUDIENCE_PATH, bearer(&ticket)).await;
    assert_eq!(
        (elsewhere.status, &elsewhere.body),
        (rejected.status, &rejected.body),
        "a ticket is no credential on a route that takes none"
    );

    // Neither spent it: alone, on its route, it admits once, as its issuer.
    let admitted = rig.admitted(11, TICKETED, bearer(&ticket)).await;
    assert_eq!(
        admitted.key, key.id,
        "the ticket runs under its issuer's key"
    );
    assert_eq!(admitted.subject, subject);
    assert_eq!(
        admitted.ticket_record.as_deref(),
        Some(&b"session-config"[..])
    );
    assert_eq!(
        rig.unverified(13, TICKETED, bearer(&ticket)).await,
        rejected,
        "the admission spent it"
    );

    // Invalid prefixes and forged seals are refused and admit nothing.
    let sealed = ticket.strip_prefix("ek_").expect("the minted prefix");
    for invalid in [
        format!("e!_{sealed}"),
        format!("{}{sealed}", "p".repeat(17)),
        "ek_bbt1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        "tk_malformed".to_owned(),
    ] {
        assert_eq!(
            rig.unverified(15, TICKETED, bearer(&invalid)).await,
            rejected,
            "{invalid:?} admits nothing"
        );
    }
    // An ordinary key stays usable on the ticket route.
    assert_eq!(rig.admitted(17, TICKETED, bearer(&token)).await.key, key.id);
}

/// OWED-095 G:130 (SECURITY-OWED row 29). A request keeps only the authority of the generation it
/// arrived under: one verified before a reload is admitted under its own App and slot, never the
/// next; one still pending when the reload publishes is refused at the gate; the next
/// generation's slot refuses a binding of the old one; and a request arriving after the reload is
/// bound to, and admitted by, the new generation alone.
#[tokio::test]
async fn actual_inbound_generation_keeps_only_original_request_authority() {
    let rig = Rig::new().await;
    let (key, token) = rig.mint("generation-holder").await;
    let first = rig.handle.load();

    let (mut admitted, _admitted_owner) = rig.arrive(1, KEYED, bearer(&token));
    let authorization = match verify(&mut admitted).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("admitted under the first generation: {failed:?}"),
    };
    assert!(Arc::ptr_eq(authorization.binding().app(), &first));

    let (mut pending_request, _pending_owner) = rig.arrive(3, KEYED, bearer(&token));
    let pending_binding = pending_request.binding().clone();
    let route = slot_of(&pending_request)
        .data_for(&pending_binding)
        .expect("data completion");
    let preparation = pending_request.begin_data_preparation().expect("the latch");
    let pending = match route
        .prepare(
            preparation,
            CallCx {
                deadline: pending_binding.deadline().expect("deadline"),
                request_id: pending_binding.invocation().request_id().get(),
                stack: Default::default(),
                mono_ns: pending_binding.mono_ns().expect("reading"),
                ledger: busbar_ports::ledger::LedgerKey::NONE,
            },
        )
        .await
    {
        Ok(pending) => pending,
        Err(failed) => panic!("verified on the head: {failed:?}"),
    };

    let second = rig.reload().await;
    assert!(!Arc::ptr_eq(&first, &second));

    // Verified before the reload: it joins its own arrival under its own generation.
    assert!(Arc::ptr_eq(authorization.binding().app(), &first));
    assert!(admitted.complete(authorization).is_ok());

    // Pending at the reload: the gate refuses it; it is never admitted under the next App.
    assert!(
        pending.complete().await.is_err(),
        "a request pending across a reload is not admitted"
    );

    // The new generation's slot has no completion for a binding of the old one.
    let new_slot = crate::root::serve::native_slot(&second, "listen").expect("the reload's slot");
    assert!(new_slot.data_for(&pending_binding).is_err());
    assert!(!Arc::ptr_eq(
        new_slot.prepared(),
        pending_binding.prepared()
    ));

    // After the reload a request is bound to, and admitted by, the new generation.
    let (mut next, _next_owner) = rig.arrive(5, KEYED, bearer(&token));
    assert!(Arc::ptr_eq(next.binding().app(), &second));
    let authorization = match verify(&mut next).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("admitted under the second generation: {failed:?}"),
    };
    assert_eq!(authorization.key().id, key.id);
    assert!(next.complete(authorization).is_ok());
}

/// OWED-095 G:131 (SECURITY-OWED row 30). A foreign binding cannot start verification: a route's
/// completion refuses a preparation of a request bound to another route. A session cannot be
/// reused by another: an authorization joins only its own physical arrival, and an equal stream
/// number on another connection is not that arrival's owner. Auth withholds only its credential.
#[tokio::test]
async fn actual_inbound_foreign_binding_and_session_custody() {
    let rig = Rig::new().await;
    let (_, token) = rig.mint("foreign-binding").await;

    // A preparation of a request on one route handed to another route's completion.
    let (mut on_keyed, _keyed_owner) = rig.arrive(1, KEYED, bearer(&token));
    let (on_ticketed, _ticketed_owner) = rig.arrive(3, TICKETED, bearer(&token));
    let foreign_route = slot_of(&on_ticketed)
        .data_for(on_ticketed.binding())
        .expect("data completion");
    assert!(
        slot_of(&on_keyed)
            .data_for(on_keyed.binding())
            .is_ok_and(|own| !Arc::ptr_eq(&own, &foreign_route)),
        "two routes have two completions"
    );
    let binding = on_keyed.binding().clone();
    let preparation = on_keyed.begin_data_preparation().expect("the latch");
    let Err(failed) = foreign_route
        .prepare(
            preparation,
            CallCx {
                deadline: binding.deadline().expect("deadline"),
                request_id: binding.invocation().request_id().get(),
                stack: Default::default(),
                mono_ns: binding.mono_ns().expect("reading"),
                ledger: busbar_ports::ledger::LedgerKey::NONE,
            },
        )
        .await
    else {
        panic!("a foreign route's completion verified the request")
    };
    assert_eq!(failed.reason(), DataRefused::Binding);

    // Another connection's arrival on the same stream number: neither its owner nor its join.
    let other = rig.connect();
    let (mut mine, mine_owner) = rig.arrive(5, KEYED, bearer(&token));
    let (theirs, theirs_owner) = rig.arrive_on(&other, 5, KEYED, bearer(&token));
    assert!(mine.binding().owns_stream(&mine_owner));
    assert!(!mine.binding().owns_stream(&theirs_owner));
    assert!(!theirs.binding().owns_stream(&mine_owner));
    let authorization = match verify(&mut mine).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("verified: {failed:?}"),
    };
    assert!(
        theirs.complete(authorization).is_err(),
        "an authorization never joins another arrival"
    );

    // Auth withholds what its gate consumes (the cookie too: B4/B5), nothing else of the request.
    let mut fields = bearer(&token);
    fields.push(("x-trace".into(), b"keep".to_vec()));
    fields.push(("cookie".into(), b"keep".to_vec()));
    let admitted = rig.admitted(7, KEYED, fields).await;
    assert_eq!(admitted.withheld, withheld_by_the_gate());
}

/// BA-F-9 (moved from the retired door router, `misc_router_door`): a plane's exact claim under
/// the `/api/` root is the plane's own route at the native listener, judged at that route's own
/// bar (the data chain's key), never at the operator chain the prefix otherwise answers to. With
/// no credential it is the data route's one 401; with a key the plane's seat owns the request.
#[tokio::test]
async fn a_planes_exact_claim_under_the_api_root_is_admitted_at_its_own_bar() {
    let rig = Rig::new().await;
    let nobody = rig.unverified(1, CLAIMED_UNDER_API, Vec::new()).await;
    assert_eq!(
        nobody.header("www-authenticate"),
        Some(&b"Bearer"[..]),
        "the claimed path refuses at the data route's bar, not the operator's"
    );

    let (key, token) = rig.mint("api-claim").await;
    let (mut request, _owner) = rig.arrive(3, CLAIMED_UNDER_API, bearer(&token));
    assert_eq!(
        rig.seat_of(&request).instance,
        "plane-keyed",
        "the claimed path is the plane's"
    );
    let authorization = match verify(&mut request).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("the claimed path is admitted at its own bar: {failed:?}"),
    };
    assert_eq!(authorization.key().id, key.id, "the data key admits it");
    assert!(
        request.complete(authorization).is_ok(),
        "the authorization joins its own physical arrival"
    );
}

/// BA-F-9 (moved from the retired door router, `misc_router_door`): the credential the native
/// chain consumed on a plane's route (what its gate consumes) is withheld from the plane, alone.
#[tokio::test]
async fn a_http_plane_receives_no_consumed_credential() {
    let rig = Rig::new().await;
    let (key, token) = rig.mint("api-claim-credential").await;
    let mut fields = bearer(&token);
    fields.push(("x-trace".into(), b"keep".to_vec()));
    let admitted = rig.admitted(1, CLAIMED_UNDER_API, fields).await;
    assert_eq!(admitted.key, key.id);
    assert_eq!(
        admitted.withheld,
        withheld_by_the_gate(),
        "what the gate consumes, and only it, is withheld from the plane"
    );
}

/// OWED-095 G:161 (SECURITY-OWED row 32). At the native listener an unauthenticated call on an
/// audience-bound plane is 401 with the plane's Bearer challenge naming its `resource_metadata`
/// under core's public URL; a token minted for that audience is admitted there and on every other
/// route (another plane, core's keyed route, a path no route mounts) is refused exactly as a key
/// nobody issued is (RFC 6750 §3.1 `invalid_token`); a plain data-plane key is refused on the
/// audience-bound plane with the plane's challenge and `invalid_token`.
#[tokio::test]
async fn an_audience_bound_token_is_confined_to_its_door_plane() {
    let rig = Rig::new().await;
    let nobody = rig.unverified(1, AUDIENCE_PATH, Vec::new()).await;
    assert_eq!(
        nobody.header("www-authenticate"),
        Some(
            format!(
                "Bearer resource_metadata=\"{PUBLIC_URL}/.well-known/oauth-protected-resource/aud\""
            )
            .as_bytes()
        ),
        "the plane's challenge, written by core under its public URL"
    );

    let now = busbar_kernel::store::now();
    let (key, bound) = rig
        .gov
        .mint_signed_for_audience_async(
            NewKeySpec {
                name: "audience-bound".into(),
                ..Default::default()
            },
            now + 3600,
            now,
            AUDIENCE,
        )
        .await
        .expect("the application Store mints the audience-bound key");
    let bound = bound.expose(&busbar_kernel::seal::lend()).clone();
    assert_eq!(
        rig.admitted(3, AUDIENCE_PATH, bearer(&bound)).await.key,
        key.id,
        "admitted on its own plane"
    );

    // Off its plane the bound token is any rejected token: told what a key nobody issued is told
    // (RFC 6750 §3.1 `invalid_token`), never that it is good somewhere else.
    let rejected: Option<&[u8]> = Some(b"Bearer error=\"invalid_token\"");
    let keyed_forged = rig.unverified(5, KEYED, bearer("bbk_not-a-key")).await;
    assert_eq!(keyed_forged.header("www-authenticate"), rejected);
    assert_eq!(
        rig.unverified(7, KEYED, bearer(&bound)).await,
        keyed_forged,
        "a rejected credential on another plane"
    );
    let core_forged = rig.core_key(9, bearer("bbk_not-a-key")).await;
    assert_eq!(core_forged.status, 401);
    assert_eq!(core_forged.header("www-authenticate"), rejected);
    assert_eq!(
        rig.core_key(11, bearer(&bound)).await,
        core_forged,
        "a rejected credential on core's keyed route"
    );
    let unrouted_forged = rig.unrouted(13, UNROUTED, bearer("bbk_not-a-key")).await;
    assert_eq!(unrouted_forged.status, 401);
    assert_eq!(unrouted_forged.header("www-authenticate"), rejected);
    assert_eq!(
        rig.unrouted(15, UNROUTED, bearer(&bound)).await,
        unrouted_forged,
        "a rejected credential where no route is mounted"
    );

    let (plain_key, plain) = rig.mint("plain-data-key").await;
    assert_eq!(
        rig.admitted(17, KEYED, bearer(&plain)).await.key,
        plain_key.id,
        "the plain key is good on the plane bound to no audience"
    );
    let refused_plain = rig.unverified(19, AUDIENCE_PATH, bearer(&plain)).await;
    assert_eq!(
        (refused_plain.status, &refused_plain.body),
        (nobody.status, &nobody.body),
        "a plain key is refused on the audience-bound plane with the one 401"
    );
    assert_eq!(
        refused_plain.header("www-authenticate"),
        Some(
            format!(
                "Bearer error=\"invalid_token\", resource_metadata=\"{PUBLIC_URL}/.well-known/oauth-protected-resource/aud\""
            )
            .as_bytes()
        ),
        "the plane's challenge, and that the presented key was rejected"
    );
}

/// CORE-SERVE-PRM: the RFC 9728 protected-resource metadata document of a plane bound to an
/// audience under the deployment's public URL is core's: core mounts it on the data listener at
/// the well-known path the route's 401 names (`{public_url}/.well-known/oauth-protected-resource`
/// followed by the resource's path), public, and answers it itself; the plane states no route for
/// it. Its `resource` is exactly the audience the seat is bound to (RFC 9728 section 3.3), and the
/// only bearer method core reads is the `Authorization` header. A plane bound to no audience has no
/// document.
#[tokio::test]
async fn core_serves_the_protected_resource_metadata_of_an_audience_bound_plane() {
    #[derive(serde::Deserialize)]
    struct Document {
        resource: String,
        bearer_methods_supported: Vec<String>,
    }
    const METADATA: &str = "/.well-known/oauth-protected-resource/aud";
    let rig = Rig::new().await;
    let lines = crate::root::min3_listener_plan::core_lines(&rig.handle.load(), &rig.served);
    assert!(
        lines.iter().any(|(path, method, auth)| path == METADATA
            && *method == busbar_contract::route::RouteMethod::Get
            && *auth == RouteAuth::None),
        "core declares the audience-bound plane's metadata document, public: {lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|(path, _, _)| path == "/.well-known/oauth-protected-resource"),
        "the plane bound to no audience has no document"
    );

    let (request, _owner) = rig.arrive_get(21, METADATA, Vec::new());
    assert!(
        matches!(
            request.binding().route().target(),
            RouteTarget::Core(RouteAuth::None)
        ),
        "the document is core's public route, not a plane's and not unrouted"
    );
    let served = request
        .complete_public()
        .expect("a public core route completes");
    let answer = Answer::of(
        served
            .http_response()
            .await
            .expect("the document is answered"),
    )
    .await;
    assert_eq!(answer.status, 200);
    assert_eq!(
        answer.header("content-type"),
        Some(&b"application/json"[..])
    );
    let document: Document =
        busbar_contract::json::parse(&answer.body).expect("the document is JSON");
    assert_eq!(document.resource, AUDIENCE, "RFC 9728 section 3.3");
    assert_eq!(document.bearer_methods_supported, ["header"]);
}

/// P058B (PROOF-058 / LEDGER S-C8, the listener's half). An anonymous caller (no credential) on a
/// principal-required route is refused with the one 401, and the listener's delivery of that
/// refusal writes its audit count: one (listener, Authenticate, Unauthenticated, 401) count on
/// the connection's core, and no record line (the request has no identity and opened no unit).
/// The refusal is the listener's own (`refuse_prepared` over the route's chain), registered and
/// delivered by `RegisteredResponse` exactly as `dispatch` delivers it; the core's count is what
/// the audit flush writes.
#[tokio::test]
async fn refused_anonymous_is_counted_once_by_the_listener_on_its_core() {
    use busbar_contract::caps::{ReasonCode, StepName};
    use busbar_core_connector::framed_stream::session::{Feed, RegisterResponse};
    use busbar_plugin_sdk::transport::{E_END, E_HEAD};

    let rig = Rig::new().await;
    let (mut request, owner) = rig.arrive(1, KEYED, Vec::new());
    let failed = match verify(&mut request).await {
        Ok(_) => panic!("an anonymous caller was admitted on a principal-required route"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.reason(),
        DataRefused::Credential,
        "the chain refuses a caller that presents no credential"
    );
    let listener: Box<str> = request.binding().slot().into();
    let route = slot_of(&request)
        .data_for(request.binding())
        .expect("the route has its data completion");
    let seat = rig.seat_of(&request).clone();
    let Ok((response, refusal)) = super::data::refuse_prepared(request, failed, &route, &seat)
    else {
        panic!("the anonymous caller's denial has its answer")
    };
    assert_eq!(response.status(), 401, "the one unverified answer");
    assert_eq!(
        refusal.counted(),
        Some((StepName::Authenticate, ReasonCode::Unauthenticated)),
        "the refusal is counted as an unauthenticated request"
    );
    assert_eq!(refusal.unit(), None, "no unit was opened for it");

    // The connection's response side, as the listener's connection owns it: its core's audit
    // state, its registrations and its feeds, the carrier answering both.
    let (_store, service, mut ledger, cores) =
        crate::root::durability::response_intent_tests::rig().await;
    let core = cores.core();
    let connection = service
        .connection(Arc::clone(&core))
        .expect("the connection's response identities");
    let (registrations, mut registered) = tokio::sync::mpsc::channel::<RegisterResponse>(1);
    let (feeds, mut fed) = tokio::sync::mpsc::channel::<Feed>(1);
    let carrier = tokio::spawn(async move {
        let RegisterResponse { key, admitted } = registered
            .recv()
            .await
            .expect("the refusal registers its response");
        assert!(admitted.send(ledger.admit(key)).is_ok());
        let mut feed = fed.recv().await.expect("the refusal is fed to the carrier");
        let mut pieces = Vec::new();
        while let Some(piece) = feed.pieces.recv().await {
            pieces.push(piece.piece);
        }
        // The carrier is gone after the answer's last piece: its delivery is terminal.
        drop(ledger);
        pieces
    });

    let node = crate::root::plane_node::Node::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let Ok(registered) = super::delivery::RegisteredResponse::register(
        &connection,
        &registrations,
        super::delivery::ResponseAuthority::Refused(refusal),
        Arc::new(owner),
        deadline,
        &node,
    )
    .await
    else {
        panic!("the refusal registers with the listener's delivery")
    };
    assert!(
        core.refusals_held().is_empty(),
        "nothing is counted before the answer is delivered"
    );
    let completed = registered.send_http(response, &feeds).await;
    assert!(completed.result.is_ok(), "the refusal is delivered whole");
    let pieces = carrier.await.expect("the carrier ends");
    assert_eq!(pieces.first(), Some(&E_HEAD), "the 401 head goes first");
    assert_eq!(pieces.last(), Some(&E_END), "and the answer ends");

    let held = core.refusals_held();
    assert_eq!(held.len(), 1, "one count for the one refusal");
    let count = &held[0];
    assert_eq!(
        &*count.listener, &*listener,
        "on the listener it arrived on"
    );
    assert_eq!(
        (count.step, count.reason, count.status, count.count),
        (StepName::Authenticate, ReasonCode::Unauthenticated, 401, 1),
        "Authenticate / Unauthenticated, answered 401, once"
    );
    assert_eq!(
        core.records().held(),
        0,
        "a refusal with no identity is a count, not a record line"
    );
}

/// ONE WRITE PER ANSWER, the producer's half: an answer whose pieces are all ready (here the one
/// unverified 401: its head, its small body and its end) reaches the session as one feed with
/// every piece already queued in it, so the session's first turn on it takes them all and writes
/// them in one socket write (the session's half:
/// `transport_session_tests::a_small_answer_ready_whole_leaves_in_one_socket_write`).
#[tokio::test]
async fn a_small_answer_ready_whole_is_fed_with_every_piece_queued() {
    use busbar_core_connector::framed_stream::session::{Feed, RegisterResponse};
    use busbar_plugin_sdk::transport::{E_BODY, E_END, E_HEAD};

    let rig = Rig::new().await;
    let (mut request, owner) = rig.arrive(1, KEYED, Vec::new());
    let Err(failed) = verify(&mut request).await else {
        panic!("an anonymous caller was admitted on a principal-required route")
    };
    let route = slot_of(&request)
        .data_for(request.binding())
        .expect("the route has its data completion");
    let seat = rig.seat_of(&request).clone();
    let Ok((response, refusal)) = super::data::refuse_prepared(request, failed, &route, &seat)
    else {
        panic!("the anonymous caller's denial has its answer")
    };

    let (_store, service, mut ledger, cores) =
        crate::root::durability::response_intent_tests::rig().await;
    let connection = service
        .connection(cores.core())
        .expect("the connection's response identities");
    let (registrations, mut registered) = tokio::sync::mpsc::channel::<RegisterResponse>(1);
    let (feeds, mut fed) = tokio::sync::mpsc::channel::<Feed>(1);
    let carrier = tokio::spawn(async move {
        let RegisterResponse { key, admitted } = registered
            .recv()
            .await
            .expect("the answer registers its response");
        assert!(admitted.send(ledger.admit(key)).is_ok());
        let mut feed = fed.recv().await.expect("the answer is fed to the carrier");
        // What the session's first turn on this feed finds: the pieces queued, taken without waiting.
        let mut queued = Vec::new();
        while let Ok(piece) = feed.pieces.try_recv() {
            queued.push(piece.piece);
        }
        while feed.pieces.recv().await.is_some() {}
        // The carrier is gone after the answer's last piece: its delivery is terminal.
        drop(ledger);
        queued
    });

    let node = crate::root::plane_node::Node::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let Ok(registered) = super::delivery::RegisteredResponse::register(
        &connection,
        &registrations,
        super::delivery::ResponseAuthority::Refused(refusal),
        Arc::new(owner),
        deadline,
        &node,
    )
    .await
    else {
        panic!("the answer registers with the listener's delivery")
    };
    let completed = registered.send_http(response, &feeds).await;
    assert!(completed.result.is_ok(), "the answer is delivered whole");
    assert_eq!(
        carrier.await.expect("the carrier ends"),
        [E_HEAD, E_BODY, E_END],
        "the answer's head, body and end are all queued when the session is given its feed"
    );
}

/// Core's JSON refusal body, spelled out: `{"error":{"code":"<code>","message":"<message>"}}`.
fn core_body(code: &str, message: &str) -> Vec<u8> {
    format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{message}\"}}}}").into_bytes()
}

fn field(name: &str, value: &[u8]) -> (String, Vec<u8>) {
    (name.to_owned(), value.to_vec())
}

/// The one 401 to a presented credential that was rejected, on a route that declares no
/// challenge: core's generic Bearer challenge with RFC 6750 §3.1's `error="invalid_token"`, and
/// the status and body a caller that presented nothing is told.
fn rejected_401() -> Answer {
    Answer {
        status: 401,
        headers: vec![
            field("content-type", b"application/json"),
            field("www-authenticate", b"Bearer error=\"invalid_token\""),
        ],
        body: core_body(
            "authentication_required",
            busbar_kernel::auth::admission_table::TEXT_UNVERIFIED,
        ),
    }
}

impl Rig {
    /// One physical arrival with `method` and an empty body.
    fn arrive_method(
        &self,
        stream: u64,
        method: &str,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (CompletingPhysicalRequest, StreamOwner) {
        let arrival = Arrival::at(
            busbar_kernel::store::monotonic_ns(),
            Duration::from_secs(30),
        )
        .expect("the arrival's deadline");
        let mut head = Head::default();
        head.method = method.into();
        head.target = path.into();
        head.fields = fields.into();
        let (request, owner) = self
            .connection
            .head(
                stream,
                head,
                self.budget
                    .try_enter(AdmissionClass::Data)
                    .expect("the request is admitted to the process"),
                Some(arrival),
            )
            .expect("the head is bound to its route");
        let credit = request
            .binding()
            .request()
            .try_reserve(0)
            .expect("the empty body is charged");
        let request = request
            .finish_input(SecureVec::new(), credit)
            .expect("the body is retained")
            .begin_completion()
            .expect("the request completes its input");
        (request, owner)
    }

    /// The listener's answer to a request no route matched (no path, or no method of its path).
    async fn unrouted_as(
        &self,
        stream: u64,
        method: &str,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> Answer {
        let (request, _owner) = self.arrive_method(stream, method, path, fields);
        assert!(
            matches!(request.binding().route().target(), RouteTarget::Unrouted),
            "{method} {path}: bound to no route"
        );
        let slot = slot_of(&request);
        let Ok((response, _refusal)) = super::unrouted::prepare(request, Some(slot)).await else {
            panic!("{method} {path}: an unrouted request is answered")
        };
        Answer::of(response).await
    }

    /// A request whose body went over the cap, answered as `dispatch::input_refused` answers a
    /// principal route's: its chain judges the head; a denial is that denial, and a verified
    /// caller's preparation is refused with the input's row.
    async fn over_cap(
        &self,
        stream: u64,
        path: &str,
        fields: Vec<(String, Vec<u8>)>,
    ) -> (
        DataRefused,
        axum::response::Response,
        busbar_kernel::inbound::native::PhysicalRefusal,
        Arc<busbar_kernel::inbound::native::RequestBinding>,
        StreamOwner,
    ) {
        use busbar_kernel::auth::admission_table::Refusal;
        let (mut request, owner) = self.arrive(stream, path, fields);
        let binding = request.binding().clone();
        let route = slot_of(&request)
            .data_for(&binding)
            .expect("the route has its data completion");
        let preparation = request.begin_data_preparation().expect("the latch");
        let failed = match route
            .prepare(
                preparation,
                CallCx {
                    deadline: binding.deadline().expect("deadline"),
                    request_id: binding.invocation().request_id().get(),
                    stack: Default::default(),
                    mono_ns: binding.mono_ns().expect("reading"),
                    ledger: busbar_ports::ledger::LedgerKey::NONE,
                },
            )
            .await
        {
            Ok(pending) => pending.refuse_input(Refusal::BodyTooLarge),
            Err(failed) => failed,
        };
        let reason = failed.reason();
        let seat = self.seat_of(&request).clone();
        let Ok((response, refusal)) = super::data::refuse_prepared(request, failed, &route, &seat)
        else {
            panic!("{path}: an over-cap request has its answer")
        };
        (reason, response, refusal, binding, owner)
    }
}

/// A browser's head from `origin`: its `Origin`, and on a preflight the method it asks for.
fn from_origin(origin: &str, preflight: bool) -> Vec<(String, Vec<u8>)> {
    let mut fields = vec![field("origin", origin.as_bytes())];
    if preflight {
        fields.push(field("access-control-request-method", b"POST"));
    }
    fields
}

/// What the carrier is fed for one answer delivered by `RegisteredResponse::send_http` exactly as
/// `dispatch` delivers it: the head's status and its fields, decoded from the fed head's
/// H_STATUS and PAIR records.
async fn delivered_head(
    response: axum::response::Response,
    authority: super::delivery::ResponseAuthority,
    owner: StreamOwner,
) -> (u32, Vec<(String, Vec<u8>)>) {
    use busbar_core_connector::framed_stream::session::{Feed, RegisterResponse};
    use busbar_plugin_sdk::records::{tag, Records, U32Rec};
    use busbar_plugin_sdk::transport::E_HEAD;

    let (_store, service, mut ledger, cores) =
        crate::root::durability::response_intent_tests::rig().await;
    let connection = service
        .connection(cores.core())
        .expect("the connection's response identities");
    let (registrations, mut registered) = tokio::sync::mpsc::channel::<RegisterResponse>(1);
    let (feeds, mut fed) = tokio::sync::mpsc::channel::<Feed>(1);
    let carrier = tokio::spawn(async move {
        let RegisterResponse { key, admitted } = registered
            .recv()
            .await
            .expect("the answer registers its response");
        assert!(admitted.send(ledger.admit(key)).is_ok());
        let mut feed = fed.recv().await.expect("the answer is fed to the carrier");
        let mut head = None;
        while let Some(piece) = feed.pieces.recv().await {
            if piece.piece == E_HEAD && head.is_none() {
                head = Some(piece.bytes.as_slice().to_vec());
            }
        }
        drop(ledger);
        head.expect("the answer's head is fed")
    });
    let node = crate::root::plane_node::Node::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let Ok(registered) = super::delivery::RegisteredResponse::register(
        &connection,
        &registrations,
        authority,
        Arc::new(owner),
        deadline,
        &node,
    )
    .await
    else {
        panic!("the answer registers with the listener's delivery")
    };
    let completed = registered.send_http(response, &feeds).await;
    assert!(completed.result.is_ok(), "the answer is delivered whole");
    let head = carrier.await.expect("the carrier ends");
    let mut status = 0;
    let mut fields = Vec::new();
    for record in Records::new(&head) {
        let record = record.expect("the fed head has valid records");
        if record.tag == tag::H_STATUS {
            status = record.pod::<U32Rec>().expect("H_STATUS").value;
        } else if record.tag == tag::PAIR {
            let (name, value) = record.pair().expect("a head field");
            fields.push((name.to_ascii_lowercase(), value.to_vec()));
        }
    }
    (status, fields)
}

fn field_of<'a>(fields: &'a [(String, Vec<u8>)], name: &str) -> Vec<&'a [u8]> {
    fields
        .iter()
        .filter(|(field, _)| field == name)
        .map(|(_, value)| value.as_slice())
        .collect()
}

/// A4 design 6 (red on the code before A4): a browser's preflight (OPTIONS with `Origin` and
/// `access-control-request-method`) from the origin the chain's responder allows is answered by core
/// before a wrong method or an unknown path is decided: 204, an empty body and the exact origin, never
/// `*`. A real path and a path no route mounts get the same answer (the route table does not leak). A
/// preflight from an origin the responder does not allow is today's answer, byte for byte.
#[tokio::test]
async fn a_preflight_from_an_allowed_origin_is_answered_204_with_its_exact_origin_on_any_path() {
    let rig = Rig::new().await;
    let real = rig
        .unrouted_as(1, "OPTIONS", KEYED, from_origin(APP_ORIGIN, true))
        .await;
    assert_eq!(real.status, 204, "the responder's status is core's answer");
    assert_eq!(
        real.header("access-control-allow-origin"),
        Some(APP_ORIGIN.as_bytes()),
        "the exact origin is echoed"
    );
    assert!(real.body.is_empty(), "a responded answer has no body");
    assert_eq!(
        real.header("www-authenticate"),
        None,
        "a preflight is not challenged"
    );
    let unknown = rig
        .unrouted_as(2, "OPTIONS", UNROUTED, from_origin(APP_ORIGIN, true))
        .await;
    assert_eq!(
        unknown, real,
        "a path no route mounts is answered as a real one"
    );

    let foreign = rig
        .unrouted_as(
            3,
            "OPTIONS",
            KEYED,
            from_origin("https://evil.example", true),
        )
        .await;
    let plain = rig.unrouted_as(4, "OPTIONS", KEYED, Vec::new()).await;
    assert_eq!(foreign.status, 401, "today's unverified answer stands");
    assert_eq!(
        foreign, plain,
        "an origin the responder does not allow changes nothing"
    );
}

/// A4 design 6 (red on the code before A4): the chain's responder runs before `keys` judges, so core's
/// 401 to a caller from the allowed origin, as delivered, carries the exact origin and `vary: origin`
/// (the browser can read it); a caller that sends no `Origin` gets a head without either.
#[tokio::test]
async fn a_core_401_for_an_allowed_origin_is_delivered_with_its_origin_and_vary() {
    let rig = Rig::new().await;
    let unrouted = |stream: u64, fields: Vec<(String, Vec<u8>)>| {
        let (request, owner) = rig.arrive_method(stream, "OPTIONS", KEYED, fields);
        async move {
            let slot = slot_of(&request);
            let Ok((response, refusal)) = super::unrouted::prepare(request, Some(slot)).await
            else {
                panic!("an unrouted request is answered")
            };
            delivered_head(
                response,
                super::delivery::ResponseAuthority::Refused(refusal),
                owner,
            )
            .await
        }
    };
    let (status, fields) = unrouted(1, from_origin(APP_ORIGIN, false)).await;
    assert_eq!(status, 401, "keys refuses a caller with no key");
    assert_eq!(
        field_of(&fields, "access-control-allow-origin"),
        [APP_ORIGIN.as_bytes()],
        "the 401 carries the exact origin, once"
    );
    assert_eq!(
        field_of(&fields, "vary"),
        [&b"origin"[..]],
        "and says it varies by origin"
    );

    let (status, fields) = unrouted(2, Vec::new()).await;
    assert_eq!(status, 401);
    assert!(
        field_of(&fields, "access-control-allow-origin").is_empty()
            && field_of(&fields, "vary").is_empty(),
        "no Origin, no stamp: {fields:?}"
    );
}

/// The listener data chain's responders run on `request` as `dispatch::prepare` runs them, once,
/// before any verifier: what they said is kept on its binding.
async fn responded_on(request: &CompletingPhysicalRequest) -> Option<u16> {
    let binding = request.binding().clone();
    assert!(
        super::answer::stamps(&binding),
        "{}: the route class carries the stamp",
        binding.head().target
    );
    let chain = slot_of(request)
        .data_chain()
        .expect("the listener has its data chain");
    super::answer::respond(&binding, &chain)
        .await
        .expect("the responders are asked")
}

/// A4 design 6: on a plane line, `keys`' 401 to a caller from the allowed origin, as delivered,
/// carries the exact origin and `vary: origin` (the stamp is unioned before verifiers run), and its
/// status and body are today's.
#[tokio::test]
async fn a_keys_401_on_a_plane_line_is_delivered_with_the_origin_and_vary() {
    let rig = Rig::new().await;
    let (mut request, owner) = rig.arrive(1, KEYED, from_origin(APP_ORIGIN, false));
    assert_eq!(
        responded_on(&request).await,
        None,
        "a POST is not a preflight"
    );
    let Err(failed) = verify(&mut request).await else {
        panic!("a caller with no key was admitted")
    };
    let route = slot_of(&request)
        .data_for(request.binding())
        .expect("the route has its data completion");
    let seat = rig.seat_of(&request).clone();
    let Ok((response, refusal)) = super::data::refuse_prepared(request, failed, &route, &seat)
    else {
        panic!("the denial has its answer")
    };
    let (status, fields) = delivered_head(
        response,
        super::delivery::ResponseAuthority::Refused(refusal),
        owner,
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(
        field_of(&fields, "access-control-allow-origin"),
        [APP_ORIGIN.as_bytes()]
    );
    assert_eq!(field_of(&fields, "vary"), [&b"origin"[..]]);
    assert_eq!(
        field_of(&fields, "www-authenticate").len(),
        1,
        "the challenge stands"
    );
}

/// A4 design 3: the stamp is decided by route class alone. A plane line and core's public metadata
/// document (fetched cross-origin by browser clients) carry it; core's reserved routes (`/auth/token`,
/// the health probes), called server to server, do not.
#[tokio::test]
async fn plane_lines_and_public_metadata_carry_the_stamp_and_core_reserved_routes_do_not() {
    const METADATA: &str = "/.well-known/oauth-protected-resource/aud";
    let rig = Rig::new().await;
    let (plane, _owner) = rig.arrive(1, KEYED, Vec::new());
    assert!(super::answer::stamps(plane.binding()), "a plane line");
    let (metadata, _owner) = rig.arrive_get(2, METADATA, Vec::new());
    assert!(
        matches!(
            metadata.binding().route().target(),
            RouteTarget::Core(RouteAuth::None)
        ),
        "the metadata document is core's public route"
    );
    assert!(
        super::answer::stamps(metadata.binding()),
        "core's public metadata document"
    );
    assert!(!busbar_kernel::plugin_routes::is_core_reserved(METADATA));
    assert!(
        busbar_kernel::plugin_routes::is_core_reserved("/auth/token"),
        "/auth/token is core's own, called server to server: never stamped"
    );
    assert!(busbar_kernel::plugin_routes::is_core_reserved(
        busbar_kernel::auth::HEALTHZ_PATH
    ));
}

/// A4 design 3, the stamp onto an answer's head: every `access-control-*` field core or the plane
/// wrote is replaced by the responder's, `vary` tokens are appended once each, applying it twice gives
/// the same head, and a switch of protocols (101) carries none.
#[tokio::test]
async fn the_stamp_replaces_cors_fields_merges_vary_and_skips_a_protocol_switch() {
    use axum::http::{HeaderValue, StatusCode};
    let rig = Rig::new().await;
    let (request, _owner) = rig.arrive(1, KEYED, from_origin(APP_ORIGIN, false));
    assert_eq!(responded_on(&request).await, None);
    let stamp = request
        .binding()
        .stamp()
        .expect("the responders ran on the request");
    let answer = |status: StatusCode, fields: &[(&'static str, &'static str)]| {
        let mut response = axum::response::Response::new(axum::body::Body::empty());
        *response.status_mut() = status;
        for (name, value) in fields {
            response
                .headers_mut()
                .append(*name, HeaderValue::from_static(value));
        }
        response
    };
    let lines = |response: &axum::response::Response| -> Vec<(String, String)> {
        response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };

    let mut plane = answer(
        StatusCode::FORBIDDEN,
        &[
            ("content-type", "application/json"),
            ("vary", "accept-encoding"),
            ("access-control-allow-origin", "*"),
            ("access-control-max-age", "5"),
        ],
    );
    super::answer::stamp_head(&mut plane, stamp);
    let once = lines(&plane);
    let value = |name: &str| -> Vec<String> {
        once.iter()
            .filter(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
            .collect()
    };
    assert_eq!(value("access-control-allow-origin"), [APP_ORIGIN]);
    assert!(
        value("access-control-max-age").is_empty(),
        "a plane's CORS field is the responder's to write"
    );
    assert_eq!(value("vary"), ["accept-encoding, origin"]);
    assert_eq!(value("content-type"), ["application/json"]);
    super::answer::stamp_head(&mut plane, stamp);
    assert_eq!(
        lines(&plane),
        once,
        "applying the stamp twice changes nothing"
    );

    let mut stated = answer(StatusCode::UNAUTHORIZED, &[("vary", "Origin")]);
    super::answer::stamp_head(&mut stated, stamp);
    assert_eq!(
        lines(&stated)
            .into_iter()
            .filter(|(name, _)| name == "vary")
            .collect::<Vec<_>>(),
        [("vary".to_owned(), "Origin".to_owned())],
        "a token the answer already varies by is not repeated"
    );

    let fields = [("access-control-allow-origin", "*")];
    let mut switched = answer(StatusCode::SWITCHING_PROTOCOLS, &fields);
    let before = lines(&switched);
    super::answer::stamp_head(&mut switched, stamp);
    assert_eq!(lines(&switched), before, "a protocol switch has no CORS");
}

/// Delivers one refusal through the listener's delivery exactly as `dispatch` does and returns
/// the counts the connection's core then holds, as (listener, step, reason, status, count), and
/// the number of record lines it holds.
async fn delivered_counts(
    response: axum::response::Response,
    refusal: busbar_kernel::inbound::native::PhysicalRefusal,
    owner: StreamOwner,
) -> (
    Vec<(
        Box<str>,
        busbar_contract::caps::StepName,
        busbar_contract::caps::ReasonCode,
        u16,
        u64,
    )>,
    usize,
) {
    use busbar_core_connector::framed_stream::session::{Feed, RegisterResponse};
    use busbar_plugin_sdk::transport::{E_END, E_HEAD};

    let (_store, service, mut ledger, cores) =
        crate::root::durability::response_intent_tests::rig().await;
    let core = cores.core();
    let connection = service
        .connection(Arc::clone(&core))
        .expect("the connection's response identities");
    let (registrations, mut registered) = tokio::sync::mpsc::channel::<RegisterResponse>(1);
    let (feeds, mut fed) = tokio::sync::mpsc::channel::<Feed>(1);
    let carrier = tokio::spawn(async move {
        let RegisterResponse { key, admitted } = registered
            .recv()
            .await
            .expect("the refusal registers its response");
        assert!(admitted.send(ledger.admit(key)).is_ok());
        let mut feed = fed.recv().await.expect("the refusal is fed to the carrier");
        let mut pieces = Vec::new();
        while let Some(piece) = feed.pieces.recv().await {
            pieces.push(piece.piece);
        }
        drop(ledger);
        pieces
    });
    let node = crate::root::plane_node::Node::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let Ok(registered) = super::delivery::RegisteredResponse::register(
        &connection,
        &registrations,
        super::delivery::ResponseAuthority::Refused(refusal),
        Arc::new(owner),
        deadline,
        &node,
    )
    .await
    else {
        panic!("the refusal registers with the listener's delivery")
    };
    assert!(
        core.refusals_held().is_empty(),
        "nothing is counted before the answer is delivered"
    );
    let completed = registered.send_http(response, &feeds).await;
    assert!(completed.result.is_ok(), "the refusal is delivered whole");
    let pieces = carrier.await.expect("the carrier ends");
    assert_eq!(pieces.first(), Some(&E_HEAD));
    assert_eq!(pieces.last(), Some(&E_END));
    let counts = core
        .refusals_held()
        .into_iter()
        .map(|count| {
            (
                count.listener.clone(),
                count.step,
                count.reason,
                count.status,
                count.count,
            )
        })
        .collect();
    (counts, core.records().held())
}

/// OWED-095 G:132 (SECURITY-OWED row 31). The native listener's refusals answer core's exact
/// bytes: 405 with `Allow` (and 404) only to a verified caller, the one 401 to anyone else; 413
/// for a verified caller's body over the cap, the one 401 for an unverified one; and on the
/// audience-bound plane the 401 carries its protected-resource metadata challenge. RFC 6750
/// §3.1: the challenge to a caller that presented a credential which was rejected carries
/// `error="invalid_token"`, and the challenge to a caller that presented none carries no `error`;
/// the status and body are the same either way. A refused request is retired at its refusal (its
/// binding is never live again) and its delivery writes exactly one count to the real sink, the
/// connection's core, and no record line.
#[tokio::test]
async fn actual_inbound_refusals_preserve_builder_bytes_unit_retirement_and_real_sink_events() {
    use busbar_contract::caps::{ReasonCode, StepName};
    use busbar_kernel::auth::admission_table::{
        TEXT_NO_ROUTE, TEXT_TOO_LARGE, TEXT_UNVERIFIED, TEXT_WRONG_METHOD,
    };

    let rig = Rig::new().await;
    let (_, token) = rig.mint("refusal-bytes").await;
    let json = || field("content-type", b"application/json");
    let one_401 = Answer {
        status: 401,
        headers: vec![json(), field("www-authenticate", b"Bearer")],
        body: core_body("authentication_required", TEXT_UNVERIFIED),
    };
    let rejected_401 = Answer {
        status: 401,
        headers: vec![
            json(),
            field("www-authenticate", b"Bearer error=\"invalid_token\""),
        ],
        body: core_body("authentication_required", TEXT_UNVERIFIED),
    };

    // 405: the path is mounted for POST only. A verified caller is told, with `Allow`.
    assert_eq!(
        rig.unrouted_as(1, "GET", KEYED, bearer(&token)).await,
        Answer {
            status: 405,
            headers: vec![json(), field("allow", b"POST")],
            body: core_body("method_not_allowed", TEXT_WRONG_METHOD),
        },
        "a verified caller's wrong method: core's 405 bytes"
    );
    assert_eq!(rig.unrouted_as(3, "GET", KEYED, Vec::new()).await, one_401);
    assert_eq!(
        rig.unrouted_as(5, "GET", KEYED, bearer("bbk_not-a-key"))
            .await,
        rejected_401,
        "an unverified caller learns nothing of the route's methods, only that its token was \
         rejected"
    );
    // 404: the same rule for a path no route has.
    assert_eq!(
        rig.unrouted_as(7, "POST", UNROUTED, bearer(&token)).await,
        Answer {
            status: 404,
            headers: vec![json()],
            body: core_body("not_found", TEXT_NO_ROUTE),
        }
    );
    assert_eq!(
        rig.unrouted_as(9, "POST", UNROUTED, Vec::new()).await,
        one_401
    );

    // 413: a verified caller's body over the cap; the route's plane cannot render the record, so
    // core's plain rendering of the row is what is written.
    let (reason, response, refusal, binding, _owner) =
        rig.over_cap(11, KEYED, bearer(&token)).await;
    assert_eq!(reason, DataRefused::TooLarge);
    assert!(
        binding.check_live().is_err(),
        "the refused request is retired at its refusal"
    );
    assert_eq!(
        refusal.counted(),
        Some((StepName::Decode, ReasonCode::BodyTooLarge))
    );
    assert_eq!(refusal.unit(), None, "no unit was opened for it");
    assert_eq!(
        Answer::of(response).await,
        Answer {
            status: 413,
            headers: vec![field("content-type", b"text/plain; charset=utf-8")],
            body: TEXT_TOO_LARGE.as_bytes().to_vec(),
        }
    );
    drop(refusal);
    let (reason, response, _refusal, _binding, _owner) = rig.over_cap(13, KEYED, Vec::new()).await;
    assert_eq!(reason, DataRefused::Credential);
    assert_eq!(
        Answer::of(response).await,
        one_401,
        "an unverified caller's oversized body is the one 401, not 413"
    );

    // Protected-resource metadata: the audience-bound plane's 401 keeps its `resource_metadata`
    // whatever is presented; a presented credential it rejects (a key nobody issued, a key minted
    // for no audience) is also told `error="invalid_token"`.
    let metadata_401 = Answer {
        status: 401,
        headers: vec![
            json(),
            field(
                "www-authenticate",
                format!(
                    "Bearer resource_metadata=\"{PUBLIC_URL}/.well-known/oauth-protected-resource/aud\""
                )
                .as_bytes(),
            ),
        ],
        body: core_body("authentication_required", TEXT_UNVERIFIED),
    };
    let metadata_rejected_401 = Answer {
        status: 401,
        headers: vec![
            json(),
            field(
                "www-authenticate",
                format!(
                    "Bearer error=\"invalid_token\", resource_metadata=\"{PUBLIC_URL}/.well-known/oauth-protected-resource/aud\""
                )
                .as_bytes(),
            ),
        ],
        body: core_body("authentication_required", TEXT_UNVERIFIED),
    };
    for (stream, fields, expected) in [
        (15, Vec::new(), &metadata_401),
        (17, bearer("bbk_not-a-key"), &metadata_rejected_401),
        (19, bearer(&token), &metadata_rejected_401),
    ] {
        assert_eq!(
            &rig.unverified(stream, AUDIENCE_PATH, fields).await,
            expected
        );
    }
    let (reason, response, _refusal, _binding, _owner) =
        rig.over_cap(21, AUDIENCE_PATH, Vec::new()).await;
    assert_eq!(reason, DataRefused::Credential);
    assert_eq!(Answer::of(response).await, metadata_401);

    // The real sink: one delivered refusal is one count on the connection's core, and the
    // retired request writes nothing more.
    let (_, response, refusal, binding, owner) = rig.over_cap(23, KEYED, bearer(&token)).await;
    let listener: Box<str> = binding.slot().into();
    let (counts, records) = delivered_counts(response, refusal, owner).await;
    assert_eq!(
        counts,
        vec![(listener, StepName::Decode, ReasonCode::BodyTooLarge, 413, 1)],
        "one count for the one refusal, on the listener it arrived on"
    );
    assert_eq!(records, 0, "a refusal with no unit is a count, not a line");
    assert!(
        binding.check_live().is_err(),
        "the delivered refusal's request stays retired"
    );
}

/// A wrong method on a path the data listener does not serve stays an unknown path, even to a
/// verified caller: 404, no `Allow`. The operator surface (`/api/v1/admin/info`) lives on the admin
/// listener alone, so the data listener tells nothing of its route table; and an issuer route
/// this generation's issuer serves nothing at (the rig's issuer is dormant) is no route, so its
/// wrong method is not told apart from an unknown path either.
#[tokio::test]
async fn a_wrong_method_off_the_data_table_stays_an_unknown_path() {
    use busbar_kernel::auth::admission_table::TEXT_NO_ROUTE;

    let rig = Rig::new().await;
    let (_, token) = rig.mint("off-table-method").await;
    let not_found = || Answer {
        status: 404,
        headers: vec![field("content-type", b"application/json")],
        body: core_body("not_found", TEXT_NO_ROUTE),
    };
    let cases = [
        ("DELETE", "/api/v1/admin/info"),
        ("POST", "/api/v1/admin/info"),
        ("GET", busbar_core_oauth2::config::TOKEN_PATH),
        ("DELETE", busbar_core_oauth2::config::TOKEN_PATH),
        ("GET", busbar_core_oauth2::config::REVOCATION_PATH),
    ];
    for (stream, (method, path)) in (1u64..).step_by(2).zip(cases) {
        assert_eq!(
            rig.unrouted_as(stream, method, path, bearer(&token)).await,
            not_found(),
            "a verified caller's {method} {path}: an unknown path's 404, no Allow"
        );
    }
}

/// ERR-CORE-method_not_allowed (1.5.5 wire, `main.rs` method fallback): a wrong method on a path
/// core itself mounts on the data listener (`/healthz`, `/livez`, `/readyz`: GET, and HEAD with
/// it) is a wrong method, not a missing path. A verified caller is told 405 with core's
/// `method_not_allowed` body and the path's methods in `Allow` (RFC 9110 §15.5.6), exactly as on
/// a plane route; a caller nobody verified still receives the one 401 (EDG-unknown_path_and_method),
/// learning nothing of the route table.
#[tokio::test]
async fn a_verified_wrong_method_on_a_core_route_is_405_on_the_native_listener() {
    use busbar_kernel::auth::admission_table::{TEXT_NO_ROUTE, TEXT_UNVERIFIED, TEXT_WRONG_METHOD};

    let rig = Rig::new().await;
    let (_, token) = rig.mint("core-wrong-method").await;
    let json = || field("content-type", b"application/json");
    let one_401 = Answer {
        status: 401,
        headers: vec![json(), field("www-authenticate", b"Bearer")],
        body: core_body("authentication_required", TEXT_UNVERIFIED),
    };
    let mut stream = 1;
    for path in ["/healthz", "/livez", "/readyz"] {
        for method in ["POST", "PUT", "DELETE"] {
            assert_eq!(
                rig.unrouted_as(stream, method, path, bearer(&token)).await,
                Answer {
                    status: 405,
                    headers: vec![json(), field("allow", b"GET, HEAD")],
                    body: core_body("method_not_allowed", TEXT_WRONG_METHOD),
                },
                "a verified caller's {method} {path}: core's 405 with the path's methods"
            );
            assert_eq!(
                rig.unrouted_as(stream + 2, method, path, Vec::new()).await,
                one_401,
                "{method} {path} with no credential: the one 401, never the 405"
            );
            assert_eq!(
                rig.unrouted_as(stream + 4, method, path, bearer("bbk_not-a-key"))
                    .await,
                rejected_401(),
                "{method} {path} with a rejected credential: the one 401, never the 405"
            );
            stream += 6;
        }
    }
    // A path nobody mounts is still a 404 to a verified caller.
    assert_eq!(
        rig.unrouted_as(stream, "POST", "/healthz/extra", bearer(&token))
            .await,
        Answer {
            status: 404,
            headers: vec![json()],
            body: core_body("not_found", TEXT_NO_ROUTE),
        }
    );
}

// ----------------------------------------------------------------------------------------------
// THE TERMINAL BOOK AT THE NATIVE ENTRY (OWED-095 G:122, G:123, G:124; cut-root/TESTS.tsv:577-579).
//
// `Node::install_native` is the one place a native data unit enters the node's terminal book. Each
// case drives it with an allocation the rig's keyed route really authorized (the Store minted the
// key, the slot's data completion verified it, the physical arrival joined it), on a node bound to
// the application Store's money book as the boot binds it (`boot::book`, `bind_book`,
// `bind_native_notary`), with the serving generation's billing (`min3_candidate::native_served`).
// The node's terminal book is funded from its own process accounts, separate from the requests'
// budget, so every byte either side holds is read exactly.

/// Set in the child process a terminal-book case re-executes itself in ([`in_own_process`]).
const TERMINAL_CHILD: &str = "BUSBAR_TERMINAL_BOOK_CASE_CHILD";
/// What the child prints once its case returned: a child that ran no case never prints it.
const TERMINAL_WITNESS: &str = "terminal-book case: exercised";
/// How long one case's child may run, its rig included.
const TERMINAL_CHILD_TIMEOUT: Duration = Duration::from_secs(120);

/// Each case binds the application Store's money book (`boot::book`), and a process binds it once
/// (its rate-card Store is bound once per process). So the case re-executes itself, alone, in a
/// child process (`--exact` on the test thread's name, [`TERMINAL_CHILD`] set) and judges the
/// child here: it must exit successfully within [`TERMINAL_CHILD_TIMEOUT`] and print
/// [`TERMINAL_WITNESS`]. Returns `true` in the child, which runs the case.
fn in_own_process() -> bool {
    if std::env::var_os(TERMINAL_CHILD).is_some() {
        return true;
    }
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let name = std::thread::current()
        .name()
        .expect("the test runner names the case's thread")
        .to_owned();
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().expect("the test binary's path"))
            .args(["--exact", &name, "--nocapture"])
            .env(TERMINAL_CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start the case in its own process"),
    );
    // Drained as it is written, so a talkative child never blocks on a full pipe.
    let mut stdout = child.0.stdout.take().expect("the case child's output");
    let output = std::thread::spawn(move || {
        use std::io::Read;
        let mut output = String::new();
        let _ = stdout.read_to_string(&mut output);
        output
    });
    let until = std::time::Instant::now() + TERMINAL_CHILD_TIMEOUT;
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll the case child") {
            break status;
        }
        assert!(
            std::time::Instant::now() < until,
            "the case child timed out"
        );
        std::thread::park_timeout(Duration::from_millis(5));
    };
    let output = output.join().expect("read the case child's output");
    assert!(
        status.success(),
        "the case child failed: {status}: {output}"
    );
    assert!(
        output.contains(TERMINAL_WITNESS)
            || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
        "the case child did not complete its case: {output}"
    );
    false
}

/// The bytes of the node accounts' Data class (`with_limits(_, NODE_BYTES, NODE_OPERATOR)`).
const NODE_BYTES: u32 = 1 << 22;
const NODE_OPERATOR: u32 = 1 << 21;
const NODE_DATA: usize = (NODE_BYTES - NODE_OPERATOR) as usize;

/// The node a served generation posts native units to and the generation's billing.
///
/// Built in the boot's order: the book first (its boot publication advances the deployment's
/// generation, ADMIN-API-1.6 6.1), then the listener's slot assembled over the generation the
/// book published (`main` installs the native slots only after `boot_app` bound the book). A slot
/// assembled before the book carries the old generation's chain epoch, and the DATA gate refuses
/// every request on it (DECISIONS-LOG, MONEY-KEY-POLICY).
struct Installer {
    node: Arc<crate::root::plane_node::Node>,
    post: Arc<crate::root::plane_node::NodeEndPost>,
    billing: busbar_kernel::plane_driver::port_billing::PortBilling,
    /// The process accounts the node's terminal book is funded from.
    storage: Arc<ProcessAdmission>,
    _book: crate::root::durability::NodeBook,
}

impl Installer {
    /// [`Self::booked`], then the rig's slot assembled again over the generation the book
    /// published, as the boot assembles its native slots after the book.
    async fn new(rig: &Rig, node: crate::root::plane_node::Node) -> Self {
        let installer = Self::booked(rig, node).await;
        rig.reload().await;
        installer
    }

    /// `node`'s terminal book is funded from fresh process accounts (when it has a book at all) and
    /// it is bound to the application Store's money book before any unit enters, as at boot. The
    /// rig's slot is left as it was assembled, before the book.
    async fn booked(rig: &Rig, node: crate::root::plane_node::Node) -> Self {
        use crate::root::test_plugins as plugins;
        let module = plugins::native_manifest(
            "store",
            &plugins::application_store_library(),
            plugins::FIXTURE_PUBLISHER,
        )
        .name;
        let app = rig.handle.load();
        let book = crate::root::boot::book(&app, &module)
            .await
            .expect("the application Store binds the money book");
        let storage = ProcessAdmission::with_limits(64, NODE_BYTES, NODE_OPERATOR);
        let node = Arc::new(node);
        if node.dial_storage().is_some() {
            node.rebind_terminal_storage(&storage);
        }
        node.bind_book(Arc::clone(&book.durability));
        node.bind_native_notary()
            .expect("bind the native audit notary to the money book");
        // As at boot, after the node is bound: the audit notary signs the money book, so the
        // book's original chain is ready for native entries.
        let audit = book
            .audit
            .as_ref()
            .expect("the application Store's money book carries its audit services");
        assert!(
            audit.start_notary(
                busbar_kernel::config::sections::DEFAULT_AUDIT_SEAL_EVERY_MS,
                busbar_kernel::governance::drain::DrainClock::new(
                    busbar_kernel::governance::drain::DRAIN_TIMEOUT,
                ),
                // As at boot: no custody floor (unit custody is gone, main.rs).
                None,
                Arc::clone(&book.durability),
            ),
            "the audit notary starts on the money book"
        );
        let post = Arc::new(crate::root::plane_node::NodeEndPost::new(Arc::clone(&node)));
        let money = Arc::new(busbar_kernel::plane_driver::PlaneMoney::new(
            Arc::clone(&rig.gov),
            Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::EndPost>,
        ));
        node.bind_native_money(&money);
        let billing = busbar_kernel::plane_driver::port_billing::PortBilling::new(
            money,
            Arc::clone(&rig.gov),
            node.kernel_and_keys().1,
            Arc::new(busbar_kernel::plane_driver::CoreAudit),
        )
        .with_journal(Arc::clone(&post) as Arc<dyn busbar_kernel::plane_driver::HookJournal>);
        Self {
            node,
            post,
            billing,
            storage,
            _book: book,
        }
    }

    /// Everything the node holds for native units: terminal entries, native entries, in-flight
    /// owners, open records-to-be, and the bytes its process accounts lend (total, Data).
    fn held(&self) -> (usize, usize, usize, usize, (usize, usize)) {
        (
            self.node.terminal_pending(),
            self.node.native_pending(),
            self.node.inflight.len(),
            self.post.open_units(),
            self.storage.used(),
        )
    }
}

/// Whether the node's bound money book can take a native entry's original capture now: the gate
/// `install_native` reads right after the terminal book's (`original_ready`).
fn original_chain_ready(installer: &Installer) -> bool {
    installer
        .node
        .book
        .get()
        .expect("the installer binds the node's money book")
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .head
        .original_ready()
        .is_some_and(|ready| ready.is_ready())
}

/// One request on the keyed route, authorized by the Store-minted `token` and registered as the
/// listener registers it (`listener_native_data`), with the stream owner and the plane's classes.
struct Authorized {
    allocation: busbar_kernel::auth::native_data::NativeDataAllocation,
    stream: Arc<StreamOwner>,
    classes: Arc<[String]>,
}

async fn authorized(
    connection: &PhysicalConnection,
    budget: &Arc<ProcessAdmission>,
    class: AdmissionClass,
    stream: u64,
    token: &str,
    rig: &Rig,
) -> Authorized {
    let (mut request, owner) =
        Rig::arrive_classed(connection, budget, class, stream, KEYED, bearer(token));
    let authorization = match verify(&mut request).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("the keyed route refused stream {stream}: {failed:?}"),
    };
    let classes = rig.seat_of(&request).driver.usage_classes();
    let authorized = request
        .complete(authorization)
        .unwrap_or_else(|_| panic!("stream {stream}: the authorization joins its arrival"));
    let allocation = busbar_kernel::auth::native_data::NativeDataAllocation::register(authorized)
        .unwrap_or_else(|refused| panic!("stream {stream}: the allocation registers: {refused:?}"))
        .with_downgrades(Arc::clone(&rig.gov));
    Authorized {
        allocation,
        stream: Arc::new(owner),
        classes,
    }
}

impl Authorized {
    fn install(
        &mut self,
        installer: &Installer,
    ) -> Result<
        crate::root::plane_node::NativeNodeHandle,
        (
            InputError,
            Option<crate::root::plane_node::NativeNodeHandle>,
        ),
    > {
        installer
            .node
            .install_native(
                &mut self.allocation,
                Arc::clone(&self.stream),
                Arc::clone(&installer.post),
                &installer.billing,
                Arc::clone(&self.classes),
            )
            .map(|(handle, _unit, _ordinary)| handle)
    }
}

/// An Operator-class listener on the rig's same slot, its connection and its request budget: the
/// dedicated operator listener's class, assigned by boot assembly, never by the request.
fn operator_door(rig: &Rig) -> (PhysicalListener, PhysicalConnection, Arc<ProcessAdmission>) {
    let listener = PhysicalListener::new(
        Arc::clone(&rig.handle),
        "listen".into(),
        Arc::clone(&rig.transport),
        AdmissionClass::Operator,
        Arc::new(|app, name| {
            crate::root::serve::native_slot(app, name).map(|slot| slot.prepared().clone())
        }),
    )
    .expect("the operator listener selects the installed slot");
    let budget = ProcessAdmission::with_limits(64, 1 << 22, 1 << 21);
    let connection = listener.connect(
        AcceptedConnection::capture(
            &budget.connection_storage(AdmissionClass::Operator),
            "192.0.2.1",
            "192.0.2.2",
            "http/1.1",
            &[],
        )
        .expect("the operator connection facts are captured"),
    );
    (listener, connection, budget)
}

/// OWED-095 G:122 (cut-root/TESTS.tsv:577). A native unit enters the terminal book under its
/// request's admission class: a Data request's entry is charged to the node's Data account and to
/// nothing else. An entry the book refuses (its Data partition full) leaves nothing behind: no
/// terminal or native entry, no in-flight owner, no open record-to-be, not one byte more on the
/// node's accounts and not one byte more on the request's own budget (the receipt credit and the
/// ordinary terminal slot reserved before the entry are returned).
#[tokio::test]
async fn reservation_uses_the_request_class_and_unwinds_before_effects() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("terminal-class").await;
    let mut first = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        1,
        &token,
        &rig,
    )
    .await;
    let mut refused = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        3,
        &token,
        &rig,
    )
    .await;
    assert_eq!(
        installer.held(),
        (0, 0, 0, 0, (0, 0)),
        "nothing entered yet"
    );
    let _entered = match first.install(&installer) {
        Ok(handle) => handle,
        Err((error, _)) => panic!("an authorized Data unit enters the book: {error:?}"),
    };
    let (pending, native, inflight, open, (total, data)) = installer.held();
    assert_eq!(
        (pending, native, inflight, open),
        (1, 1, 1, 1),
        "one entry, one owner, one record-to-be"
    );
    assert!(
        data > 0,
        "the Data unit's entry is charged to the node's Data account"
    );
    assert_eq!(
        total, data,
        "a Data unit's entry is charged to no Operator byte"
    );

    // Fill the node's Data partition: the next Data entry cannot be backed.
    let _full = installer
        .storage
        .connection_storage(AdmissionClass::Data)
        .try_reserve(NODE_DATA - data)
        .expect("the rest of the node's Data account is held");
    let before = installer.held();
    let request_before = rig.budget.used();
    match refused.install(&installer) {
        Ok(_) => panic!("a Data entry the full partition cannot back is admitted"),
        Err((error, handle)) => {
            assert!(
                matches!(error, InputError::Capacity),
                "refused for capacity: {error:?}"
            );
            assert!(
                handle.is_none(),
                "a refused entry leaves no handle to a book entry"
            );
        }
    }
    assert_eq!(
        installer.held(),
        before,
        "the refused entry leaves the node exactly as it was"
    );
    assert_eq!(
        rig.budget.used(),
        request_before,
        "the refused entry returns every byte it reserved from its request"
    );
    println!("{TERMINAL_WITNESS}");
}

/// OWED-095 G:123 (cut-root/TESTS.tsv:578). On a node with no bound terminal book (production's
/// node before the boot binds its terminal storage), `install_native` refuses an authorized native
/// unit with `Invalid`, before any effect: no entry, no in-flight owner, no record-to-be, and every
/// byte reserved from the request returned. The same node, once its terminal storage is bound,
/// admits the next authorized unit: the refusal was the unbound book's, not another gate's.
#[tokio::test]
async fn unbound_terminal_storage_refuses_before_effects() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(
        &rig,
        crate::root::plane_node::Node::without_terminal_storage(),
    )
    .await;
    let (_, token) = rig.mint("terminal-unbound").await;
    let mut unit = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        1,
        &token,
        &rig,
    )
    .await;
    let mut next = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        3,
        &token,
        &rig,
    )
    .await;
    assert!(
        installer.node.dial_storage().is_none(),
        "the node has no terminal book"
    );
    assert!(
        original_chain_ready(&installer),
        "the money book's original chain is ready before the unbound book refuses"
    );
    let request_before = rig.budget.used();
    match unit.install(&installer) {
        Ok(_) => panic!("a node with no terminal book admits a native unit"),
        Err((error, handle)) => {
            assert!(
                matches!(error, InputError::Invalid),
                "refused as invalid: {error:?}"
            );
            assert!(handle.is_none(), "no entry was made");
        }
    }
    assert_eq!(
        installer.held(),
        (0, 0, 0, 0, (0, 0)),
        "nothing entered, nothing is owned or open"
    );
    assert_eq!(
        rig.budget.used(),
        request_before,
        "every byte reserved from the request is returned"
    );

    installer.node.rebind_terminal_storage(&installer.storage);
    assert!(
        installer.node.dial_storage().is_some(),
        "the rebound node has its terminal book"
    );
    assert!(
        original_chain_ready(&installer),
        "the money book's original chain is still ready after the refusal and the rebind"
    );
    if let Err((error, handle)) = next.install(&installer) {
        panic!(
            "with its terminal storage bound the same node admits the next unit: {error:?} (entry made: {})",
            handle.is_some()
        );
    }
    assert_eq!(installer.node.terminal_pending(), 1);
    println!("{TERMINAL_WITNESS}");
}

/// OWED-095 G:124 (cut-root/TESTS.tsv:579). With the node's Data storage saturated,
/// `install_native` refuses a Data unit (Capacity, nothing entered) and still admits an Operator
/// unit: the Operator reserve is the operator's, never lent to Data.
#[tokio::test]
async fn saturated_data_terminal_storage_keeps_operator_reservations() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("terminal-saturated").await;
    let mut data = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        1,
        &token,
        &rig,
    )
    .await;
    let (_listener, connection, budget) = operator_door(&rig);
    let mut operator = authorized(
        &connection,
        &budget,
        AdmissionClass::Operator,
        1,
        &token,
        &rig,
    )
    .await;
    let _full = installer
        .storage
        .connection_storage(AdmissionClass::Data)
        .try_reserve(NODE_DATA)
        .expect("the node's whole Data account is held");
    let saturated = installer.held();

    match data.install(&installer) {
        Ok(_) => panic!("a Data unit enters a saturated Data partition"),
        Err((error, handle)) => {
            assert!(
                matches!(error, InputError::Capacity),
                "refused for capacity: {error:?}"
            );
            assert!(handle.is_none(), "no entry was made");
        }
    }
    assert_eq!(
        installer.held(),
        saturated,
        "the refused Data unit leaves nothing"
    );

    if let Err((error, _)) = operator.install(&installer) {
        panic!("an Operator unit keeps its reserve while Data is saturated: {error:?}");
    }
    let (pending, native, _, _, (total, data_bytes)) = installer.held();
    assert_eq!(
        (pending, native),
        (1, 1),
        "the Operator unit entered the book"
    );
    assert_eq!(data_bytes, NODE_DATA, "no Data byte moved");
    assert!(
        total > saturated.4 .0,
        "the Operator unit's entry is charged to the Operator reserve"
    );
    println!("{TERMINAL_WITNESS}");
}

/// OWED-095 P095-24 F:121 (cut-root/TESTS.tsv:390), MONEY. A unit's terminal custody (its original
/// receipt credit and its ordinary terminal slot) is funded from its own request before the
/// monetary gate. With the request's storage exhausted, `install_native` refuses an authorized Data
/// unit with `Capacity` before a session attaches: no handle, no book entry, no in-flight owner, no
/// record-to-be, no money unit on the bound seam, no governed-admission hold, and every byte of the
/// request's budget exactly where it was. Once the request's storage is returned, the same node
/// admits the next authorized unit: the refusal was the unfunded custody's, not another gate's.
#[tokio::test]
async fn exhausted_terminal_storage_refuses_before_session_attachment() {
    if !in_own_process() {
        return;
    }
    /// The rig's request budget (`Rig::new`: `with_limits(64, 1 << 22, 0)`), every byte Data's.
    const REQUEST_BYTES: usize = 1 << 22;
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("terminal-exhausted").await;
    let mut unit = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        1,
        &token,
        &rig,
    )
    .await;
    let arrived = rig.budget.used();
    assert_eq!(arrived.0, arrived.1, "every request byte is Data's");
    // Exhaust the request's own storage: the custody it would fund has no byte left.
    let exhausted = unit
        .allocation
        .request()
        .try_reserve(REQUEST_BYTES - arrived.0)
        .expect("the rest of the request's budget is held");
    assert_eq!(
        rig.budget.used(),
        (REQUEST_BYTES, REQUEST_BYTES),
        "the request's budget is exhausted"
    );
    assert!(
        unit.allocation.request().try_reserve(1).is_err(),
        "not one more byte can be reserved for the request"
    );
    assert_eq!(
        installer.held(),
        (0, 0, 0, 0, (0, 0)),
        "nothing entered yet"
    );
    assert_eq!(
        installer.node.native_open_unit_count(),
        0,
        "no money unit yet"
    );
    assert_eq!(rig.gov.admissions().live(), 0, "no governed hold yet");

    match unit.install(&installer) {
        Ok(_) => panic!("unfunded terminal custody admitted a native unit"),
        Err((error, handle)) => {
            assert!(
                matches!(error, InputError::Capacity),
                "refused for capacity: {error:?}"
            );
            assert!(
                handle.is_none(),
                "a refused unit leaves no handle a session could attach to"
            );
        }
    }
    assert_eq!(
        installer.held(),
        (0, 0, 0, 0, (0, 0)),
        "no terminal or native entry, no in-flight owner, no record-to-be, no node byte"
    );
    assert_eq!(installer.node.native_pending(), 0, "native_pending 0");
    assert_eq!(
        installer.node.native_open_unit_count(),
        0,
        "no money unit opened on the bound seam"
    );
    assert_eq!(rig.gov.admissions().live(), 0, "no governed-admission hold");
    assert_eq!(
        rig.budget.used(),
        (REQUEST_BYTES, REQUEST_BYTES),
        "the refusal kept no byte and returned every byte it reserved"
    );

    drop(exhausted);
    assert_eq!(
        rig.budget.used(),
        arrived,
        "the held rest of the request's budget is returned exactly"
    );
    let mut next = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        3,
        &token,
        &rig,
    )
    .await;
    if let Err((error, _)) = next.install(&installer) {
        panic!("with its request's storage free the same node admits the next unit: {error:?}");
    }
    assert_eq!(installer.node.terminal_pending(), 1);
    assert_eq!(installer.node.native_pending(), 1);
    println!("{TERMINAL_WITNESS}");
}

/// The existing signed HTTP fixture supplies the original transport. No upgrade image or
/// upgrade-producing plane is needed: this deliberately broken handover has lost its answer
/// feed, which `adopt` must refuse before a second transport can begin.
async fn failed_attachment_through_supervisor(
    rig: &Rig,
    installer: &Installer,
    connection: PhysicalConnection,
    owner: &Arc<StreamOwner>,
    handle: crate::root::plane_node::NativeNodeHandle,
    snapshot: Arc<busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot>,
) -> busbar_contract::response_delivery::DeliverySnapshot {
    use busbar_core_connector::framed_stream::session::Act;
    use busbar_kernel::plane_driver::port_session::{ClientSink, ToClient};
    use busbar_plugin_sdk::records::{tag, Reply, U32Rec, Writer};
    use busbar_plugin_sdk::transport::E_HEAD;
    use std::task::{Context, Poll, Waker};

    crate::root::exit::needs_dropped_in_plugins("BUSBAR_NATIVE_LISTENER_FIXTURE");
    let directory = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_NATIVE_LISTENER_FIXTURE")
            .expect("the root test runner supplies its signed HTTP fixture"),
    );
    let plugins = crate::test_common::plugins::trusted_config(&directory.join("plugins"));
    let grammar = crate::root::min3_boot::fixture::grammar(&plugins).unwrap();
    let document = std::fs::read_to_string(directory.join("config.yaml")).unwrap();
    let dataset = crate::tests::native_listener::FreshDataset::new();
    let document = dataset.config(&document);
    let deploy = busbar_kernel::config::deploy_from_yaml_str(&document, &grammar).unwrap();
    let cfg = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
    let identity = std::fs::read_to_string(directory.join("transport-identity")).unwrap();
    let (_admitted, serving) = crate::root::min3_boot::fixture::open(
        &cfg,
        &plugins,
        Arc::new(crate::root::door_steps::Rules::default()),
    )
    .await
    .expect("open the signed transport fixture")
    .admit_serving()
    .await;
    let transport = serving
        .transport(&cfg, identity.trim())
        .await
        .expect("open HTTP");
    let workers = transport.workers.start();
    let native = Arc::new(NativeListener {
        slot: "listen".into(),
        port: Arc::clone(&transport.port),
        physical: PhysicalListener::new(
            Arc::clone(&rig.handle),
            "listen".into(),
            Arc::clone(&rig.transport),
            AdmissionClass::Data,
            Arc::new(|app, name| {
                crate::root::serve::native_slot(app, name).map(|slot| slot.prepared().clone())
            }),
        )
        .unwrap(),
        budget: Arc::clone(&rig.budget),
        class: AdmissionClass::Data,
        limits: NativeLimits {
            max_connections: 2,
            body_bytes: 1024,
            stall_ms: None,
            handshake_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            drain_grace: Duration::from_secs(5),
        },
        select: Arc::new(crate::root::serve::native_slot),
        admin: None,
    });
    installer
        .node
        .bind_response_intents(
            &rig.gov.core_store_handle().unwrap(),
            installer
                ._book
                .response_intents
                .as_ref()
                .expect("book response intents")
                .clone(),
        )
        .expect("bind the original book's response intents");

    // Commit the plane's 101 through the real handover pipe. Its HTTP sink takes the head;
    // only the production supervisor will decide the unit's fault when the attachment fails.
    struct HeadSink;
    impl ClientSink for HeadSink {
        fn poll_items(&self, _: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
            assert!(matches!(
                items.as_slice(),
                [ToClient::Head { status: 101, .. }]
            ));
            items.clear();
            Poll::Ready(true)
        }
    }
    let pipe = handover::UpgradePipe::new(
        Arc::new(HeadSink),
        Some(handover::HandTo {
            carrier: crate::root::min3_boot::transports::ServedTransport {
                instance: "refusing-attachment".into(),
                port: crate::root::min3_boot::transports::tests::framer(&["websocket"]),
            },
            request: snapshot,
            withheld: Arc::default(),
            owner: Arc::clone(owner),
        }),
    );
    assert_eq!(
        pipe.poll_items(
            &mut Context::from_waker(Waker::noop()),
            &mut vec![ToClient::Head {
                status: 101,
                fields: vec![]
            },]
        ),
        Poll::Ready(true)
    );
    assert!(pipe.switched());

    // A real accepted TCP writer and the actual HTTP session reach UPGRADE. The answer feed
    // is absent when supervision resumes: that is the failed attachment under test.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let mut opened = native
        .accepted(socket, None, std::time::Instant::now())
        .await
        .expect("begin the HTTP transport");
    let actions = opened.conn.ingest(
        b"GET /v1/messages HTTP/1.1\r\nHost: gw.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n",
        Instant::now(),
    ).expect("the HTTP upgrade request parses");
    assert!(actions
        .iter()
        .any(|action| matches!(action, Act::Head { stream: 1, .. })));
    let mut head = Reply::new();
    head.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .unwrap();
    let actions = opened
        .conn
        .emit(1, E_HEAD, 0, head.as_bytes(), Instant::now())
        .expect("HTTP hands over the committed 101");
    assert!(
        actions
            .iter()
            .any(|action| matches!(action, Act::Upgrade { .. })),
        "the actual transport must hand over, not fail before adoption"
    );
    let responses = installer.node.response_intents().unwrap();
    let response = responses.connection(installer.node.core_audit()).unwrap();
    let handles = opened
        .delivery
        .admit(response.key(1, None).unwrap())
        .unwrap();
    handles.input.retired();
    let watch = handles.watch;
    let now = Instant::now();
    let mut ingress = NativeIngress::new(
        connection,
        Arc::clone(&rig.budget),
        AdmissionClass::Data,
        1024,
        None,
        None,
    );
    ingress.slots.push(InputSlot {
        stream: 1,
        deadline: None,
        body_started: tokio::time::Instant::now(),
        body_deadline: now + Duration::from_secs(5),
        pending: None,
        body: None,
        owner: Arc::clone(owner),
        node: Some(handle),
        carrier_reported: false,
        refused: None,
        answered_at_head: false,
    });
    opened.ingress = ingress;
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        serving::tests::run(opened, native, Arc::clone(&installer.node)),
    )
    .await
    .expect("the failed adoption terminates its supervisor");
    assert!(
        matches!(result, Err(InputError::Invalid)),
        "missing feed refuses adoption: {result:?}"
    );
    let mut received = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut received),
    )
    .await
    .expect("the original writer closed")
    .unwrap();
    assert!(
        received.is_empty(),
        "a failed attachment writes no 101: {received:?}"
    );
    workers.stop().await.expect("join transport workers");
    watch.snapshot()
}

/// OWED-095 P:8: a committed 101 whose transport hands over without its answer feed fails
/// attachment. Drive the production supervisor, including adopt and writer retirement: deleting
/// its fault election must turn the exact Failed(Route, HandoffMismatch) assertion red. The
/// second unit stays installed until its own settlement; both units seal once and release all
/// owners. A late settlement neither charges money nor creates another record.
#[tokio::test]
async fn a_failed_session_attachment_records_its_fault_and_cleans_up_once() {
    use busbar_contract::caps::{Abort, Outcome, ReasonCode, StepName};
    use busbar_contract::response_delivery::{DeliverySnapshot, DeliveryTerminal, ResponseStop};
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("failed-attachment").await;
    let connection = rig.connect();
    let (mut request, owner) = Rig::arrive_classed(
        &connection,
        &rig.budget,
        AdmissionClass::Data,
        1,
        KEYED,
        bearer(&token),
    );
    let snapshot = request
        .binding()
        .snapshot()
        .expect("capture the upgrading request");
    let authorization = verify(&mut request)
        .await
        .expect("authorize the upgrading request");
    let classes = rig.seat_of(&request).driver.usage_classes();
    let physical = request
        .complete(authorization)
        .unwrap_or_else(|_| panic!("join authorization"));
    let mut attaching = Authorized {
        allocation: busbar_kernel::auth::native_data::NativeDataAllocation::register(physical)
            .expect("register the upgrading request")
            .with_downgrades(Arc::clone(&rig.gov)),
        stream: Arc::new(owner),
        classes,
    };
    let mut served = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        3,
        &token,
        &rig,
    )
    .await;
    let failed = match attaching.install(&installer) {
        Ok(handle) => handle,
        Err((error, _)) => panic!("the upgrading unit enters the book: {error:?}"),
    };
    let untouched = match served.install(&installer) {
        Ok(handle) => handle,
        Err((error, _)) => panic!("the other unit enters the book: {error:?}"),
    };
    let (pending, native, inflight, open, _) = installer.held();
    assert_eq!(
        (pending, native, inflight, open),
        (2, 2, 2, 2),
        "two entries, two owners, two records-to-be"
    );
    let records = || {
        installer
            ._book
            .durability
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .audit_records()
            .iter()
            .map(|record| (record.outcome.unit_end, record.unit.status))
            .collect::<Vec<_>>()
    };
    assert!(records().is_empty(), "no record yet");

    let delivery = failed_attachment_through_supervisor(
        &rig,
        &installer,
        connection,
        &attaching.stream,
        failed.clone(),
        snapshot,
    )
    .await;
    assert!(
        delivery
            .terminal
            .is_some_and(|end| matches!(end, DeliveryTerminal::Failed(_))),
        "the actual failed handover retires its writer: {delivery:?}"
    );
    assert!(
        !delivery.first_payload_written,
        "no 101 or body reached the peer"
    );
    assert_eq!(
        installer.node.native_pending(),
        2,
        "the other unit is still installed"
    );
    // Then the cancelled request settles as a cut answer: nothing was written for the 101.
    let arrived = busbar_kernel::store::monotonic_ns();
    let cut_answer = |handle: &crate::root::plane_node::NativeNodeHandle| {
        handle.delivered(
            &DeliverySnapshot {
                first_payload_written: false,
                terminal: Some(DeliveryTerminal::Failed(ResponseStop::Cancelled)),
            },
            None,
            crate::root::plane_node::Measured::of(
                101,
                arrived,
                None,
                busbar_kernel::store::monotonic_ns(),
            ),
            0,
            true,
            false,
        )
    };
    let settled = failed.delivered(
        &delivery,
        None,
        crate::root::plane_node::Measured::of(
            101,
            arrived,
            None,
            busbar_kernel::store::monotonic_ns(),
        ),
        0,
        true,
        false,
    );
    assert!(
        settled.is_ok(),
        "the cut answer retires the unit and replaces nothing: {settled:?}"
    );
    let retired_failed = tokio::time::timeout(Duration::from_secs(30), async {
        let mut cursor = None;
        while installer.node.native_pending() != 1 || installer.node.terminal_pending() != 1 {
            installer.node.drive_native_sweep(&mut cursor).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        retired_failed.is_ok(),
        "only the failed attachment retires: {:?}",
        installer.held()
    );
    assert_eq!(
        records(),
        vec![(
            Outcome::Failed(StepName::Route, ReasonCode::HandoffMismatch),
            101
        )],
        "the supervisor must record the failed handover, not caller loss"
    );
    let (pending, native, inflight, open, _) = installer.held();
    assert_eq!(
        (pending, native, inflight, open),
        (1, 1, 1, 1),
        "retirement removes only its own open and leaves the second unit's owners intact"
    );
    // The other unit's request is cut the same way, with no hand-over of its own failed.
    let other = cut_answer(&untouched);
    assert!(
        other.is_ok(),
        "the other unit's cut answer retires it: {other:?}"
    );

    // The node's own pulse seals and retires them, as the process upkeep drives it.
    let retired = tokio::time::timeout(Duration::from_secs(30), async {
        let mut cursor = None;
        while installer.node.native_pending() != 0 || installer.node.terminal_pending() != 0 {
            installer.node.drive_native_sweep(&mut cursor).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        retired.is_ok(),
        "both units retire: {} installed, {} in the terminal book, records {:?}",
        installer.node.native_pending(),
        installer.node.terminal_pending(),
        records()
    );
    let sealed = records();
    assert_eq!(sealed.len(), 2, "one record per unit: {sealed:?}");
    assert_eq!(
        sealed
            .iter()
            .filter(|(end, status)| *end
                == Outcome::Failed(StepName::Route, ReasonCode::HandoffMismatch)
                && *status == 101)
            .count(),
        1,
        "the failed attachment seals exactly one record of its fault: {sealed:?}"
    );
    let client_gone = Outcome::Aborted(Abort::Kernel {
        reason: ReasonCode::ClientGone,
    });
    assert_eq!(
        sealed
            .iter()
            .filter(|(end, status)| *end == client_gone && *status == 101)
            .count(),
        1,
        "the other unit seals its own cut, the fault is not its: {sealed:?}"
    );
    assert_eq!(
        installer.held(),
        (0, 0, 0, 0, (0, 0)),
        "every entry, owner, record-to-be and node byte is released"
    );
    assert_eq!(
        installer.node.native_open_unit_count(),
        0,
        "no money unit is left open"
    );
    assert_eq!(rig.gov.admissions().live(), 0, "no governed-admission hold");

    // Cleaned up once: a later settle on the retired unit finds no entry.
    let late = cut_answer(&failed);
    assert!(
        matches!(late, Err(InputError::Invalid)),
        "a later settle on the retired unit settles nothing: {late:?}"
    );
    let mut cursor = None;
    assert_eq!(
        installer.node.drive_native_sweep(&mut cursor).await,
        0,
        "a later pulse retires nothing"
    );
    assert_eq!(records(), sealed, "and seals nothing more");
    let book = installer
        ._book
        .durability
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let billed: Vec<_> = book
        .audit_records()
        .iter()
        .map(|record| (record.usage.fee_count, record.usage.lines.len()))
        .collect();
    assert_eq!(
        billed,
        vec![(0, 0), (0, 0)],
        "the failed attachment and its later settle incur no fee or usage"
    );
    assert_eq!(
        installer.node.native_open_unit_count(),
        0,
        "a late settle reopens no money owner"
    );

    println!("{TERMINAL_WITNESS}");
}

// ----------------------------------------------------------------------------------------------
// SETTLE-ON-DROP (designer 1A-reds, pm/designs/SPAWN-GEN.md, PT1 row SETTLE-ON-DROP). A unit's
// settlement (`listener_native_data::DataSettlement`) dropped before its terminal is elected (its
// finish torn down while it waits on its session; its finish returning an error before its
// terminal) still ends its unit once, as the cut it is: its terminal is elected, its line sealed,
// its admission place given back and its book entry retired. Before the fix nothing did, and no
// pulse ever swept the entry (the node pulse only takes entries whose terminal is elected).

/// The answer the cases' settlements are finished with: one answer sent as `dispatch` sends it
/// (the one unverified 401 to an anonymous caller on `stream`), and what its delivery keeps alive.
/// It arrives on a connection of its own, admitted to a budget of its own, so the rig's budget
/// counts only the cases' own requests. Its stand-in carrier takes every piece and then lets its
/// connection go (its ledger dropped), which the delivery ledger records as the caller gone
/// (`DeliveryLedger`'s drop: a failed terminal), never `whole`: see [`whole`].
async fn delivered_answer(
    rig: &Rig,
    stream: u64,
) -> (super::delivery::CompletedResponse, impl Sized) {
    use busbar_core_connector::framed_stream::session::{Feed, RegisterResponse};

    let budget = ProcessAdmission::with_limits(64, 1 << 22, 0);
    let door = Rig::connect_on(&rig.listener, &budget);
    let (mut request, owner) = Rig::arrive_classed(
        &door,
        &budget,
        AdmissionClass::Data,
        stream,
        KEYED,
        Vec::new(),
    );
    let failed = match verify(&mut request).await {
        Ok(_) => panic!("an anonymous caller was admitted on a principal-required route"),
        Err(failed) => failed,
    };
    let route = slot_of(&request)
        .data_for(request.binding())
        .expect("the route has its data completion");
    let seat = rig.seat_of(&request).clone();
    let Ok((response, refusal)) = super::data::refuse_prepared(request, failed, &route, &seat)
    else {
        panic!("the anonymous caller's denial has its answer")
    };
    let (store, service, mut ledger, cores) =
        crate::root::durability::response_intent_tests::rig().await;
    let connection = service
        .connection(cores.core())
        .expect("the connection's response identities");
    let (registrations, mut registered) = tokio::sync::mpsc::channel::<RegisterResponse>(1);
    let (feeds, mut fed) = tokio::sync::mpsc::channel::<Feed>(1);
    let carrier = tokio::spawn(async move {
        let RegisterResponse { key, admitted } = registered
            .recv()
            .await
            .expect("the answer registers its response");
        assert!(admitted.send(ledger.admit(key)).is_ok());
        let mut feed = fed.recv().await.expect("the answer is fed to the carrier");
        while feed.pieces.recv().await.is_some() {}
        // The carrier is gone after the answer's last piece: its delivery is terminal.
        drop(ledger);
    });
    let node = crate::root::plane_node::Node::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let Ok(registered) = super::delivery::RegisteredResponse::register(
        &connection,
        &registrations,
        super::delivery::ResponseAuthority::Refused(refusal),
        Arc::new(owner),
        deadline,
        &node,
    )
    .await
    else {
        panic!("the answer registers with the listener's delivery")
    };
    let completed = registered.send_http(response, &feeds).await;
    assert!(completed.result.is_ok(), "the answer is delivered whole");
    carrier.await.expect("the carrier ends");
    (
        completed,
        (store, service, cores, connection, node, door, budget),
    )
}

/// The verdict of `answer` had it been delivered whole (`Complete`, its first payload reading
/// kept): what the cases whose answer went out whole hand their finish. [`delivered_answer`]'s
/// own verdict is the caller gone, and a finish handed that cuts its unit's session at once and
/// settles it `Aborted(ClientGone)`, the delivery's verdict.
fn whole(
    answer: &busbar_contract::response_delivery::DeliverySnapshot,
) -> busbar_contract::response_delivery::DeliverySnapshot {
    busbar_contract::response_delivery::DeliverySnapshot {
        terminal: Some(busbar_contract::response_delivery::DeliveryTerminal::Complete),
        ..*answer
    }
}

/// One request on the keyed route, authorized by `token`, installed in `installer`'s book with its
/// pending authority bound, and its settlement after its head as `prepare_for` makes it: its
/// session is `work`, its unit's cut is `cut`. Its unit is never admitted (no session runs here).
async fn settlement_after_head(
    rig: &Rig,
    installer: &Installer,
    token: &str,
    stream: u64,
    work: Option<
        tokio::task::JoinHandle<
            Result<
                busbar_kernel::plane_driver::port::NativeServed,
                busbar_kernel::plane_driver::port::ServeError,
            >,
        >,
    >,
    cut: tokio_util::sync::CancellationToken,
) -> super::data::DataSettlement {
    let (mut request, owner) = Rig::arrive_classed(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        stream,
        KEYED,
        bearer(token),
    );
    let seat = rig.seat_of(&request).clone();
    let authorization = match verify(&mut request).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("the keyed route refused stream {stream}: {failed:?}"),
    };
    let classes = seat.driver.usage_classes();
    let authorized = request
        .complete(authorization)
        .unwrap_or_else(|_| panic!("stream {stream}: the authorization joins its arrival"));
    let mut allocation =
        busbar_kernel::auth::native_data::NativeDataAllocation::register(authorized)
            .unwrap_or_else(|refused| {
                panic!("stream {stream}: the allocation registers: {refused:?}")
            })
            .with_downgrades(Arc::clone(&rig.gov));
    let owner = Arc::new(owner);
    let (handle, unit, ordinary) = match installer.node.install_native(
        &mut allocation,
        Arc::clone(&owner),
        Arc::clone(&installer.post),
        &installer.billing,
        classes,
    ) {
        Ok(installed) => installed,
        Err((error, _)) => panic!("stream {stream}: the unit enters the book: {error:?}"),
    };
    let journal = unit.journal.clone();
    let pending = Arc::new(
        allocation
            .into_pending_runtime(&seat, journal, move |_| {
                drop(unit);
                unreachable!("no session runs here: the unit is never admitted")
            })
            .unwrap_or_else(|_| panic!("stream {stream}: the request's pending authority")),
    );
    handle
        .bind_pending(Arc::clone(&pending))
        .expect("the unit's entry binds its pending authority");
    super::data::DataSettlement::after_head(
        pending,
        installer.billing.clone(),
        work,
        cut,
        handle,
        ordinary,
        owner,
    )
}

/// The dropped settlement's unit ended once, as the cut it is: the node's own pulse seals its one
/// line and retires it; every entry, owner, record-to-be and node byte is released; no money unit
/// is open; the request's admission place is back (`places` is the count before it arrived); and
/// a later pulse retires and seals nothing more.
async fn settled_once(rig: &Rig, installer: &Installer, places: usize) {
    settled_once_answered(rig, installer, places, Some(200)).await;
}

/// [`settled_once`], its one line's answered status `status` when the unit was answered (`None`:
/// an answer never measured, whose status is not judged here).
async fn settled_once_answered(
    rig: &Rig,
    installer: &Installer,
    places: usize,
    status: Option<u16>,
) {
    use busbar_contract::caps::{Outcome, ReasonCode, StepName};
    let records = || {
        installer
            ._book
            .durability
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .audit_records()
            .iter()
            .map(|record| (record.outcome.unit_end, record.unit.status))
            .collect::<Vec<_>>()
    };
    let retired = tokio::time::timeout(Duration::from_secs(30), async {
        let mut cursor = None;
        while installer.node.native_pending() != 0 || installer.node.terminal_pending() != 0 {
            installer.node.drive_native_sweep(&mut cursor).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        retired.is_ok(),
        "the dropped settlement's unit is settled and retires: held {:?}, records {:?}",
        installer.held(),
        records()
    );
    let sealed = records();
    let cut = Outcome::Failed(StepName::Route, ReasonCode::DestinationUnreachable);
    assert_eq!(
        sealed
            .iter()
            .map(|(end, sealed_status)| (*end, status.map(|_| *sealed_status)))
            .collect::<Vec<_>>(),
        vec![(cut, status)],
        "exactly one line, sealing the cut: its session never ran"
    );
    assert_eq!(
        installer.held(),
        (0, 0, 0, 0, (0, 0)),
        "every entry, owner, record-to-be and node byte is released"
    );
    assert_eq!(
        installer.node.native_open_unit_count(),
        0,
        "no money unit is left open"
    );
    assert_eq!(
        rig.budget.places_in_use(),
        places,
        "the request's admission place is given back"
    );
    let mut cursor = None;
    assert_eq!(
        installer.node.drive_native_sweep(&mut cursor).await,
        0,
        "a later pulse retires nothing"
    );
    assert_eq!(records(), sealed, "and seals nothing more: settled once");
}

/// SETTLE-ON-DROP, the torn-down stream (path p4): after its head, the stream's finish is dropped
/// while it waits on its unit's session (its connection torn down). The unit's session is let go
/// (its cut fires), and the unit is settled once, as the cut it is, and retires. Its answer went
/// out whole ([`whole`]): a failed verdict would cut the session at once, and nothing would wait.
#[tokio::test]
async fn a_stream_torn_down_after_its_head_settles_once_and_retires() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("settle-on-drop-torn").await;
    let places = rig.budget.places_in_use();
    let (completed, delivery) = delivered_answer(&rig, 1).await;
    // The unit's session runs until its unit is cut.
    let cut = tokio_util::sync::CancellationToken::new();
    let session_cut = cut.clone();
    let work = tokio::spawn(async move {
        session_cut.cancelled().await;
        Err(busbar_kernel::plane_driver::port::ServeError::Cancelled)
    });
    let settlement = settlement_after_head(&rig, &installer, &token, 1, Some(work), cut).await;
    let torn = tokio::time::timeout(
        Duration::from_millis(200),
        settlement.finish(&completed.delivery, &whole(&completed.snapshot)),
    )
    .await;
    assert!(
        torn.is_err(),
        "the finish waits on the unit's session until it is torn down"
    );
    drop((completed, delivery));
    settled_once(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// SETTLE-ON-DROP, an early error of the finish (path p1): the finish returns an error before it
/// elects the unit's terminal (here the verdict it is handed, the answer gone out whole
/// ([`whole`]), is not the one its delivery's reader holds). The unit is settled once, as the cut
/// it is, on that verdict, and retires.
#[tokio::test]
async fn a_finish_that_fails_before_its_terminal_settles_once_and_retires() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("settle-on-drop-early").await;
    let places = rig.budget.places_in_use();
    let (completed, delivery) = delivered_answer(&rig, 1).await;
    let settlement = settlement_after_head(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    let finished = settlement
        .finish(&completed.delivery, &whole(&completed.snapshot))
        .await;
    assert!(
        matches!(finished, Err(InputError::Invalid)),
        "the finish fails before the unit's terminal: {finished:?}"
    );
    drop((completed, delivery));
    settled_once(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// UNIT-COMPLETED-SEAL, designer 1A binding point 1: the answer's END was handed on (so its
/// stream was marked answered, `StreamOwner::answer_ended`) and the caller was gone before it
/// had it (the carrier went after the last piece: the delivery's verdict is failed). The mark
/// does not make that answer whole: the finish reads the failed verdict, cuts the unit's session
/// at once, and the unit's one line seals the delivery's failure, `Aborted(ClientGone)`, never
/// `Completed` and never the route cut, with the status it was answered. Its money is the
/// plane's ledger whatever the verdict (`UnitEnd::cut` never changes the bill); this rig admits
/// no unit, so the bill is not judged here.
#[tokio::test]
async fn an_end_that_cannot_be_written_after_the_mark_records_the_delivery_failure() {
    use busbar_contract::caps::{Abort, Outcome, ReasonCode};
    use busbar_contract::response_delivery::DeliveryTerminal;
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("end-after-the-mark").await;
    let places = rig.budget.places_in_use();
    // `delivered_answer` asserts its END went out (the send ended Ok, so the mark was set), and
    // its carrier went after the last piece: the caller never had the answer whole.
    let (completed, delivery) = delivered_answer(&rig, 1).await;
    assert!(
        matches!(
            completed.snapshot.terminal,
            Some(DeliveryTerminal::Failed(_))
        ),
        "the END was not delivered: {:?}",
        completed.snapshot.terminal
    );
    // The unit's session runs until its unit is cut: only the failed verdict ends it.
    let cut = tokio_util::sync::CancellationToken::new();
    let session_cut = cut.clone();
    let work = tokio::spawn(async move {
        session_cut.cancelled().await;
        Err(busbar_kernel::plane_driver::port::ServeError::Cancelled)
    });
    let settlement = settlement_after_head(&rig, &installer, &token, 1, Some(work), cut).await;
    let finished = tokio::time::timeout(
        Duration::from_secs(10),
        settlement.finish(&completed.delivery, &completed.snapshot),
    )
    .await;
    assert!(
        finished.is_ok(),
        "a failed verdict cuts the unit's session at once: the finish does not wait on it"
    );
    drop((completed, delivery));
    let records = || {
        installer
            ._book
            .durability
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .audit_records()
            .iter()
            .map(|record| (record.outcome.unit_end, record.unit.status))
            .collect::<Vec<_>>()
    };
    let retired = tokio::time::timeout(Duration::from_secs(30), async {
        let mut cursor = None;
        while installer.node.native_pending() != 0 || installer.node.terminal_pending() != 0 {
            installer.node.drive_native_sweep(&mut cursor).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        retired.is_ok(),
        "the unit is settled and retires: held {:?}, records {:?}",
        installer.held(),
        records()
    );
    assert_eq!(
        records(),
        vec![(
            Outcome::Aborted(Abort::Kernel {
                reason: ReasonCode::ClientGone,
            }),
            200
        )],
        "exactly one line, sealing the delivery's failure with the status it was answered"
    );
    assert_eq!(
        installer.held(),
        (0, 0, 0, 0, (0, 0)),
        "every entry, owner, record-to-be and node byte is released"
    );
    assert_eq!(
        rig.budget.places_in_use(),
        places,
        "the request's admission place is given back"
    );
    println!("{TERMINAL_WITNESS}");
}

/// A settlement dropped before its finish was handed a delivery verdict elects its unit's end
/// itself; its physical half is the connection supervisor's carrier receipt, sent for every slot
/// that holds the unit's node handle once the connection's driver is done. That receipt can be
/// made by the supervisor only, so here it is stood in for by the cut delivery a carrier gone
/// mid-answer reports (`Failed(Cancelled)`, nothing written). The stand-in elects nothing once the
/// drop elected (the first election stands): the one line seals the drop's end, never the
/// stand-in's `Aborted(ClientGone)`. Then [`settled_once`].
async fn settled_once_after_its_carrier(
    rig: &Rig,
    installer: &Installer,
    handle: &crate::root::plane_node::NativeNodeHandle,
    places: usize,
) {
    use busbar_contract::response_delivery::{DeliverySnapshot, DeliveryTerminal, ResponseStop};
    // The drop's task runs at the test's next await (nothing in it waits).
    tokio::time::sleep(Duration::from_millis(50)).await;
    let arrived = busbar_kernel::store::monotonic_ns();
    let carrier = handle.delivered(
        &DeliverySnapshot {
            first_payload_written: false,
            terminal: Some(DeliveryTerminal::Failed(ResponseStop::Cancelled)),
        },
        None,
        crate::root::plane_node::Measured::of(
            200,
            arrived,
            None,
            busbar_kernel::store::monotonic_ns(),
        ),
        0,
        false,
        false,
    );
    assert!(
        carrier.is_ok(),
        "the unit's carrier retires on its entry: {carrier:?}"
    );
    settled_once(rig, installer, places).await;
}

/// SETTLE-ON-DROP c2, a panic in the delivery (path p2): the delivery future holding the unit's
/// settlement panics before its finish; the unwind drops the settlement, which settles its unit
/// once, as the cut it is, and the unit retires on its carrier.
#[tokio::test]
async fn a_settlement_dropped_by_a_panic_in_its_delivery_settles_once_and_retires() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("settle-on-drop-panic").await;
    let places = rig.budget.places_in_use();
    let settlement = settlement_after_head(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    let handle = settlement
        .native_node_handle()
        .expect("the settlement names its unit's entry");
    let delivery = tokio::spawn(async move {
        let _settlement = settlement;
        panic!("the delivery panicked before its finish");
    });
    assert!(
        delivery
            .await
            .expect_err("the delivery panicked")
            .is_panic(),
        "the delivery ended by its panic"
    );
    settled_once_after_its_carrier(&rig, &installer, &handle, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// SETTLE-ON-DROP c2, a prepared answer with no feed (path p3): the prepared request, its
/// settlement inside it, is dropped unsent (the connection found no lane feeds). The settlement
/// settles its unit once, as the cut it is, and the unit retires on its carrier.
#[tokio::test]
async fn a_prepared_answer_dropped_unsent_settles_once_and_retires() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("settle-on-drop-unsent").await;
    let places = rig.budget.places_in_use();
    let settlement = settlement_after_head(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    let handle = settlement
        .native_node_handle()
        .expect("the settlement names its unit's entry");
    drop(settlement);
    settled_once_after_its_carrier(&rig, &installer, &handle, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// SETTLE-ON-DROP c2, a failed registration: `registration_failed` elects the unregistered end and
/// returns its error before its money terminal (here the unit was never admitted), so the
/// settlement is dropped still armed. Its drop replaces nothing: the unit is settled once and
/// retires on its carrier.
#[tokio::test]
async fn a_failed_registration_settles_once_and_retires() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("settle-on-drop-registration").await;
    let places = rig.budget.places_in_use();
    let settlement = settlement_after_head(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    // Ended, the registration end hands the unit's node handle out for the connection's slot.
    let (failed, handle) = settlement.registration_failed().await;
    assert!(
        matches!(failed, Err(InputError::Invalid)),
        "a registration of a unit never admitted fails before its money: {failed:?}"
    );
    settled_once_after_its_carrier(&rig, &installer, &handle, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// SETTLE-ON-DROP-2 (designer 1A-reds, 16:03): a request's preparation panics after its unit's
/// settlement was made, before the connection's slot was handed the unit's node handle (the
/// supervisor's panic arm sets none). No carrier receipt can ever come from the supervisor, which
/// sends one only for a slot holding a node handle; nothing of the answer was ever fed to a
/// writer. The dropped settlement still frees the unit's admission place and its book entry: its
/// one line seals the cut and the unit retires, with no stand-in for any receipt.
#[tokio::test]
async fn a_preparation_that_panics_after_its_settlement_frees_its_place_and_entry() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("settle-on-drop-preparation").await;
    let places = rig.budget.places_in_use();
    let settlement = settlement_after_head(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    // The preparation, driven to its panic: its settlement goes with it, its node handle never
    // given to the connection.
    let preparing = tokio::spawn(async move {
        let _settlement = settlement;
        panic!("the preparation panicked after its settlement was made");
    });
    assert!(
        preparing
            .await
            .expect_err("the preparation panicked")
            .is_panic(),
        "the preparation ended by its panic"
    );
    settled_once_answered(&rig, &installer, places, None).await;
    println!("{TERMINAL_WITNESS}");
}

/// SETTLE-ON-DROP-2, the failed registration cut short: dispatch's failed-registration end
/// (`dispatch::data_registration_failed`) is cut short (a panic in it, or its future dropped)
/// while the settlement's registration end still waits on the unit's session, so the connection's
/// slot is never handed the unit's node handle and the supervisor never sends its carrier receipt.
/// The dropped settlement retires its own carrier (one receipt): its line seals the cut, its
/// place and book entry are freed, with no stand-in for any receipt.
#[tokio::test]
async fn a_failed_registration_cut_short_frees_its_place_and_entry() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("settle-on-drop-registration-cut").await;
    let places = rig.budget.places_in_use();
    // The unit's session runs until its unit is cut.
    let cut = tokio_util::sync::CancellationToken::new();
    let session_cut = cut.clone();
    let work = tokio::spawn(async move {
        session_cut.cancelled().await;
        Err(busbar_kernel::plane_driver::port::ServeError::Cancelled)
    });
    let settlement = settlement_after_head(&rig, &installer, &token, 1, Some(work), cut).await;
    let cut_short = tokio::time::timeout(
        Duration::from_millis(200),
        super::dispatch::data_registration_failed(settlement, InputError::Invalid),
    )
    .await;
    assert!(
        cut_short.is_err(),
        "the failed registration's end waits on the unit's session until it is cut short"
    );
    settled_once_answered(&rig, &installer, places, None).await;
    println!("{TERMINAL_WITNESS}");
}

/// MONEY-KEY-POLICY (NEEDS 1064), MONEY. Binding the money book keeps a core-signed key's
/// standing. The book's boot publication advances the deployment's generation, so a listener slot
/// assembled before the book (its chain on the old generation's epoch) is refused at the DATA gate;
/// the key still verifies and stands under the application Store's governance, and the slot
/// assembled over the published generation, as the boot assembles it, admits the same token.
#[tokio::test]
async fn binding_the_book_keeps_key_standing_and_a_slot_assembled_after_it_admits_the_key() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let (key, token) = rig.mint("book-standing").await;
    let generation = || {
        rig.handle
            .load()
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire)
    };
    let before = generation();
    let _installer = Installer::booked(&rig, crate::root::plane_node::Node::new()).await;
    let published = generation();
    assert!(
        published > before,
        "the book's boot publication advances the generation: {before} -> {published}"
    );
    let standing = rig
        .gov
        .verify_token_authority(&token, busbar_kernel::store::now(), None)
        .expect("the key verifies and stands once the book is bound");
    assert_eq!(standing.original_key().id, key.id);

    let (mut stale, _stale_owner) = rig.arrive(1, KEYED, bearer(&token));
    assert!(
        verify(&mut stale).await.is_err(),
        "a slot assembled before the book is on the old generation and admits nothing"
    );

    rig.reload().await;
    let admitted = rig.admitted(3, KEYED, bearer(&token)).await;
    assert_eq!(
        admitted.key, key.id,
        "the slot assembled after the book admits the key"
    );
    println!("{TERMINAL_WITNESS}");
}

// ----------------------------------------------------------------------------------------------
// PLACE (PT1, the sustained-load 503): a unit's ADMISSION PLACE (its request's count permits,
// `RequestLease`) goes back only when its terminal is elected AND its carrier is physically
// retired (`plane_node/native.rs` `with_native`: `end_flight`). SETTLE-ON-DROP elects the terminal
// of a dropped settlement; the carrier's half is the connection's: a receipt for every slot that
// holds the unit's node handle. Before PLACE only the supervisor's own loop sent it, once its
// driver was done, so a supervisor torn down before that (a panic outside its in-place catch, its
// task aborted or dropped at a runtime's end) or a slot retired before it left the receipt unsent:
// the place, and the book entry, were held for ever, and enough of them answer 503 at capacity.
// The slot is its unit's carrier guard: dropping it sends its receipt once. These cases drive the
// connection's side as it is (its ingress and slot), never a stand-in receipt.

/// One request on the keyed route, authorized by `token`, its unit installed in `installer`'s book
/// with its pending authority bound, as `prepare_for` makes it up to its session: the unit's node
/// handle, the request's original stream owner (the one the entry holds), its money slot and its
/// pending authority. Its unit is never admitted (no session runs here).
async fn installed_unit(
    rig: &Rig,
    installer: &Installer,
    token: &str,
    stream: u64,
) -> (
    crate::root::plane_node::NativeNodeHandle,
    Arc<busbar_kernel::inbound::native::StreamOwner>,
    Arc<busbar_kernel::plane_driver::port_billing::NativeOrdinaryTerminalSlot>,
    Arc<busbar_kernel::auth::native_data::NativeDataPending>,
) {
    installed_unit_on(rig, installer, &rig.connection, token, stream).await
}

/// [`installed_unit`], arriving on `connection` (one whose ingress the case builds itself).
async fn installed_unit_on(
    rig: &Rig,
    installer: &Installer,
    connection: &PhysicalConnection,
    token: &str,
    stream: u64,
) -> (
    crate::root::plane_node::NativeNodeHandle,
    Arc<busbar_kernel::inbound::native::StreamOwner>,
    Arc<busbar_kernel::plane_driver::port_billing::NativeOrdinaryTerminalSlot>,
    Arc<busbar_kernel::auth::native_data::NativeDataPending>,
) {
    let (mut request, owner) = Rig::arrive_classed(
        connection,
        &rig.budget,
        AdmissionClass::Data,
        stream,
        KEYED,
        bearer(token),
    );
    let owner = Arc::new(owner);
    let seat = rig.seat_of(&request).clone();
    let authorization = match verify(&mut request).await {
        Ok(authorization) => authorization,
        Err(failed) => panic!("the keyed route refused stream {stream}: {failed:?}"),
    };
    let classes = seat.driver.usage_classes();
    let authorized = request
        .complete(authorization)
        .unwrap_or_else(|_| panic!("stream {stream}: the authorization joins its arrival"));
    let mut allocation =
        busbar_kernel::auth::native_data::NativeDataAllocation::register(authorized)
            .unwrap_or_else(|refused| {
                panic!("stream {stream}: the allocation registers: {refused:?}")
            })
            .with_downgrades(Arc::clone(&rig.gov));
    let (handle, unit, ordinary) = match installer.node.install_native(
        &mut allocation,
        Arc::clone(&owner),
        Arc::clone(&installer.post),
        &installer.billing,
        classes,
    ) {
        Ok(installed) => installed,
        Err((error, _)) => panic!("stream {stream}: the unit enters the book: {error:?}"),
    };
    let journal = unit.journal.clone();
    let pending = Arc::new(
        allocation
            .into_pending_runtime(&seat, journal, move |_| {
                drop(unit);
                unreachable!("no session runs here: the unit is never admitted")
            })
            .unwrap_or_else(|_| panic!("stream {stream}: the request's pending authority")),
    );
    handle
        .bind_pending(Arc::clone(&pending))
        .expect("the unit's entry binds its pending authority");
    (handle, owner, ordinary, pending)
}

/// [`settlement_after_head`] of an [`installed_unit`], keeping the request's original stream
/// owner: the one its unit's entry holds, and its connection's slot carries.
async fn settlement_on_its_slot(
    rig: &Rig,
    installer: &Installer,
    token: &str,
    stream: u64,
    work: Option<
        tokio::task::JoinHandle<
            Result<
                busbar_kernel::plane_driver::port::NativeServed,
                busbar_kernel::plane_driver::port::ServeError,
            >,
        >,
    >,
    cut: tokio_util::sync::CancellationToken,
) -> (
    super::data::DataSettlement,
    Arc<busbar_kernel::inbound::native::StreamOwner>,
) {
    let (handle, owner, ordinary, pending) = installed_unit(rig, installer, token, stream).await;
    let settlement = super::data::DataSettlement::after_head(
        pending,
        installer.billing.clone(),
        work,
        cut,
        handle,
        ordinary,
        Arc::clone(&owner),
    );
    (settlement, owner)
}

/// The connection's ingress as its supervisor holds it while a unit's answer is in flight:
/// one slot, of `stream` and its original `owner`, holding the unit's node handle `node` as the
/// supervisor is handed it (prepared, or a registration ended); its carrier not reported (the
/// connection's driver is not done).
fn ingress_holding(
    rig: &Rig,
    stream: u64,
    owner: &Arc<busbar_kernel::inbound::native::StreamOwner>,
    node: Option<crate::root::plane_node::NativeNodeHandle>,
) -> NativeIngress {
    let mut ingress = NativeIngress::new(
        rig.connect(),
        Arc::clone(&rig.budget),
        AdmissionClass::Data,
        1024,
        None,
        None,
    );
    ingress.slots.push(InputSlot {
        stream,
        deadline: None,
        body_started: tokio::time::Instant::now(),
        body_deadline: Instant::now() + Duration::from_secs(5),
        pending: None,
        body: None,
        owner: Arc::clone(owner),
        node,
        carrier_reported: false,
        refused: None,
        answered_at_head: false,
    });
    ingress
}

/// While its slot lives (its connection is up) a unit whose end is elected keeps its place: the
/// carrier may still be writing. The place is held, the entry is in the book.
async fn held_by_its_carrier(rig: &Rig, installer: &Installer, places: usize) {
    // The drop's task runs at the test's next await (nothing in it waits).
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        installer.node.native_pending(),
        1,
        "the unit's entry waits on its carrier while its connection is up"
    );
    assert!(
        rig.budget.places_in_use() > places,
        "the unit's place is held while its carrier is up"
    );
}

/// PLACE, after the head: the unit's end is elected first (its settlement dropped, as by a panic
/// in its answer caught in place), then the connection's supervisor is torn down before its driver
/// is done (its future dropped: its ingress and the unit's slot with it). The slot's drop is the
/// carrier's one receipt: the place goes back once and the unit retires.
#[tokio::test]
async fn a_supervisor_torn_down_after_its_units_end_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-after-end").await;
    let places = rig.budget.places_in_use();
    let (settlement, owner) = settlement_on_its_slot(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    let ingress = ingress_holding(&rig, 1, &owner, settlement.native_node_handle());
    drop(settlement);
    held_by_its_carrier(&rig, &installer, places).await;
    drop(ingress);
    settled_once(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// PLACE, during the stream: the connection's supervisor is torn down while the unit's session is
/// still running (its ingress dropped first, then the answer in flight with its settlement, as a
/// dropped supervisor future drops them). The carrier's receipt comes before the end is elected;
/// the election then gives the place back, once, and the unit retires.
#[tokio::test]
async fn a_supervisor_torn_down_mid_stream_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-mid-stream").await;
    let places = rig.budget.places_in_use();
    // The unit's session runs until its unit is cut.
    let cut = tokio_util::sync::CancellationToken::new();
    let session_cut = cut.clone();
    let work = tokio::spawn(async move {
        session_cut.cancelled().await;
        Err(busbar_kernel::plane_driver::port::ServeError::Cancelled)
    });
    let (settlement, owner) =
        settlement_on_its_slot(&rig, &installer, &token, 1, Some(work), cut).await;
    let ingress = ingress_holding(&rig, 1, &owner, settlement.native_node_handle());
    // A tuple drops in field order: the slot's receipt first, then the settlement's election.
    drop((ingress, settlement));
    settled_once(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// PLACE, a panic in the connection's task outside its in-place catch: the unwind drops the
/// supervisor's state, the unit's slot and its answer's settlement with it. The place goes back
/// once and the unit retires.
#[tokio::test]
async fn a_supervisor_that_panics_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-panic").await;
    let places = rig.budget.places_in_use();
    let (settlement, owner) = settlement_on_its_slot(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    let ingress = ingress_holding(&rig, 1, &owner, settlement.native_node_handle());
    let connection = tokio::spawn(async move {
        let _supervisor = (ingress, settlement);
        panic!("the connection's task panicked outside its in-place catch");
    });
    assert!(
        connection
            .await
            .expect_err("the connection's task panicked")
            .is_panic(),
        "the connection's task ended by its panic"
    );
    settled_once(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// PLACE, a failed registration: its end elects the unregistered end and fails (here before its
/// money: the unit was never admitted) and hands its node handle out, which the supervisor puts
/// in the unit's slot (`HeldNode`) as it stops the connection; then the supervisor is torn down
/// before its driver is done. The slot's drop is the carrier's one receipt: the place goes back
/// once and the unit retires.
#[tokio::test]
async fn a_supervisor_torn_down_after_a_failed_registration_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-registration").await;
    let places = rig.budget.places_in_use();
    let (settlement, owner) = settlement_on_its_slot(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    let (failed, handle) = settlement.registration_failed().await;
    assert!(
        matches!(failed, Err(InputError::Invalid)),
        "a registration of a unit never admitted fails before its money: {failed:?}"
    );
    let ingress = ingress_holding(&rig, 1, &owner, Some(handle));
    held_by_its_carrier(&rig, &installer, places).await;
    drop(ingress);
    settled_once(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// PLACE, a slot retired while its connection stays up: the unit's answer finished (its delivery
/// done, so its writer and input lifecycle retired) with its end elected unregistered (its
/// settlement dropped before a verdict), and the supervisor retires the unit's slot
/// (`NativeIngress::retire`). That retirement is the carrier's one receipt: the place goes back
/// once and the unit retires, with the ingress alive.
#[tokio::test]
async fn a_slot_retired_before_its_drivers_end_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-retired").await;
    let places = rig.budget.places_in_use();
    let (settlement, owner) = settlement_on_its_slot(
        &rig,
        &installer,
        &token,
        1,
        None,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    let mut ingress = ingress_holding(&rig, 1, &owner, settlement.native_node_handle());
    drop(settlement);
    held_by_its_carrier(&rig, &installer, places).await;
    ingress
        .retire(&owner)
        .expect("the supervisor retires the unit's slot");
    settled_once(&rig, &installer, places).await;
    drop(ingress);
    println!("{TERMINAL_WITNESS}");
}

// PLACE, THE PRE-HEAD GUARD (designer 1A-reds 16:28, the fourth place leak): between its install
// in the Node's book and its settlement, a unit's end was nobody's. A preparation dropped while it
// waited for its head or for its session, and every early error after the install (a refused
// header credit or bind: the preparation fails `HeldNode`), elected no terminal, and the Node's
// pulse sweeps only entries with one: the place and the entry were held for ever, so one refusal
// after install lowered the process's capacity for good. `listener_native_data::PreHead` is that
// end's owner from the install on. Acceptance (the designer's): places_in_use and native_pending
// return to their start, each place once.

/// The unit's end is settled once and its place and entry are back where they started: the
/// node's book holds no native entry and the process count holds the places it held before the
/// request (`places`), with one sealed line ([`settled_once_answered`], status not judged: no
/// answer was measured).
async fn back_at_start(rig: &Rig, installer: &Installer, places: usize) {
    settled_once_answered(rig, installer, places, None).await;
    assert_eq!(
        (rig.budget.places_in_use(), installer.node.native_pending()),
        (places, 0),
        "places_in_use and native_pending are back at their start"
    );
}

/// PLACE pre-head, a refusal after install: the preparation fails after its unit was installed (a
/// header credit or a bind refused), so it fails `HeldNode` and the connection's slot is handed
/// the unit's node handle; its guard goes with the failure. The connection then ends (its slot let
/// go). The unit's end is elected once, its place goes back once, its entry retires.
#[tokio::test]
async fn a_refusal_after_install_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-refused-after-install").await;
    let places = rig.budget.places_in_use();
    let (handle, owner, ordinary, pending) = installed_unit(&rig, &installer, &token, 1).await;
    let mut guard = super::data::PreHead::new(
        handle.clone(),
        Arc::clone(&owner),
        Some(installer.billing.clone()),
        Some(ordinary),
    );
    guard.holds_pending(pending);
    guard.handed_out();
    let ingress = ingress_holding(&rig, 1, &owner, Some(handle));
    drop(guard);
    held_by_its_carrier(&rig, &installer, places).await;
    drop(ingress);
    back_at_start(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// The unit's session, as `prepare_for` spawns it, here one that runs until its unit is cut, and
/// that cut.
fn session_until_cut() -> (
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<
        Result<
            busbar_kernel::plane_driver::port::NativeServed,
            busbar_kernel::plane_driver::port::ServeError,
        >,
    >,
) {
    let cut = tokio_util::sync::CancellationToken::new();
    let session_cut = cut.clone();
    let work = tokio::spawn(async move {
        session_cut.cancelled().await;
        Err(busbar_kernel::plane_driver::port::ServeError::Cancelled)
    });
    (cut, work)
}

/// PLACE pre-head, a drop while waiting for the head: the preparation's future is dropped while
/// its unit's session runs and no head came (its connection torn down while preparing), so its
/// guard is dropped with its node handle never handed to a slot. The session is cut and joined,
/// the end elected once, the carrier retired by the guard itself; place and entry back.
#[tokio::test]
async fn a_preparation_dropped_waiting_for_its_head_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-dropped-before-head").await;
    let places = rig.budget.places_in_use();
    let (handle, owner, ordinary, pending) = installed_unit(&rig, &installer, &token, 1).await;
    let mut guard = super::data::PreHead::new(
        handle,
        owner,
        Some(installer.billing.clone()),
        Some(ordinary),
    );
    guard.holds_pending(pending);
    let (cut, work) = session_until_cut();
    guard.holds_cut(cut);
    guard.holds_work(work);
    drop(guard);
    back_at_start(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// PLACE pre-head, a drop while waiting for the session: the preparation waits on its unit's
/// session (no head came, it joins the session to state its end) and its future is dropped there.
/// The guard still holds the session: it is cut and joined, the end elected once, the carrier
/// retired by the guard; place and entry back.
#[tokio::test]
async fn a_preparation_dropped_waiting_for_its_work_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-dropped-at-work").await;
    let places = rig.budget.places_in_use();
    let (handle, owner, ordinary, pending) = installed_unit(&rig, &installer, &token, 1).await;
    let mut guard = super::data::PreHead::new(
        handle,
        owner,
        Some(installer.billing.clone()),
        Some(ordinary),
    );
    guard.holds_pending(pending);
    let (cut, work) = session_until_cut();
    guard.holds_cut(cut);
    guard.holds_work(work);
    let waited = tokio::time::timeout(Duration::from_millis(200), guard.joined()).await;
    assert!(
        waited.is_err(),
        "the preparation waits on its unit's session until it is torn down"
    );
    drop(guard);
    back_at_start(&rig, &installer, places).await;
    println!("{TERMINAL_WITNESS}");
}

/// PLACE, THE FIFTH LEAK (designer 1A-reds 19:06, B2): `install_native` made the unit's book
/// entry, holding its request's lease (its place), and only then entered the unit's owner in the
/// node's in-flight table. An enter the table refuses left the entry behind with an owner that
/// never entered, so no terminal could ever be elected on it (`freeze` asks for an entered owner),
/// the pulse never retired it, and the place was held for ever. Install is all or nothing: a
/// refused enter takes the just-made entry out again under the same book lock and hands no handle,
/// so the lease drops with it, the place goes back and nothing bills (nothing was admitted).
///
/// Driven through the in-flight table itself: the unit's own key is already held there, so the
/// table refuses its enter (`InFlight::insert`'s held-key refusal, the one arm of the table's
/// refusal a test can reach: the node's table has no cap, `Node::new`).
#[tokio::test]
async fn an_install_refused_at_enter_gives_its_place_back_and_leaves_no_entry() {
    use busbar_contract::caps::{OriginKind, PrincipalId};
    use busbar_kernel::inflight::{arrival_hold, Enter};
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-refused-at-enter").await;
    let places = rig.budget.places_in_use();
    let mut unit = authorized(
        &rig.connection,
        &rig.budget,
        AdmissionClass::Data,
        1,
        &token,
        &rig,
    )
    .await;
    assert!(
        rig.budget.places_in_use() > places,
        "the request holds its place"
    );
    // The unit's key, already in the node's in-flight table: its owner's enter is refused.
    let key = busbar_contract::UnitKey::new(unit.allocation.context().unit());
    let node = &installer.node;
    let occupant = node
        .inflight
        .insert(Enter {
            key,
            origin: OriginKind::Client,
            session: None,
            admin_listener: false,
            zero_hold_tick: false,
            now: 0,
            arrival: arrival_hold(
                &node.kernel,
                &crate::root::kernel::AdmissionDoor,
                PrincipalId::new("occupant"),
                node.kernel.next_call(),
            ),
        })
        .expect("the in-flight table takes the occupant of the unit's key");
    let request_before = rig.budget.used();
    let handle = match unit.install(&installer) {
        Ok(_) => panic!("a unit whose key the in-flight table holds is entered"),
        Err((error, handle)) => {
            assert!(
                matches!(error, InputError::Invalid),
                "refused at its enter: {error:?}"
            );
            handle
        }
    };
    // The occupant leaves: what the table holds after is only what the install left.
    drop(occupant);
    drop(node.inflight.remove(key));
    assert_eq!(
        (handle.is_none(), installer.held()),
        (true, (0, 0, 0, 0, (0, 0))),
        "an install refused at its enter hands no handle and leaves no entry, owner, \
         record-to-be or node byte"
    );
    assert_eq!(
        rig.budget.used(),
        request_before,
        "the refused install returns every byte it reserved from its request"
    );
    assert_eq!(
        installer.node.native_open_unit_count(),
        0,
        "nothing was admitted, so nothing bills"
    );
    drop(unit);
    assert_eq!(
        (rig.budget.places_in_use(), installer.node.native_pending()),
        (places, 0),
        "the request's place is back: places_in_use and native_pending at their start"
    );
    let mut cursor = None;
    assert_eq!(
        installer.node.drive_native_sweep(&mut cursor).await,
        0,
        "a later pulse finds nothing to retire"
    );
    println!("{TERMINAL_WITNESS}");
}

// ---------------------------------------------------------------------------------------------
// THE NATIVE AUTH IMAGES (OWED-095 P095-14 G:178 and G:180; TESTLIBS-SIGV4-MINT)
//
// Two separately built MIN-3 auth products are dropped in exactly as production admits them (the
// image through the loader's `admit`, from the libraries `busbar-ci-checks test-libs` builds at the
// product pins: the `sigv4` row, `BUSBAR_TEST_AUTH_SIGV4_CDYLIB`, and the `oauth` row,
// `BUSBAR_TEST_AUTH_OAUTH_CDYLIB`) and opened through the real registry. Core's judgement is what
// is under test: the kernel's own chain, the Store's own credential custody and the deployment's
// one destination guard; neither plugin holds a rule of its own. An unset variable fails the
// test, never skips it.
// ---------------------------------------------------------------------------------------------
mod native_images {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use busbar_kernel::auth::native_chain::{
        AuthInstance, NativeChain, NativePreparedAnswer, OpenedAuth,
    };
    use busbar_kernel::host_services::DestJudge;
    use busbar_kernel::plane_grants::KeyRefresh;
    use busbar_plugin_loader::instance::{
        Ceilings, ImagesBuilder, InstanceSpec, OpenPurpose, Registry,
    };
    use busbar_plugin_sdk::host_side::caller::{Caller as NeedCaller, InstanceLimits};
    use busbar_plugin_sdk::host_side::needs::{
        ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, Needs, OpenNeed, RecordNeed, TlsMode,
    };
    use busbar_plugin_sdk::types::{Bytes, Pair, Str};
    use busbar_ports::auth::AuthIn;

    use super::*;

    /// The variables `busbar-ci-checks test-libs` exports for the two dropped-in images.
    const SIGV4_IMAGE: &str = "BUSBAR_TEST_AUTH_SIGV4_CDYLIB";
    const OAUTH_IMAGE: &str = "BUSBAR_TEST_AUTH_OAUTH_CDYLIB";
    /// The identities the images' stamps state: the plugin scope the test trust admits them under.
    const SIGV4: &str = "busbar-auth-sigv4";
    const OAUTH: &str = "busbar-auth-oauth";

    /// Every Need denied: neither image makes one at the calls these tests make (the sigv4 open
    /// and verify touch no network, record or secret; oauth is only asked what it declares).
    struct DeniedNeeds;

    impl Needs for DeniedNeeds {
        async fn open(
            &self,
            _cx: &NeedCaller<'_>,
            _n: OpenNeed<'_>,
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        async fn starttls(
            &self,
            _cx: &NeedCaller<'_>,
            _c: ConnId,
            _tls: TlsMode<'_>,
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        async fn write(
            &self,
            _cx: &NeedCaller<'_>,
            _c: ConnId,
            _bytes: &[u8],
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        async fn read(
            &self,
            _cx: &NeedCaller<'_>,
            _c: ConnId,
            _max: u32,
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        async fn close(&self, _cx: &NeedCaller<'_>, _c: ConnId, _reusable: bool) {}
        async fn fetch(
            &self,
            _cx: &NeedCaller<'_>,
            _n: FetchNeed<'_>,
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        async fn secret(
            &self,
            _cx: &NeedCaller<'_>,
            _handle: u32,
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        async fn record(
            &self,
            _cx: &NeedCaller<'_>,
            _n: RecordNeed<'_>,
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        async fn directory(
            &self,
            _cx: &NeedCaller<'_>,
            _n: DirNeed<'_>,
            _res: &mut NeedOut<'_>,
        ) -> Result<(), NeedErr> {
            Err(NeedErr::Denied)
        }
        fn release(&self, _cx: &NeedCaller<'_>) {}
    }

    /// The settings hold no reference paths that resolve.
    struct NoRefs;

    impl busbar_ports::binder::RefSource for NoRefs {
        fn resolve<'a>(
            &'a self,
            _: u64,
            _: u32,
            _: u32,
            _: &'a busbar_contract::secret_ref::SecretRef,
        ) -> BoxFut<'a, Option<busbar_contract::secure::SecureVec>> {
            Box::pin(std::future::ready(None))
        }
    }

    /// The registry over the dropped-in image `variable` names, admitted as production admits it. A
    /// missing library is the job's set-up failure, never a skipped test.
    fn admitted(variable: &str, identity: &str, former_names: &[&str]) -> Registry {
        crate::root::exit::needs_dropped_in_plugins(variable);
        let path = std::env::var_os(variable).unwrap_or_else(|| {
            panic!("{variable} names no library: provision it with busbar-ci-checks test-libs")
        });
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("read the image {}: {e}", path.to_string_lossy()));
        let process = crate::root::boot::images::process()
            .unwrap_or_else(|e| panic!("the process resources: {e}"));
        let manifest = busbar_plugin_loader::test_host::test_manifest(&bytes, former_names)
            .expect("the image carries one stamp");
        let image = busbar_plugin_loader::test_host::admit_bytes(&bytes, &manifest, identity)
            .expect("the dropped-in image admits");
        assert_eq!(image.identity(), identity, "the image is the named product");
        let mut images = ImagesBuilder::new(
            &busbar_plugin_loader::host_fns::HOST,
            Arc::clone(process.slots()),
            Ceilings::DEFAULT,
        );
        images.admit(image).expect("the image is described");
        let binder: Arc<dyn busbar_kernel::plugin_config::ConfigBinder> =
            Arc::new(busbar_kernel::plugin_config::Binder::new(
                Arc::new(busbar_contract::secret_ref::Sugars::default()),
                Vec::new(),
            ));
        Registry::new(images.finish(), binder, Arc::clone(process.ids()))
    }

    fn spec<'a>(identity: &'a str, name: &'a str, config: &'a [u8]) -> InstanceSpec<'a> {
        InstanceSpec {
            purpose: OpenPurpose::Canonical,
            identity,
            name,
            config_json: config,
            limits: InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            expected_units: None,
            private_reach: &[],
            store_migration: None,
        }
    }

    // ---- the AWS4 signer: independent of the production one (RFC 2104 over core's SHA-256) ----

    /// The request clock every case states, and the date it signs under (the AWS test-suite instant).
    const NOW: u64 = 1_440_938_160;
    const AMZDATE: &str = "20150830T123600Z";
    const DATESTAMP: &str = "20150830";
    const HOST: &str = "svc.us-east-1.amazonaws.com";
    const PATH: &str = "/model/vendor.model/converse";

    fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
        busbar_contract::crypto::HmacSha256Key::new(key)
            .expect("a usable key")
            .sign(message)
    }

    /// The head lines of a POST of `body` to [`PATH`] signed by `secret` as `akid`, declaring the payload
    /// hash `declared` (the body's own unless a case says otherwise).
    fn signed_lines(
        akid: &str,
        secret: &str,
        body: &[u8],
        declared: Option<&str>,
    ) -> Vec<(String, String)> {
        let payload = declared.map_or_else(
            || hex::encode(busbar_contract::crypto::sha256(body)),
            str::to_owned,
        );
        let names = "host;x-amz-content-sha256;x-amz-date";
        let canonical_headers =
            format!("host:{HOST}\nx-amz-content-sha256:{payload}\nx-amz-date:{AMZDATE}\n");
        let request = format!("POST\n{PATH}\n\n{canonical_headers}\n{names}\n{payload}");
        let request_hash = hex::encode(busbar_contract::crypto::sha256(request.as_bytes()));
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{AMZDATE}\n{DATESTAMP}/us-east-1/svc/aws4_request\n{request_hash}"
        );
        let date = hmac(format!("AWS4{secret}").as_bytes(), DATESTAMP.as_bytes());
        let region = hmac(&date, b"us-east-1");
        let service = hmac(&region, b"svc");
        let key = hmac(&service, b"aws4_request");
        let signature = hex::encode(hmac(&key, to_sign.as_bytes()));
        vec![
            (
                "authorization".to_owned(),
                format!(
                    "AWS4-HMAC-SHA256 Credential={akid}/{DATESTAMP}/us-east-1/svc/aws4_request, \
                     SignedHeaders={names}, Signature={signature}"
                ),
            ),
            ("host".to_owned(), HOST.to_owned()),
            ("x-amz-content-sha256".to_owned(), payload),
            ("x-amz-date".to_owned(), AMZDATE.to_owned()),
        ]
    }

    /// What the chain made of one request: the verified subject, or the one refusal.
    #[derive(Debug)]
    enum Judged {
        Admitted(String),
        Refused,
        NotMine,
    }

    /// The request as core snapshots it for a verifier (the head's lines and the body as received).
    fn snapshot(
        view: &AuthIn<'_>,
    ) -> Arc<busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot> {
        use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
        use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
        let process = ProcessAdmission::new(2);
        let request = process
            .try_enter(AdmissionClass::Operator)
            .expect("the request is admitted");
        ChargedRequestSnapshot::capture(
            SnapshotInput {
                method: view.method,
                path: view.path,
                query: view.query,
                query_present: !view.query.is_empty(),
                authority: view.authority,
                headers: view.headers.iter().map(|p| (p.name.get(), p.value.get())),
                peer: view.peer,
                tls_peer_cert: view.tls_peer_cert,
                body: view.body,
                now_s: view.now_s,
            },
            &request,
        )
        .expect("the request is charged")
    }

    /// What the chain makes of one request, through the preparation loop the data routes run.
    async fn judged(chain: &Arc<NativeChain>, lines: &[(String, String)], body: &[u8]) -> Judged {
        let pairs: Vec<Pair<'_>> = lines
            .iter()
            .map(|(name, value)| Pair {
                name: Str::new(name),
                value: Bytes::new(value.as_bytes()),
            })
            .collect();
        let request = snapshot(&AuthIn {
            method: "POST",
            path: PATH,
            query: "",
            authority: HOST,
            headers: &pairs,
            peer: "203.0.113.9:4000",
            tls_peer_cert: &[],
            body,
            now_s: NOW,
        });
        let cx = CallCx {
            deadline: Instant::now() + Duration::from_secs(30),
            request_id: 1,
            stack: Default::default(),
            mono_ns: 0,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        match chain.prepare_snapshot(cx, request).await {
            Ok(NativePreparedAnswer::Identity(prepared)) => {
                Judged::Admitted(prepared.identity().subject().to_owned())
            }
            Ok(NativePreparedAnswer::NotMine) => Judged::NotMine,
            Ok(NativePreparedAnswer::Rejected | NativePreparedAnswer::Held) => Judged::Refused,
            Err(error) => panic!("the chain could not answer: {error:?}"),
        }
    }

    fn refused(end: &Judged) -> bool {
        matches!(end, Judged::Refused)
    }
    /// OWED-095 G:178 (SECURITY-OWED row 35), on the native path. AWS4-HMAC-SHA256 is verified by the
    /// dropped-in sigv4 image opened as a native auth instance, over the credential the application
    /// Store issued and holds (core looks it up; the image never sees a secret it was not handed for
    /// that id): no identity is admitted from a signed head whose body does not prove out, a signature
    /// by any other secret or for an id core never issued is refused, a credential the operator did
    /// not grant to this verifier is no credential, and a revoked credential is refused the next
    /// time, whatever the signature says.
    #[tokio::test]
    async fn actual_signed_reader_preserves_credential_body_gate_and_revocation_custody() {
        let base = crate::root::min3_auth::tests::physical_app().await;
        let gov = base
            .governance
            .clone()
            .expect("the application Store governs keys");
        let registry = admitted(SIGV4_IMAGE, SIGV4, &["sigv4"]);
        let needs = Arc::new(DeniedNeeds);
        let refs: Arc<dyn busbar_ports::binder::RefSource> = Arc::new(NoRefs);
        let config = spec(SIGV4, "sigv4", b"{}");
        let prepared = registry.reserve(&config).expect("the instance reserves");
        let who = Namespace {
            plugin: Arc::from(prepared.identity()),
            name: Arc::from(prepared.name()),
            instance: prepared.id(),
            slot: prepared.slot(),
        };
        let opening = registry
            .open_auth_reserved_with_metadata(prepared, &needs, &refs)
            .await
            .unwrap_or_else(|e| panic!("the sigv4 image opens as a native auth instance: {e:?}"));
        assert_eq!(
            opening.port.issued_kind(),
            Some("sigv4"),
            "the image states the credential kind it verifies"
        );
        let opened = |who: &Namespace| OpenedAuth {
            who: who.clone(),
            port: Arc::clone(&opening.port),
            methods: opening.methods,
            limits: opening.limits,
            out_of_process: false,
        };
        let instance = Arc::new(AuthInstance {
            opened: opened(&who),
            keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
            holds: Box::default(),
        });
        let records =
            || async { Arc::new(StoreRecords::new(crate::root::real_store::core().await)) };
        let granted = busbar_kernel::config::min3::Min3Config {
            issued_kinds: BTreeMap::from([(
                Box::<str>::from("sigv4"),
                BTreeSet::from([Box::<str>::from("sigv4")]),
            )]),
            ..Default::default()
        };
        let chain_under = |owners| {
            Arc::new(
                NativeChain::data(7, vec![Arc::clone(&instance)], Arc::new(owners))
                    .expect("the chain assembles over the opened instance"),
            )
        };
        let chain = chain_under(
            crate::root::min3_admin_auth::owners(&base, &granted, &[opened(&who)], records().await)
                .expect("the Store-backed credential owners resolve the grant"),
        );
        // The same verifier with no grant: core lends it no credential.
        let ungranted = chain_under(
            crate::root::min3_admin_auth::owners(
                &base,
                &busbar_kernel::config::min3::Min3Config::default(),
                &[opened(&who)],
                records().await,
            )
            .expect("the Store-backed owners with no grant"),
        );

        let now = busbar_kernel::store::now();
        let shape = busbar_contract::auth_calls::IssuedShape {
            id_prefix: "AKIA".into(),
            id_len: 20,
            id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into(),
            secret_len: 40,
            secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                .into(),
        };
        let (key, _bearer, akid, secret) = gov
            .mint_signed_with_credential_async(
                NewKeySpec {
                    name: "actual inbound signed reader".into(),
                    ..Default::default()
                },
                now + 3600,
                now,
                "sigv4",
                &shape,
            )
            .await
            .expect("the application Store issues an encrypted recoverable credential");
        let secret = secret.expose(&busbar_kernel::seal::lend()).clone();
        let body = b"hello";

        // The signed request, body proven: the verifier admits the AccessKeyId as the subject.
        let lines = signed_lines(&akid, &secret, body, None);
        match judged(&chain, &lines, body).await {
            Judged::Admitted(subject) => {
                assert_eq!(subject, akid, "the verified subject is the issued id");
            }
            other => panic!("the signed request with its own body was not admitted: {other:?}"),
        }

        // No identity from a signed head before its body proves out: a body other than the one the
        // head states (a replaced, an empty, an extended one) admits nobody.
        for other in [&b"hellO"[..], &b""[..], &b"hello!"[..]] {
            let end = judged(&chain, &lines, other).await;
            assert!(
                refused(&end),
                "a body that is not the signed one is refused: {end:?}"
            );
        }
        // A head that declares no body proof at all admits nobody.
        let unsigned = signed_lines(&akid, &secret, body, Some("UNSIGNED-PAYLOAD"));
        let end = judged(&chain, &unsigned, body).await;
        assert!(refused(&end), "an unbound payload is refused: {end:?}");

        // Another secret, and an id core never issued, admit nobody.
        let forged = signed_lines(
            &akid,
            "not/the+secret0000000000000000000000000000",
            body,
            None,
        );
        let end = judged(&chain, &forged, body).await;
        assert!(refused(&end), "a forged signature: {end:?}");
        let stranger = signed_lines("AKIAUNKNOWN0000000000", &secret, body, None);
        let end = judged(&chain, &stranger, body).await;
        assert!(refused(&end), "an id nobody issued: {end:?}");

        // A verifier the operator granted no issued kind is lent no credential, so a perfect
        // signature by the real secret still admits nobody.
        let end = judged(&ungranted, &lines, body).await;
        assert!(refused(&end), "no grant, no credential lent: {end:?}");
        assert!(
            !format!("{end:?}").contains(&secret),
            "a refusal carries no credential"
        );

        // Revocation takes effect at the next judgement.
        gov.revoke_async(&key.id, "actual signed reader revoke")
            .await
            .expect("the application Store revokes");
        let end = judged(&chain, &lines, body).await;
        assert!(
            refused(&end),
            "a revoked signed credential is refused: {end:?}"
        );
    }

    /// OWED-095 G:180 (SECURITY-OWED row 38), on the native path. The mint need an auth image declares
    /// (the oauth product's token endpoint, read from the dropped-in image's own `check`) is a FETCH
    /// in the provider class, judged by the deployment's one destination guard: a private token
    /// endpoint is refused `DEST_INTERNAL` (the provider's own host is no global grant, and the class
    /// is neither open-web nor loopback-allowed, which 1.5.5's plaintext mint to a private endpoint
    /// would have needed), and cloud metadata is refused whatever the endpoint is called.
    #[tokio::test]
    async fn every_linked_auth_plugins_outbound_need_is_refused_without_selected_route_authority() {
        use busbar_contract::conn::codes::{
            EGRESS_LOOPBACK_ALLOWED, EGRESS_OPEN_WEB, EGRESS_PROVIDER,
        };
        use busbar_contract::services::codes::{DEST_INTERNAL, DEST_METADATA};

        let registry = admitted(OAUTH_IMAGE, OAUTH, &["oauth"]);
        let config = br#"{"style":"oauth-client-credentials","credential":{"module":"env","settings":{"name":"OAUTH_CLIENT"}},"settings":{"token_url":"https://token.internal/token","scope":"read"}}"#;
        let declared = registry
            .check_endpoints(&spec(OAUTH, "oauth", config))
            .await
            .unwrap_or_else(|e| panic!("the oauth image's check answers: {e:?}"));
        assert!(
            !declared.is_empty(),
            "the oauth image declares its token endpoint (the mint need), so this cell proves one"
        );

        let strict = crate::root::connector::guard_for(&busbar_kernel::config::Destinations {
            block_private_addresses: true,
            ..Default::default()
        })
        .expect("the owner-default guard");
        let private = vec!["10.0.0.5".parse::<std::net::IpAddr>().unwrap()];
        let imds = vec!["169.254.169.254".parse::<std::net::IpAddr>().unwrap()];
        for (n, need) in declared.iter().enumerate() {
            let class = (need.flags >> 16) & 0xF;
            let host = need
                .dest
                .split("://")
                .last()
                .and_then(|rest| rest.split(['/', ':']).next())
                .expect("the declared destination names a host");
            assert_eq!(
                need.op,
                busbar_plugin_sdk::need::op::FETCH,
                "need {n} ({host}) is a token-endpoint fetch"
            );
            assert_eq!(
                class, EGRESS_PROVIDER,
                "need {n} ({host}) is judged in the provider class"
            );
            assert!(
                ![EGRESS_OPEN_WEB, EGRESS_LOOPBACK_ALLOWED].contains(&class),
                "need {n}: the mint is neither open-web nor loopback-allowed"
            );
            assert_eq!(
                strict
                    .judge_answer(host, &private, class)
                    .err()
                    .map(|refused| refused.verdict),
                Some(DEST_INTERNAL),
                "need {n} ({host}): a private token endpoint with no allow entry is refused"
            );
            assert_eq!(
                strict
                    .judge_answer(host, &imds, class)
                    .err()
                    .map(|refused| refused.verdict),
                Some(DEST_METADATA),
                "need {n} ({host}): metadata is refused whatever the endpoint is called"
            );
        }
    }
}

// ----------------------------------------------------------------------------------------------
// THE ADMITTED UNIT (PT1 G4; money doctor 17:23: "the native rig admits no money"). The rig above
// never admits a unit: its planes are kind-neutral fakes, so no session reaches the money and every
// case's settlement is of a unit that was never admitted. Admission is the kernel's own act inside
// a plane session (`port_serve`: `Pending::admit_money` before the walk dials), with no constructor
// a test could call. So these cases run on the shared native-listener fixture
// (`native_listener_fixture.rs`), which serves the linked LLM plane over the application Store's
// money book and admits money: a request is arrived in-process on the fixture's own listener and
// prepared by the data path itself (`data::prepare`), its session admitted by the real plane, and
// then its end is let go at the point under test. They live in this module because the data
// path's settlement and preparation are the listener's own (`pub(super)`), not the crate's.
#[cfg(all(distribution_root, unix))]
mod admitted_units {
    use super::*;

    use crate::native_listener_fixture::{
        charged, the_rest_free, with_native_fixture_serving, NativeFixture, RateCard,
        ScriptedUpstream, CHAT_ANSWER, MODEL, SERVING_POOL,
    };
    use crate::root::listener_native::data;
    use busbar_contract::caps::Outcome;

    /// The flat fee the card states (cents per request): an admitted unit is charged it at its
    /// admission, so its money is real and must close.
    const PER_REQUEST_FEE: i64 = 1;
    /// How long a let-go unit is given to settle and retire before the test calls it held for ever.
    const SETTLE: Duration = Duration::from_secs(20);

    /// The card: the fixture's model priced per token, the rest free, and a flat request fee.
    fn card() -> RateCard {
        RateCard {
            lanes: busbar_contract::json::json!({ MODEL: { "units": the_rest_free(busbar_contract::json::json!({
                "input": 1, "output": 1, "cache_read": 0, "cache_write": 1
            })) } }),
            per_request_fee: PER_REQUEST_FEE,
        }
    }

    /// The boot audit line is settled: the node's original chain takes native entries.
    async fn audit_ready(fixture: &NativeFixture) {
        let audit = fixture
            .book
            .audit
            .as_ref()
            .expect("the audit notary runs on the money book");
        tokio::time::timeout(Duration::from_secs(10), async {
            while !audit.boot_ready() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the boot audit line settles before any unit");
    }

    /// The outcome of every sealed record the money book holds, in order.
    fn sealed(fixture: &NativeFixture) -> Vec<Outcome> {
        fixture
            .book
            .durability
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .audit_records()
            .iter()
            .map(|record| record.outcome.unit_end)
            .collect()
    }

    /// The tokens [`CHAT_ANSWER`] reports (`prompt_tokens` 7 + `completion_tokens` 3).
    const ANSWERED_TOKENS: u64 = 10;

    /// The exact figure the cut rule leaves in the key's whole-life budget cell
    /// ([`charged`]: admission count, token count, spend in cents) once the unit's money closed.
    /// The rule, as dev bills a 502 cut of an admitted ordinary unit:
    /// - the request was dialled, so its admission is never released: `requests` is 1
    ///   (`Open::releases_request`, busbar-kernel `plane_driver/money.rs`);
    /// - every unit the plane reported bills; nothing is estimated (`cut_end`);
    /// - the flat fee is refunded unless the plane reported its fee unit
    ///   (`FeeRefund::PlaneFeeUnits`, the one fee decider); the llm plane reports it once the
    ///   client's answer opened under a 2xx status;
    /// - spend is truncated to whole cents, so the card's 1 micro-unit per token adds nothing to
    ///   a 10-token answer: spend is the fee kept, or 0.
    ///
    /// A double refund (spend below the figure), a fee left charged (spend above it) or a second
    /// count (requests or tokens above it) fails it.
    struct Bill {
        key: String,
        requests: u64,
        tokens: u64,
        spend: i64,
    }

    impl Bill {
        /// What the cell holds now: (requests, tokens, spend).
        async fn read(&self, fixture: &NativeFixture) -> (u64, busbar_contract::Count, i64) {
            charged(fixture, &self.key).await
        }

        fn expected(&self) -> (u64, busbar_contract::Count, i64) {
            (
                self.requests,
                busbar_contract::Count::from(self.tokens),
                self.spend,
            )
        }
    }

    /// The fixture before a case's request: its admission places in use, its installed native
    /// units and its sealed records.
    struct AtRest {
        places: usize,
        installed: usize,
        records: usize,
    }

    impl AtRest {
        fn of(fixture: &NativeFixture) -> Self {
            Self {
                places: fixture.admission.places_in_use(),
                installed: fixture.node.native_pending(),
                records: sealed(fixture).len(),
            }
        }
    }

    /// One chat request on the serving pool, authorized by `token`, arrived on `connection` of the
    /// fixture's own listener as its transport delivers one (`PhysicalConnection::head`, its body,
    /// its completion latch), admitted to the boot's one request admission.
    fn chat_arrival(
        fixture: &NativeFixture,
        connection: &PhysicalConnection,
        stream: u64,
        token: &str,
    ) -> (CompletingPhysicalRequest, StreamOwner) {
        let body = format!(
            r#"{{"model":"{SERVING_POOL}","messages":[{{"role":"user","content":"ping"}}]}}"#
        )
        .into_bytes();
        let arrival = Arrival::at(
            busbar_kernel::store::monotonic_ns(),
            Duration::from_secs(30),
        )
        .expect("the arrival's deadline");
        let mut fields = bearer(token);
        fields.push(("host".to_owned(), b"127.0.0.1".to_vec()));
        fields.push(("content-type".to_owned(), b"application/json".to_vec()));
        fields.push((
            "content-length".to_owned(),
            body.len().to_string().into_bytes(),
        ));
        let mut head = Head::default();
        head.method = "POST".into();
        head.target = "/v1/chat/completions".into();
        head.fields = fields.into();
        let (request, owner) = connection
            .head(
                stream,
                head,
                fixture
                    .admission
                    .try_enter(AdmissionClass::Data)
                    .expect("the request is admitted to the process"),
                Some(arrival),
            )
            .expect("the head is bound to the plane's route");
        let credit = request
            .binding()
            .request()
            .try_reserve(body.len())
            .expect("the body is charged");
        let request = request
            .finish_input(SecureVec::from(&body[..]), credit)
            .expect("the body is retained")
            .begin_completion()
            .expect("the request completes its input");
        (request, owner)
    }

    /// The let-go admitted unit closed its money once and gave everything back: the node's pulse
    /// retires it; exactly one line is sealed for it (sealed only once its money terminal is
    /// accepted), as the cut it is; no money unit and no record-to-be is left open; the request's
    /// admission place is back and no unit stays installed; and a second sweep retires and seals
    /// nothing more. The key's budget cell holds exactly the cut rule's figure `bill` once the
    /// money closed, and the same figure after the second sweep: counts alone would pass a
    /// double refund (designer 1A-reds 19:18, c1).
    async fn closed_once(fixture: &NativeFixture, start: &AtRest, bill: &Bill, case: &str) {
        let retired = tokio::time::timeout(SETTLE, async {
            let mut cursor = None;
            while fixture.node.native_pending() != start.installed
                || fixture.node.terminal_pending() != 0
            {
                fixture.node.drive_native_sweep(&mut cursor).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            retired.is_ok(),
            "{case}: the admitted unit is settled and retires: {} installed ({} before), {} in the \
             terminal book, {} money units open, {} places in use ({} before), records {:?}",
            fixture.node.native_pending(),
            start.installed,
            fixture.node.terminal_pending(),
            fixture.node.native_open_unit_count(),
            fixture.admission.places_in_use(),
            start.places,
            sealed(fixture)
        );
        // The line lands with its stage; then a settle, so a second line cannot hide behind it.
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while sealed(fixture).len() <= start.records {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let records = sealed(fixture);
        let since = records[start.records.min(records.len())..].to_vec();
        assert_eq!(
            since.len(),
            1,
            "{case}: exactly one line is sealed for the unit, its one money terminal: {since:?}"
        );
        assert!(
            !matches!(since[0], Outcome::Completed),
            "{case}: the line seals the cut it is, never a completed end: {since:?}"
        );
        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "{case}: the unit's money closed: no money unit is left open"
        );
        assert_eq!(
            fixture
                .served
                .post
                .as_ref()
                .map_or(0, |post| post.open_units()),
            0,
            "{case}: no record-to-be is left open"
        );
        assert_eq!(
            fixture.admission.places_in_use(),
            start.places,
            "{case}: the request's admission place is given back"
        );
        assert_eq!(
            fixture.node.native_pending(),
            start.installed,
            "{case}: no unit stays installed"
        );
        let closed = bill.read(fixture).await;
        assert_eq!(
            closed,
            bill.expected(),
            "{case}: the key's budget cell (requests, tokens, spend cents) holds exactly what the \
             cut rule bills: no fee left charged, none refunded twice, nothing counted twice"
        );
        let mut cursor = None;
        assert_eq!(
            fixture.node.drive_native_sweep(&mut cursor).await,
            0,
            "{case}: a second sweep retires nothing"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            sealed(fixture),
            records,
            "{case}: and seals nothing more: the money closed once"
        );
        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "{case}: and opens no money again"
        );
        assert_eq!(
            bill.read(fixture).await,
            closed,
            "{case}: and the key's budget cell is unchanged: the money closed once"
        );
    }

    /// SETTLE-ON-DROP c1 (designer 1A-reds 16:16): a settlement dropped before its terminal, of a
    /// unit its session ADMITTED (its money open, its request fee charged), closes that money once:
    /// one money terminal (the 502 cut, ruled 16:03), no money custody left open, and a second
    /// sweep changes nothing. The answer's head is in and its settlement made by the data path
    /// itself; the settlement is then dropped (the delivery torn down) before its finish ran.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dropped_settlement_of_an_admitted_unit_closes_its_money_once() {
        let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
        let url = format!("http://127.0.0.1:{}", upstream.port);
        with_native_fixture_serving(card(), MODEL, &url, |fixture| async move {
            audit_ready(&fixture).await;
            let (key, token) = fixture
                .mint_key("admitted-settle-on-drop", &[SERVING_POOL])
                .await;
            // The answer opened 200 whole before the drop: the plane reported its fee unit and
            // the answer's tokens, so the cut keeps the fee and bills the tokens.
            let bill = Bill {
                key: key.id,
                requests: 1,
                tokens: ANSWERED_TOKENS,
                spend: PER_REQUEST_FEE,
            };
            let connection = Rig::connect_on(&fixture.listener().physical, &fixture.admission);
            let start = AtRest::of(&fixture);
            let (request, owner) = chat_arrival(&fixture, &connection, 1, &token);
            let slot = slot_of(&request);
            let prepared = match data::prepare(
                request,
                slot,
                Arc::clone(&fixture.node),
                Arc::new(owner),
            )
            .await
            {
                Ok(prepared) => prepared,
                Err(
                    data::DataPrepareError::Input(error)
                    | data::DataPrepareError::HeldNode { error, .. },
                ) => panic!("the chat request is prepared and answered: {error:?}"),
            };
            let data::DataResponse {
                response,
                authority,
                settlement,
            } = prepared;
            let data::DataAuthority::Executing(pending) = authority else {
                panic!("the chat request's answer is its executing unit's, not a refusal")
            };
            assert!(
                pending.admitted().is_some(),
                "the unit's session admitted its money"
            );
            let settlement = settlement.expect("the executing unit's answer has its settlement");
            assert_eq!(
                fixture.node.native_pending(),
                start.installed + 1,
                "the admitted unit is installed"
            );
            // The delivery is torn down before its finish: the answer and its settlement go.
            drop(response);
            drop(pending);
            drop(settlement);
            closed_once(&fixture, &start, &bill, "dropped settlement").await;
            drop(connection);
        })
        .await;
    }

    /// A loopback upstream that takes each request whole and answers nothing, holding its
    /// connection until the gateway lets it go; `reached` is told once a request is in.
    struct SilentUpstream {
        port: u16,
        reached: Arc<tokio::sync::Notify>,
    }

    impl SilentUpstream {
        fn start() -> Self {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind the silent upstream");
            let port = listener.local_addr().expect("its address").port();
            let reached = Arc::new(tokio::sync::Notify::new());
            let told = Arc::clone(&reached);
            std::thread::spawn(move || {
                for mut conn in listener.incoming().flatten() {
                    let told = Arc::clone(&told);
                    std::thread::spawn(move || {
                        if crate::test_common::upstream::read_request(&mut conn).is_none() {
                            return;
                        }
                        told.notify_one();
                        let _ = conn.set_read_timeout(None);
                        let mut rest = [0u8; 64];
                        while std::io::Read::read(&mut conn, &mut rest).is_ok_and(|read| read > 0) {
                        }
                    });
                }
            });
            Self { port, reached }
        }
    }

    /// PLACE, the pre-head drop of an ADMITTED unit (designer 1A-reds 16:28 ruling): the request's
    /// preparation is dropped while it waits for its head, after its session admitted the unit
    /// (its money open, its far end dialled and silent). The unit's end is the pre-head guard's:
    /// its money closes once as the 502 cut (work spawned that may have reached the destination
    /// bills as the cut), and its admission place and book entry are given back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_admitted_unit_dropped_before_its_head_closes_its_money_once_and_frees_its_place() {
        let upstream = SilentUpstream::start();
        let url = format!("http://127.0.0.1:{}", upstream.port);
        let reached = Arc::clone(&upstream.reached);
        with_native_fixture_serving(card(), MODEL, &url, |fixture| async move {
            audit_ready(&fixture).await;
            let (key, token) = fixture.mint_key("admitted-pre-head", &[SERVING_POOL]).await;
            // No answer ever opened: the plane reported no unit and no fee, so the cut refunds
            // the fee charged at admission and bills nothing; the dialled request stays counted.
            let bill = Bill {
                key: key.id,
                requests: 1,
                tokens: 0,
                spend: 0,
            };
            let connection = Rig::connect_on(&fixture.listener().physical, &fixture.admission);
            let start = AtRest::of(&fixture);
            let (request, owner) = chat_arrival(&fixture, &connection, 1, &token);
            let slot = slot_of(&request);
            let mut preparing = Box::pin(data::prepare(
                request,
                slot,
                Arc::clone(&fixture.node),
                Arc::new(owner),
            ));
            let waiting = tokio::time::timeout(SETTLE, async {
                tokio::select! {
                    biased;
                    () = reached.notified() => true,
                    _ = &mut preparing => false,
                }
            })
            .await;
            assert_eq!(
                waiting.ok(),
                Some(true),
                "the unit's session dials its upstream and the preparation still waits for its head"
            );
            assert_eq!(
                fixture.node.native_open_unit_count(),
                1,
                "the session admitted the unit before it dialled: its money is open"
            );
            assert_eq!(
                fixture.node.native_pending(),
                start.installed + 1,
                "the admitted unit is installed"
            );
            // The preparation's future is dropped while it waits for its head.
            drop(preparing);
            closed_once(&fixture, &start, &bill, "pre-head drop").await;
            drop(connection);
        })
        .await;
    }
}

/// CRED-ONCE designer 2A (4): a request that cannot pay for its credential lines ends with no
/// answer (answering would cost the memory it does not have) and says so to its connection
/// ([`super::InputError::UnpaidCredentials`]), which counts it once in the refusal counts its core
/// flushes (`credential_budget`, status 0), never as a line per request.
#[tokio::test]
async fn an_unpaid_credential_head_ends_unanswered_and_is_told_apart() {
    let rig = Rig::new().await;
    let (mut request, _owner) = rig.arrive(1, KEYED, bearer("an-opaque-key"));
    // The head's snapshot is taken (and charged) now; then everything the request may still take
    // is held, so its credential lines cannot be paid for.
    let _snapshot = request.binding().snapshot().expect("a snapshot");
    let lease = request.binding().request().clone();
    let mut held = Vec::new();
    let mut chunk = 1_usize << 30;
    while chunk > 0 {
        match lease.try_reserve(chunk) {
            Ok(credit) => held.push(credit),
            Err(_) => chunk /= 2,
        }
    }
    let failed = match verify(&mut request).await {
        Ok(_) => panic!("a request that cannot pay for its lines was admitted"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.reason(),
        DataRefused::UnpaidCredentials,
        "the head charge is told apart from every other capacity failure"
    );
    let route = slot_of(&request)
        .data_for(request.binding())
        .expect("the route has its data completion");
    let seat = rig.seat_of(&request).clone();
    assert!(
        matches!(
            super::data::refuse_prepared(request, failed, &route, &seat),
            Err(super::InputError::UnpaidCredentials)
        ),
        "no answer, and the connection is told why"
    );
    drop(held);
}

/// CRED-ONCE designer 2A (15:11, A): only the head charge is an unpaid credential head. A request
/// whose snapshot cannot be taken fails `DataRefused::Capacity` as before and ends unanswered as
/// any other failure with no row ([`super::InputError::Invalid`]): it is never told apart as
/// [`super::InputError::UnpaidCredentials`], so its connection never counts it as
/// `credential_budget`.
#[tokio::test]
async fn a_snapshot_that_cannot_be_paid_for_is_not_an_unpaid_credential_head() {
    let rig = Rig::new().await;
    let (mut request, _owner) = rig.arrive(1, KEYED, bearer("an-opaque-key"));
    // Everything the request may still take is held before its snapshot is taken, so the
    // snapshot itself cannot be paid for.
    let lease = request.binding().request().clone();
    let mut held = Vec::new();
    let mut chunk = 1_usize << 30;
    while chunk > 0 {
        match lease.try_reserve(chunk) {
            Ok(credit) => held.push(credit),
            Err(_) => chunk /= 2,
        }
    }
    let failed = match verify(&mut request).await {
        Ok(_) => panic!("a request whose snapshot cannot be paid for was admitted"),
        Err(failed) => failed,
    };
    assert_eq!(failed.reason(), DataRefused::Capacity);
    let route = slot_of(&request)
        .data_for(request.binding())
        .expect("the route has its data completion");
    let seat = rig.seat_of(&request).clone();
    let ended = super::data::refuse_prepared(request, failed, &route, &seat);
    assert!(
        matches!(ended, Err(super::InputError::Invalid)),
        "a snapshot's capacity failure is not counted as an unpaid credential head"
    );
    drop(held);
}

// ----------------------------------------------------------------------------------------------
// MEDIA-OWNED (REALTIME-CALLS-CORE, 2A-sec r4): a call whose life is its media session's outlives
// its connection's stop (`serving::stop_slots`), so a revocation or a drain ends it explicitly
// (`serving::MediaCalls`). Per slot it is told or cancelled, never skipped: a request that becomes
// media-owned after the connection's calls were ended (a sibling's answer checked during the drain;
// or between the revocation's end and the connection's stop) is ended too, and while calls are held
// a revocation is still waited on after a drain.

/// Two requests on a connection of their own (streams 1 and 3), its ingress holding both as its
/// supervisor holds them, and the requests (alive, so neither is cancelled by its drop).
fn two_calls(
    rig: &Rig,
) -> (
    NativeIngress,
    CompletingPhysicalRequest,
    CompletingPhysicalRequest,
) {
    let connection = rig.connect();
    let (first, first_owner) = Rig::arrive_classed(
        &connection,
        &rig.budget,
        AdmissionClass::Data,
        1,
        KEYED,
        Vec::new(),
    );
    let (second, second_owner) = Rig::arrive_classed(
        &connection,
        &rig.budget,
        AdmissionClass::Data,
        3,
        KEYED,
        Vec::new(),
    );
    let mut ingress = NativeIngress::new(
        connection,
        Arc::clone(&rig.budget),
        AdmissionClass::Data,
        1024,
        None,
        None,
    );
    for (stream, owner) in [(1, first_owner), (3, second_owner)] {
        ingress.slots.push(InputSlot {
            stream,
            deadline: None,
            body_started: tokio::time::Instant::now(),
            body_deadline: Instant::now() + Duration::from_secs(5),
            pending: None,
            body: None,
            owner: Arc::new(owner),
            node: None,
            carrier_reported: false,
            refused: None,
            answered_at_head: false,
        });
    }
    (ingress, first, second)
}

/// The end core told `request`'s call (its plane's END_* word), if it was told one.
fn told_end(request: &CompletingPhysicalRequest) -> Option<u32> {
    let ending = request.binding().ending();
    let told = *ending.borrow();
    told.map(|ending| ending.reason)
}

/// Whether `request` was cancelled.
fn cancelled_call(request: &CompletingPhysicalRequest) -> bool {
    matches!(
        request.binding().check_live(),
        Err(busbar_kernel::inbound::native::ArrivalRefusal::Cancelled)
    )
}

/// r4, the revocation: the second call's answer is checked (it becomes media-owned) after the
/// revocation told the connection's calls and before the connection's stop, which then spares it.
/// It is still ended as revoked (or cancelled) on the supervisor's next pass: a revoked key keeps
/// no call.
#[tokio::test]
async fn a_call_media_owned_after_its_connections_revocation_is_ended_too() {
    let rig = Rig::new().await;
    let (ingress, first, second) = two_calls(&rig);
    let grace = Duration::from_secs(5);
    let mut media = super::serving::MediaCalls::default();
    first.binding().media_owns();

    media.revoked(&ingress, grace);
    assert_eq!(
        told_end(&first),
        Some(busbar_plugin_sdk::plane::END_REVOKED),
        "the call media-owned at the revocation is told it is revoked"
    );
    second.binding().media_owns();
    super::serving::stop_slots(&ingress);
    media.pass(&ingress, false, grace);
    assert!(
        told_end(&second) == Some(busbar_plugin_sdk::plane::END_REVOKED) || cancelled_call(&second),
        "a call media-owned after the revocation was neither told nor cancelled: it outlives its \
         revoked key (told {:?})",
        told_end(&second)
    );
    drop((ingress, first, second));
}

/// r4, the drain: the drain told the connection's one media-owned call; a sibling's answer is
/// checked during the drain, and that call is ended as draining too. While the calls are held, the
/// connection still waits on a revocation (a revoked key ends them), once.
#[tokio::test]
async fn a_call_media_owned_during_a_drain_is_ended_too_and_a_revocation_still_ends_it() {
    let rig = Rig::new().await;
    let (ingress, first, second) = two_calls(&rig);
    let grace = Duration::from_secs(5);
    let mut media = super::serving::MediaCalls::default();
    first.binding().media_owns();

    media.pass(&ingress, true, grace);
    assert_eq!(
        told_end(&first),
        Some(busbar_plugin_sdk::plane::END_DRAINING),
        "the drain tells the held call"
    );
    second.binding().media_owns();
    let watched = media.pass(&ingress, true, grace);
    assert_eq!(
        told_end(&second),
        Some(busbar_plugin_sdk::plane::END_DRAINING),
        "a call media-owned during the drain is ended as draining too"
    );
    assert!(
        watched,
        "while its media-owned calls are held, the connection still waits on a revocation"
    );
    media.revoked(&ingress, grace);
    assert!(
        !media.pass(&ingress, true, grace),
        "the revocation is handled once: it is not waited on again"
    );
    drop((ingress, first, second));
}

// ----------------------------------------------------------------------------------------------
// MEDIA-OWNED, ITS PLACE (1A REALTIME-CALLS-CORE m1, the place half): a call whose life is its
// media session's outlives its connection's stop, so its admission place and its book entry are
// held for that life; when the call ends they are back where they started, once. Acceptance (1A
// 22:12): places_in_use and native_pending return to their start.

/// One installed, media-owned call on a connection of its own, its session running until its unit
/// is cut: the connection's ingress holding its slot, its settlement, its session's cut, its
/// stream owner and its request's binding.
async fn media_owned_call(
    rig: &Rig,
    installer: &Installer,
    token: &str,
) -> (
    NativeIngress,
    super::data::DataSettlement,
    tokio_util::sync::CancellationToken,
    Arc<busbar_kernel::inbound::native::StreamOwner>,
    Arc<busbar_kernel::inbound::native::RequestBinding>,
) {
    let connection = rig.connect();
    let (handle, owner, ordinary, pending) =
        installed_unit_on(rig, installer, &connection, token, 1).await;
    let binding = Arc::clone(pending.binding());
    // Its answer was checked: the call's life is its media session's.
    pending.media_owns();
    assert!(owner.media_owned(), "the call is media-owned");
    let (cut, work) = session_until_cut();
    let settlement = super::data::DataSettlement::after_head(
        pending,
        installer.billing.clone(),
        Some(work),
        cut.clone(),
        handle,
        ordinary,
        Arc::clone(&owner),
    );
    let mut ingress = NativeIngress::new(
        connection,
        Arc::clone(&rig.budget),
        AdmissionClass::Data,
        1024,
        None,
        None,
    );
    ingress.slots.push(InputSlot {
        stream: 1,
        deadline: None,
        body_started: tokio::time::Instant::now(),
        body_deadline: Instant::now() + Duration::from_secs(5),
        pending: None,
        body: None,
        owner: Arc::clone(&owner),
        node: settlement.native_node_handle(),
        carrier_reported: false,
        refused: None,
        answered_at_head: false,
    });
    (ingress, settlement, cut, owner, binding)
}

/// A media-owned call outlives its connection's stop (its caller closed the line, or a sibling's
/// deadline stopped the connection): its place and entry are held while it lives. It then ends (its
/// session's own end), its slot is retired: places_in_use and native_pending are back at their
/// start, its unit settled once.
#[tokio::test]
async fn a_media_owned_call_that_ends_after_its_connection_stopped_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-media-owned-stopped").await;
    let places = rig.budget.places_in_use();
    let (mut ingress, settlement, cut, owner, binding) =
        media_owned_call(&rig, &installer, &token).await;

    super::serving::stop_slots(&ingress);
    assert!(
        !matches!(
            binding.check_live(),
            Err(busbar_kernel::inbound::native::ArrivalRefusal::Cancelled)
        ),
        "the connection's stop spares a media-owned call"
    );
    held_by_its_carrier(&rig, &installer, places).await;

    cut.cancel();
    drop(settlement);
    ingress
        .retire(&owner)
        .expect("the supervisor retires the ended call's slot");
    back_at_start(&rig, &installer, places).await;
    drop(ingress);
    println!("{TERMINAL_WITNESS}");
}

/// A media-owned call ended by a revocation (told END_REVOKED, r3/r4) ends with that: its place and
/// entry are back at their start once its slot is retired, its unit settled once.
#[tokio::test]
async fn a_media_owned_call_ended_by_a_revocation_gives_its_place_back_once() {
    if !in_own_process() {
        return;
    }
    let rig = Rig::new().await;
    let installer = Installer::new(&rig, crate::root::plane_node::Node::new()).await;
    let (_, token) = rig.mint("place-media-owned-revoked").await;
    let places = rig.budget.places_in_use();
    let (mut ingress, settlement, cut, owner, binding) =
        media_owned_call(&rig, &installer, &token).await;

    let mut media = super::serving::MediaCalls::default();
    media.revoked(&ingress, Duration::from_secs(5));
    let ending = binding.ending();
    let told = *ending.borrow();
    assert_eq!(
        told.map(|ending| ending.reason),
        Some(busbar_plugin_sdk::plane::END_REVOKED),
        "the revocation tells the call it is revoked"
    );
    held_by_its_carrier(&rig, &installer, places).await;

    // Its held session reads that end and finishes.
    cut.cancel();
    drop(settlement);
    ingress
        .retire(&owner)
        .expect("the supervisor retires the ended call's slot");
    back_at_start(&rig, &installer, places).await;
    drop(ingress);
    println!("{TERMINAL_WITNESS}");
}

/// r5 (2A-sec 22:35): a revocation outranks a drain per call too. A call the drain told
/// END_DRAINING (with the grace left) is told END_REVOKED with no time left when its key is
/// revoked: a revoked key's call keeps no drain grace. Never the reverse: a revoked call stays
/// revoked on a later drain pass.
#[tokio::test]
async fn a_drained_call_whose_key_is_revoked_is_told_revoked_with_no_time_left() {
    let rig = Rig::new().await;
    let (ingress, first, second) = two_calls(&rig);
    let grace = Duration::from_secs(5);
    let mut media = super::serving::MediaCalls::default();
    first.binding().media_owns();

    media.pass(&ingress, true, grace);
    assert_eq!(
        told_end(&first),
        Some(busbar_plugin_sdk::plane::END_DRAINING),
        "the drain tells the held call"
    );
    media.revoked(&ingress, grace);
    let ending = first.binding().ending();
    let told = *ending.borrow();
    assert_eq!(
        told.map(|ending| (ending.reason, ending.remaining)),
        Some((busbar_plugin_sdk::plane::END_REVOKED, Duration::ZERO)),
        "a drained call whose key is revoked is told revoked, with no grace left"
    );
    // Its held session read the drain's end and is driving its last answer within that grace, so
    // the bound that cancels it is now, not the grace's end.
    assert!(
        media
            .due()
            .is_some_and(|due| due <= std::time::Instant::now()),
        "a drained call whose key is revoked is cut at once, not at the drain grace's end"
    );
    media.pass(&ingress, true, grace);
    assert_eq!(
        told_end(&first),
        Some(busbar_plugin_sdk::plane::END_REVOKED),
        "a revoked call is never told draining after"
    );
    drop((ingress, first, second));
}
