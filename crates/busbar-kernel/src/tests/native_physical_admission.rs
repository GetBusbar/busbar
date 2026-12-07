// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::route::RouteAuth;
use busbar_contract::route::{METHOD_POST, PATH_EXACT};
use busbar_ports::transport::{ConnIn, TransportEvent, TransportOut, TransportSession};
use busbar_ports::PortError;

pub(crate) struct Transport;
fn unsupported<T>() -> Result<T, PortError> {
    Err(PortError::Refused {
        code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
        text: "physical admission fixture has no framing calls".into(),
        error: None,
    })
}
impl TransportPort for Transport {
    fn listener_slots(&self) -> &[Box<str>] {
        static SLOTS: OnceLock<[Box<str>; 1]> = OnceLock::new();
        SLOTS.get_or_init(|| ["listen".into()])
    }
    fn alpn(&self, _: u32) -> &[Box<str>] {
        &[]
    }
    fn defaults(&self, _: u32) -> &[(Box<str>, Box<str>)] {
        &[]
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn facts(&self) -> u64 {
        busbar_plugin_sdk::transport::FB_SERVER
    }
    fn begin(
        &self,
        _: &ConnIn<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        unsupported()
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        unsupported()
    }
    fn emit(
        &self,
        _: &mut TransportSession,
        _: u64,
        _: u32,
        _: u32,
        _: u64,
        _: busbar_ports::transport::EmitParts<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        unsupported()
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        unsupported()
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        _: u32,
        _: bool,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        unsupported()
    }
    fn event(
        &self,
        _: &mut TransportSession,
        _: TransportEvent<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        unsupported()
    }
}

fn line(path: &str) -> Line {
    Line {
        route: crate::guest::Route {
            methods: METHOD_POST,
            path_form: PATH_EXACT,
            path: path.into(),
            fields: Vec::new(),
            rung: 0,
        },
        claimant: Claimant::Clean("fixture".into()),
        auth: crate::guest::LineAuth::None,
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    }
}

fn head(path: &str) -> Head {
    let mut head = Head::default();
    head.method = "POST".into();
    head.target = path.into();
    head
}

pub(crate) fn app() -> Arc<App> {
    app_with(None)
}

/// [`app`], whose governance runtime is `governance`.
pub(crate) fn app_with(governance: Option<Arc<crate::governance::GovState>>) -> Arc<App> {
    let registry: Arc<dyn busbar_contract::plugin_rows::PluginRows> =
        Arc::new(busbar_plugin_loader::registry::PluginRegistry::empty());
    let resolver = Arc::new(crate::config::secret::SecretResolver::builtins_only());
    let cfg = crate::config::AuthCfg::default_none();
    Arc::new(App::from_test_parts(crate::state::AppParts {
        fallback_runtime_key: "",
        port_seats: Default::default(),
        exports: Default::default(),
        root_rules: Arc::new(crate::appbuild::AcceptAll),
        config_projection: Default::default(),
        config_tables: Default::default(),
        store: Arc::new(crate::store::HealthState::new(Vec::new())),
        limits: Default::default(),
        session_store: Arc::new(crate::session::SessionStore::new(1024, None)),
        incremental_scan: false,
        auth: Arc::new(crate::auth::AuthMiddleware::new(&cfg, &registry, &resolver).unwrap()),
        plugin_registry: registry.clone(),
        hook_registry: Default::default(),
        global_hooks: Default::default(),
        base_hook_names: Default::default(),
        groups_registry: Default::default(),
        base_group_names: Default::default(),
        identity_providers: Default::default(),
        export_defs: Default::default(),
        admin: Default::default(),
        admin_chain: Default::default(),
        admin_modules: Arc::new(
            crate::auth::AdminAuthChain::build(&cfg, &registry, &resolver).unwrap(),
        ),
        public_url: None,
        issuer: None,
        demotion_record: Default::default(),
        amendments: Default::default(),
        planes: Default::default(),
        plane_slots: Default::default(),
        plane_sections: None,
        auth_scope_caps: Default::default(),
        role_bindings: Default::default(),
        config_path: None,
        providers_path: None,
        overlay_path: None,
        config_version: 0,
        max_keys_per_principal: 0,
        max_auto_provisioned_groups: 0,
        governance,
        secret_resolver: resolver,
        cost: Arc::new(crate::cost::CostBasis::flat(1)),
        plugins_dir: Default::default(),
        plugins_cfg: Default::default(),
        plugin_admission: None,
        self_key_ttl_secs: crate::governance::mint_policy::DEFAULT_KEY_TTL_SECS,
        mint_policy: Default::default(),
        request_id_counter: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        plugin_routes: Arc::new(crate::plugin_routes::PluginRouteTable::empty()),
        boot_route_paths: Default::default(),
        planes_awaiting_restart: Default::default(),
    }))
}

fn prepared_with_auth(
    app: &App,
    slot: &str,
    port: Arc<dyn TransportPort>,
    path: &str,
    auth: RouteAuth,
) -> Arc<PreparedListener> {
    Arc::new(prepared_listener(app, slot, port, path, auth))
}

fn prepared_listener(
    app: &App,
    slot: &str,
    port: Arc<dyn TransportPort>,
    path: &str,
    auth: RouteAuth,
) -> PreparedListener {
    let line = line(path);
    let guests = GuestList::seal(vec![line.clone()]).unwrap();
    let routes = vec![RouteBinding::core(line, auth).unwrap()];
    let plan = PhysicalPlan::new(slot.into(), port, guests, routes).unwrap();
    PreparedListener::new(
        app,
        &crate::plugin_routes::PluginRouteTable::empty(),
        Vec::new(),
        Vec::new(),
        None,
        false,
    )
    .unwrap()
    .with_physical(plan)
    .unwrap()
}

struct Fixture {
    listener: PhysicalListener,
    app: Arc<App>,
    prepared: Arc<PreparedListener>,
    budget: Arc<crate::limits::process_admission::ProcessAdmission>,
}
fn fixture() -> Fixture {
    fixture_for(AdmissionClass::Data, RouteAuth::None)
}

fn fixture_for(class: AdmissionClass, auth: RouteAuth) -> Fixture {
    let app = app();
    let port: Arc<dyn TransportPort> = Arc::new(Transport);
    let prepared = prepared_with_auth(&app, "listen", port.clone(), "/one", auth);
    let selected = prepared.clone();
    let listener = PhysicalListener::new(
        Arc::new(AppHandle::new(app.clone())),
        "listen".into(),
        port,
        class,
        Arc::new(move |_, slot| (slot == "listen").then(|| selected.clone())),
    )
    .unwrap();
    Fixture {
        listener,
        app,
        prepared,
        budget: crate::limits::process_admission::ProcessAdmission::with_limits(2, 1024, 128),
    }
}
pub(crate) fn accepted() -> AcceptedConnection {
    accepted_with_certificate(&[])
}
fn accepted_with_certificate(certificate: &[u8]) -> AcceptedConnection {
    let source = crate::limits::process_admission::ProcessAdmission::new(1)
        .connection_storage(AdmissionClass::Data);
    AcceptedConnection::capture(&source, "192.0.2.1", "192.0.2.2", "h2", certificate).unwrap()
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn accepted_metadata_credit_follows_the_last_real_request_binding() {
    let f = fixture();
    let budget = crate::limits::process_admission::ProcessAdmission::with_limits(1, 64, 8);
    let source = budget.connection_storage(AdmissionClass::Data);
    let facts = AcceptedConnection::capture(&source, "p", "l", "h", b"cert").unwrap();
    assert_eq!(budget.used(), (7, 7));
    assert!(
        budget.try_enter(AdmissionClass::Data).is_ok(),
        "connection storage takes no request count"
    );
    let conn = f.listener.connect(facts);
    let (request, owner) = arrive(&f, &conn, 1);
    let binding = request.binding().clone();
    drop((request, owner, conn));
    assert_eq!(binding.connection().peer_certificate(), b"cert");
    assert_eq!(budget.used(), (7, 7));
    drop(binding);
    assert_eq!(budget.used(), (0, 0));
}

/// The socket's own facts say whether it is TLS: a captured handshake (with or without SNI) is,
/// a plain capture is not. The security headers state HSTS only on the first.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn accepted_facts_say_whether_the_socket_is_tls() {
    let source = crate::limits::process_admission::ProcessAdmission::new(1)
        .connection_storage(AdmissionClass::Data);
    assert!(!accepted().tls(), "a plain capture is not TLS");
    for sni in [None, Some("api.example")] {
        let handshake =
            busbar_contract::transport::wire::HandshakeInfo::capture(&source, Some(b"h2"), sni)
                .unwrap();
        let facts = AcceptedConnection::capture_secured(
            Some(&handshake),
            busbar_contract::transport::wire::PeerCertificate::default(),
            &source,
            "192.0.2.1",
            "192.0.2.2",
        )
        .unwrap();
        assert!(facts.tls(), "a captured handshake is TLS (sni {sni:?})");
    }
    let plain = AcceptedConnection::capture_secured(
        None,
        busbar_contract::transport::wire::PeerCertificate::default(),
        &source,
        "192.0.2.1",
        "192.0.2.2",
    )
    .unwrap();
    assert!(!plain.tls(), "no handshake is not TLS");
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn accepted_metadata_denial_precedes_copy_and_leaves_no_credit() {
    let budget = crate::limits::process_admission::ProcessAdmission::with_limits(1, 8, 2);
    let source = budget.connection_storage(AdmissionClass::Data);
    assert!(AcceptedConnection::capture(&source, "p", "l", "h", b"cert").is_err());
    assert_eq!(budget.used(), (0, 0));
}
fn arrive(f: &Fixture, conn: &PhysicalConnection, stream: u64) -> (PhysicalRequest, StreamOwner) {
    conn.head(
        stream,
        head("/one"),
        f.budget.try_enter(f.listener.class).unwrap(),
        None,
    )
    .unwrap()
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_factory_requires_exact_slot_and_transport() {
    let f = fixture();
    let selected = f.prepared.clone();
    let wrong_port: Arc<dyn TransportPort> = Arc::new(Transport);
    assert!(matches!(
        PhysicalListener::new(
            Arc::new(AppHandle::new(f.app.clone())),
            "listen".into(),
            wrong_port,
            AdmissionClass::Data,
            Arc::new(move |_, _| Some(selected.clone())),
        ),
        Err(BindError::Transport)
    ));
    let selected = f.prepared.clone();
    assert!(matches!(
        PhysicalListener::new(
            Arc::new(AppHandle::new(f.app.clone())),
            "private".into(),
            f.listener.transport.clone(),
            AdmissionClass::Data,
            Arc::new(move |_, _| Some(selected.clone())),
        ),
        Err(BindError::Slot)
    ));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_head_captures_actual_snapshot_route_and_budget() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let binding = request.binding();
    assert!(Arc::ptr_eq(binding.handle(), &f.listener.handle));
    assert!(Arc::ptr_eq(binding.app(), &f.app));
    assert!(Arc::ptr_eq(binding.prepared(), &f.prepared));
    assert_eq!(binding.head().target, "/one");
    assert_eq!(binding.route().line().route.path, "/one");
    assert_eq!(binding.connection().peer(), "192.0.2.1");
    assert_eq!(binding.request().class(), AdmissionClass::Data);
    assert_eq!(f.budget.used(), (8, 8));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_duplicate_head_preserves_original_stream() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    assert!(matches!(
        conn.head(
            1,
            head("/one"),
            f.budget.try_enter(AdmissionClass::Data).unwrap(),
            None
        ),
        Err(ArrivalRefusal::DuplicateStream)
    ));
    assert!(request.binding().check_live().is_ok());
    assert_eq!(f.budget.used(), (8, 8));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_reset_is_token_scoped_and_connection_scoped() {
    let f = fixture();
    let a = f.listener.connect(accepted());
    let b = f.listener.connect(accepted());
    let (one, owner) = arrive(&f, &a, 1);
    let (two, _two_owner) = arrive(&f, &b, 1);
    assert!(!b.cancel(&owner));
    assert!(one.binding().check_live().is_ok());
    assert!(a.cancel(&owner));
    assert_eq!(one.binding().check_live(), Err(ArrivalRefusal::Cancelled));
    assert!(two.binding().check_live().is_ok());
}

/// UNIT-COMPLETED-SEAL: once a stream's answer has ended (its END is handed to the transport), its
/// connection's end no longer cuts the request: its caller has the whole answer and its unit
/// finishes. A stream whose answer has not ended is still cut by it; an explicit cancel (a
/// deadline, a revocation, a drain, a reset) and the owner's own retirement still cut an ended one.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_connection_end_does_not_cut_a_stream_whose_answer_ended() {
    let f = fixture();
    let ended = f.listener.connect(accepted());
    let still = f.listener.connect(accepted());
    let (answered, answered_owner) = arrive(&f, &ended, 1);
    let (open, open_owner) = arrive(&f, &still, 1);
    answered_owner.answer_ended();
    assert!(
        ended.connection_ended(&answered_owner),
        "an ended answer is left running"
    );
    assert!(answered.binding().check_live().is_ok());
    assert!(
        !still.connection_ended(&open_owner),
        "an answer still open is cut"
    );
    assert_eq!(open.binding().check_live(), Err(ArrivalRefusal::Cancelled));
    assert!(
        ended.cancel(&answered_owner),
        "an explicit cancel still cuts it"
    );
    assert_eq!(
        answered.binding().check_live(),
        Err(ArrivalRefusal::Cancelled)
    );
}

/// UNIT-COMPLETED-SEAL: the owner's retirement cancels a stream whose answer ended, as any other.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_owner_retirement_cancels_a_stream_whose_answer_ended() {
    let f = fixture();
    let ended = f.listener.connect(accepted());
    let (answered, answered_owner) = arrive(&f, &ended, 1);
    answered_owner.answer_ended();
    assert!(ended.connection_ended(&answered_owner));
    drop(answered_owner);
    assert_eq!(
        answered.binding().check_live(),
        Err(ArrivalRefusal::Cancelled),
        "the owner's retirement still cancels it"
    );
}

/// MEDIA-OWNED (REALTIME-CALLS-CORE): a request whose call's life is its media session's is past
/// its deadline's reach, and its answered stream outlives its connection's end; an unmarked
/// request on the same deadline is not, and a cancel (a revocation, a drain, a reset) and the
/// owner's retirement still cut a marked one.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_a_media_owned_request_outlives_its_deadline_but_not_a_cancel() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let arrive_due = |stream| {
        let arrival = crate::inbound::native::Arrival::at(
            crate::store::monotonic_ns(),
            std::time::Duration::from_millis(50),
        )
        .unwrap();
        conn.head(
            stream,
            head("/one"),
            f.budget.try_enter(f.listener.class).unwrap(),
            Some(arrival),
        )
        .unwrap()
    };
    let (owned, owned_owner) = arrive_due(1);
    let (plain, _plain_owner) = arrive_due(3);
    assert!(
        !owned_owner.media_owned(),
        "nothing is media-owned unmarked"
    );
    owned.binding().media_owns();
    assert!(owned_owner.media_owned());
    assert!(owned.binding().media_owned());
    std::thread::sleep(std::time::Duration::from_millis(120));
    assert_eq!(
        plain.binding().check_live(),
        Err(ArrivalRefusal::Deadline),
        "an unmarked request is cut at its deadline"
    );
    assert!(
        owned.binding().check_live().is_ok(),
        "a media-owned request is past its deadline's reach"
    );
    assert!(owned.binding().check_live_now().is_ok());
    owned_owner.answer_ended();
    assert!(
        conn.connection_ended(&owned_owner),
        "its answered stream outlives its connection's end"
    );
    assert!(conn.cancel(&owned_owner), "a cancel still cuts it");
    assert_eq!(owned.binding().check_live(), Err(ArrivalRefusal::Cancelled));
}

/// MEDIA-OWNED: the owner's retirement cancels a media-owned request, as any other.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_owner_retirement_cancels_a_media_owned_request() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (owned, owner) = arrive(&f, &conn, 1);
    owned.binding().media_owns();
    drop(owner);
    assert_eq!(
        owned.binding().check_live(),
        Err(ArrivalRefusal::Cancelled),
        "the owner's retirement still cancels it"
    );
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_old_owner_cannot_retire_reused_stream() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (first, old_owner) = arrive(&f, &conn, 1);
    assert!(conn.cancel(&old_owner));
    drop(first);
    let (next, next_owner) = arrive(&f, &conn, 1);
    drop(old_owner);
    assert!(next.binding().check_live().is_ok());
    assert!(conn.cancel(&next_owner));
    assert_eq!(next.binding().check_live(), Err(ArrivalRefusal::Cancelled));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_connection_drop_cancels_retained_requests_without_early_credit_release() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, owner) = arrive(&f, &conn, 1);
    let retained = request.binding().clone();
    drop(conn);
    assert_eq!(retained.check_live(), Err(ArrivalRefusal::Cancelled));
    drop(request);
    drop(owner);
    assert_eq!(f.budget.used(), (8, 8));
    drop(retained);
    assert_eq!(f.budget.used(), (0, 0));
}

/// The liveness check answers the reading it judged the binding's deadline at: a caller judges
/// the deadline beside it at that same reading. It is a reading of now, inside the deadline, and
/// a cancelled request answers none.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_live_check_answers_the_reading_it_judged_at() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let before = Instant::now();
    let arrival = crate::inbound::native::Arrival::at(
        crate::store::monotonic_ns(),
        std::time::Duration::from_secs(3600),
    )
    .unwrap();
    let deadline = arrival.deadline();
    let (request, owner) = conn
        .head(
            1,
            head("/one"),
            f.budget.try_enter(f.listener.class).unwrap(),
            Some(arrival),
        )
        .unwrap();
    let judged = request
        .binding()
        .check_live_now()
        .expect("live before its deadline");
    assert!(judged >= before, "the reading is taken by the check itself");
    assert!(judged < deadline);
    assert!(Instant::now() >= judged);
    assert!(conn.cancel(&owner));
    assert_eq!(
        request.binding().check_live_now(),
        Err(ArrivalRefusal::Cancelled)
    );
    assert_eq!(
        request.binding().check_live(),
        Err(ArrivalRefusal::Cancelled)
    );
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_abandoned_request_cannot_later_prepare() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let binding = request.binding().clone();
    drop(request);
    assert_eq!(binding.check_live(), Err(ArrivalRefusal::Cancelled));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_wrong_class_and_expired_head_do_not_create_streams() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    assert!(matches!(
        conn.head(
            1,
            head("/one"),
            f.budget.try_enter(AdmissionClass::Operator).unwrap(),
            None
        ),
        Err(ArrivalRefusal::Class)
    ));
    assert!(matches!(
        conn.head(
            1,
            head("/one"),
            f.budget.try_enter(AdmissionClass::Data).unwrap(),
            crate::inbound::native::Arrival::at(
                crate::store::monotonic_ns(),
                std::time::Duration::ZERO
            )
        ),
        Err(ArrivalRefusal::Deadline)
    ));
    let (request, _owner) = arrive(&f, &conn, 1);
    assert!(request.binding().check_live().is_ok());
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_pending_claim_is_not_an_execution_capability() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, owner) = arrive(&f, &conn, 1);
    assert_eq!(
        request.binding().check_executing(),
        Err(ArrivalRefusal::Cancelled)
    );
    let credit = request.binding().request().try_reserve(0).unwrap();
    let request = request.finish_input(SecureVec::new(), credit).unwrap();
    let pending = request.begin_completion().unwrap();
    assert!(pending.binding().check_live().is_ok());
    assert_eq!(
        pending.binding().check_executing(),
        Err(ArrivalRefusal::Cancelled)
    );
    assert!(conn.cancel(&owner));
    assert_eq!(
        pending.binding().check_live(),
        Err(ArrivalRefusal::Cancelled)
    );
    // No final admission constructor is exposed by a physical pending value.
    drop(pending);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_body_is_frozen_under_its_original_lease() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let credit = request.binding().request().try_reserve(4).unwrap();
    let request = request
        .finish_input(SecureVec::from(&b"body"[..]), credit)
        .unwrap();
    assert_eq!(request.binding().body(), Some(&b"body"[..]));
    assert_eq!(f.budget.used(), (12, 12));
    let retained = request.binding().clone();
    drop(request);
    assert_eq!(f.budget.used(), (12, 12));
    drop(retained);
    assert_eq!(f.budget.used(), (0, 0));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_foreign_body_credit_never_enters_the_request() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let other = f.budget.try_enter(AdmissionClass::Data).unwrap();
    let credit = other.try_reserve(4).unwrap();
    assert!(matches!(
        request.finish_input(SecureVec::from(&b"body"[..]), credit),
        Err(ArrivalRefusal::ForeignInput)
    ));
    assert_eq!(f.budget.used(), (0, 0));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_body_rejects_unfunded_spare_capacity() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let credit = request.binding().request().try_reserve(4).unwrap();
    let mut body = SecureVec::with_capacity(16).unwrap();
    body.extend(b"body").unwrap();
    assert!(matches!(
        request.finish_input(body, credit),
        Err(ArrivalRefusal::ForeignInput)
    ));
    assert_eq!(f.budget.used(), (0, 0));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_head_charges_unused_descriptor_backing() {
    let mut f = fixture();
    f.budget = crate::limits::process_admission::ProcessAdmission::with_limits(3, 256, 128);
    let conn = f.listener.connect(accepted());
    let mut original = head("/one");
    // Room for eight lines and none used: the debt eight unused descriptors carried (8 x 48 bytes).
    original.fields = crate::inbound::Fields::with_room(8, 320).unwrap();
    assert!(matches!(
        conn.head(
            1,
            original,
            f.budget.try_enter(AdmissionClass::Data).unwrap(),
            None
        ),
        Err(ArrivalRefusal::Capacity)
    ));
    assert_eq!(f.budget.used(), (0, 0));
    // A refused head has not occupied the stream or retained the request permit.
    let (request, _owner) = arrive(&f, &conn, 1);
    assert!(request.binding().check_live().is_ok());
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_head_charges_spare_string_backing() {
    let mut f = fixture();
    f.budget = crate::limits::process_admission::ProcessAdmission::with_limits(3, 256, 128);
    let conn = f.listener.connect(accepted());
    let mut original = head("/one");
    original.authority = String::with_capacity(256);
    original.authority.push('a');
    assert!(matches!(
        conn.head(
            1,
            original,
            f.budget.try_enter(AdmissionClass::Data).unwrap(),
            None
        ),
        Err(ArrivalRefusal::Capacity)
    ));
    assert_eq!(f.budget.used(), (0, 0));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_incomplete_body_cannot_enter_completion() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    assert!(matches!(
        request.begin_completion(),
        Err(ArrivalRefusal::BodyIncomplete)
    ));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_response_owner_retains_request_count_after_input_drop() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, response_owner) = arrive(&f, &conn, 1);
    drop(request);
    let second = f.budget.try_enter(AdmissionClass::Data).unwrap();
    assert!(
        f.budget.try_enter(AdmissionClass::Data).is_err(),
        "the response still owns the first request count"
    );
    drop(response_owner);
    let third = f.budget.try_enter(AdmissionClass::Data).unwrap();
    drop((second, third));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_snapshot_captures_original_fields_once() {
    let mut f = fixture();
    f.budget = crate::limits::process_admission::ProcessAdmission::with_limits(3, 4096, 128);
    let facts = accepted_with_certificate(b"certificate");
    let conn = f.listener.connect(facts);
    let mut original = head("/one");
    original.query = Some(String::new());
    original.authority = "example.test".into();
    original.fields = vec![
        ("x-order".to_string(), b"first".to_vec()),
        ("x-order".to_string(), b"second".to_vec()),
    ]
    .into();
    let (request, _owner) = conn
        .head(
            1,
            original,
            f.budget.try_enter(AdmissionClass::Data).unwrap(),
            None,
        )
        .unwrap();
    let credit = request.binding().request().try_reserve(4).unwrap();
    let request = request
        .finish_input(SecureVec::from(&b"body"[..]), credit)
        .unwrap();
    let snapshot = request.binding().snapshot().unwrap();
    let used = f.budget.used();
    let again = request.binding().snapshot().unwrap();
    assert!(Arc::ptr_eq(&snapshot, &again));
    assert_eq!(f.budget.used(), used);
    assert!(snapshot.request().same_request(request.binding().request()));
    assert_eq!(snapshot.method(), "POST");
    assert_eq!(snapshot.path(), "/one");
    assert_eq!(snapshot.query(), "");
    assert!(snapshot.query_present());
    assert_eq!(snapshot.authority(), "example.test");
    assert_eq!(snapshot.peer(), "192.0.2.1");
    assert_eq!(snapshot.tls_peer_cert(), b"certificate");
    assert_eq!(snapshot.body(), b"body");
    assert_eq!(
        snapshot.headers().collect::<Vec<_>>(),
        vec![("x-order", &b"first"[..]), ("x-order", &b"second"[..])]
    );
    drop(request);
    assert_eq!(snapshot.body(), b"body");
    assert!(f.budget.used().0 > 0);
    drop((snapshot, again));
    assert_eq!(f.budget.used(), (0, 0));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_snapshot_requires_complete_input_and_preserves_absent_query() {
    let mut f = fixture();
    f.budget = crate::limits::process_admission::ProcessAdmission::with_limits(3, 4096, 128);
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    assert!(matches!(
        request.binding().snapshot(),
        Err(super::super::request_snapshot::SnapshotError::Invalid)
    ));
    let credit = request.binding().request().try_reserve(0).unwrap();
    let request = request.finish_input(SecureVec::new(), credit).unwrap();
    let snapshot = request.binding().snapshot().unwrap();
    assert!(!snapshot.query_present());
    assert_eq!(snapshot.query(), "");
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_admin_carrier_requires_operator_and_admin_route() {
    for (class, auth) in [
        (AdmissionClass::Data, RouteAuth::Admin),
        (AdmissionClass::Operator, RouteAuth::None),
    ] {
        let f = fixture_for(class, auth);
        let conn = f.listener.connect(accepted());
        let (request, _owner) = arrive(&f, &conn, 1);
        let credit = request.binding().request().try_reserve(0).unwrap();
        let completing = request
            .finish_input(SecureVec::new(), credit)
            .unwrap()
            .begin_completion()
            .unwrap();
        assert!(matches!(
            completing.into_admin(),
            Err(ArrivalRefusal::Class)
        ));
    }
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_admin_carrier_clone_shares_one_pending_right() {
    let f = fixture_for(AdmissionClass::Operator, RouteAuth::Admin);
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let credit = request.binding().request().try_reserve(0).unwrap();
    let carrier = request
        .finish_input(SecureVec::new(), credit)
        .unwrap()
        .begin_completion()
        .unwrap()
        .into_admin()
        .unwrap();
    let clone = carrier.clone();
    let binding = carrier.binding().clone();
    let completing = clone.take().unwrap();
    assert!(matches!(carrier.take(), Err(ArrivalRefusal::ForeignInput)));
    drop((carrier, clone));
    assert!(binding.check_live().is_ok());
    drop(completing);
    assert_eq!(binding.check_live(), Err(ArrivalRefusal::Cancelled));
}

/// The admin middleware takes the pending owner before it judges the credential. A refusing
/// return must not drop it (that cancels the request and leaves the answer with no output
/// authority, so the listener writes nothing): owner and carrier come back together, once, and
/// become the answer's authority only through a recorded refusal of the request's own unit.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_admin_owner_refused_by_the_middleware_returns_unspent_with_its_carrier() {
    let f = fixture_for(AdmissionClass::Operator, RouteAuth::Admin);
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let carrier = complete_input(request).into_admin().unwrap();
    let binding = carrier.binding().clone();
    let (held, returned) = HeldAdminPending::take_from(Some(carrier)).unwrap();
    let returned = returned.expect("a native request has a return cell");
    assert!(held.is_some());
    assert!(
        returned.take().is_none(),
        "nothing returns while the middleware holds the owner"
    );
    drop(held);
    assert!(
        binding.check_live().is_ok(),
        "a refusing return does not cancel the request"
    );
    let (pending, carrier) = returned
        .take()
        .expect("the unspent owner returns with its carrier");
    assert!(returned.take().is_none(), "the owner returns once");
    let unit = busbar_contract::UnitKey::new(binding.invocation().request_id().get());
    let refused = busbar_contract::caps::Outcome::Refused(
        busbar_contract::caps::StepName::Authenticate,
        busbar_contract::caps::ReasonCode::Unauthenticated,
    );
    let refusal = pending.refuse_admin(unit, refused).unwrap();
    let authority = carrier.retain_refusal(refusal).unwrap();
    assert!(Arc::ptr_eq(authority.take().unwrap().binding(), &binding));
    assert!(authority.take().is_err(), "a refusal is one output");
}

/// An owner the middleware spent (the credential was admitted and the owner became the physical
/// execution) leaves nothing to return; one it never held leaves nothing either.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_admin_owner_spent_by_the_middleware_returns_nothing() {
    let f = fixture_for(AdmissionClass::Operator, RouteAuth::Admin);
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let carrier = complete_input(request).into_admin().unwrap();
    let binding = carrier.binding().clone();
    let (mut held, returned) = HeldAdminPending::take_from(Some(carrier)).unwrap();
    let returned = returned.expect("a native request has a return cell");
    let spent = held.take().expect("the middleware holds the owner");
    drop(held);
    assert!(returned.take().is_none());
    assert!(binding.check_live().is_ok());
    drop(spent);
    assert_eq!(binding.check_live(), Err(ArrivalRefusal::Cancelled));

    let (absent, no_cell) = HeldAdminPending::take_from(None).unwrap();
    assert!(absent.is_none());
    assert!(
        no_cell.is_none(),
        "a request with no pending owner allocates no return cell"
    );
}

fn complete_input(request: PhysicalRequest) -> CompletingPhysicalRequest {
    let credit = request.binding().request().try_reserve(0).unwrap();
    request
        .finish_input(SecureVec::new(), credit)
        .unwrap()
        .begin_completion()
        .unwrap()
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_public_completion_requires_exact_public_core_class() {
    for auth in [RouteAuth::Key, RouteAuth::Admin] {
        let f = fixture_for(AdmissionClass::Data, auth);
        let conn = f.listener.connect(accepted());
        let (request, _owner) = arrive(&f, &conn, 1);
        assert!(matches!(
            complete_input(request).complete_public(),
            Err(ArrivalRefusal::Class)
        ));
    }
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_core_request_cannot_acquire_data_preparation_custody() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let mut pending = complete_input(request);
    assert!(matches!(
        pending.begin_data_preparation(),
        Err(ArrivalRefusal::Class)
    ));
    // A rejected attempt creates no verifier guard and does not cancel the actual public right.
    let public = pending.complete_public().unwrap();
    assert!(public.check_executing().is_ok());
}

#[cfg(busbar_unit_tests = "d")]
#[tokio::test]
async fn native_physical_public_completion_obeys_actual_publication_gate() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let pending = complete_input(request);
    f.listener.handle.swap(Arc::new((*f.app).clone())).await;
    assert!(matches!(
        pending.complete_public(),
        Err(ArrivalRefusal::Binding(_))
    ));
}

#[cfg(busbar_unit_tests = "d")]
#[tokio::test]
async fn native_physical_public_owner_retains_admitted_generation_and_cancels_on_drop() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, _owner) = arrive(&f, &conn, 1);
    let binding = request.binding().clone();
    let execution = complete_input(request).complete_public().unwrap();
    assert!(Arc::ptr_eq(execution.binding(), &binding));
    assert!(Arc::ptr_eq(execution.lease().generation(), &f.app));
    assert_eq!(execution.lease().invocation(), binding.invocation());
    f.listener.handle.swap(Arc::new((*f.app).clone())).await;
    assert!(binding.check_executing().is_ok());
    drop(execution);
    assert_eq!(binding.check_executing(), Err(ArrivalRefusal::Cancelled));
}

/// Every binding of a prepared router to its handle runs the prepared dispatch layer once: this
/// layer counts the bindings. Only the test below installs it.
static PUBLIC_BINDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
fn counted_dispatch_layer(router: axum::Router<Arc<AppHandle>>) -> axum::Router<Arc<AppHandle>> {
    PUBLIC_BINDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    router
}

async fn execute_public(
    conn: &PhysicalConnection,
    budget: &Arc<crate::limits::process_admission::ProcessAdmission>,
    stream: u64,
) -> axum::http::StatusCode {
    let (request, _owner) = conn
        .head(
            stream,
            head("/one"),
            budget.try_enter(AdmissionClass::Data).unwrap(),
            None,
        )
        .unwrap();
    let execution = complete_input(request).complete_public().unwrap();
    execution.http_response().await.unwrap().status()
}

#[cfg(busbar_unit_tests = "d")]
#[tokio::test]
async fn native_physical_public_execution_binds_its_prepared_router_once_per_generation() {
    use std::sync::atomic::Ordering::SeqCst;
    let app = app();
    let port: Arc<dyn TransportPort> = Arc::new(Transport);
    let generation = |port: &Arc<dyn TransportPort>| {
        Arc::new(
            prepared_listener(&app, "listen", port.clone(), "/one", RouteAuth::None)
                .with_dispatch_layer(counted_dispatch_layer),
        )
    };
    let current = Arc::new(Mutex::new(generation(&port)));
    let selected = current.clone();
    let listener = PhysicalListener::new(
        Arc::new(AppHandle::new(app.clone())),
        "listen".into(),
        port.clone(),
        AdmissionClass::Data,
        Arc::new(move |_, slot| (slot == "listen").then(|| selected.lock().unwrap().clone())),
    )
    .unwrap();
    let budget = crate::limits::process_admission::ProcessAdmission::with_limits(3, 1024, 128);
    let (one, two) = (listener.connect(accepted()), listener.connect(accepted()));

    // Kept-alive requests on two connections of one prepared generation: one binding, shared.
    let first = execute_public(&one, &budget, 1).await;
    for stream in 2..=5 {
        assert_eq!(execute_public(&one, &budget, stream).await, first);
        assert_eq!(execute_public(&two, &budget, stream).await, first);
    }
    assert_eq!(
        PUBLIC_BINDS.load(SeqCst),
        1,
        "nine public requests of one prepared generation bind its router once, not per request"
    );

    // A request admitted on the first generation keeps it after the listener moves on.
    let (held, _held_owner) = one
        .head(
            9,
            head("/one"),
            budget.try_enter(AdmissionClass::Data).unwrap(),
            None,
        )
        .unwrap();
    let held = complete_input(held).complete_public().unwrap();
    let next = generation(&port);
    *current.lock().unwrap() = next.clone();
    for stream in 10..=12 {
        assert_eq!(execute_public(&two, &budget, stream).await, first);
    }
    assert_eq!(
        PUBLIC_BINDS.load(SeqCst),
        2,
        "the next prepared generation is bound once for all of its requests"
    );
    assert!(!Arc::ptr_eq(held.binding().prepared(), &next));
    assert_eq!(held.http_response().await.unwrap().status(), first);
    assert_eq!(
        PUBLIC_BINDS.load(SeqCst),
        3,
        "a request of the earlier generation executes against its own prepared router, never \
         the one bound for the generation the listener moved on to"
    );
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_public_completion_cannot_follow_reset() {
    let f = fixture();
    let conn = f.listener.connect(accepted());
    let (request, owner) = arrive(&f, &conn, 1);
    let pending = complete_input(request);
    conn.cancel(&owner);
    assert!(matches!(
        pending.complete_public(),
        Err(ArrivalRefusal::Cancelled)
    ));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_operator_prepared_routes_use_the_actual_admin_mount_surface() {
    let prepared = PreparedListener::new_admin(&app()).unwrap();
    let lines: Vec<_> = prepared.core_lines().collect();
    assert!(lines
        .iter()
        .any(|(path, method, auth)| *path == crate::auth::HEALTHZ_PATH
            && *method == busbar_contract::route::RouteMethod::Get
            && *auth == RouteAuth::None));
    assert!(!lines.iter().any(|(path, _, _)| *path == "/stats"));
}

/// HEADER-COPY: a head's field lines are charged every name and value byte plus one
/// `(String, Vec<u8>)` descriptor per line, whatever form holds them: the charge a head with
/// exactly sized fields carried when each line was its own allocation, never less.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn native_physical_head_charge_is_every_byte_and_a_descriptor_per_field() {
    let mut original = head("/one");
    original.authority = "example.test".into();
    original.query = Some("a=1".into());
    original.fields = vec![
        ("x-order".to_string(), b"first".to_vec()),
        ("authorization".to_string(), b"Bearer secret".to_vec()),
    ]
    .into();
    let identity = "POST".len() + "/one".len() + "example.test".len() + "a=1".len();
    let lines = "x-order".len() + "first".len() + "authorization".len() + "Bearer secret".len();
    assert_eq!(
        head_size(&original),
        Some(identity + lines + 2 * std::mem::size_of::<(String, Vec<u8>)>())
    );
}
