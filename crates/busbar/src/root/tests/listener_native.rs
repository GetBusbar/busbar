// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::records::{tag, Reply, Writer};

fn request_budget(bytes: u32) -> (Arc<ProcessAdmission>, RequestLease) {
    let budget = ProcessAdmission::with_limits(2, bytes, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    (budget, request)
}

#[test]
fn native_head_preserves_empty_query_duplicates_and_charges_before_copy() {
    let mut wire = Reply::new();
    wire.put_text(tag::H_METHOD, "POST").unwrap();
    wire.put_text(tag::H_PATH, "/one?").unwrap();
    wire.put_text(tag::H_AUTHORITY, "example.test").unwrap();
    wire.put_pair(tag::PAIR, "x-order", b"first").unwrap();
    wire.put_pair(tag::PAIR, "x-order", b"second").unwrap();
    let (budget, request) = request_budget(4096);
    let decoded = decode_head(wire.as_bytes(), &request).unwrap();
    assert_eq!(decoded.head.query.as_deref(), Some(""));
    assert_eq!(decoded.head.target, "/one");
    assert_eq!(decoded.head.fields.len(), 2);
    assert_eq!(decoded.head.fields.iter().nth(1).unwrap().1, b"second");
    let held = decoded.credit.len();
    assert!(held >= 2 * std::mem::size_of::<(String, Vec<u8>)>());
    assert_eq!(budget.used(), (held, held));
    drop(decoded);
    assert_eq!(budget.used(), (0, 0));
    let (small, request) = request_budget(1);
    assert!(decode_head(wire.as_bytes(), &request).is_err());
    assert_eq!(small.used(), (0, 0));
}

#[test]
fn native_head_rejects_duplicate_identity_before_retaining_any_fields() {
    let mut wire = Reply::new();
    wire.put_text(tag::H_METHOD, "GET").unwrap();
    wire.put_text(tag::H_METHOD, "POST").unwrap();
    wire.put_text(tag::H_PATH, "/").unwrap();
    let (budget, request) = request_budget(4096);
    assert!(decode_head(wire.as_bytes(), &request).is_err());
    assert_eq!(budget.used(), (0, 0));
}

/// HEAD-CAPS (2A ENGINE-LINT-X2 A1/A2/A5): every transport's head reaches core through
/// `decode_head`, so its caps bound every ingress: at most 256 field lines, at most 64 KiB of
/// encoded head records, a request target (path and query, as received) of at most 16 KiB. A head
/// past any of them is refused before anything is charged or copied; a head at each decodes.
#[test]
fn native_head_over_its_caps_is_refused_before_any_charge() {
    fn head(target: &str, fields: usize, value: usize) -> Reply {
        let mut wire = Reply::new();
        wire.put_text(tag::H_METHOD, "GET").unwrap();
        wire.put_text(tag::H_PATH, target).unwrap();
        wire.put_text(tag::H_AUTHORITY, "a.test").unwrap();
        let value = vec![b'v'; value];
        for _ in 0..fields {
            wire.put_pair(tag::PAIR, "x-f", &value).unwrap();
        }
        wire
    }
    fn decodes(wire: &Reply) -> bool {
        let (budget, request) = request_budget(8 << 20);
        let decoded = decode_head(wire.as_bytes(), &request);
        let ok = decoded.is_ok();
        drop(decoded);
        assert_eq!(budget.used(), (0, 0), "nothing stays charged");
        ok
    }
    let at_cap_target = format!("/{}", "t".repeat(16 * 1024 - 1));
    let over_target = format!("/{}", "t".repeat(16 * 1024));
    assert!(decodes(&head("/", 256, 1)), "256 field lines decode");
    assert!(!decodes(&head("/", 257, 1)), "257 field lines are refused");
    assert!(decodes(&head("/", 1, 32 * 1024)), "a 32 KiB head decodes");
    assert!(
        !decodes(&head("/", 1, 64 * 1024)),
        "a head over 64 KiB of records is refused"
    );
    assert!(
        !decodes(&head("/", 128, 1024)),
        "128 KiB of field lines under the line cap are refused"
    );
    assert!(
        decodes(&head(&at_cap_target, 0, 0)),
        "a 16 KiB target decodes"
    );
    assert!(
        !decodes(&head(&over_target, 0, 0)),
        "a target over 16 KiB is refused"
    );
    let over_query = format!("/p?{}", "q".repeat(16 * 1024));
    assert!(
        !decodes(&head(&over_query, 0, 0)),
        "the target cap counts the query"
    );
}

#[test]
fn native_input_window_is_not_a_total_body_limit_and_replacement_overlaps() {
    let (budget, request) = request_budget(2 * 1024 * 1024);
    let mut body = InputBody::new(&request).unwrap();
    let chunk = vec![7; PLAINTEXT_WINDOW];
    body.append(&request, &chunk, 1024 * 1024).unwrap();
    body.append(&request, &chunk, 1024 * 1024).unwrap();
    assert_eq!(body.bytes.len(), 2 * PLAINTEXT_WINDOW);
    assert_eq!(budget.used().0, 2 * PLAINTEXT_WINDOW);
    assert!(body.credit.request().same_request(&request));
    drop(body);
    assert_eq!(budget.used(), (0, 0));
    let (small, request) = request_budget(10);
    let mut body = InputBody::new(&request).unwrap();
    body.append(&request, b"123456", 64).unwrap();
    assert!(body.append(&request, b"7", 64).is_err());
    assert_eq!(body.bytes.as_slice(), b"123456");
    assert_eq!(small.used(), (6, 6));
}

#[test]
fn small_body_pieces_reuse_funded_capacity() {
    let (budget, request) = request_budget(128);
    let mut body = InputBody::new(&request).unwrap();
    let mut previous = 0;
    let mut allocations = 0;
    for _ in 0..64 {
        body.append(&request, b"x", 64).unwrap();
        let capacity = body.bytes.capacity();
        assert_eq!(budget.used(), (capacity, capacity));
        if capacity != previous {
            allocations += 1;
            previous = capacity;
        }
    }
    assert_eq!(allocations, 7);
    assert_eq!(body.bytes.as_slice(), &[b'x'; 64]);
}

pub(super) async fn ingress_fixture() -> (NativeIngress, busbar_contract::storage::StorageSource) {
    ingress_fixture_over(crate::root::min3_auth::tests::physical_app().await).await
}

/// `ingress_fixture` whose app configures `limits.request_body_max_bytes = cap`.
pub(super) async fn ingress_fixture_with_body_cap(
    cap: usize,
) -> (NativeIngress, busbar_contract::storage::StorageSource) {
    let mut app = (*crate::root::min3_auth::tests::physical_app().await).clone();
    app.limits
        .as_mut()
        .expect("the fixture app resolves limits")
        .request_body_max_bytes = cap;
    ingress_fixture_over(Arc::new(app)).await
}

async fn ingress_fixture_over(
    app: Arc<busbar_kernel::state::App>,
) -> (NativeIngress, busbar_contract::storage::StorageSource) {
    use busbar_kernel::inbound::native::{AcceptedConnection, PhysicalListener};
    busbar_core_admin::install();
    let transport = crate::root::min3_boot::transports::tests::framer(&["http"]);
    let slot =
        crate::root::min3_physical::assemble_admin_slot(&app, "admin_listen", transport.clone())
            .unwrap();
    let listener = PhysicalListener::new(
        Arc::new(busbar_kernel::state::AppHandle::new(app)),
        "admin_listen".into(),
        transport,
        AdmissionClass::Operator,
        Arc::new(move |_, name| (name == slot.slot()).then(|| slot.prepared().clone())),
    )
    .unwrap();
    let budget = ProcessAdmission::with_limits(256, 32 * 1024 * 1024, 32 * 1024 * 1024);
    let source = budget.connection_storage(AdmissionClass::Operator);
    let facts =
        AcceptedConnection::capture(&source, "192.0.2.1", "192.0.2.2", "http/1.1", &[]).unwrap();
    (
        NativeIngress::new(
            listener.connect(facts),
            budget,
            AdmissionClass::Operator,
            1024 * 1024,
            None,
            None,
        ),
        source,
    )
}

pub(super) fn public_head(
    source: &busbar_contract::storage::StorageSource,
    stream: u64,
    end_stream: bool,
) -> Inbound {
    let mut wire = Reply::new();
    wire.put_text(tag::H_METHOD, "GET").unwrap();
    wire.put_text(tag::H_PATH, busbar_kernel::auth::HEALTHZ_PATH)
        .unwrap();
    Inbound::Head {
        stream,
        end_stream,
        head: busbar_core_connector::framed_stream::session::Payload::copy(source, wire.as_bytes())
            .unwrap(),
    }
}

#[tokio::test]
async fn native_input_eof_keeps_reset_bound_to_the_original_physical_owner() {
    let (mut ingress, source) = ingress_fixture().await;
    assert!(ingress
        .accept(public_head(&source, 1, false), None)
        .unwrap()
        .is_none());
    let ready = ingress.accept(Inbound::End(1), None).unwrap().unwrap();
    let binding = ready.request.binding().clone();
    assert!(binding.owns_stream(&ready.owner));
    let (mut other, other_source) = ingress_fixture().await;
    let other_ready = other
        .accept(public_head(&other_source, 1, true), None)
        .unwrap()
        .unwrap();
    assert!(
        !binding.owns_stream(&other_ready.owner),
        "equal stream numbers are not physical identity"
    );
    assert!(binding.check_live().is_ok());
    assert!(Arc::ptr_eq(&ingress.slots[0].owner, &ready.owner));
    let execution = ready.request.complete_public().unwrap();
    assert!(execution.check_executing().is_ok());
    ingress
        .accept(Inbound::Reset { stream: 1, code: 0 }, None)
        .unwrap();
    assert!(execution.check_executing().is_err());
    ingress.retire(&ready.owner).unwrap();
    assert!(ingress.accept(public_head(&source, 1, true), None).is_err());
}

#[tokio::test]
async fn native_root_input_slots_and_ledger_have_no_fixed_shape() {
    // Owner's allocation ruling: no fixed capacity and no refusal of their own. Past the old shape
    // of 200, every head is taken; what bounds them is each request's admission.
    let (mut ingress, source) = ingress_fixture().await;
    assert_eq!(
        ingress.slots.capacity(),
        0,
        "nothing made before the first head"
    );
    let mut ready = Vec::new();
    for stream in 1..=210u64 {
        ready.push(
            ingress
                .accept(public_head(&source, stream, true), None)
                .unwrap()
                .unwrap(),
        );
    }
    ingress.retire(&ready.remove(0).owner).unwrap();
    assert!(ingress
        .accept(public_head(&source, 211, true), None)
        .unwrap()
        .is_some());

    use busbar_contract::response_delivery::ResponseKey;
    let mut ledger = busbar_core_connector::response_delivery::DeliveryLedger::default();
    let mut handles = Vec::new();
    let key = |stream| ResponseKey {
        node: 1,
        incarnation: 1,
        unit: None,
        connection_generation: 1,
        stream,
    };
    for stream in 1..=210u64 {
        handles.push(ledger.admit(key(stream)).unwrap());
    }
    assert!(ledger.admit(key(210)).is_err(), "an id is never reused");
}

#[tokio::test]
async fn completed_public_request_dispatches_its_original_core_route_and_observes_reset() {
    let (mut ingress, source) = ingress_fixture().await;
    let ready = ingress
        .accept(public_head(&source, 1, true), None)
        .unwrap()
        .unwrap();
    let execution = ready.request.complete_public().unwrap();
    let response = execution.http_response().await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    assert_eq!(
        axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap(),
        "ok"
    );
    ingress
        .accept(Inbound::Reset { stream: 1, code: 0 }, None)
        .unwrap();
    assert!(matches!(
        execution.http_response().await,
        Err(ArrivalRefusal::Cancelled)
    ));
    ingress.retire(&ready.owner).unwrap();
}

struct ObservedBegin {
    inner: Arc<dyn TransportPort>,
    slots: [Box<str>; 1],
    seen: std::sync::Mutex<Option<(String, String, u64)>>,
}
impl TransportPort for ObservedBegin {
    fn listener_slots(&self) -> &[Box<str>] {
        &self.slots
    }
    fn alpn(&self, role: u32) -> &[Box<str>] {
        self.inner.alpn(role)
    }
    fn defaults(&self, role: u32) -> &[(Box<str>, Box<str>)] {
        self.inner.defaults(role)
    }
    fn protocols(&self) -> &[Box<str>] {
        self.inner.protocols()
    }
    fn facts(&self) -> u64 {
        busbar_plugin_sdk::transport::FB_SERVER
    }
    fn begin(
        &self,
        input: &ConnIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::transport::TransportOut<'_>),
    ) -> Result<busbar_ports::transport::TransportSession, busbar_ports::PortError> {
        assert_eq!(input.role, busbar_plugin_sdk::transport::ROLE_SERVER);
        assert_eq!(input.flags, busbar_plugin_sdk::transport::CONN_ACCEPT);
        assert!(input.alpn.is_empty() && input.sni.is_empty() && input.tls_peer_cert.is_empty());
        assert!(
            input.head.is_empty()
                && input.leftover.is_empty()
                && input.local_fingerprint.is_empty()
        );
        *self.seen.lock().unwrap() =
            Some((input.peer.to_owned(), input.local.to_owned(), input.mono_ns));
        self.inner.begin(input, sink)
    }
    fn ingest(
        &self,
        s: &mut busbar_ports::transport::TransportSession,
        bytes: &[u8],
        sink: &mut dyn FnMut(busbar_ports::transport::TransportOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        self.inner.ingest(s, bytes, sink)
    }
    fn emit(
        &self,
        s: &mut busbar_ports::transport::TransportSession,
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: busbar_ports::transport::EmitParts<'_>,
        sink: &mut dyn FnMut(busbar_ports::transport::TransportOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        self.inner.emit(s, stream, pieces, arg, credit, parts, sink)
    }
    fn timer(
        &self,
        s: &mut busbar_ports::transport::TransportSession,
        sink: &mut dyn FnMut(busbar_ports::transport::TransportOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        self.inner.timer(s, sink)
    }
    fn datagram(
        &self,
        s: &mut busbar_ports::transport::TransportSession,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(busbar_ports::transport::TransportOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        self.inner.datagram(s, path, secured, bytes, sink)
    }
    fn event(
        &self,
        s: &mut busbar_ports::transport::TransportSession,
        event: busbar_ports::transport::TransportEvent<'_>,
        sink: &mut dyn FnMut(busbar_ports::transport::TransportOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        self.inner.event(s, event, sink)
    }
}

#[tokio::test]
async fn actual_tcp_accept_passes_real_socket_facts_and_host_clock_to_native_begin() {
    // The host clock's zero point is this process's first reading of it, taken here, before any
    // other clock in the process starts: a begin stated on another zero point is then 50 ms off.
    let _ = busbar_plugin_sdk::host_side::host_vt::vt::mono();
    std::thread::sleep(Duration::from_millis(50));
    busbar_core_admin::install();
    let app = crate::root::min3_auth::tests::physical_app().await;
    let port = Arc::new(ObservedBegin {
        inner: crate::root::min3_boot::transports::tests::framer(&["http"]),
        slots: ["admin_listen".into()],
        seen: Default::default(),
    });
    let (native, budget) = admin_native(app, port.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_address = listener.local_addr().unwrap();
    let client = tokio::net::TcpStream::connect(server_address)
        .await
        .unwrap();
    let client_address = client.local_addr().unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    // ConnInfo.mono_ns is on the clock the plugin's Host::mono_ns and its WAKE_AT are on.
    let before = busbar_plugin_sdk::host_side::host_vt::vt::mono();
    assert!(matches!(
        native
            .accepted(stream, None, std::time::Instant::now())
            .await,
        Err(InputError::Transport(_))
    ));
    let after = busbar_plugin_sdk::host_side::host_vt::vt::mono();
    let seen = port.seen.lock().unwrap().take().unwrap();
    assert_eq!(seen.0, client_address.to_string());
    assert_eq!(seen.1, server_address.to_string());
    assert!((before..=after).contains(&seen.2));
    // The deliberate begin refusal leaves neither connection backing nor request count retained.
    assert_eq!(budget.used(), (0, 0));
}

/// The admin slot's native listener over `port`, under a budget of its own (returned with it).
fn admin_native(
    app: Arc<busbar_kernel::state::App>,
    port: Arc<dyn TransportPort>,
) -> (NativeListener, Arc<ProcessAdmission>) {
    let slot = crate::root::min3_physical::assemble_admin_slot(&app, "admin_listen", port.clone())
        .unwrap();
    let budget = ProcessAdmission::with_limits(2, 16 * 1024 * 1024, 16 * 1024 * 1024);
    let native = NativeListener::new(
        Arc::new(busbar_kernel::state::AppHandle::new(app)),
        "admin_listen".into(),
        port,
        crate::root::listener_native::NativeAdmission {
            budget: budget.clone(),
            class: AdmissionClass::Operator,
        },
        Arc::new(move |_, name| (name == slot.slot()).then(|| slot.clone())),
        NativeLimits {
            max_connections: 2,
            body_bytes: 1024,
            stall_ms: None,
            handshake_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            drain_grace: Duration::from_secs(5),
        },
        None,
    )
    .unwrap();
    (native, budget)
}

/// A connection security that counts its wraps and charges the connection's account as a
/// handshake does, then ends the handshake (the test reads only when it began).
struct CountedWrap(std::sync::atomic::AtomicUsize);

impl busbar_contract::transport::wire::ConnectionSecurity<TcpCarrier, Secured<TcpCarrier>>
    for CountedWrap
{
    fn wrap<'a>(
        &'a self,
        io: busbar_contract::transport::ConnectionIo<TcpCarrier>,
    ) -> busbar_contract::transport::wire::SecuredIoFut<'a, Secured<TcpCarrier>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let _credit = io.storage.try_reserve(1).map_err(std::io::Error::other)?;
            Err(std::io::ErrorKind::ConnectionAborted.into())
        })
    }
}

/// A TLS peer speaks first: an accepted connection that has sent nothing has no handshake begun
/// (no rustls session, no buffer) and charges nothing to the process budget. Its first byte begins
/// it, inside the same handshake bound.
#[tokio::test]
async fn a_tls_connection_begins_its_handshake_at_its_first_byte_not_at_accept() {
    use tokio::io::AsyncWriteExt as _;
    busbar_core_admin::install();
    let app = crate::root::min3_auth::tests::physical_app().await;
    let port = Arc::new(ObservedBegin {
        inner: crate::root::min3_boot::transports::tests::framer(&["http"]),
        slots: ["admin_listen".into()],
        seen: Default::default(),
    });
    let (native, budget) = admin_native(app, port);
    let security = CountedWrap(std::sync::atomic::AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let expired = std::time::Instant::now() - Duration::from_secs(6);
    let (_keep_open, mut running) = tokio::sync::watch::channel(false);
    assert!(matches!(
        native.first_byte(&stream, expired, &mut running).await,
        Err(InputError::Delivery(
            busbar_contract::response_delivery::ResponseStop::Deadline
        ))
    ));
    let mut accepting = std::pin::pin!(native.accepted(
        stream,
        Some(&security as &Security<TcpCarrier>),
        std::time::Instant::now()
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), accepting.as_mut())
            .await
            .is_err(),
        "a silent peer is still waiting for its first byte"
    );
    assert_eq!(
        security.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no handshake is begun before the peer's first byte"
    );
    assert_eq!(budget.used(), (0, 0), "nothing is charged before it");
    client.write_all(&[0x16]).await.unwrap();
    assert!(matches!(accepting.await, Err(InputError::Io(_))));
    assert_eq!(
        security.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "its first byte begins the handshake"
    );
    assert_eq!(
        budget.used(),
        (0, 0),
        "the ended handshake let its charge go"
    );
}

/// A plain peer's first byte is awaited, not its socket's readiness: a socket the runtime reports
/// readable before its peer has sent anything (tokio 1.54 starts every accepted socket as
/// readable) is still waiting, holding nothing, and the peer's first byte ends the wait.
#[tokio::test]
async fn a_plain_connection_waits_for_its_peers_first_byte_not_for_readiness() {
    use tokio::io::AsyncWriteExt as _;
    busbar_core_admin::install();
    let app = crate::root::min3_auth::tests::physical_app().await;
    let port = Arc::new(ObservedBegin {
        inner: crate::root::min3_boot::transports::tests::framer(&["http"]),
        slots: ["admin_listen".into()],
        seen: Default::default(),
    });
    let (native, budget) = admin_native(app, port);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let (_keep_open, mut running) = tokio::sync::watch::channel(false);
    let mut waiting =
        std::pin::pin!(native.first_byte(&stream, std::time::Instant::now(), &mut running));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), waiting.as_mut())
            .await
            .is_err(),
        "a silent peer is still waiting for its first byte"
    );
    assert_eq!(budget.used(), (0, 0), "nothing is charged before it");
    client.write_all(b"G").await.unwrap();
    assert!(
        matches!(waiting.await, Ok(true)),
        "its first byte ends the wait"
    );
}

fn payload(
    source: &busbar_contract::storage::StorageSource,
    bytes: &[u8],
) -> busbar_core_connector::framed_stream::session::Payload {
    busbar_core_connector::framed_stream::session::Payload::copy(source, bytes).unwrap()
}

/// A head that declares a body, with one extra field.
fn head_with(
    source: &busbar_contract::storage::StorageSource,
    stream: u64,
    name: &str,
    value: &[u8],
) -> Inbound {
    let mut wire = Reply::new();
    wire.put_text(tag::H_METHOD, "GET").unwrap();
    wire.put_text(tag::H_PATH, busbar_kernel::auth::HEALTHZ_PATH)
        .unwrap();
    wire.put_pair(tag::PAIR, name, value).unwrap();
    Inbound::Head {
        stream,
        end_stream: false,
        head: payload(source, wire.as_bytes()),
    }
}

/// REFUSAL ROW 8: request trailers no longer end the connection. The request is completed at its
/// end and carries the row it is answered by; every other stream of the connection goes on.
#[tokio::test]
async fn request_trailers_are_answered_and_the_connection_is_kept() {
    use busbar_kernel::auth::admission_table::Refusal;
    let (mut ingress, source) = ingress_fixture().await;
    assert!(ingress
        .accept(public_head(&source, 1, false), None)
        .unwrap()
        .is_none());
    let trailers = Inbound::Trailers {
        stream: 1,
        pairs: payload(&source, &[]),
    };
    assert!(
        ingress.accept(trailers, None).unwrap().is_none(),
        "trailers are not a connection error"
    );
    let ready = ingress.accept(Inbound::End(1), None).unwrap().unwrap();
    assert_eq!(ready.refused, Some(Refusal::Trailers));
    // A second request on the same connection is taken as usual.
    let next = ingress
        .accept(public_head(&source, 2, true), None)
        .unwrap()
        .unwrap();
    assert_eq!(next.refused, None);
}

/// The body cap a request on `stream` is read under: the app's configured one, else the
/// listener's (what `NativeIngress::accept` computes for each body piece).
fn effective_cap(ingress: &NativeIngress, stream: u64) -> usize {
    let slot = ingress
        .slots
        .iter()
        .find(|slot| slot.stream == stream)
        .expect("the stream's slot");
    slot.pending
        .as_ref()
        .expect("input not yet complete")
        .binding()
        .app()
        .limits
        .as_ref()
        .map_or(ingress.body_limit, |limits| limits.request_body_max_bytes)
}

/// REFUSAL ROW 6: a body that runs past the cap is not a connection error. What was read is
/// released, the rest is discarded as it arrives, and the request is completed at its end
/// carrying the row it is answered by.
#[tokio::test]
async fn a_body_over_the_cap_is_answered_and_nothing_past_the_cap_is_kept() {
    use busbar_kernel::auth::admission_table::Refusal;
    let (mut ingress, source) = ingress_fixture_with_body_cap(4096).await;
    ingress.body_limit = 8;
    assert!(ingress
        .accept(public_head(&source, 1, false), None)
        .unwrap()
        .is_none());
    let cap = 4096;
    let body = |bytes: &[u8]| Inbound::Body {
        stream: 1,
        flags: 0,
        bytes: payload(&source, bytes),
    };
    assert!(ingress
        .accept(body(&vec![b'1'; cap]), None)
        .unwrap()
        .is_none());
    let slot = ingress.slots.iter().find(|slot| slot.stream == 1).unwrap();
    assert_eq!(slot.refused, None, "the app's cap takes precedence");
    assert_eq!(slot.body.as_ref().map(|body| body.bytes.len()), Some(cap));
    assert!(
        ingress.accept(body(b"9"), None).unwrap().is_none(),
        "over the cap is not a connection error"
    );
    assert!(ingress.accept(body(&[b'x'; 4096]), None).unwrap().is_none());
    let slot = ingress.slots.iter().find(|slot| slot.stream == 1).unwrap();
    assert_eq!(slot.refused, Some(Refusal::BodyTooLarge));
    assert_eq!(
        slot.body.as_ref().map(|body| body.bytes.len()),
        Some(0),
        "nothing of a refused body is held"
    );
    let ready = ingress.accept(Inbound::End(1), None).unwrap().unwrap();
    assert_eq!(ready.refused, Some(Refusal::BodyTooLarge));
}

/// REFUSAL ROW 6, unread: a declared length over the cap completes the request on its head.
/// Body bytes its client still sends are discarded and its end is not a second completion.
#[tokio::test]
async fn a_declared_length_over_the_cap_is_refused_on_the_head() {
    use busbar_kernel::auth::admission_table::Refusal;
    let (mut ingress, source) = ingress_fixture().await;
    ingress.body_limit = 8;
    // A first request tells the cap this connection's requests are read under.
    assert!(ingress
        .accept(public_head(&source, 1, false), None)
        .unwrap()
        .is_none());
    let cap = effective_cap(&ingress, 1);
    let over = (cap as u64 + 1).to_string();
    let ready = ingress
        .accept(
            head_with(&source, 2, "content-length", over.as_bytes()),
            None,
        )
        .unwrap()
        .expect("completed on the head");
    assert_eq!(ready.refused, Some(Refusal::BodyTooLarge));
    let late = Inbound::Body {
        stream: 2,
        flags: 0,
        bytes: payload(&source, b"123456789"),
    };
    assert!(ingress.accept(late, None).unwrap().is_none());
    assert!(ingress.accept(Inbound::End(2), None).unwrap().is_none());
    // At the cap exactly, the request is taken as usual.
    let at = cap.to_string();
    assert!(ingress
        .accept(head_with(&source, 3, "content-length", at.as_bytes()), None)
        .unwrap()
        .is_none());
}

/// HEADER-COPY (XRAY-DEVIATIONS DEV-16): a decoded head's field lines are copied once, into one
/// allocation however many there are (1.5.5 kept them as refcounted slices of the read buffer), and
/// are charged to the request exactly what the per-field form charged: every name and value byte
/// plus one `(String, Vec<u8>)` descriptor per field, never less.
#[cfg(not(target_env = "msvc"))]
#[test]
fn native_head_fields_are_one_allocation_charged_as_before() {
    fn wire(count: usize) -> (Reply, usize) {
        let mut wire = Reply::new();
        wire.put_text(tag::H_METHOD, "GET").unwrap();
        wire.put_text(tag::H_PATH, "/p?q=1").unwrap();
        wire.put_text(tag::H_AUTHORITY, "a.test").unwrap();
        let mut field_bytes = 0;
        for at in 0..count {
            let (name, value) = (format!("x-field-{at}"), format!("value-{at}"));
            field_bytes += name.len() + value.len();
            wire.put_pair(tag::PAIR, &name, value.as_bytes()).unwrap();
        }
        (wire, field_bytes)
    }
    // Fewest allocations over a few decodes (the count is process-wide), and the charge held.
    fn decoded(wire: &Reply) -> (u64, usize) {
        let (_budget, request) = request_budget(1 << 20);
        let mut least = u64::MAX;
        let mut charged = 0;
        for _ in 0..8 {
            let before = crate::GLOBAL.stats();
            let decoded = decode_head(wire.as_bytes(), &request).unwrap();
            let after = crate::GLOBAL.stats();
            let made = (after.allocations + after.reallocations)
                - (before.allocations + before.reallocations);
            least = least.min(made as u64);
            charged = decoded.credit.len();
            drop(decoded);
        }
        (least, charged)
    }
    let identity = "GET".len() + "/p".len() + "q=1".len() + "a.test".len();
    let descriptor = std::mem::size_of::<(String, Vec<u8>)>();
    let mut made = Vec::new();
    for count in [0, 1, 16] {
        let (wire, field_bytes) = wire(count);
        let (allocations, charged) = decoded(&wire);
        assert_eq!(
            charged,
            identity + field_bytes + count * descriptor,
            "{count} fields: the head is charged every byte plus one descriptor per field"
        );
        made.push(allocations);
    }
    assert_eq!(
        made[1],
        made[0] + 1,
        "one field line costs one allocation for all the fields: {made:?}"
    );
    assert_eq!(
        made[2], made[1],
        "sixteen field lines share that one allocation: {made:?}"
    );
}

/// A head of `fixed` 256-byte field lines and one `x-pad` line of `pad` bytes: the encoded
/// records' total grows with `pad` in steps of the record alignment.
fn padded_head(target: &str, fixed: usize, pad: usize) -> Reply {
    let mut wire = Reply::new();
    wire.put_text(tag::H_METHOD, "GET").unwrap();
    wire.put_text(tag::H_PATH, target).unwrap();
    wire.put_text(tag::H_AUTHORITY, "a.test").unwrap();
    let fixed_value = vec![b'f'; 256];
    for _ in 0..fixed {
        wire.put_pair(tag::PAIR, "x-f", &fixed_value).unwrap();
    }
    wire.put_pair(tag::PAIR, "x-pad", &vec![b'p'; pad]).unwrap();
    wire
}

/// MAX_HEAD_BYTES is 64 KiB (65536): a head whose encoded records total exactly 65536 bytes
/// decodes, and the next head the encoding can express (every record is padded to its alignment,
/// so the next size up is more than 65536) is refused with `HeadTooLarge` before anything is
/// charged.
#[test]
fn max_head_bytes_decodes_exactly_65536_and_refuses_one_more() {
    assert_eq!(MAX_HEAD_BYTES, 65536);
    const CAP: usize = 65536;
    let base = padded_head("/", 128, 0).as_bytes().len();
    let mut pad = CAP - base - 16;
    while padded_head("/", 128, pad).as_bytes().len() < CAP {
        pad += 1;
    }
    let at_cap = padded_head("/", 128, pad);
    assert_eq!(
        at_cap.as_bytes().len(),
        CAP,
        "the head totals exactly 64 KiB"
    );
    let (budget, request) = request_budget(8 << 20);
    let decoded = decode_head(at_cap.as_bytes(), &request);
    assert!(decoded.is_ok(), "a head of exactly 65536 bytes decodes");
    drop(decoded);
    assert_eq!(budget.used(), (0, 0));

    let mut over_pad = pad + 1;
    while padded_head("/", 128, over_pad).as_bytes().len() <= CAP {
        over_pad += 1;
    }
    let over = padded_head("/", 128, over_pad);
    assert!(over.as_bytes().len() > CAP);
    let (budget, request) = request_budget(8 << 20);
    assert!(
        matches!(
            decode_head(over.as_bytes(), &request),
            Err(InputError::HeadTooLarge)
        ),
        "a head past 65536 bytes is refused as too large"
    );
    assert_eq!(budget.used(), (0, 0), "refused before any charge");
}

/// MAX_REQUEST_TARGET_BYTES is 16 KiB (16384): a target (path and query, as received) of exactly
/// 16384 bytes decodes and one of 16385 is refused with `HeadTooLarge`, nothing charged.
#[test]
fn max_request_target_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_REQUEST_TARGET_BYTES, 16 * 1024);
    assert_eq!(MAX_REQUEST_TARGET_BYTES, 16384);
    let at_cap = format!("/{}", "t".repeat(16384 - 1));
    assert_eq!(at_cap.len(), 16384);
    let (budget, request) = request_budget(8 << 20);
    let decoded = decode_head(padded_head(&at_cap, 0, 0).as_bytes(), &request)
        .expect("a 16384-byte target decodes");
    assert_eq!(decoded.head.target.len(), 16384);
    drop(decoded);
    assert_eq!(budget.used(), (0, 0));

    let over = format!("/{}", "t".repeat(16384));
    assert_eq!(over.len(), 16385);
    let (budget, request) = request_budget(8 << 20);
    assert!(
        matches!(
            decode_head(padded_head(&over, 0, 0).as_bytes(), &request),
            Err(InputError::HeadTooLarge)
        ),
        "a 16385-byte target is refused as too large"
    );
    assert_eq!(budget.used(), (0, 0), "refused before any charge");
}

/// The pad of [`padded_head`] (128 fixed lines) whose encoded records total exactly MAX_HEAD_BYTES.
fn pad_to_max_head_bytes() -> usize {
    let base = padded_head("/", 128, 0).as_bytes().len();
    let mut pad = MAX_HEAD_BYTES - base - 16;
    while padded_head("/", 128, pad).as_bytes().len() < MAX_HEAD_BYTES {
        pad += 1;
    }
    pad
}

/// LIM-MAX_HEAD_BYTES: a head whose encoded records total exactly MAX_HEAD_BYTES decodes.
#[test]
fn lim_max_head_bytes_at_limit_accepted() {
    let at_cap = padded_head("/", 128, pad_to_max_head_bytes());
    assert_eq!(
        at_cap.as_bytes().len(),
        MAX_HEAD_BYTES,
        "the head totals exactly the bound"
    );
    let (budget, request) = request_budget(8 << 20);
    let decoded = decode_head(at_cap.as_bytes(), &request);
    assert!(decoded.is_ok(), "a head of exactly the bound decodes");
    drop(decoded);
    assert_eq!(budget.used(), (0, 0));
}

/// LIM-MAX_HEAD_BYTES: the next head size the encoding can express past MAX_HEAD_BYTES (records
/// are padded to their alignment) is refused as too large before anything is charged.
#[test]
fn lim_max_head_bytes_over_limit_refused() {
    let mut over_pad = pad_to_max_head_bytes() + 1;
    while padded_head("/", 128, over_pad).as_bytes().len() <= MAX_HEAD_BYTES {
        over_pad += 1;
    }
    let over = padded_head("/", 128, over_pad);
    assert!(over.as_bytes().len() > MAX_HEAD_BYTES);
    let (budget, request) = request_budget(8 << 20);
    assert!(
        matches!(
            decode_head(over.as_bytes(), &request),
            Err(InputError::HeadTooLarge)
        ),
        "a head past the bound is refused as too large"
    );
    assert_eq!(budget.used(), (0, 0), "refused before any charge");
}
