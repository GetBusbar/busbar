// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The carrier's port and task rules: a route with no media listen address binds nothing; each session has
//! its own port and hears only what reaches that port; closing or dropping the leg ends the task and frees
//! the port; unread pieces are bounded; the description answered is the session's; the sessions one carrier
//! holds are bounded, refused past it before any port, and a session's slot comes back when its task ends;
//! the outbox drops the newest past its bound, counted. Every session is the real datagram session over a
//! scripted transport (its sessions real ones of a linked framer it never calls).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::conn::codes::EGRESS_DEFAULT;
use busbar_kernel::audit::auditlog::AuditRowInput;
use busbar_kernel::media::{DatagramCarrier, DatagramLeg};
use busbar_kernel::plugin_records::RecordsDenied;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer as _};
use busbar_plugin_sdk::transport as wire;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use crate::datagram::framer_tests::{poll_far, FarCert};
use crate::guard::Guard;

use super::super::port::{
    Sessions, LINE_MEMORY_EXHAUSTED, MAX_DATAGRAM, OUTBOX_MAX, PIECES_MAX, PIECE_BYTES_MAX,
};
use super::super::secure::DtlsHostCert;
use super::super::session::{DatagramSession, Deps, Effect, Side};
use super::super::target::EgressTargets;
use super::super::DatagramAudit;
use super::{
    ConnectorDatagramCarrier, Leg, MediaListeners, Open, RENDEZVOUS_TIMEOUT, RENDEZVOUS_WAIT,
};

const ROUTE: u32 = 7;
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const BOUND: Duration = Duration::from_secs(5);

/// The one line a [`Fake`] session opens: an audio stream.
const LINE: u64 = 1;

/// The clear datagram a securing [`Fake`] session and its far end prove the path with.
const CHECK: &[u8] = b"check";

/// An offer whose session secures its path: the session's DTLS role and the far certificate's SHA-256.
fn secure_offer(role: u32, digest: &[u8]) -> String {
    format!("secure {role} {}", hex::encode(digest))
}

/// What a [`secure_offer`] asks for; `None` for any other offer.
fn asked_security(offer: &str) -> Option<(u32, Vec<u8>)> {
    let (role, digest) = offer.strip_prefix("secure ")?.split_once(' ')?;
    Some((role.parse().ok()?, hex::decode(digest).ok()?))
}

/// A transport that counts `begin` and begins nothing.
#[derive(Default)]
struct Counting {
    begins: AtomicUsize,
}

fn refused() -> PortError {
    PortError::Refused {
        code: 0,
        text: Box::from("no session is begun in this test"),
        error: None,
    }
}

impl TransportPort for Counting {
    fn alpn(&self, _: u32) -> &[Box<str>] {
        &[]
    }
    fn defaults(&self, _: u32) -> &[(Box<str>, Box<str>)] {
        &[]
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn listener_slots(&self) -> &[Box<str>] {
        &[]
    }
    fn facts(&self) -> u64 {
        0
    }
    fn begin(
        &self,
        _: &ConnIn<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        self.begins.fetch_add(1, Ordering::SeqCst);
        Err(refused())
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn emit(
        &self,
        _: &mut TransportSession,
        _: u64,
        _: u32,
        _: u32,
        _: u64,
        _: EmitParts<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        _: u32,
        _: bool,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn event(
        &self,
        _: &mut TransportSession,
        _: TransportEvent<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
}

/// The test plane's listen addresses: [`ROUTE`] binds on `ip` (`None`: no route has an address).
fn listening(ip: Option<IpAddr>) -> MediaListeners {
    let listens: BTreeMap<(Box<str>, u32), IpAddr> = ip
        .map(|ip| ((Box::from("calls"), ROUTE), ip))
        .into_iter()
        .collect();
    MediaListeners::of("calls", &listens, |_| true)
}

/// The real egress judge over the strict default guard, every route in the default egress class: the carrier
/// tests that reach it begin no session, so it judges nothing.
fn egress(audit: &Arc<DatagramAudit>) -> Arc<EgressTargets> {
    Arc::new(EgressTargets::new(
        Arc::new(Guard::default()),
        Arc::new(|_: u32| EGRESS_DEFAULT),
        Arc::clone(audit),
    ))
}

/// The process's real host certificate (minted on the facade's DTLS): the carriers here never secure a path.
fn host_cert() -> Arc<DtlsHostCert> {
    DtlsHostCert::mint().expect("the facade states DTLS in this test graph")
}

/// The audit rows written, in order: each `datagram_session_ended` row's message.
#[derive(Default)]
struct Audit {
    ended: Mutex<Vec<String>>,
}

impl Audit {
    fn ended(&self) -> Vec<String> {
        self.ended.lock().unwrap().clone()
    }

    /// The carrier's audit, its `datagram_session_ended` rows kept in `rows`.
    fn writer(rows: &Arc<Audit>) -> Arc<DatagramAudit> {
        let rows = Arc::clone(rows);
        Arc::new(DatagramAudit::with_sink(
            Arc::from("calls"),
            Arc::new(move |row: AuditRowInput| {
                if row.action == "datagram_session_ended" {
                    rows.ended.lock().unwrap().push(row.message);
                }
            }),
        ))
    }
}

/// The message of the `datagram_session_ended` row for `reason` on [`ROUTE`].
fn ended_row(reason: &str) -> String {
    format!("route={ROUTE} reason={reason}")
}

/// What the scripted transports saw, across every session one carrier began.
#[derive(Default)]
struct Seen {
    begun: AtomicUsize,
    closes: AtomicUsize,
    heads: Mutex<Vec<Vec<u8>>>,
    /// EV_PATH PATH_REJECTED and EV_KEYING told.
    rejected: AtomicUsize,
    keyed: AtomicUsize,
}

/// The scripted transport of one session (a test impl of the port): it answers every offer with
/// `answer:<offer>`, states `local-offer` when it dials, opens its audio line ([`LINE`]) when its dial is
/// answered, and hands every datagram to the plane as one binary message on that line (opening it first).
/// `silent`: it never states a description. An offer of [`secure_offer`] makes it answer the first clear datagram,
/// prove, bind and secure the path at the second, and take only secured datagrams as messages. Its session is a
/// real one of the linked fixture framer ([`crate::datagram::framer_tests`]), which it never calls.
struct Fake {
    seen: Arc<Seen>,
    dial: bool,
    silent: bool,
    /// It takes the far end's answer and never opens the answered line (the answer never settles).
    deaf: bool,
    /// The audio line's head was stated.
    opened: AtomicBool,
    /// The datagram security the offer asked for ([`secure_offer`]): the session's role, the far digest.
    secure: Mutex<Option<(u32, Vec<u8>)>>,
    /// Clear datagrams heard by a session whose offer asked for security.
    checks: AtomicUsize,
}

impl Fake {
    fn new(seen: &Arc<Seen>, dial: bool, silent: bool) -> Fake {
        Fake {
            seen: Arc::clone(seen),
            dial,
            silent,
            deaf: false,
            opened: AtomicBool::new(false),
            secure: Mutex::new(None),
            checks: AtomicUsize::new(0),
        }
    }

    /// The audio line's head, once.
    fn open_line(&self, sink: &mut dyn FnMut(TransportOut<'_>)) {
        if self.opened.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut head = Reply::new();
        head.put_pair(tag::PAIR, "kind", b"audio").unwrap();
        sink(TransportOut::StreamHead {
            stream: LINE,
            end_stream: false,
            head: Records::new(head.as_bytes()),
        });
    }
}

impl TransportPort for Fake {
    fn alpn(&self, _: u32) -> &[Box<str>] {
        &[]
    }
    fn defaults(&self, _: u32) -> &[(Box<str>, Box<str>)] {
        &[]
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn listener_slots(&self) -> &[Box<str>] {
        &[]
    }
    fn facts(&self) -> u64 {
        0
    }
    fn begin(
        &self,
        conn: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        self.seen.begun.fetch_add(1, Ordering::SeqCst);
        self.seen.heads.lock().unwrap().push(conn.head.to_vec());
        if self.dial && !self.silent {
            sink(TransportOut::Rendezvous("local-offer"));
        }
        Ok(crate::datagram::framer_tests::session())
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        panic!("a datagram session ingests no connection bytes")
    }
    fn emit(
        &self,
        _: &mut TransportSession,
        _: u64,
        pieces: u32,
        _: u32,
        _: u64,
        _: EmitParts<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        if pieces & wire::E_CLOSE != 0 {
            self.seen.closes.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        if let (false, Some((role, digest))) = (secured, &*self.secure.lock().unwrap()) {
            match self.checks.fetch_add(1, Ordering::SeqCst) {
                0 => sink(TransportOut::SendTo {
                    path,
                    secured: false,
                    bytes: CHECK,
                }),
                1 => {
                    sink(TransportOut::PathProven { path });
                    sink(TransportOut::PathBind { path, from: None });
                    sink(TransportOut::Secure {
                        path,
                        role: *role,
                        alg: wire::FP_SHA256,
                        peer_fingerprint: digest,
                    });
                }
                _ => {}
            }
            return Ok(());
        }
        self.open_line(sink);
        sink(TransportOut::StreamBody {
            stream: LINE,
            flags: wire::MSG_BINARY,
            bytes,
        });
        Ok(())
    }
    fn event(
        &self,
        _: &mut TransportSession,
        ev: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        match ev {
            TransportEvent::Rendezvous(_) if self.silent || self.deaf => {}
            TransportEvent::Rendezvous(_) if self.dial => self.open_line(sink),
            TransportEvent::Rendezvous(description) => {
                *self.secure.lock().unwrap() = asked_security(description);
                let answer = format!("answer:{description}");
                sink(TransportOut::Rendezvous(&answer));
            }
            TransportEvent::Path { flags, .. } => {
                if flags == wire::PATH_REJECTED {
                    self.seen.rejected.fetch_add(1, Ordering::SeqCst);
                }
            }
            TransportEvent::Keying { .. } => {
                self.seen.keyed.fetch_add(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

/// One real datagram session over a [`Fake`] transport, as the carrier's own `open` begins it (the real egress
/// judge, host certificate and PATH_PROVEN judge), auditing on `audit`.
fn deps(fake: Fake, audit: &Arc<DatagramAudit>) -> Deps {
    Deps {
        transport: Arc::new(fake),
        route: ROUTE,
        targets: egress(audit),
        cert: host_cert(),
        audit: Arc::clone(audit),
        accept_proven: crate::datagram::proof::accept_proven,
    }
}

/// A carrier over [`Fake`] sessions (`silent`: they never state a description).
fn fake(ip: Option<IpAddr>, silent: bool) -> (ConnectorDatagramCarrier, Arc<Seen>, Arc<Audit>) {
    fake_over(listening(ip), silent)
}

/// [`fake`] over `listeners`.
fn fake_over(
    listeners: MediaListeners,
    silent: bool,
) -> (ConnectorDatagramCarrier, Arc<Seen>, Arc<Audit>) {
    let seen = Arc::new(Seen::default());
    let audit = Arc::new(Audit::default());
    let writer = Audit::writer(&audit);
    let session_audit = Arc::clone(&writer);
    let opened = Arc::clone(&seen);
    let open: Box<Open> = Box::new(
        move |_: u32,
              side: Side,
              local: SocketAddr,
              head: &[u8],
              now: Instant,
              mono_ns: u64,
              fx: &mut Vec<Effect>|
              -> Result<DatagramSession, RecordsDenied> {
            let fake = Fake::new(&opened, matches!(side, Side::Dial), silent);
            DatagramSession::begin(
                deps(fake, &session_audit),
                side,
                local,
                head,
                now,
                mono_ns,
                fx,
            )
        },
    );
    let carrier = ConnectorDatagramCarrier::over(open, listeners, writer);
    (carrier, seen, audit)
}

async fn accepted(carrier: &ConnectorDatagramCarrier) -> Leg {
    let (_, leg) = carrier
        .carry(ROUTE, Side::Accept, &[], Some("offer"))
        .await
        .unwrap_or_else(|_| panic!("the session was not accepted"));
    leg
}

/// The bytes of the leg's next message on its audio line (the line's head, stated before its first message, is
/// passed over).
async fn message(leg: &Leg) -> Vec<u8> {
    loop {
        let piece = tokio::time::timeout(BOUND, leg.next())
            .await
            .expect("the leg heard its datagram")
            .expect("a piece");
        if piece.flags & plane::P_HEAD != 0 {
            continue;
        }
        assert_eq!(piece.flags, plane::P_BINARY, "one binary message");
        let (stream, bytes) = piece.bytes.split_at(8);
        assert_eq!(stream, &LINE.to_le_bytes()[..], "on the audio line");
        return bytes.to_vec();
    }
}

/// Wait until the leg's task has ended.
async fn ended(leg: &Leg) {
    tokio::time::timeout(BOUND, leg.closed())
        .await
        .expect("the session task ended");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_with_no_listen_address_is_unavailable_and_binds_nothing() {
    let transport = Arc::new(Counting::default());
    let audit = Audit::writer(&Arc::default());
    let carrier = ConnectorDatagramCarrier::new(
        Arc::clone(&transport) as Arc<dyn TransportPort>,
        listening(None),
        egress(&audit),
        host_cert(),
        audit,
    );
    assert!(matches!(
        carrier.accept(ROUTE, "offer").await,
        Err(RecordsDenied::Unavailable)
    ));
    assert!(matches!(
        carrier.dial(ROUTE, b"opening").await,
        Err(RecordsDenied::Unavailable)
    ));
    assert_eq!(transport.begins.load(Ordering::SeqCst), 0);

    let (carrier, seen, _) = fake(None, false);
    assert!(matches!(
        carrier.accept(ROUTE, "offer").await,
        Err(RecordsDenied::Unavailable)
    ));
    assert!(matches!(
        carrier.dial(ROUTE, b"opening").await,
        Err(RecordsDenied::Unavailable)
    ));
    assert_eq!(seen.begun.load(Ordering::SeqCst), 0, "no session begun");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_concurrent_sessions_get_two_different_ports() {
    let (carrier, _, _) = fake(Some(LOOPBACK), false);
    let a = accepted(&carrier).await;
    let b = accepted(&carrier).await;
    assert_eq!(a.local.ip(), LOOPBACK);
    assert_eq!(b.local.ip(), LOOPBACK);
    assert_ne!(a.local.port(), 0);
    assert_ne!(a.local.port(), b.local.port());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_datagram_to_one_sessions_port_never_reaches_the_other() {
    let (carrier, _, _) = fake(Some(LOOPBACK), false);
    let a = accepted(&carrier).await;
    let b = accepted(&carrier).await;
    let far = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    far.send_to(b"for-a", a.local).unwrap();
    assert_eq!(message(&a).await, b"for-a");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), b.next())
            .await
            .is_err(),
        "b heard nothing"
    );
    assert_eq!(b.shared.lock().held(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_leg_ends_the_task_and_frees_the_port() {
    let (carrier, seen, _) = fake(Some(LOOPBACK), false);
    let leg = accepted(&carrier).await;
    let local = leg.local;
    leg.close();
    ended(&leg).await;
    assert_eq!(seen.closes.load(Ordering::SeqCst), 1);
    assert!(leg.next().await.is_none(), "a closed leg has no pieces");
    UdpSocket::bind(local).expect("the session's port is free again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_leg_ends_the_session_and_frees_the_port() {
    let (carrier, seen, _) = fake(Some(LOOPBACK), false);
    let leg = accepted(&carrier).await;
    let local = leg.local;
    let shared = Arc::clone(&leg.shared);
    drop(leg);
    tokio::time::timeout(BOUND, shared.wait(|state| state.task_done.then_some(())))
        .await
        .expect("the session task ended");
    assert_eq!(seen.closes.load(Ordering::SeqCst), 1);
    UdpSocket::bind(local).expect("the session's port is free again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_piece_bound_closes_the_session_with_its_reason() {
    let (carrier, seen, audit) = fake(Some(LOOPBACK), false);
    let leg = accepted(&carrier).await;
    let far = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    // Nobody takes the pieces: send until the session ends (a datagram may be lost; the bound is what ends it).
    let flood = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            for _ in 0..64 {
                let _ = far.send_to(b"unread", leg.local);
            }
            if leg.shared.lock().ended.is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(flood.is_ok(), "the session ended");
    ended(&leg).await;
    assert_eq!(leg.shared.lock().ended, Some(LINE_MEMORY_EXHAUSTED));
    assert!(leg.shared.lock().held() <= PIECES_MAX);
    assert_eq!(seen.closes.load(Ordering::SeqCst), 1);
    assert_eq!(audit.ended(), vec![ended_row(LINE_MEMORY_EXHAUSTED)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_answers_the_transports_description() {
    let (carrier, seen, _) = fake(Some(LOOPBACK), false);
    let (answer, leg) = carrier
        .accept(ROUTE, "the-offer")
        .await
        .unwrap_or_else(|_| panic!("accepted"));
    assert_eq!(&*answer, "answer:the-offer");
    assert_eq!(seen.heads.lock().unwrap().as_slice(), &[Vec::<u8>::new()]);
    drop(leg);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_begins_with_the_opening_and_answers_the_local_offer() {
    let (carrier, seen, _) = fake(Some(LOOPBACK), false);
    let (offer, leg) = carrier
        .dial(ROUTE, b"the-opening")
        .await
        .unwrap_or_else(|_| panic!("dialled"));
    assert_eq!(&*offer, "local-offer");
    assert_eq!(
        seen.heads.lock().unwrap().as_slice(),
        &[b"the-opening".to_vec()]
    );
    let lines = tokio::time::timeout(BOUND, leg.answer("far-answer"))
        .await
        .expect("answered in time")
        .unwrap_or_else(|_| panic!("answered"));
    assert_eq!(lines.media, vec![Box::<str>::from("audio")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_states_no_description_is_closed_and_unavailable() {
    let (mut carrier, seen, audit) = fake(Some(LOOPBACK), true);
    carrier.wait = Duration::from_millis(100);
    assert!(matches!(
        carrier.accept(ROUTE, "offer").await,
        Err(RecordsDenied::Unavailable)
    ));
    assert_eq!(seen.closes.load(Ordering::SeqCst), 1);
    assert_eq!(audit.ended(), vec![ended_row(RENDEZVOUS_TIMEOUT)]);
}

/// A route of the test plane with no media listen address: a session for it is `Unavailable` once core asks
/// where to bind, so a refusal of it as capacity shows core refused before it asked (no port exists for it).
const UNLISTENED: u32 = ROUTE + 1;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_past_the_bound_is_refused_as_capacity_and_binds_no_port() {
    let (mut carrier, seen, _) = fake(Some(LOOPBACK), false);
    carrier.sessions = Sessions::new(2);
    let a = accepted(&carrier).await;
    let b = accepted(&carrier).await;

    // Bound + 1: refused as capacity (the kernel's 429 "the media session limit is reached"), both ways.
    assert!(matches!(
        carrier.accept(ROUTE, "offer").await,
        Err(RecordsDenied::Quota)
    ));
    assert!(matches!(
        carrier.dial(ROUTE, b"opening").await,
        Err(RecordsDenied::Quota)
    ));
    // A route with no address would answer `Unavailable` at the bind: `Quota` says core never reached it.
    assert!(
        matches!(
            carrier.accept(UNLISTENED, "offer").await,
            Err(RecordsDenied::Quota)
        ),
        "a refused session never reaches the bind"
    );
    assert!(
        matches!(
            carrier.dial(UNLISTENED, b"opening").await,
            Err(RecordsDenied::Quota)
        ),
        "a refused session never reaches the bind"
    );
    assert_eq!(seen.begun.load(Ordering::SeqCst), 2, "no session begun");

    // Neither held session is disturbed: each still hears its own port.
    let far = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    for (leg, bytes) in [(&a, &b"still-a"[..]), (&b, &b"still-b"[..])] {
        far.send_to(bytes, leg.local).unwrap();
        assert_eq!(
            message(leg).await,
            bytes,
            "the held session still hears its port"
        );
        assert!(leg.shared.lock().ended.is_none());
    }
    assert_eq!(seen.closes.load(Ordering::SeqCst), 0);

    // One closes: its slot is free once its task has ended, and a new session is admitted.
    a.close();
    ended(&a).await;
    let c = accepted(&carrier).await;
    assert_ne!(c.local.port(), b.local.port());
    assert!(matches!(
        carrier.accept(ROUTE, "offer").await,
        Err(RecordsDenied::Quota)
    ));
    drop(b);
    drop(c);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_failed_or_was_dropped_frees_its_slot() {
    // A session that never describes itself is ended by the carrier: its slot comes back.
    let (mut carrier, _, _) = fake(Some(LOOPBACK), true);
    carrier.sessions = Sessions::new(1);
    carrier.wait = Duration::from_millis(50);
    for _ in 0..3 {
        let freed = tokio::time::timeout(BOUND, async {
            loop {
                match carrier.accept(ROUTE, "offer").await {
                    Err(RecordsDenied::Quota) => tokio::time::sleep(Duration::from_millis(5)).await,
                    Err(RecordsDenied::Unavailable) => return,
                    _ => panic!("a silent session is unavailable"),
                }
            }
        })
        .await;
        assert!(freed.is_ok(), "the failed session's slot was released");
    }

    // A dropped leg frees its slot.
    let (mut carrier, _, _) = fake(Some(LOOPBACK), false);
    carrier.sessions = Sessions::new(1);
    let leg = accepted(&carrier).await;
    let shared = Arc::clone(&leg.shared);
    drop(leg);
    tokio::time::timeout(BOUND, shared.wait(|state| state.task_done.then_some(())))
        .await
        .expect("the session task ended");
    drop(accepted(&carrier).await);
}

/// Datagrams queued for the port past [`OUTBOX_MAX`] in one call are dropped, newest first, and counted.
#[test]
fn the_outbox_drops_the_newest_past_its_bound_and_counts_them() {
    let far = SocketAddr::new(LOOPBACK, 9);
    let fx: Vec<Effect> = (0..OUTBOX_MAX + 5)
        .map(|n| Effect::Send {
            to: far,
            bytes: vec![u8::try_from(n % 251).unwrap()],
        })
        .collect();
    let audit = Audit::writer(&Arc::default());
    let mono_ns = crate::clock::now_ns();
    let now = crate::clock::instant_of(mono_ns);
    let mut begun = Vec::new();
    let session = DatagramSession::begin(
        deps(Fake::new(&Arc::default(), false, false), &audit),
        Side::Accept,
        SocketAddr::new(LOOPBACK, 50_000),
        &[],
        now,
        mono_ns,
        &mut begun,
    )
    .unwrap_or_else(|_| panic!("the session began"));
    assert!(
        begun.is_empty(),
        "an accepted session states nothing at begin"
    );
    let shared = super::super::port::Shared::new(ROUTE, session, fx, audit, now, mono_ns);
    let state = shared.lock();
    assert_eq!(state.queued(), OUTBOX_MAX);
    assert_eq!(state.outbox_dropped, 5);
    assert!(state.ended.is_none(), "a full outbox ends nothing");
}

/// PD-LIM1: a dialled leg's `answer` waits ANSWER_WAIT (30 s) for the answered lines: on the paused clock it is
/// still waiting one millisecond short of it, and just past it the session is closed with its audited reason
/// and the call answers `Unavailable`. The opening names a channel the deaf transport never opens: a dialled leg
/// settles once its answer is taken and every channel its opening named has opened, so an opening that names
/// none would settle at once and leave nothing to wait for.
#[tokio::test]
async fn answer_wait_fires_at_its_published_value() {
    use std::future::Future as _;
    use std::task::{Context, Poll, Waker};

    use super::{ANSWER_TIMEOUT, ANSWER_WAIT};

    assert_eq!(ANSWER_WAIT, Duration::from_secs(30));
    let seen = Arc::new(Seen::default());
    let audit = Arc::new(Audit::default());
    let writer = Audit::writer(&audit);
    let session_audit = Arc::clone(&writer);
    let opened = Arc::clone(&seen);
    let open: Box<Open> = Box::new(
        move |_: u32,
              side: Side,
              local: SocketAddr,
              head: &[u8],
              now: Instant,
              mono_ns: u64,
              fx: &mut Vec<Effect>|
              -> Result<DatagramSession, RecordsDenied> {
            // States its local offer, takes the far end's answer, and never opens the answered line.
            let fake = Fake {
                deaf: true,
                ..Fake::new(&opened, matches!(side, Side::Dial), false)
            };
            DatagramSession::begin(
                deps(fake, &session_audit),
                side,
                local,
                head,
                now,
                mono_ns,
                fx,
            )
        },
    );
    let carrier = ConnectorDatagramCarrier::over(open, listening(Some(LOOPBACK)), writer);
    let mut opening = Reply::new();
    opening
        .put_pair(tag::PAIR, "channel", b"control")
        .expect("the opening");
    let (offer, leg) = carrier
        .dial(ROUTE, opening.as_bytes())
        .await
        .unwrap_or_else(|_| panic!("dialled"));
    assert_eq!(&*offer, "local-offer");
    // From here the clock moves only as the test moves it.
    tokio::time::pause();
    let mut answering = leg.answer("far-answer");
    let mut cx = Context::from_waker(Waker::noop());
    assert!(answering.as_mut().poll(&mut cx).is_pending(), "waiting");
    tokio::time::advance(ANSWER_WAIT - Duration::from_millis(1)).await;
    assert!(
        answering.as_mut().poll(&mut cx).is_pending(),
        "still waiting one millisecond short of ANSWER_WAIT"
    );
    assert!(audit.ended().is_empty(), "nothing ended before the wait");
    tokio::time::advance(Duration::from_millis(2)).await;
    match answering.as_mut().poll(&mut cx) {
        Poll::Ready(Err(RecordsDenied::Unavailable)) => {}
        Poll::Ready(_) => panic!("the unanswered leg answers Unavailable"),
        Poll::Pending => panic!("the wait ends at ANSWER_WAIT"),
    }
    assert_eq!(audit.ended(), vec![ended_row(ANSWER_TIMEOUT)]);
    drop(answering);
    drop(leg);
}

/// The published rendezvous wait is 10 s: a session that never states its description is still being waited for
/// one second before it (9 s: nothing closed, nothing audited) and is closed `Unavailable` with
/// `rendezvous_timeout` once ten seconds have passed, not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rendezvous_wait_is_exactly_its_published_value() {
    assert_eq!(RENDEZVOUS_WAIT, Duration::from_secs(10));
    let (carrier, seen, audit) = fake(Some(LOOPBACK), true);
    assert_eq!(
        carrier.wait,
        Duration::from_secs(10),
        "the carrier's own wait"
    );
    let started = Instant::now();
    let mut accepting = carrier.accept(ROUTE, "offer");
    tokio::select! {
        biased;
        _ = &mut accepting => panic!("answered before ten seconds"),
        () = tokio::time::sleep(Duration::from_secs(9)) => {}
    }
    assert_eq!(
        seen.closes.load(Ordering::SeqCst),
        0,
        "still waiting at 9 s"
    );
    assert!(audit.ended().is_empty(), "nothing ended at 9 s");
    let answered = tokio::time::timeout(BOUND, accepting)
        .await
        .expect("answered once the wait passed");
    assert!(matches!(answered, Err(RecordsDenied::Unavailable)));
    assert!(
        started.elapsed() >= Duration::from_secs(10),
        "not before ten seconds: {:?}",
        started.elapsed()
    );
    assert_eq!(seen.closes.load(Ordering::SeqCst), 1);
    assert_eq!(audit.ended(), vec![ended_row(RENDEZVOUS_TIMEOUT)]);
}

/// The published session bound is 1024 per carrier: with 1023 slots of the production carrier's own bound held,
/// the 1024th session is admitted (a real session on its own port), the 1025th is refused as capacity before
/// any port is bound, and a slot given back admits the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_datagram_sessions_admits_1024_and_refuses_1025() {
    assert_eq!(crate::datagram::MAX_DATAGRAM_SESSIONS, 1024);
    let (carrier, seen, _) = fake(Some(LOOPBACK), false);
    let mut held: Vec<_> = (0..1023)
        .map(|_| carrier.sessions.admit().expect("a slot under the bound"))
        .collect();
    let leg = accepted(&carrier).await;
    assert_eq!(
        seen.begun.load(Ordering::SeqCst),
        1,
        "the 1024th session began"
    );
    assert!(matches!(
        carrier.accept(ROUTE, "offer").await,
        Err(RecordsDenied::Quota)
    ));
    assert!(matches!(
        carrier.dial(ROUTE, b"opening").await,
        Err(RecordsDenied::Quota)
    ));
    assert_eq!(
        seen.begun.load(Ordering::SeqCst),
        1,
        "the 1025th began nothing"
    );
    drop(held.pop());
    let next = accepted(&carrier).await;
    assert_eq!(seen.begun.load(Ordering::SeqCst), 2);
    drop(next);
    drop(held);
    drop(leg);
}

/// The published read size is 65 536 bytes, the whole UDP payload range: the largest datagram IPv4 can carry
/// (65 507 bytes, below 65 536, so no datagram can exceed the read) reaches the plane whole, untruncated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_datagram_reads_the_largest_udp_payload_whole() {
    assert_eq!(MAX_DATAGRAM, 65_536);
    let (carrier, _, _) = fake(Some(LOOPBACK), false);
    let leg = accepted(&carrier).await;
    let far = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .expect("a far socket");
    far.set_send_buffer_size(1 << 20).expect("room to send it");
    far.bind(&SocketAddr::new(LOOPBACK, 0).into())
        .expect("bound");
    let far: UdpSocket = far.into();
    let largest = vec![0x5a_u8; 65_507];
    assert_eq!(far.send_to(&largest, leg.local).expect("sent"), 65_507);
    assert_eq!(message(&leg).await, largest, "read whole");
    drop(leg);
}

/// The published bound on bytes held for the plane is 4 MiB (4 194 304): 512 untaken pieces of exactly 8 192
/// bytes (4 194 304 in all) are held and the session runs; one more byte-carrying piece crosses it and the
/// session closes with `line_memory_exhausted`, still holding the 512.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn piece_bytes_max_admits_4_mib_and_refuses_past_it() {
    // 512 pieces stay well under the count bound (PIECES_MAX): only the byte bound can end the session here.
    assert_eq!(PIECE_BYTES_MAX, 4 << 20);
    assert_eq!(PIECE_BYTES_MAX, 4_194_304);
    let (carrier, _, audit) = fake(Some(LOOPBACK), false);
    let leg = accepted(&carrier).await;
    let far = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    // The line's head and a first message, taken: nothing is held after them.
    far.send_to(b"first", leg.local).unwrap();
    assert_eq!(message(&leg).await, b"first");
    assert_eq!(leg.shared.lock().held(), 0);
    // Each piece is the 8-byte stream id and the datagram: 8 + 8 184 = 8 192 bytes.
    let payload = vec![0x33_u8; 8_184];
    for n in 1..=512 {
        far.send_to(&payload, leg.local).unwrap();
        tokio::time::timeout(BOUND, async {
            while leg.shared.lock().held() < n {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("piece {n} was held"));
    }
    assert_eq!(leg.shared.lock().held(), 512);
    assert!(
        leg.shared.lock().ended.is_none(),
        "exactly 4 194 304 bytes held: the session runs"
    );
    far.send_to(b"x", leg.local).unwrap();
    tokio::time::timeout(BOUND, async {
        while leg.shared.lock().ended.is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("one byte past the bound ends the session");
    assert_eq!(leg.shared.lock().ended, Some(LINE_MEMORY_EXHAUSTED));
    assert_eq!(leg.shared.lock().held(), 512);
    assert_eq!(audit.ended(), vec![ended_row(LINE_MEMORY_EXHAUSTED)]);
}

/// A far end of one securing session on its own loopback socket, driven by the test.
struct Far {
    socket: tokio::net::UdpSocket,
    session: SocketAddr,
    dtls: dimpl::Dtls,
    connected: bool,
}

impl Far {
    /// Prove the path to `session` (check, its answer, check), then start DTLS with `cert`.
    async fn meet(cert: &FarCert, client: bool, session: SocketAddr) -> Far {
        let socket = tokio::net::UdpSocket::bind((LOOPBACK, 0))
            .await
            .expect("a far socket");
        socket.send_to(CHECK, session).await.expect("sent");
        let mut buf = [0_u8; 64];
        let (n, _) = tokio::time::timeout(BOUND, socket.recv_from(&mut buf))
            .await
            .expect("the session answered the check")
            .expect("received");
        assert_eq!(&buf[..n], CHECK);
        socket.send_to(CHECK, session).await.expect("sent");
        Far {
            socket,
            session,
            dtls: cert.endpoint(client, Instant::now()),
            connected: false,
        }
    }

    /// Send every record owed now.
    async fn flush(&mut self) {
        let (records, connected) = poll_far(&mut self.dtls);
        self.connected |= connected;
        for record in records {
            // A lost record is the handshake's own to send again.
            let _ = self.socket.send_to(&record, self.session).await;
        }
    }

    /// Carry records both ways until `done`, at most [`BOUND`]; `what` is what did not happen.
    async fn until(&mut self, what: &str, done: impl Fn(&Far) -> bool) {
        let deadline = Instant::now() + BOUND;
        let mut buf = vec![0_u8; MAX_DATAGRAM];
        loop {
            self.flush().await;
            if done(self) {
                return;
            }
            assert!(Instant::now() < deadline, "not in time: {what}");
            let heard =
                tokio::time::timeout(Duration::from_millis(10), self.socket.recv_from(&mut buf));
            if let Ok(Ok((n, _))) = heard.await {
                self.dtls
                    .handle_packet(&buf[..n])
                    .expect("a record the far end takes");
            }
            self.dtls
                .handle_timeout(Instant::now())
                .expect("the far end's clock");
        }
    }
}

/// An accepted session that secures its path with the far end of `cert`, which is the DTLS client or the server.
async fn securing(carrier: &ConnectorDatagramCarrier, cert: &FarCert, far_client: bool) -> Leg {
    let role = if far_client {
        wire::DTLS_SERVER
    } else {
        wire::DTLS_CLIENT
    };
    let offer = secure_offer(role, &cert.digest());
    let (_, leg) = carrier
        .carry(ROUTE, Side::Accept, &[], Some(&offer))
        .await
        .unwrap_or_else(|_| panic!("the session was not accepted"));
    leg
}

/// A far end with a certificate larger than this host takes loses its own path and nothing else: its session is
/// told PATH_REJECTED, keys and opens nothing and still closes, and the carrier's other session, in either role,
/// then secures its path and carries a message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_peer_certificate_is_refused_cleanly_and_another_session_carries() {
    for far_client in [true, false] {
        let (carrier, seen, _) = fake(Some(LOOPBACK), false);
        let (large, plain) = (FarCert::large(), FarCert::plain());
        let refused = securing(&carrier, &large, far_client).await;
        let healthy = securing(&carrier, &plain, far_client).await;

        let mut far = Far::meet(&large, far_client, refused.local).await;
        far.until("the session was told PATH_REJECTED", |_| {
            seen.rejected.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(seen.keyed.load(Ordering::SeqCst), 0, "nothing was keyed");
        assert_eq!(refused.shared.lock().held(), 0, "nothing was opened");
        refused.close();
        ended(&refused).await;

        let mut far = Far::meet(&plain, far_client, healthy.local).await;
        far.until("the other session's handshake finished", |far| {
            far.connected && seen.keyed.load(Ordering::SeqCst) == 1
        })
        .await;
        far.dtls
            .send_application_data(b"still carried")
            .expect("the far end seals");
        far.flush().await;
        assert_eq!(message(&healthy).await, b"still carried");
        assert_eq!(
            seen.rejected.load(Ordering::SeqCst),
            1,
            "no other path was refused"
        );
        drop(accepted(&carrier).await);
    }
}

/// LIM-MAX_DATAGRAM_SESSIONS: a carrier holding MAX_DATAGRAM_SESSIONS - 1 sessions still admits the
/// MAX_DATAGRAM_SESSIONS-th (its own bound, not a test-sized one).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lim_max_datagram_sessions_at_limit_accepted() {
    let (carrier, seen, _) = fake(Some(LOOPBACK), false);
    let held: Vec<_> = (0..super::super::MAX_DATAGRAM_SESSIONS - 1)
        .map(|n| {
            carrier
                .sessions
                .admit()
                .unwrap_or_else(|| panic!("slot {n} is within the bound"))
        })
        .collect();
    let last = accepted(&carrier).await;
    assert_eq!(
        seen.begun.load(Ordering::SeqCst),
        1,
        "the session at the bound is begun"
    );
    drop(last);
    drop(held);
}

/// LIM-MAX_DATAGRAM_SESSIONS: with MAX_DATAGRAM_SESSIONS sessions held, one more is refused as
/// capacity before any session is begun.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lim_max_datagram_sessions_over_limit_refused() {
    let (carrier, seen, _) = fake(Some(LOOPBACK), false);
    let held: Vec<_> = (0..super::super::MAX_DATAGRAM_SESSIONS)
        .map(|n| {
            carrier
                .sessions
                .admit()
                .unwrap_or_else(|| panic!("slot {n} is within the bound"))
        })
        .collect();
    assert!(matches!(
        carrier.accept(ROUTE, "offer").await,
        Err(RecordsDenied::Quota)
    ));
    assert!(matches!(
        carrier.dial(ROUTE, b"opening").await,
        Err(RecordsDenied::Quota)
    ));
    assert_eq!(seen.begun.load(Ordering::SeqCst), 0, "no session begun");
    drop(held);
}

/// LIM-MAX_DATAGRAM: the session's read buffer spans the whole UDP payload range, so no datagram a
/// UDP length field can describe is cut short by it.
#[test]
fn lim_max_datagram_spans_every_udp_length() {
    let largest_udp_length = usize::from(std::hint::black_box(u16::MAX));
    assert!(
        super::super::port::MAX_DATAGRAM > largest_udp_length,
        "every UDP length value fits the read buffer"
    );
}

/// LIM-MAX_DATAGRAM: the largest IPv4 UDP payload (65,507 bytes) is read whole by a session, within
/// MAX_DATAGRAM.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lim_max_datagram_at_limit_accepted() {
    const LARGEST_IPV4_UDP_PAYLOAD: usize = 65_507;
    assert!(std::hint::black_box(LARGEST_IPV4_UDP_PAYLOAD) <= super::super::port::MAX_DATAGRAM);
    let (carrier, _, _) = fake(Some(LOOPBACK), false);
    let leg = accepted(&carrier).await;
    let far = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    let bytes = vec![b'y'; LARGEST_IPV4_UDP_PAYLOAD];
    far.send_to(&bytes, leg.local).unwrap();
    assert_eq!(
        message(&leg).await,
        bytes,
        "the whole datagram is read, not cut short"
    );
}
