// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The carrier's port and task rules: a route with no media listen address binds nothing; each session has
//! its own port and hears only what reaches that port; closing or dropping the leg ends the task and frees
//! the port; unread pieces are bounded; the description answered is the session's; the sessions one carrier
//! holds are bounded, refused past it before any port, and a session's slot comes back when its task ends;
//! the outbox drops the newest past its bound, counted.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::conn::codes::EGRESS_DEFAULT;
use busbar_kernel::audit::auditlog::AuditRowInput;
use busbar_kernel::media::{DatagramCarrier, DatagramLeg, LegPiece, Lines};
use busbar_kernel::plugin_records::RecordsDenied;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use crate::guard::Guard;

use super::super::port::{Engine, Sessions, LINE_MEMORY_EXHAUSTED, OUTBOX_MAX, PIECES_MAX};
use super::super::session::{Effect, Side};
use super::super::target::EgressTargets;
use super::super::{DatagramAudit, HostCertificate, PathSecurity, PeerDigest, SecureRole};
use super::{ConnectorDatagramCarrier, Leg, MediaListeners, Open, RENDEZVOUS_TIMEOUT};

const ROUTE: u32 = 7;
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const BOUND: Duration = Duration::from_secs(5);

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

struct NoCert;

impl HostCertificate for NoCert {
    fn fingerprint_text(&self) -> &str {
        "sha-256 00"
    }
    fn secure(
        &self,
        _: SecureRole,
        _: PeerDigest,
        _: Instant,
    ) -> Result<Box<dyn PathSecurity>, &'static str> {
        Err("no security in this test")
    }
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

/// What the fake sessions saw, across every session one carrier began.
#[derive(Default)]
struct Seen {
    begun: AtomicUsize,
    closes: AtomicUsize,
    heads: Mutex<Vec<Vec<u8>>>,
}

/// A session that answers every offer with `answer:<offer>`, states `local-offer` when it dials, settles one
/// audio line when its dial is answered, and hands every datagram to the plane as one piece.
struct Fake {
    seen: Arc<Seen>,
    /// This session's own count of datagrams.
    datagrams: Arc<AtomicUsize>,
    dial: bool,
    silent: bool,
    closed: bool,
}

impl Engine for Fake {
    fn rendezvous(
        &mut self,
        description: &str,
        _: Instant,
        _: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<(), RecordsDenied> {
        if self.silent {
            return Ok(());
        }
        if self.dial {
            fx.push(Effect::Settled(Lines {
                media: vec![Box::from("audio")],
                channels: Vec::new(),
            }));
        } else {
            fx.push(Effect::Rendezvous(
                format!("answer:{description}").into_boxed_str(),
            ));
        }
        Ok(())
    }
    fn datagram(&mut self, _: SocketAddr, bytes: &[u8], _: Instant, _: u64, fx: &mut Vec<Effect>) {
        self.datagrams.fetch_add(1, Ordering::SeqCst);
        fx.push(Effect::Piece(LegPiece {
            flags: 0,
            bytes: bytes.to_vec(),
        }));
    }
    fn timer(&mut self, _: Instant, _: u64, _: &mut Vec<Effect>) {}
    fn deadline(&self) -> Option<Instant> {
        None
    }
    fn send(
        &mut self,
        _: u64,
        _: u32,
        _: &[u8],
        _: Instant,
        _: u64,
        _: &mut Vec<Effect>,
    ) -> Result<bool, RecordsDenied> {
        Ok(true)
    }
    fn stream_kind(&self, _: u64) -> Option<u32> {
        None
    }
    fn close(&mut self, _: Instant, _: u64, fx: &mut Vec<Effect>) {
        if !self.closed {
            self.closed = true;
            self.seen.closes.fetch_add(1, Ordering::SeqCst);
            fx.push(Effect::Closed("fake_closed"));
        }
    }
    fn is_closed(&self) -> bool {
        self.closed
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
    let opened = Arc::clone(&seen);
    let open: Box<Open> = Box::new(
        move |_: u32,
              side: Side,
              _: SocketAddr,
              head: &[u8],
              _: Instant,
              _: u64,
              fx: &mut Vec<Effect>|
              -> Result<Box<dyn Engine>, RecordsDenied> {
            opened.begun.fetch_add(1, Ordering::SeqCst);
            opened.heads.lock().unwrap().push(head.to_vec());
            let dial = matches!(side, Side::Dial);
            if dial && !silent {
                fx.push(Effect::Rendezvous(Box::from("local-offer")));
            }
            Ok(Box::new(Fake {
                seen: Arc::clone(&opened),
                datagrams: Arc::new(AtomicUsize::new(0)),
                dial,
                silent,
                closed: false,
            }))
        },
    );
    let carrier = ConnectorDatagramCarrier::over(open, listeners, Audit::writer(&audit));
    (carrier, seen, audit)
}

async fn accepted(carrier: &ConnectorDatagramCarrier) -> Leg {
    let (_, leg) = carrier
        .carry(ROUTE, Side::Accept, &[], Some("offer"))
        .await
        .unwrap_or_else(|_| panic!("the session was not accepted"));
    leg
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
        Arc::new(NoCert),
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
    let piece = tokio::time::timeout(BOUND, a.next())
        .await
        .expect("a heard its datagram")
        .expect("a piece");
    assert_eq!(piece.bytes, b"for-a");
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
        let piece = tokio::time::timeout(BOUND, leg.next())
            .await
            .expect("the held session still hears its port")
            .expect("a piece");
        assert_eq!(piece.bytes, bytes);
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
    let engine = Box::new(Fake {
        seen: Arc::new(Seen::default()),
        datagrams: Arc::new(AtomicUsize::new(0)),
        dial: false,
        silent: false,
        closed: false,
    });
    let mono_ns = crate::clock::now_ns();
    let now = crate::clock::instant_of(mono_ns);
    let shared = super::super::port::Shared::new(
        ROUTE,
        engine,
        fx,
        Audit::writer(&Arc::default()),
        now,
        mono_ns,
    );
    let state = shared.lock();
    assert_eq!(state.queued(), OUTBOX_MAX);
    assert_eq!(state.outbox_dropped, 5);
    assert!(state.ended.is_none(), "a full outbox ends nothing");
}
