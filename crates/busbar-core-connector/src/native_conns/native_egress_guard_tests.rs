// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN OPERATOR'S ADDITION HOLDS AT THE NEXT EXCHANGE, NOT ONLY AT THE NEXT DIAL (NEEDS 260, PROOF-070's shape at the
//! native open). A connection kept idle was judged when it was dialled; a config commit that publishes a new
//! `security.blocked_metadata_hosts` entry on the deployment's one guard (`Guard::publish`) moves the guard's
//! publication generation on, and no connection judged under an older one is lent again: it is closed, and the
//! open dials afresh through the guard, which refuses it. The connector is judged by the guard exactly as the boot
//! composes it (`process::dest_judge` joined to the dial by `process::judge`), keeping idle lines.

use std::io::Read as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::task::Waker;
use std::time::{Duration, Instant};

use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_LOOPBACK_ALLOWED, KEEP_NAMED};
use busbar_contract::conn::{
    ConnError, ConnId, Conns, DeclaredConns, InstanceId, NeedId, OpenDesc, NO_TICKET,
};
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_contract::services::codes::DEST_METADATA;
use busbar_kernel::config::Destinations;
use busbar_kernel::host_services::DestJudge;
use busbar_ports::plane::core_carrier;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use crate::conns::native_dial::NativeCarrier;
use crate::conns::reuse::ReusePosture;
use crate::process::GuardJudge;
use crate::Connector;

const OWNER: InstanceId = InstanceId(70);
const NEED: NeedId = NeedId(4);

/// Lines are kept (the deployment's posture: some idle per host, kept long past this test).
const POSTURE: ReusePosture = ReusePosture {
    max_idle_per_host: 2,
    idle_timeout: Duration::from_secs(60),
};

/// A transport port no session is begun on: the connector's lend, judgement and dial are what is proved here.
struct Unbegun;

fn unbegun() -> PortError {
    PortError::Refused {
        code: 0,
        text: Box::from("no session is begun in these tests"),
        error: None,
    }
}

impl TransportPort for Unbegun {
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
        busbar_plugin_sdk::transport::FB_CLIENT
    }
    fn begin(
        &self,
        _: &ConnIn<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        Err(unbegun())
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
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
        Err(unbegun())
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        _: u32,
        _: bool,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn event(
        &self,
        _: &mut TransportSession,
        _: TransportEvent<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
}

/// The deployment the owner's default states: private addresses refused, no operator addition yet.
fn boot() -> Destinations {
    Destinations {
        block_private_addresses: true,
        ..Destinations::default()
    }
}

/// A connector judged by the deployment's one guard, keeping idle lines under [`POSTURE`], its `http` carrier
/// handed over, its owner accepting plaintext (the far end is plaintext loopback) and its one need in the
/// loopback-allowed class.
fn guarded(judge: &Arc<GuardJudge>) -> Connector {
    let connector = Connector::serving(
        crate::process::judge(Arc::clone(judge) as Arc<dyn DestJudge>, &[]),
        None,
        Arc::new(|_, _| {}),
    )
    .pooling(POSTURE);
    connector
        .carry_natively(
            vec![NativeCarrier {
                instance: Arc::from("unbegun"),
                port: Arc::new(Unbegun),
                carrier: core_carrier::HTTP,
                stall_ms: None,
                messages: false,
                owned_head: Arc::from([]),
            }],
            {
                use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
                ProcessAdmission::new(0).connection_storage(AdmissionClass::Data)
            },
        )
        .expect("the hand-over");
    DeclaredConns::accept_plaintext(&connector, OWNER);
    DeclaredConns::declare(
        &connector,
        OWNER,
        NEED,
        &ReadNeed {
            direction: DIRECTION_OUTBOUND,
            egress_class: EGRESS_LOOPBACK_ALLOWED,
            transport: "http".into(),
            auth: String::new(),
            target_from: String::new(),
            trust_from: String::new(),
            details: ReadBlob {
                fmt: 0,
                flags: 0,
                bytes: Vec::new(),
            },
            timeout_ms: 0,
            keep_mode: KEEP_NAMED,
            keep_response_headers: Vec::new(),
            deny_response_headers: Vec::new(),
        },
        None,
        None,
    )
    .expect("a loopback-allowed need");
    connector
}

/// The registration whose operator reach (`private_reach`) admits the loopback far end.
const MEMBER: &str = "local";

/// [`desc`] naming [`MEMBER`], the registration holding the operator's reach.
fn reaching(target: &str) -> OpenDesc<'_> {
    OpenDesc {
        member: MEMBER,
        ..desc(target)
    }
}

fn desc(target: &str) -> OpenDesc<'_> {
    OpenDesc {
        target,
        method: b"POST",
        head_target: b"/v1/chat",
        timeout_ms: 5_000,
        plaintext_accepted: true,
        ..OpenDesc::default()
    }
}

/// Drive `conn` until its dial has landed (dialled, nothing queued) or failed.
async fn land(c: &Connector, conn: ConnId) -> Result<(), ConnError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match DeclaredConns::landed(c, OWNER, conn, NO_TICKET) {
            Err(ConnError::Pending) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            landed => return landed,
        }
    }
}

/// `conn` answered whole (what the http session states at its end), then the connection table's close, which
/// keeps the line for the next exchange to its key.
fn answered_and_closed(c: &Connector, conn: ConnId) {
    {
        let (_, held) = c.slab.get(OWNER, conn).expect("held");
        let native = held.native.as_ref().expect("a native entry");
        let mut exchange = native.begin(Waker::noop()).expect("the exchange is in");
        exchange.ended = true;
        native.end(exchange);
    }
    c.close(OWNER, conn).expect("closed");
}

/// How many idle lines the owner has kept, over every core.
fn kept(c: &Connector) -> usize {
    c.native_idle.cores.get().map_or(0, |cores| {
        cores
            .iter()
            .map(|core| {
                core.map
                    .lock()
                    .expect("idle native connections")
                    .iter()
                    .filter(|(key, _)| key.owner == OWNER)
                    .map(|(_, list)| list.len())
                    .sum::<usize>()
            })
            .sum()
    })
}

/// How many connections `listener` (non-blocking) is handed within `wait`.
fn dialled(listener: &TcpListener, wait: Duration) -> usize {
    let until = Instant::now() + wait;
    let mut count = 0;
    loop {
        if listener.accept().is_ok() {
            count += 1;
        } else if Instant::now() >= until {
            return count;
        } else {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Whether the far end `far` sees its connection closed by core within `wait` (core sends nothing on these lines:
/// no session is begun on them).
fn closed_by_core(far: &mut TcpStream, wait: Duration) -> bool {
    far.set_read_timeout(Some(wait)).expect("a read bound");
    let mut byte = [0_u8; 1];
    match far.read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// RED FIRST: a loopback-allowed exchange's line is kept; the operator then adds the loopback address to
/// `security.blocked_metadata_hosts` and the commit publishes it on the deployment's guard. The very next open to
/// the same key is refused as metadata, on a fresh judgement; the kept line is closed (never lent), and the far end
/// is dialled no second time, so no second request can reach it.
#[tokio::test]
async fn a_kept_connection_is_never_lent_past_an_operator_addition_published_at_a_commit() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
    let addr: SocketAddr = listener.local_addr().expect("its address");
    let target = format!("http://{addr}/v1/chat");
    let judge = crate::process::dest_judge(&boot()).expect("the deployment's guard builds");
    let c = guarded(&judge);

    assert_eq!(
        c.open(OWNER, NEED, &desc(&target)).map(drop),
        Err(ConnError::Refused),
        "the loopback-allowed class alone reaches no loopback"
    );
    let reach = busbar_contract::transport::trust::Anchors {
        private_reach: true,
        ..busbar_contract::transport::trust::Anchors::default()
    };
    busbar_contract::conn::PollConns::anchor(&c, OWNER, NEED, MEMBER, &target, &reach)
        .expect("the operator's reach sealed");
    let first = c
        .open(OWNER, NEED, &reaching(&target))
        .expect("the loopback-allowed class admits the far end under the operator's reach");
    land(&c, first).await.expect("the dial lands");
    let (mut far, _) = listener.accept().expect("the far end is dialled");
    answered_and_closed(&c, first);
    assert_eq!(kept(&c), 1, "the control: the completed line is kept idle");

    judge.guard().publish(&Destinations {
        blocked: vec!["127.0.0.1".to_owned()],
        ..boot()
    });

    assert_eq!(
        c.open(OWNER, NEED, &reaching(&target)).map(drop),
        Err(ConnError::Refused),
        "the next open is refused by the published addition, not lent the line kept before it"
    );
    assert_eq!(
        c.refusal(OWNER, NEED),
        Some(crate::cold::conns::verdict_reason(DEST_METADATA, false)),
        "refused as the operator's metadata addition, on a fresh judgement"
    );
    assert_eq!(kept(&c), 0, "the line judged before the commit is not kept");
    assert!(
        closed_by_core(&mut far, Duration::from_secs(10)),
        "the line judged before the commit is closed, so no request rides it"
    );
    listener.set_nonblocking(true).expect("non-blocking");
    assert_eq!(
        dialled(&listener, Duration::from_millis(200)),
        0,
        "the far end is dialled no second time"
    );
}
