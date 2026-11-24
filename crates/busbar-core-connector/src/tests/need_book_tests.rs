// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OPEN READS ITS NEED WITHOUT A LOCK (GROWTH-CORE-CONNECTOR rank 2, NET-NEED-SNAPSHOT; designer 1, 24 Nov
//! 14:08): what an instance's declarations and grants write (boot, reload, retirement) is read by every open from
//! one lock-free need book, and a refusal is kept in the need's own cell. Every lock every core contends for that
//! one request takes, across the connector and the contract's connection table, is counted
//! ([`Work::SharedLock`](busbar_contract::work_count::Work::SharedLock)) and held to its budget; and an open
//! waits on no lock a writer of the needs holds.

use std::net::{SocketAddr, TcpListener};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_DEFAULT};
use busbar_contract::conn::{Conns, DeclaredConns, InstanceId, NeedId, OpenDesc, PollConns};
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_ports::plane::core_carrier::HTTP as CARRIER_HTTP;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use super::native_dial::NativeCarrier;
use crate::{Connector, Judged, Verdict};

const OWNER: InstanceId = InstanceId(7);
const NEED: NeedId = NeedId(3);

/// A transport port no session is begun on: these tests never send a head.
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
        busbar_plugin_abi::transport::FB_CLIENT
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

fn loopback(target: &str, _: u32, _: Judged) -> Option<Result<SocketAddr, Verdict>> {
    Some(
        target
            .parse::<SocketAddr>()
            .ok()
            .filter(|address| address.ip().is_loopback())
            .ok_or(busbar_contract::services::codes::service::DEST_UNRESOLVABLE),
    )
}

fn need() -> ReadNeed {
    ReadNeed {
        direction: DIRECTION_OUTBOUND,
        egress_class: EGRESS_DEFAULT,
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
        keep_mode: busbar_contract::conn::codes::KEEP_NAMED,
        keep_response_headers: Vec::new(),
        deny_response_headers: Vec::new(),
    }
}

/// A connector carrying `http` natively, `OWNER`'s `NEED` declared over it and the owner's
/// core-held plaintext acceptance registered (so every open reads the owner's grant).
fn declared() -> Connector {
    let connector = Connector::serving(Arc::new(loopback), None, Arc::new(|_, _| {}));
    connector
        .carry_natively(
            vec![NativeCarrier {
                instance: Arc::from("unbegun"),
                port: Arc::new(Unbegun),
                carrier: CARRIER_HTTP,
                stall_ms: None,
                messages: false,
                owned_head: Arc::from([]),
            }],
            {
                use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
                ProcessAdmission::new(0).connection_storage(AdmissionClass::Data)
            },
        )
        .expect("the carriers are handed over");
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None)
        .expect("http is a scheme core dials natively");
    DeclaredConns::accept_plaintext(&connector, OWNER);
    connector
}

/// The open's request: the opener states no plaintext acceptance, so the owner's grant is read.
fn desc(target: &str) -> OpenDesc<'_> {
    OpenDesc {
        target,
        method: b"GET",
        head_target: b"/",
        timeout_ms: 5_000,
        ..OpenDesc::default()
    }
}

/// What a request asks of the need's records: its head, its open, the need's state and refusal,
/// and its close. Answers whether the head was located and the open succeeded.
fn one_request(connector: &Connector, target: &str) -> (bool, bool) {
    let head = connector.locate_head(OWNER, NEED, target, 0).is_ok();
    let opened = connector.open(OWNER, NEED, &desc(target));
    let _ = DeclaredConns::framed(connector, OWNER, NEED);
    let _ = DeclaredConns::declared(connector, OWNER, NEED);
    let _ = DeclaredConns::refusal(connector, OWNER, NEED);
    let ok = opened.is_ok();
    if let Ok(conn) = opened {
        connector.close(OWNER, conn).expect("the open's own close");
    }
    (head, ok)
}

/// Every lock a writer of the needs and grants takes (a declaration, a plaintext grant, a posture change, a
/// retirement): the declarations and the need book's one writer.
fn hold_the_need_writers(connector: &Connector) -> impl Sized + '_ {
    let declared = connector.declared.lock().unwrap();
    let native = connector.native_needs.lock().unwrap();
    let plaintext = connector.plaintext_owners.lock().unwrap();
    let posture = connector.reuse_sets.posture.write().unwrap();
    (declared, native, plaintext, posture)
}

/// THE BUDGET of process-wide lock takes for one request (head, open, the need's state and refusal, close) on a
/// need no registration is named on, by owner of the lock that remains:
/// - the contract's connection table (`ConnSlab`, one per process): insert takes its need set, its entries and its
///   free list (3), the close its entries and its free list (2): NET-SLAB n5 makes these the opener's own shard;
/// - the anchor books `native_conns.rs` reads (`anchored`, `registered`: 2): GROWTH rank 3 (the route key) folds them.
///
/// Nothing in the need registry is left: the declarations, the native needs, the plaintext grants, the reuse posture
/// and the table's need check are read from the need book, and a refusal is kept in the need's own cell.
const SHARED_LOCKS_PER_REQUEST: u64 = 3 + 2 + 2;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_request_takes_no_more_process_wide_locks_than_its_budget() {
    use busbar_contract::work_count::Tally;
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}/v1", far.local_addr().unwrap());
    let connector = declared();
    // The tally is process-wide and other tests run beside this one: the lowest count over many requests is this
    // request's own (another test's takes only ever add), as the work-budget gate reads it.
    let mut lowest = u64::MAX;
    for _ in 0..32 {
        let before = Tally::now();
        let answered = one_request(&connector, &target);
        let taken = Tally::now().since(before).shared_locks;
        assert_eq!(answered, (true, true), "the head and the open");
        lowest = lowest.min(taken);
    }
    println!("NEED-SNAPSHOT shared_locks_per_request={lowest} budget={SHARED_LOCKS_PER_REQUEST}");
    assert!(
        lowest <= SHARED_LOCKS_PER_REQUEST,
        "one request took {lowest} process-wide lock(s); its budget is {SHARED_LOCKS_PER_REQUEST}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_waits_on_no_lock_a_writer_of_the_needs_holds() {
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}/v1", far.local_addr().unwrap());
    let connector = Arc::new(declared());

    // A writer on another core holds every lock a writer of the needs and grants takes.
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let writer = {
        let connector = Arc::clone(&connector);
        std::thread::spawn(move || {
            let held = hold_the_need_writers(&connector);
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
            drop(held);
        })
    };
    held_rx.recv().unwrap();

    let (done_tx, done_rx) = mpsc::channel();
    let runtime = tokio::runtime::Handle::current();
    let opener = {
        let connector = Arc::clone(&connector);
        std::thread::spawn(move || {
            let _entered = runtime.enter();
            let _ = done_tx.send(one_request(&connector, &target));
        })
    };
    let answered = done_rx.recv_timeout(Duration::from_secs(5));
    // Let the writer go either way, so a waiting open finishes and the test ends.
    release_tx.send(()).unwrap();
    writer.join().unwrap();
    opener.join().unwrap();
    assert_eq!(
        answered,
        Ok((true, true)),
        "an open waited on a lock a writer of the needs held"
    );
}

/// A REFUSED OPEN KEEPS ITS REFUSAL IN THE NEED'S OWN CELL (designer 1, binding 1): it takes no lock every core
/// contends for and copies nothing of the book, while a writer of the needs holds every lock it takes; the refusal
/// is read back without a lock, and the next open that succeeds lets it go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_open_keeps_its_refusal_with_no_lock_and_the_next_success_lets_it_go() {
    use busbar_contract::conn::{ConnError, NeedRefusal};
    use busbar_contract::work_count::Tally;
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}/v1", far.local_addr().unwrap());
    // A scheme no entry locates: refused at the open, before any line, naming why.
    let unlocated = "gopher://127.0.0.1:9/";
    let connector = Arc::new(declared());

    let mut lowest = u64::MAX;
    for _ in 0..32 {
        let before = Tally::now();
        let refused = connector.open(OWNER, NEED, &desc(unlocated));
        lowest = lowest.min(Tally::now().since(before).shared_locks);
        assert_eq!(refused, Err(ConnError::Refused));
    }
    assert_eq!(
        lowest, 0,
        "a refused open took {lowest} process-wide lock(s)"
    );

    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let writer = {
        let connector = Arc::clone(&connector);
        std::thread::spawn(move || {
            let held = hold_the_need_writers(&connector);
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
            drop(held);
        })
    };
    held_rx.recv().unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    let runtime = tokio::runtime::Handle::current();
    let opener = {
        let connector = Arc::clone(&connector);
        std::thread::spawn(move || {
            let _entered = runtime.enter();
            let refused = connector.open(OWNER, NEED, &desc(unlocated)).is_err();
            let kept = DeclaredConns::refusal(&*connector, OWNER, NEED);
            let opened = connector.open(OWNER, NEED, &desc(&target));
            let after = DeclaredConns::refusal(&*connector, OWNER, NEED);
            if let Ok(conn) = opened {
                let _ = connector.close(OWNER, conn);
            }
            let _ = done_tx.send((refused, kept, opened.is_ok(), after));
        })
    };
    let answered = done_rx.recv_timeout(Duration::from_secs(5));
    release_tx.send(()).unwrap();
    writer.join().unwrap();
    opener.join().unwrap();
    assert_eq!(
        answered,
        Ok((
            true,
            Some(NeedRefusal::Policy(super::refusal_text::UNLOCATED)),
            true,
            None
        )),
        "the refusal is kept and let go while a writer of the needs holds its locks"
    );
}
