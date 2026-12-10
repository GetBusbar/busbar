// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The connection table's native entry where no framer session is needed: the boot hand-over, the open's refusal
//! of a carrier no image carries, a failed dial, and the per-core idle set (reuse, a far end that closes an idle
//! connection, the posture's timeout, no read buffer held while idle). The exchange itself (open, read, reuse, a
//! reset mid-body) needs the linked http image's session and is proved through the default distribution
//! (`dist/default/tests/native_dial_conns.rs`).

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_DEFAULT};
use busbar_contract::conn::{
    ConnError, Conns, DeclaredConns, InstanceId, NeedId, NeedRefusal, OpenDesc, PollConns,
};
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_ports::plane::core_carrier::{
    FRAMED_DUPLEX as CARRIER_FRAMED_DUPLEX, HTTP as CARRIER_HTTP,
};
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use super::native_conns::Idle;
use super::native_dial::{locate, NativeCarrier, NativeConnection, NativeDial};
use super::reuse::{ReuseKey, ReusePosture};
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

fn carrier(carrier: u32) -> NativeCarrier {
    NativeCarrier {
        instance: Arc::from("unbegun"),
        port: Arc::new(Unbegun),
        carrier,
        stall_ms: None,
        messages: false,
        owned_head: Arc::from([]),
    }
}

fn storage() -> busbar_contract::storage::StorageSource {
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    ProcessAdmission::new(0).connection_storage(AdmissionClass::Data)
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

/// A connector serving `http` natively, judging loopback literals only.
fn connector() -> Connector {
    Connector::serving(Arc::new(loopback), None, Arc::new(|_, _| {}))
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

fn desc(target: &str) -> OpenDesc<'_> {
    OpenDesc {
        target,
        method: b"GET",
        head_target: b"/",
        timeout_ms: 5_000,
        plaintext_accepted: true,
        ..OpenDesc::default()
    }
}

#[test]
fn the_carriers_are_handed_over_once() {
    let connector = connector();
    assert!(!connector.carries_natively());
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .expect("the first hand-over");
    assert!(connector.carries_natively());
    assert!(
        connector
            .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .is_err(),
        "a second hand-over is refused"
    );
}

#[test]
fn a_need_no_old_entry_serves_is_declared_natively_and_framed() {
    let connector = connector();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None)
        .expect("http is a scheme core dials natively");
    assert!(connector.native_need(OWNER, NEED).is_some());
    assert!(connector.framed(OWNER, NEED));
    let mut unknown = need();
    unknown.transport = "gopher".into();
    assert_eq!(
        DeclaredConns::declare(&connector, OWNER, NeedId(4), &unknown, None, None),
        Err(ConnError::Refused),
        "a scheme neither an old entry nor core's table serves is refused at declare"
    );
}

#[test]
fn an_open_whose_carrier_no_image_carries_is_refused_naming_why() {
    let connector = connector();
    connector
        .carry_natively(vec![carrier(CARRIER_FRAMED_DUPLEX)], storage())
        .unwrap();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
    assert_eq!(
        connector.open(OWNER, NEED, &desc("http://127.0.0.1:9/v1")),
        Err(ConnError::Refused)
    );
    assert_eq!(
        connector.refusal(OWNER, NEED),
        Some(NeedRefusal::Policy(super::refusal_text::NO_CARRIER))
    );
    assert!(
        connector
            .head_defaults(OWNER, NEED, "http://127.0.0.1:9/v1", 0)
            .is_err(),
        "no head is completed for a carrier no image carries"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_dial_answers_its_reader_a_fault_with_the_connect_stage() {
    // A port nothing listens on: bound, then let go.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let connector = connector();
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
    let target = format!("http://{closed}/v1");
    let conn = match connector.open(OWNER, NEED, &desc(&target)) {
        Ok(conn) => conn,
        // The refusal came at once (the socket refused synchronously): that is the failed dial too.
        Err(error) => {
            assert!(matches!(error, ConnError::Fault | ConnError::Refused));
            return;
        }
    };
    let mut buf = [0_u8; 64];
    let read = tokio::time::timeout(
        Duration::from_secs(10),
        std::future::poll_fn(|cx| connector.poll_read(OWNER, conn, cx, &mut buf)),
    )
    .await
    .expect("a refused connect is answered, never waited on forever");
    assert_eq!(read.map(|_| ()), Err(ConnError::Fault));
    let cause = connector
        .failure_cause(OWNER, conn)
        .expect("the failed dial keeps its cause");
    assert_eq!(cause.stage, super::native_dial::stage::CONNECT);
    assert!(!cause.outbound, "a refused connect is no local fault");
    // An entry that carries no messages states no kind and no close code, failed or not.
    assert_eq!(connector.message_text(OWNER, conn), None);
    assert_eq!(connector.close_code(OWNER, conn), None);
    connector.close(OWNER, conn).unwrap();
    // Nor does an entry that is gone.
    assert_eq!(connector.message_text(OWNER, conn), None);
    assert_eq!(connector.close_code(OWNER, conn), None);
}

/// A plain connection to `addr`, connected (open, nothing queued) and so reusable, with no session begun.
async fn connected(addr: SocketAddr) -> NativeConnection {
    let mut conn = NativeConnection::dial(
        carrier(CARRIER_HTTP),
        NativeDial {
            located: locate(&format!("http://{addr}/")).unwrap(),
            addr,
            also: Vec::new(),
            tls: None,
            anchors: None,
            open_timeout: Duration::from_secs(5),
            storage: storage(),
            tunnel: None,
        },
    )
    .expect("the connect begins");
    std::future::poll_fn(|cx| conn.poll_flushed(cx))
        .await
        .expect("the connect lands");
    conn
}

/// A key as one connector's pools seal it (one hasher for every key, as in a connector).
fn key(owner: u64) -> ReuseKey {
    static POOLS: std::sync::OnceLock<crate::reuse::ReuseSets> = std::sync::OnceLock::new();
    let reuse_sets = POOLS.get_or_init(crate::reuse::ReuseSets::new);
    reuse_sets.keyed(ReuseKey {
        owner: InstanceId(owner),
        need: NEED,
        door: 1,
        authority: "127.0.0.1:1".into(),
        secure: false,
        name: None,
        class: (0, 0),
        reach: false,
        anchored_as: None,
        trust: None,
        sealed: None,
        hash: 0,
    })
}

const POSTURE: ReusePosture = ReusePosture {
    max_idle_per_host: 2,
    idle_timeout: Duration::from_secs(60),
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_connection_is_lent_again_only_on_its_own_core_and_holds_no_read_buffer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conn = connected(addr).await;
    let (_far, _) = listener.accept().unwrap();
    // Idle: no stream, nothing queued for the socket, no inbox: what `reusable` states.
    assert!(
        conn.reusable(),
        "a landed connection with no exchange is reusable"
    );
    let idle = Idle::default();
    let now = Instant::now();
    idle.put(0, key(1), conn, now, POSTURE);
    assert!(
        idle.take(1, &key(1), now, POSTURE).is_none(),
        "another core is never lent this core's connection"
    );
    assert!(
        idle.take(0, &key(2), now, POSTURE).is_none(),
        "another key is never lent it"
    );
    let lent = idle
        .take(0, &key(1), now, POSTURE)
        .expect("its own core is lent it");
    assert!(lent.reusable(), "lent idle, it still holds nothing");
    assert!(
        idle.take(0, &key(1), now, POSTURE).is_none(),
        "lent once, it is no longer idle"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_far_end_that_closes_an_idle_connection_is_never_lent_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conn = connected(addr).await;
    let (far, _) = listener.accept().unwrap();
    assert!(
        conn.reusable(),
        "the connection can be lent while the peer is open"
    );
    let idle = Idle::default();
    let key = key(1);
    idle.put(0, key.clone(), conn, Instant::now(), POSTURE);
    {
        let cores = idle.cores.get().expect("the idle pool was initialized");
        let entries = cores[0].map.lock().unwrap();
        assert_eq!(
            entries.get(&key).map(Vec::len),
            Some(1),
            "the connection was retained before the peer closed"
        );
    }
    drop(far);
    // Once the reactor has seen the far end's FIN, the lend's one look at the socket lets the closed connection go.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        idle.take(0, &key, Instant::now(), POSTURE).is_none(),
        "a connection its far end closed is closed, not lent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_connection_past_the_posture_timeout_is_closed_not_lent() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conn = connected(addr).await;
    let (_far, _) = listener.accept().unwrap();
    let idle = Idle::default();
    let then = Instant::now();
    idle.put(0, key(1), conn, then, POSTURE);
    assert!(idle
        .take(0, &key(1), then + POSTURE.idle_timeout, POSTURE)
        .is_none());
    // Past the per-key bound, a connection is closed instead of kept.
    let mut far_ends = Vec::new();
    for _ in 0..3 {
        idle.put(0, key(3), connected(addr).await, then, POSTURE);
        far_ends.push(listener.accept().unwrap());
    }
    let mut kept = 0;
    while idle.take(0, &key(3), then, POSTURE).is_some() {
        kept += 1;
    }
    // The stated figure is the deployment's, divided across the cores (v1.5.5's rule), at least one per core.
    assert_eq!(
        kept,
        crate::outbound::lend::idle_bound(POSTURE.max_idle_per_host, super::reuse::shard_count())
    );
}

#[test]
fn an_idle_set_with_nothing_kept_made_nothing() {
    // No per-core table exists until a connection is kept.
    let idle = Idle::default();
    assert!(idle.cores.get().is_none());
}

/// POOL POSTURE, RETIREMENT AND OPENS BESIDE A DIAL IN FLIGHT (P095-35): what an instance's retirement and a
/// recovered pool posture let go of and keep, the pool key's one hashing, and that an open never waits on another
/// open's dial. Each connection-table test runs on one thread, so every open and close is on one core's set.
mod pool_posture_and_joins {
    use std::io::Read as _;
    use std::net::TcpStream;
    use std::sync::Mutex;
    use std::task::{Poll, Waker};

    use busbar_contract::conn::{ConnId, NO_TICKET};

    use super::*;

    const NEIGHBOUR: InstanceId = InstanceId(8);

    /// A connector keeping lines under `posture`, judging loopback literals, carrying `http`, with `NEED`
    /// declared for each of `owners`.
    fn pooled(posture: ReusePosture, owners: &[InstanceId]) -> Connector {
        let c = connector().pooling(posture);
        c.carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .expect("the carriers");
        for owner in owners {
            DeclaredConns::declare(&c, *owner, NEED, &need(), None, None).expect("declared");
        }
        c
    }

    /// Drive `owner`'s `conn` until its dial has landed (dialled, nothing queued) or failed.
    async fn land(c: &Connector, owner: InstanceId, conn: ConnId) -> Result<(), ConnError> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match DeclaredConns::landed(c, owner, conn, NO_TICKET) {
                Err(ConnError::Pending) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                landed => return landed,
            }
        }
    }

    /// `owner`'s open of `NEED` at `addr`, landed.
    async fn open_landed(c: &Connector, owner: InstanceId, addr: SocketAddr) -> ConnId {
        let target = format!("http://{addr}/v1");
        let conn = c.open(owner, NEED, &desc(&target)).expect("opens");
        land(c, owner, conn).await.expect("the dial lands");
        conn
    }

    /// Whether `owner`'s `conn` rides a kept line (lent from the idle set), not one dialled for it.
    fn lent(c: &Connector, owner: InstanceId, conn: ConnId) -> bool {
        let (_, held) = c.slab.get(owner, conn).expect("held");
        let native = held.native.as_ref().expect("a native entry");
        let exchange = native.begin(Waker::noop()).expect("the exchange is in");
        let kept = exchange.kept;
        native.end(exchange);
        kept
    }

    /// `owner`'s `conn` answered whole (what the http session states at its end), then the connection table's
    /// close, which keeps the line for the next exchange to its key where the posture keeps lines.
    fn answered_and_closed(c: &Connector, owner: InstanceId, conn: ConnId) {
        {
            let (_, held) = c.slab.get(owner, conn).expect("held");
            let native = held.native.as_ref().expect("a native entry");
            let mut exchange = native.begin(Waker::noop()).expect("the exchange is in");
            exchange.ended = true;
            native.end(exchange);
        }
        c.close(owner, conn).expect("closed");
    }

    /// How many idle lines `owner` has kept, over every core.
    fn kept_for(c: &Connector, owner: InstanceId) -> usize {
        c.native_idle.cores.get().map_or(0, |cores| {
            cores
                .iter()
                .map(|core| {
                    core.map
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|(key, _)| key.owner == owner)
                        .map(|(_, list)| list.len())
                        .sum::<usize>()
                })
                .sum()
        })
    }

    /// Whether the far end `far` sees its connection closed by core within `wait` (core sends nothing on
    /// these lines: no session is begun on them).
    fn closed_by_core(far: &mut TcpStream, wait: Duration) -> bool {
        far.set_read_timeout(Some(wait)).unwrap();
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

    #[tokio::test]
    async fn a_forgotten_instances_pooled_line_goes_and_a_neighbours_line_is_kept() {
        let mine = TcpListener::bind("127.0.0.1:0").unwrap();
        let theirs = TcpListener::bind("127.0.0.1:0").unwrap();
        let (at_mine, at_theirs) = (mine.local_addr().unwrap(), theirs.local_addr().unwrap());
        let c = pooled(POSTURE, &[OWNER, NEIGHBOUR]);
        let conn = open_landed(&c, OWNER, at_mine).await;
        let (mut my_far, _) = mine.accept().unwrap();
        answered_and_closed(&c, OWNER, conn);
        let conn = open_landed(&c, NEIGHBOUR, at_theirs).await;
        let (mut their_far, _) = theirs.accept().unwrap();
        answered_and_closed(&c, NEIGHBOUR, conn);
        assert_eq!(
            (kept_for(&c, OWNER), kept_for(&c, NEIGHBOUR)),
            (1, 1),
            "each instance's completed line is kept idle"
        );

        DeclaredConns::forget(&c, OWNER);
        assert_eq!(
            kept_for(&c, OWNER),
            0,
            "the forgotten instance keeps no idle line"
        );
        assert!(
            closed_by_core(&mut my_far, Duration::from_secs(5)),
            "its idle line is closed, not left open"
        );
        assert_eq!(
            kept_for(&c, NEIGHBOUR),
            1,
            "the neighbour's line stays kept"
        );
        assert!(
            !closed_by_core(&mut their_far, Duration::from_millis(200)),
            "the neighbour's idle line is not closed"
        );
        let again = open_landed(&c, NEIGHBOUR, at_theirs).await;
        assert!(
            lent(&c, NEIGHBOUR, again),
            "the neighbour's next open is lent its kept line"
        );
        assert_eq!(
            accepted(&theirs, Duration::from_millis(200)),
            0,
            "nothing new was dialled for the neighbour"
        );
        c.close(NEIGHBOUR, again).unwrap();
    }

    /// A hasher that keeps each write it is handed.
    #[derive(Default)]
    struct Handed(Vec<Vec<u8>>);

    impl std::hash::Hasher for Handed {
        fn finish(&self) -> u64 {
            0
        }
        fn write(&mut self, bytes: &[u8]) {
            self.0.push(bytes.to_vec());
        }
    }

    /// What hashing `key` hands a map's hasher.
    fn handed(key: &ReuseKey) -> Vec<Vec<u8>> {
        let mut handed = Handed::default();
        std::hash::Hash::hash(key, &mut handed);
        handed.0
    }

    #[test]
    fn pool_key_hashed_once() {
        let reuse_sets = crate::reuse::ReuseSets::new();
        let key = reuse_sets.keyed(unsealed());
        assert_eq!(
            handed(&key),
            vec![key.hash.to_ne_bytes().to_vec()],
            "a lookup hashes the sealed u64 alone: one write, nothing of the fields"
        );
        // The seal is the fields' hash, made once by `keyed`: the same fields seal alike, whatever the key held.
        assert_eq!(
            reuse_sets
                .keyed(ReuseKey {
                    hash: 0x5eed,
                    ..unsealed()
                })
                .hash,
            key.hash,
            "the seal is of the fields, never of an earlier seal"
        );
        // A field that differs after the seal never reaches the map's hash (only `keyed` hashes fields); `Eq`
        // still tells the two keys apart.
        let moved = ReuseKey {
            authority: "127.0.0.1:2".into(),
            ..key.clone()
        };
        assert_eq!(handed(&moved), handed(&key));
        assert_ne!(moved, key);
        // Every field is in the seal.
        let trust = || {
            Some(crate::reuse::Same::of(Arc::new(
                crate::tls::client::build_client_config(
                    &busbar_contract::transport::trust::EgressTrust::default(),
                )
                .expect("a client config"),
            )))
        };
        let sealed = Some(crate::reuse::Same::of(Arc::new(
            crate::tls::client::Sealed::default(),
        )));
        let others = [
            (
                "owner",
                ReuseKey {
                    owner: NEIGHBOUR,
                    ..unsealed()
                },
            ),
            (
                "need",
                ReuseKey {
                    need: NeedId(4),
                    ..unsealed()
                },
            ),
            (
                "door",
                ReuseKey {
                    door: 2,
                    ..unsealed()
                },
            ),
            (
                "authority",
                ReuseKey {
                    authority: "127.0.0.1:2".into(),
                    ..unsealed()
                },
            ),
            (
                "secure",
                ReuseKey {
                    secure: true,
                    ..unsealed()
                },
            ),
            (
                "name",
                ReuseKey {
                    name: Some("api.example".into()),
                    ..unsealed()
                },
            ),
            (
                "class",
                ReuseKey {
                    class: (1, 0),
                    ..unsealed()
                },
            ),
            (
                "reach",
                ReuseKey {
                    reach: true,
                    ..unsealed()
                },
            ),
            (
                "anchored_as",
                ReuseKey {
                    anchored_as: Some("member".into()),
                    ..unsealed()
                },
            ),
            (
                "trust",
                ReuseKey {
                    trust: trust(),
                    ..unsealed()
                },
            ),
            (
                "sealed",
                ReuseKey {
                    sealed,
                    ..unsealed()
                },
            ),
        ];
        for (field, other) in others {
            assert_ne!(
                reuse_sets.keyed(other).hash,
                key.hash,
                "the {field} is hashed into the seal"
            );
        }
    }

    #[tokio::test]
    async fn recovered_pooling_can_enable_reuse_after_bootstrap_disabled_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = pooled(ReusePosture::NONE, &[OWNER]);
        let conn = open_landed(&c, OWNER, addr).await;
        let (mut bootstrap_far, _) = listener.accept().unwrap();
        answered_and_closed(&c, OWNER, conn);
        assert_eq!(
            kept_for(&c, OWNER),
            0,
            "the bootstrap posture keeps no line"
        );
        assert!(
            closed_by_core(&mut bootstrap_far, Duration::from_secs(5)),
            "with pooling off, a completed exchange's line is closed"
        );

        c.finalize_boot_metadata(&[], POSTURE);
        let conn = open_landed(&c, OWNER, addr).await;
        assert!(!lent(&c, OWNER, conn), "nothing was kept to lend");
        let (mut far, _) = listener.accept().unwrap();
        answered_and_closed(&c, OWNER, conn);
        assert_eq!(
            kept_for(&c, OWNER),
            1,
            "the recovered posture keeps the next completed exchange's line"
        );
        assert!(!closed_by_core(&mut far, Duration::from_millis(200)));
        let again = open_landed(&c, OWNER, addr).await;
        assert!(lent(&c, OWNER, again), "and lends it to the next open");
        assert_eq!(
            accepted(&listener, Duration::from_millis(200)),
            0,
            "nothing new was dialled"
        );
        c.close(OWNER, again).unwrap();
    }

    /// `owner`'s open of `NEED` at `addr` as an auth would make it (`require_secure`), landed.
    async fn open_auth_landed(c: &Connector, owner: InstanceId, addr: SocketAddr) -> ConnId {
        let target = format!("http://{addr}/v1");
        let conn = DeclaredConns::open_request(c, owner, NEED, &desc(&target), true, 5_000)
            .expect("opens");
        land(c, owner, conn).await.expect("the dial lands");
        conn
    }

    #[tokio::test]
    async fn a_credential_in_clear_connection_is_closed_after_its_answer_never_parked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = pooled(POSTURE, &[OWNER]);
        for _ in 0..4 {
            let conn = open_auth_landed(&c, OWNER, addr).await;
            assert!(!lent(&c, OWNER, conn), "never lent a kept line");
            let (mut far, _) = listener.accept().unwrap();
            answered_and_closed(&c, OWNER, conn);
            assert_eq!(
                kept_for(&c, OWNER),
                0,
                "a connection that is never lent again is not parked"
            );
            assert!(
                closed_by_core(&mut far, Duration::from_secs(5)),
                "its socket is closed after its answer"
            );
        }
    }

    #[tokio::test]
    async fn a_credential_free_plaintext_connection_is_still_kept_and_lent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = pooled(POSTURE, &[OWNER]);
        let conn = open_landed(&c, OWNER, addr).await;
        let (mut far, _) = listener.accept().unwrap();
        answered_and_closed(&c, OWNER, conn);
        assert_eq!(kept_for(&c, OWNER), 1, "kept for the next exchange");
        assert!(!closed_by_core(&mut far, Duration::from_millis(200)));
        let again = open_landed(&c, OWNER, addr).await;
        assert!(lent(&c, OWNER, again), "and lent to it");
        c.close(OWNER, again).unwrap();
    }

    #[tokio::test]
    async fn recovered_pooling_retires_idle_cache_without_closing_an_active_anchor() {
        let in_flight = TcpListener::bind("127.0.0.1:0").unwrap();
        let idling = TcpListener::bind("127.0.0.1:0").unwrap();
        let (at_flight, at_idle) = (
            in_flight.local_addr().unwrap(),
            idling.local_addr().unwrap(),
        );
        let c = pooled(POSTURE, &[OWNER]);
        let active = open_landed(&c, OWNER, at_flight).await;
        let (mut active_far, _) = in_flight.accept().unwrap();
        let idle = open_landed(&c, OWNER, at_idle).await;
        let (mut idle_far, _) = idling.accept().unwrap();
        answered_and_closed(&c, OWNER, idle);
        assert_eq!(kept_for(&c, OWNER), 1);

        let recovered = ReusePosture {
            max_idle_per_host: 4,
            idle_timeout: Duration::from_secs(30),
        };
        c.finalize_boot_metadata(&[], recovered);
        assert_eq!(
            kept_for(&c, OWNER),
            0,
            "the posture change lets go of every idle line"
        );
        assert!(
            closed_by_core(&mut idle_far, Duration::from_secs(5)),
            "and closes it"
        );
        assert!(
            !closed_by_core(&mut active_far, Duration::from_millis(200)),
            "the exchange in flight keeps its connection open"
        );
        assert_eq!(
            DeclaredConns::landed(&c, OWNER, active, NO_TICKET),
            Ok(()),
            "and its connection is still landed and live"
        );
        answered_and_closed(&c, OWNER, active);
        assert_eq!(
            kept_for(&c, OWNER),
            1,
            "completed after the change, its line is kept under the recovered posture"
        );
        let again = open_landed(&c, OWNER, at_flight).await;
        assert!(lent(&c, OWNER, again));
        assert_eq!(accepted(&in_flight, Duration::from_millis(200)), 0);
        c.close(OWNER, again).unwrap();
    }

    #[tokio::test]
    async fn an_idle_line_is_swept_on_a_timer_with_no_further_traffic() {
        let brief = ReusePosture {
            max_idle_per_host: POSTURE.max_idle_per_host,
            idle_timeout: Duration::from_millis(200),
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = pooled(brief, &[OWNER]);
        let conn = open_landed(&c, OWNER, addr).await;
        let (mut far, _) = listener.accept().unwrap();
        answered_and_closed(&c, OWNER, conn);
        assert_eq!(kept_for(&c, OWNER), 1, "parked for reuse");
        // Nothing else is opened or parked: only time passes.
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(
            kept_for(&c, OWNER),
            0,
            "past its idle timeout the line is swept without another park"
        );
        assert!(
            closed_by_core(&mut far, Duration::from_secs(5)),
            "and its socket is closed"
        );
    }

    #[tokio::test]
    async fn recovered_idle_timeout_applies_to_newly_completed_exchanges() {
        let brief = ReusePosture {
            max_idle_per_host: POSTURE.max_idle_per_host,
            idle_timeout: Duration::from_millis(300),
        };
        let past_brief = Duration::from_millis(600);

        // A long bootstrap timeout recovered to a brief one: a line kept after the change lapses on the brief one.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = pooled(POSTURE, &[OWNER]);
        c.finalize_boot_metadata(&[], brief);
        let conn = open_landed(&c, OWNER, addr).await;
        let (mut far, _) = listener.accept().unwrap();
        answered_and_closed(&c, OWNER, conn);
        assert_eq!(kept_for(&c, OWNER), 1);
        tokio::time::sleep(past_brief).await;
        let next = open_landed(&c, OWNER, addr).await;
        assert!(
            !lent(&c, OWNER, next),
            "a line idle past the recovered timeout is not lent"
        );
        assert!(
            closed_by_core(&mut far, Duration::from_secs(5)),
            "it is closed"
        );
        assert_eq!(
            accepted(&listener, Duration::from_secs(5)),
            1,
            "the open dialled anew"
        );
        c.close(OWNER, next).unwrap();

        // A brief bootstrap timeout recovered to a long one: a line kept after the change outlives the brief one.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = pooled(brief, &[OWNER]);
        c.finalize_boot_metadata(&[], POSTURE);
        let conn = open_landed(&c, OWNER, addr).await;
        let (_far, _) = listener.accept().unwrap();
        answered_and_closed(&c, OWNER, conn);
        tokio::time::sleep(past_brief).await;
        let next = open_landed(&c, OWNER, addr).await;
        assert!(
            lent(&c, OWNER, next),
            "a line kept under the recovered timeout outlives the bootstrap one"
        );
        assert_eq!(accepted(&listener, Duration::from_millis(200)), 0);
        c.close(OWNER, next).unwrap();
    }

    /// A transport port no session is begun on that, as the last connection holding it lets go of it, notes
    /// whether every pool lock of its connector was free at that moment.
    struct Observing {
        inner: Unbegun,
        connector: std::sync::Weak<Connector>,
        free: Arc<Mutex<Vec<bool>>>,
    }

    impl Drop for Observing {
        fn drop(&mut self) {
            let Some(c) = self.connector.upgrade() else {
                return;
            };
            let cores_free = c.native_idle.cores.get().is_none_or(|cores| {
                cores
                    .iter()
                    .all(|core| core.map.try_lock().is_ok() && core.in_use.try_lock().is_ok())
            });
            let posture_free = c.need_book_writer.try_lock().is_ok();
            self.free.lock().unwrap().push(cores_free && posture_free);
        }
    }

    impl TransportPort for Observing {
        fn alpn(&self, role: u32) -> &[Box<str>] {
            self.inner.alpn(role)
        }
        fn defaults(&self, role: u32) -> &[(Box<str>, Box<str>)] {
            self.inner.defaults(role)
        }
        fn protocols(&self) -> &[Box<str>] {
            self.inner.protocols()
        }
        fn listener_slots(&self) -> &[Box<str>] {
            self.inner.listener_slots()
        }
        fn facts(&self) -> u64 {
            self.inner.facts()
        }
        fn begin(
            &self,
            conn: &ConnIn<'_>,
            out: &mut dyn FnMut(TransportOut<'_>),
        ) -> Result<TransportSession, PortError> {
            self.inner.begin(conn, out)
        }
        fn ingest(
            &self,
            session: &mut TransportSession,
            bytes: &[u8],
            out: &mut dyn FnMut(TransportOut<'_>),
        ) -> Result<(), PortError> {
            self.inner.ingest(session, bytes, out)
        }
        fn emit(
            &self,
            session: &mut TransportSession,
            stream: u64,
            kind: u32,
            flags: u32,
            credit: u64,
            parts: EmitParts<'_>,
            out: &mut dyn FnMut(TransportOut<'_>),
        ) -> Result<(), PortError> {
            self.inner
                .emit(session, stream, kind, flags, credit, parts, out)
        }
        fn timer(
            &self,
            session: &mut TransportSession,
            out: &mut dyn FnMut(TransportOut<'_>),
        ) -> Result<(), PortError> {
            self.inner.timer(session, out)
        }
        fn datagram(
            &self,
            session: &mut TransportSession,
            stream: u32,
            end: bool,
            bytes: &[u8],
            out: &mut dyn FnMut(TransportOut<'_>),
        ) -> Result<(), PortError> {
            self.inner.datagram(session, stream, end, bytes, out)
        }
        fn event(
            &self,
            session: &mut TransportSession,
            event: TransportEvent<'_>,
            out: &mut dyn FnMut(TransportOut<'_>),
        ) -> Result<(), PortError> {
            self.inner.event(session, event, out)
        }
    }

    #[tokio::test]
    async fn retiring_the_bootstrap_pool_closes_connections_outside_every_pool_lock() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = Arc::new(pooled(POSTURE, &[OWNER]));
        let free = Arc::new(Mutex::new(Vec::new()));
        // The line alone holds its port: the port goes as the line is closed.
        let observed = NativeCarrier {
            instance: Arc::from("observing"),
            port: Arc::new(Observing {
                inner: Unbegun,
                connector: Arc::downgrade(&c),
                free: Arc::clone(&free),
            }),
            carrier: CARRIER_HTTP,
            stall_ms: None,
            messages: false,
            owned_head: Arc::from([]),
        };
        let mut conn = NativeConnection::dial(
            observed,
            NativeDial {
                located: locate(&format!("http://{addr}/")).unwrap(),
                addr,
                also: Vec::new(),
                tls: None,
                anchors: None,
                open_timeout: Duration::from_secs(5),
                storage: storage(),
                tunnel: None,
            },
        )
        .expect("the connect begins");
        std::future::poll_fn(|cx| conn.poll_flushed(cx))
            .await
            .expect("the connect lands");
        let (_far, _) = listener.accept().unwrap();
        // Kept as the connection table's close keeps a completed exchange's line: on the open's core, under the
        // connector's posture.
        c.native_idle.put(
            c.reuse_sets.shard(),
            c.reuse_sets.keyed(unsealed()),
            conn,
            Instant::now(),
            c.posture(),
        );
        assert_eq!(kept_for(&c, OWNER), 1);
        assert!(free.lock().unwrap().is_empty(), "nothing is closed yet");

        c.finalize_boot_metadata(&[], ReusePosture::NONE);
        assert_eq!(
            kept_for(&c, OWNER),
            0,
            "the posture change lets the line go"
        );
        assert_eq!(
            *free.lock().unwrap(),
            vec![true],
            "the idle line was closed once, with every reuse set lock free"
        );
    }

    #[tokio::test]
    async fn leader_refused_followers_bounded() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let judge = Arc::new(PendingJudge::default());
        let c = pooling_with(&judge);
        let name = format!("joined.test:{}", addr.port());
        let target = format!("http://{name}/v1");
        // Two opens to one key, the second while the first's dial waits on its judgement.
        let leader = c
            .open(OWNER, NEED, &desc(&target))
            .expect("the judgement pends");
        let follower = c
            .open(OWNER, NEED, &desc(&target))
            .expect("the judgement pends");
        assert_eq!(
            judge.asked().iter().filter(|asked| **asked == name).count(),
            2,
            "each open is judged for itself: none joins another's dial"
        );
        judge.answer(
            &name,
            Err(busbar_contract::services::codes::service::DEST_METADATA),
        );
        assert_eq!(
            read_now(&c, leader).map(|read| read.map(drop)),
            Poll::Ready(Err(ConnError::Refused)),
            "the leader's dial is refused"
        );
        assert!(
            read_now(&c, follower).is_pending(),
            "the follower is not answered by the leader's refusal"
        );
        judge.answer(&name, Ok(addr));
        assert_eq!(
            land(&c, OWNER, follower).await,
            Ok(()),
            "the follower lands on its own dial, within its own bound"
        );
        assert_eq!(accepted(&listener, Duration::from_secs(5)), 1);
        c.close(OWNER, follower).unwrap();
        c.close(OWNER, leader).unwrap();
    }

    #[tokio::test]
    async fn follower_survives_stalled_leader() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let judge = Arc::new(PendingJudge::default());
        let c = pooling_with(&judge);
        let target = format!("http://{addr}/v1");
        // The leader's dial begins at its open (a loopback literal is judged at once) and is never polled again.
        let leader = c.open(OWNER, NEED, &desc(&target)).expect("dialled");
        let follower = c.open(OWNER, NEED, &desc(&target)).expect("opens");
        assert!(
            !lent(&c, OWNER, follower),
            "a dial in flight is never lent to another open"
        );
        assert_eq!(
            land(&c, OWNER, follower).await,
            Ok(()),
            "the follower lands while the leader is never driven"
        );
        assert_eq!(
            accepted(&listener, Duration::from_secs(5)),
            2,
            "two dials: the follower never rode the leader's"
        );
        c.close(OWNER, follower).unwrap();
        c.close(OWNER, leader).unwrap();
    }

    #[tokio::test]
    async fn hung_leader_short_timeout_follower() {
        let judge = Arc::new(PendingJudge::default());
        let c = pooling_with(&judge);
        let target = "http://hung.test:9/v1";
        // The leader's judgement never answers, inside its long bound; the follower's bound is short.
        let leader = c
            .open(
                OWNER,
                NEED,
                &OpenDesc {
                    timeout_ms: 30_000,
                    ..desc(target)
                },
            )
            .expect("the judgement pends");
        let follower = c
            .open(
                OWNER,
                NEED,
                &OpenDesc {
                    timeout_ms: 300,
                    ..desc(target)
                },
            )
            .expect("the judgement pends");
        let mut buf = [0_u8; 64];
        let read = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| c.poll_read(OWNER, follower, cx, &mut buf)),
        )
        .await
        .expect("the follower's read is answered at its own bound, not the leader's");
        assert_eq!(read.map(drop), Err(ConnError::Timeout));
        assert!(
            read_now(&c, leader).is_pending(),
            "the leader still waits, inside its own bound"
        );
        c.close(OWNER, follower).unwrap();
        c.close(OWNER, leader).unwrap();
    }

    /// `f` run while every lock a cold-path writer of the need registry takes is held: what a declaration, an
    /// owner's authority or plaintext grant, a retirement or a reuse-posture change holds while another core opens
    /// (the declarations and the need book's writer, which every change to the needs, the grants and the posture
    /// takes). The table's own need set, private to the contract's slab, is not reachable from here: its insert is
    /// the table's work, not the registry's.
    fn with_the_need_registry_held<R>(c: &Connector, f: impl FnOnce() -> R) -> R {
        let declared = c.declared.lock().unwrap();
        let writer = c.need_book_writer.lock().unwrap();
        let answer = f();
        drop((declared, writer));
        answer
    }

    /// HOT PATH, NO SHARED LOCK (GROWTH-CORE-CONNECTOR rank 2; the shipped promise "nothing on the request takes a
    /// lock another core holds"): an open reads its need's declaration, its timeout, the owner's authority and
    /// plaintext grants and the reuse posture from one snapshot, and a close parks its line under that posture, so a
    /// cold-path writer of the need registry on another core holding every lock it takes holds neither up. The open is
    /// still judged as before: lent the line its key kept (on the core that kept it), by the owner's own plaintext
    /// grant.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_open_and_its_close_wait_on_no_lock_the_need_registrys_writer_holds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = Arc::new(pooled(POSTURE, &[OWNER]));
        DeclaredConns::accept_plaintext(&*c, OWNER);

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let on_one_core = Arc::clone(&c);
        // One thread (one core's shard) opens, lands and answers the first exchange, then closes it and opens again:
        // the kept line is lent only on the core that kept it.
        let job = tokio::task::spawn_blocking(move || {
            let c = on_one_core;
            let target = format!("http://{addr}/v1");
            let first = c.open(OWNER, NEED, &desc(&target)).expect("opens");
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match DeclaredConns::landed(&*c, OWNER, first, NO_TICKET) {
                    Err(ConnError::Pending) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    landed => {
                        landed.expect("the dial lands");
                        break;
                    }
                }
            }
            {
                let (_, held) = c.slab.get(OWNER, first).expect("held");
                let native = held.native.as_ref().expect("a native entry");
                let mut exchange = native.begin(Waker::noop()).expect("the exchange is in");
                exchange.ended = true;
                native.end(exchange);
            }
            ready_tx.send(()).expect("ready");
            go_rx.recv().expect("go");
            let closed = c.close(OWNER, first);
            // Plaintext by the owner's grant alone: the opener states none.
            let next = c.open(
                OWNER,
                NEED,
                &OpenDesc {
                    plaintext_accepted: false,
                    ..desc(&target)
                },
            );
            let kept = next.as_ref().ok().map(|next| lent(&c, OWNER, *next));
            let _ = done_tx.send((closed, next, kept));
        });
        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the first exchange is answered");
        let (_far, _) = listener.accept().unwrap();

        let answered = with_the_need_registry_held(&c, || {
            go_tx.send(()).expect("go");
            done_rx.recv_timeout(Duration::from_secs(10))
        });
        let (closed, next, kept) = answered.expect(
            "the close and the open answer while the need registry's writer holds its locks: they take none of them",
        );
        job.await.expect("the job ends");
        closed.expect("the answered line is closed into the idle set");
        let next = next.expect("the open is admitted by the snapshot as by the registry");
        assert_eq!(kept, Some(true), "the next open is lent the kept line");
        assert_eq!(
            accepted(&listener, Duration::from_millis(200)),
            0,
            "nothing new was dialled"
        );
        c.close(OWNER, next).unwrap();
    }
}

/// A need whose declaration is refused is not served: a re-declaration refused (here: a target carrying a userinfo)
/// leaves no earlier native record behind, so an open of that need is refused and nothing is dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_declaration_leaves_no_need_to_open() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let connector = connector();
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None)
        .expect("the first declaration is served");
    let credentialed = format!("http://user:secret@{addr}/v1");
    assert_eq!(
        DeclaredConns::declare(&connector, OWNER, NEED, &need(), Some(&credentialed), None),
        Err(ConnError::Refused),
        "a target carrying a userinfo is refused at declare"
    );
    let target = format!("http://{addr}/v1");
    assert_eq!(
        connector.open(OWNER, NEED, &desc(&target)).map(|_| ()),
        Err(ConnError::Refused),
        "the refused need is not opened"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        listener.accept().is_err(),
        "nothing was dialled for the refused need"
    );
}

/// THE DECLARE/OPEN REFUSAL FIXTURE: a native need's refusals at declare and at open, each answered before the
/// judge or any dial runs; the pin a config-targeted need is declared with; the admission of a pinned target.
mod declare_open_refusals {
    use super::*;

    use std::sync::Mutex;

    use busbar_contract::conn::codes::{
        EGRESS_LOOPBACK_ALLOWED, EGRESS_OPEN_WEB, EGRESS_OPERATOR_INFRASTRUCTURE, EGRESS_PROVIDER,
    };
    use busbar_contract::conn::Bytes;
    use busbar_contract::services::codes::{DEST_INTERNAL, DEST_METADATA};

    use crate::conns::refusal_text;
    use crate::DialJudge;

    /// How long a refused open is given to have dialled anyway (as the tests above wait).
    const SETTLE: Duration = Duration::from_millis(200);

    /// How long an admitted open's connect is given to land at its far end.
    const LANDS: Duration = Duration::from_secs(10);

    /// The fixture judge: it writes down every authority it is asked to judge and the class it is asked in. A
    /// loopback literal (the tests' far ends) is admitted, except in `restricted`, a class whose rule refuses an
    /// internal address; every other target is judged by the connector's own literal guard (a metadata address
    /// refused in every class, a private one per the class's rule).
    struct Recording {
        guard: crate::conns::LiteralsOnly,
        restricted: Option<u32>,
        asked: Mutex<Vec<(String, u32)>>,
    }

    impl Recording {
        fn new(restricted: Option<u32>) -> Arc<Self> {
            Arc::new(Self {
                guard: crate::conns::LiteralsOnly(crate::conns::guard::Guard::default()),
                restricted,
                asked: Mutex::new(Vec::new()),
            })
        }

        fn asked(&self) -> Vec<(String, u32)> {
            self.asked.lock().expect("asked").clone()
        }

        fn count(&self) -> usize {
            self.asked.lock().expect("asked").len()
        }
    }

    impl DialJudge for Recording {
        fn judge_dial(
            &self,
            dest: &str,
            class: u32,
            done: Judged,
        ) -> Option<Result<SocketAddr, Verdict>> {
            self.asked
                .lock()
                .expect("asked")
                .push((dest.to_owned(), class));
            match crate::conns::socket::address_of(dest) {
                Some(addr) if addr.ip().is_loopback() => Some(if self.restricted == Some(class) {
                    Err(DEST_INTERNAL)
                } else {
                    Ok(addr)
                }),
                _ => self.guard.judge_dial(dest, class, done),
            }
        }
    }

    /// A connector judging through `judge`, keeping no idle connection (every admitted open dials), its `http`
    /// carrier handed over, and its owner carrying `insecure_transport.accept: plaintext` (SEC-2: the tests' far
    /// ends are plaintext loopback; `open-web` never admits plaintext whatever the owner accepts).
    fn judged_by(judge: &Arc<Recording>) -> Connector {
        let connector = Connector::serving(
            Arc::clone(judge) as Arc<dyn DialJudge>,
            None,
            Arc::new(|_, _| {}),
        )
        .pooling(ReusePosture::NONE);
        connector
            .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .expect("the hand-over");
        DeclaredConns::accept_plaintext(&connector, OWNER);
        connector
    }

    /// A listening far end that has not been dialled.
    fn far_end() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
        listener.set_nonblocking(true).expect("non-blocking");
        let addr = listener.local_addr().expect("its address");
        (listener, addr)
    }

    /// Whether `listener` is handed a connection within `wait`.
    fn dialled(listener: &TcpListener, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        loop {
            if listener.accept().is_ok() {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// An outbound `http` need in `class` whose target its config names (`target_from`).
    fn pinned(class: u32) -> ReadNeed {
        ReadNeed {
            egress_class: class,
            target_from: "settings.url".into(),
            ..need()
        }
    }

    fn declare(
        connector: &Connector,
        need: NeedId,
        spec: &ReadNeed,
        target: Option<&str>,
    ) -> Result<(), ConnError> {
        DeclaredConns::declare(connector, OWNER, need, spec, target, None)
    }

    /// The open of `need` at `desc`, its connection id dropped.
    fn open(
        connector: &Connector,
        owner: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
    ) -> Result<(), ConnError> {
        connector.open(owner, need, desc).map(drop)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn actual_secure_and_undeclared_refusals_happen_before_any_destination_open() {
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        declare(&connector, NEED, &need(), None).expect("a default-class need");
        let open_web = NeedId(5);
        let open_web_need = ReadNeed {
            egress_class: EGRESS_OPEN_WEB,
            ..need()
        };
        declare(&connector, open_web, &open_web_need, None).expect("an open-web need");
        let target = format!("http://{addr}/v1");

        assert_eq!(
            DeclaredConns::open_request(
                &connector,
                OWNER,
                NEED,
                &OpenDesc {
                    plaintext_accepted: false,
                    ..desc(&target)
                },
                true,
                5_000
            )
            .map(drop),
            Err(ConnError::AuthRefused),
            "an auth that must be delivered secured is refused a plaintext target without the opener's acceptance"
        );
        assert_eq!(
            open(&connector, OWNER, NeedId(9), &desc(&target)),
            Err(ConnError::UndeclaredNeed),
            "an undeclared need"
        );
        let refused_head = OpenDesc {
            head_target: b"/v1\0",
            ..desc(&target)
        };
        assert_eq!(
            open(&connector, OWNER, NEED, &refused_head),
            Err(ConnError::Refused),
            "a refused head"
        );
        assert_eq!(
            open(&connector, OWNER, open_web, &desc(&target)),
            Err(ConnError::Refused),
            "a plaintext target in a class that requires security"
        );
        assert_eq!(
            connector.refusal(OWNER, open_web),
            Some(NeedRefusal::Policy(refusal_text::PLAINTEXT))
        );
        assert_eq!(judge.count(), 0, "no refusal reached the judge");
        assert!(!dialled(&listener, SETTLE), "no refusal dialled");

        let conn = connector
            .open(OWNER, NEED, &desc(&target))
            .expect("the admitted open");
        assert_eq!(
            judge.asked(),
            vec![(addr.to_string(), EGRESS_DEFAULT)],
            "an admitted target crosses the judge exactly once"
        );
        assert!(dialled(&listener, LANDS), "and is dialled");
        connector.close(OWNER, conn).unwrap();

        // Accepted, but the located address is not loopback (a public address the guard admits): the credential
        // is refused at the judged address, before anything is dialled or audited as admitted.
        let public = "93.184.216.34:8080";
        let public_target = format!("http://{public}/v1");
        assert_eq!(
            DeclaredConns::open_request(
                &connector,
                OWNER,
                NEED,
                &desc(&public_target),
                true,
                5_000
            )
            .map(drop),
            Err(ConnError::AuthRefused),
            "a credential in clear to an address that is not loopback is refused whatever was accepted"
        );
        assert_eq!(
            connector.refusal(OWNER, NEED),
            Some(NeedRefusal::Policy(refusal_text::PLAINTEXT))
        );
        assert_eq!(
            judge.asked(),
            vec![
                (addr.to_string(), EGRESS_DEFAULT),
                (public.to_owned(), EGRESS_DEFAULT)
            ],
            "judged on its located address, once"
        );
        assert!(
            crate::conns::native_conns::audited::naming(public).is_empty(),
            "nothing dialled: no credential admitted in clear"
        );
        assert!(!dialled(&listener, SETTLE), "no refusal dialled");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_need_in_a_restricted_class_is_refused_a_target_that_class_forbids() {
        let (listener, addr) = far_end();
        let judge = Recording::new(Some(EGRESS_PROVIDER));
        let connector = judged_by(&judge);
        let restricted = NeedId(4);
        declare(&connector, NEED, &need(), None).expect("the default-class need");
        let provider = ReadNeed {
            egress_class: EGRESS_PROVIDER,
            ..need()
        };
        declare(&connector, restricted, &provider, None).expect("the restricted need");
        let target = format!("http://{addr}/v1");

        assert_eq!(
            open(&connector, OWNER, restricted, &desc(&target)),
            Err(ConnError::Refused),
            "the restricted need is judged under its own class"
        );
        assert_eq!(
            connector.refusal(OWNER, restricted),
            Some(NeedRefusal::Policy(crate::conns::verdict_text(
                DEST_INTERNAL
            )))
        );
        assert!(
            !dialled(&listener, SETTLE),
            "the refused need dialled nothing"
        );

        let conn = connector
            .open(OWNER, NEED, &desc(&target))
            .expect("the default-class need opens the same target");
        assert!(dialled(&listener, LANDS));
        connector.close(OWNER, conn).unwrap();
        let authority = addr.to_string();
        assert_eq!(
            judge.asked(),
            vec![
                (authority.clone(), EGRESS_PROVIDER),
                (authority, EGRESS_DEFAULT)
            ],
            "each need was judged once, under its own class"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_config_targeted_need_dialing_elsewhere_is_refused() {
        let (listener, addr) = far_end();
        let (other_listener, other) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let declared = format!("http://{addr}/v1");
        declare(&connector, NEED, &pinned(EGRESS_DEFAULT), Some(&declared))
            .expect("the config target is admitted");
        let judged_at_declare = judge.count();

        for (elsewhere, what) in [
            (
                format!("http://127.0.0.2:{}/v1", addr.port()),
                "another host",
            ),
            (
                format!("http://127.0.0.1:{}/v1", other.port()),
                "another port",
            ),
            (format!("https://{addr}/v1"), "the same authority secured"),
        ] {
            assert_eq!(
                open(&connector, OWNER, NEED, &desc(&elsewhere)),
                Err(ConnError::Refused),
                "{what}"
            );
        }
        assert_eq!(
            judge.count(),
            judged_at_declare,
            "a target off the pin is refused before the judge"
        );
        assert!(
            !dialled(&other_listener, SETTLE),
            "another port is never dialled"
        );
        assert!(!dialled(&listener, SETTLE));

        let conn = connector
            .open(OWNER, NEED, &desc(&declared))
            .expect("the declared target opens");
        assert!(dialled(&listener, LANDS));
        connector.close(OWNER, conn).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fill_declared_need_is_pinned_to_its_resolved_target() {
        let (first_listener, first) = far_end();
        let (moved_listener, moved) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let spec = pinned(EGRESS_DEFAULT);
        let first = format!("http://{first}/v1");
        let moved = format!("http://{moved}/v1");

        declare(&connector, NEED, &spec, Some(&first)).expect("the resolved target");
        assert_eq!(
            open(&connector, OWNER, NEED, &desc(&moved)),
            Err(ConnError::Refused),
            "a target other than the pin"
        );
        assert!(!dialled(&moved_listener, SETTLE));
        let conn = connector
            .open(OWNER, NEED, &desc(&first))
            .expect("the resolved target opens");
        assert!(dialled(&first_listener, LANDS));
        connector.close(OWNER, conn).unwrap();

        declare(&connector, NEED, &spec, Some(&moved)).expect("the re-declaration");
        assert_eq!(
            connector
                .native_need(OWNER, NEED)
                .and_then(|n| n.declared_target.clone())
                .as_deref(),
            Some(moved.as_str()),
            "the re-declaration moved the pin"
        );
        assert_eq!(
            open(&connector, OWNER, NEED, &desc(&first)),
            Err(ConnError::Refused),
            "the old pin"
        );
        assert!(
            !dialled(&first_listener, SETTLE),
            "the old pin is not dialled"
        );
        let conn = connector
            .open(OWNER, NEED, &desc(&moved))
            .expect("the re-declared target opens");
        assert!(dialled(&moved_listener, LANDS));
        connector.close(OWNER, conn).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fill_declared_need_whose_target_resolved_to_nothing_is_refused() {
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let spec = ReadNeed {
            target_from: "settings.upstream".into(),
            ..need()
        };
        let resolved = format!("http://{addr}/v1");

        // Never resolved: refused at declare, unjudged.
        let never = NeedId(6);
        assert_eq!(
            declare(&connector, never, &spec, None),
            Err(ConnError::Refused)
        );
        assert_eq!(
            connector.refusal(OWNER, never),
            Some(NeedRefusal::Policy(refusal_text::UNRESOLVED))
        );
        assert_eq!(judge.count(), 0, "a need resolved to nothing is not judged");

        // Resolved once, then to nothing: the earlier pin does not survive.
        declare(&connector, NEED, &spec, Some(&resolved)).expect("the resolved target");
        assert_eq!(
            declare(&connector, NEED, &spec, None),
            Err(ConnError::Refused)
        );
        assert_eq!(
            DeclaredConns::declared(&connector, OWNER, NEED),
            Some(Err(ConnError::Refused)),
            "the refusal is the answer kept"
        );
        assert_eq!(
            connector.refusal(OWNER, NEED),
            Some(NeedRefusal::Policy(refusal_text::UNRESOLVED))
        );
        assert!(connector.native_need(OWNER, NEED).is_none());
        let judged = judge.count();
        for target in [resolved.as_str(), ""] {
            assert_eq!(
                open(&connector, OWNER, NEED, &desc(target)),
                Err(ConnError::Refused),
                "{target:?}"
            );
            assert_eq!(
                open(&connector, OWNER, never, &desc(target)),
                Err(ConnError::UndeclaredNeed),
                "{target:?}: a need never admitted is not declared"
            );
        }
        assert_eq!(judge.count(), judged, "the refused needs reach no judge");
        assert!(!dialled(&listener, SETTLE), "and nothing is dialled");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_head_carrying_nul_or_its_own_framing_is_refused_before_any_dial() {
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        declare(&connector, NEED, &need(), None).expect("the need");
        let far = format!("http://{addr}/v1");
        let nul_target = format!("http://{addr}/v1\0");
        let crlf_target = format!("http://{addr}/v1\r\nX: y");
        let refused: &[(&str, OpenDesc<'_>)] = &[
            ("NUL in the target", desc(&nul_target)),
            ("CRLF in the target", desc(&crlf_target)),
            (
                "NUL in the method",
                OpenDesc {
                    method: b"PO\0ST",
                    ..desc(&far)
                },
            ),
            (
                "CR in the method",
                OpenDesc {
                    method: b"POST\r",
                    ..desc(&far)
                },
            ),
            (
                "NUL in the request target",
                OpenDesc {
                    head_target: b"/v1/\0traces",
                    ..desc(&far)
                },
            ),
            (
                "CRLF in the request target",
                OpenDesc {
                    head_target: b"/v1\r\nX: y",
                    ..desc(&far)
                },
            ),
            (
                "NUL in a field name",
                OpenDesc {
                    fields: &[("x-\0nul", b"v".as_slice())],
                    ..desc(&far)
                },
            ),
            (
                "LF in a field name",
                OpenDesc {
                    fields: &[("Bad\nName", b"v".as_slice())],
                    ..desc(&far)
                },
            ),
            (
                "NUL in a field value",
                OpenDesc {
                    fields: &[("x-nul", b"a\0b".as_slice())],
                    ..desc(&far)
                },
            ),
            (
                "CRLF in a field value",
                OpenDesc {
                    fields: &[("x-evil", b"a\r\nInjected: 1".as_slice())],
                    ..desc(&far)
                },
            ),
            (
                "the caller's own content-length",
                OpenDesc {
                    fields: &[
                        ("authorization", b"Bearer abc.def".as_slice()),
                        ("content-length", b"5".as_slice()),
                    ],
                    body: Bytes::from_static(b"token"),
                    ..desc(&far)
                },
            ),
            (
                "the caller's own Content-Length",
                OpenDesc {
                    fields: &[("Content-Length", b"0".as_slice())],
                    ..desc(&far)
                },
            ),
            (
                "the caller's own transfer-encoding",
                OpenDesc {
                    fields: &[("Transfer-Encoding", b"chunked".as_slice())],
                    body: Bytes::from_static(b"token"),
                    ..desc(&far)
                },
            ),
            (
                "the caller's own TRANSFER-ENCODING",
                OpenDesc {
                    fields: &[("TRANSFER-ENCODING", b"identity".as_slice())],
                    ..desc(&far)
                },
            ),
            (
                "a padded framing field name",
                OpenDesc {
                    fields: &[(" content-length", b"0".as_slice())],
                    ..desc(&far)
                },
            ),
        ];
        for (why, refused) in refused {
            assert_eq!(
                open(&connector, OWNER, NEED, refused),
                Err(ConnError::Refused),
                "{why}"
            );
        }
        assert_eq!(judge.count(), 0, "a refused head reaches no judge");
        assert!(!dialled(&listener, SETTLE), "a refused head dials nothing");

        let conn = connector
            .open(
                OWNER,
                NEED,
                &OpenDesc {
                    fields: &[("authorization", b"Bearer abc.def".as_slice())],
                    method: b"POST",
                    head_target: b"/v1/traces",
                    body: Bytes::from_static(b"token"),
                    ..desc(&far)
                },
            )
            .expect("a clean head opens");
        assert_eq!(judge.count(), 1);
        assert!(dialled(&listener, LANDS));
        connector.close(OWNER, conn).unwrap();
    }

    /// THE HOST WRITES THE AUTHORITY of every connection: a `host` field in any opener's head (a plane's
    /// push, an auth instance's own request, a host-built fetch), in any spelling, is refused before the
    /// target is judged or dialled, for every owner alike; the same head without it opens.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_host_field_from_any_opener_is_refused_before_any_dial() {
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let other = InstanceId(8);
        for owner in [OWNER, other] {
            DeclaredConns::declare(&connector, owner, NEED, &need(), None, None).expect("the need");
        }
        let far = format!("http://{addr}/v1");
        for owner in [OWNER, other] {
            for host in ["host", "Host", "HOST", " host"] {
                let fields: &[(&str, &[u8])] = &[
                    ("content-type", b"application/json".as_slice()),
                    (host, b"elsewhere.example.com".as_slice()),
                ];
                assert_eq!(
                    open(
                        &connector,
                        owner,
                        NEED,
                        &OpenDesc {
                            fields,
                            ..desc(&far)
                        }
                    ),
                    Err(ConnError::Refused),
                    "{owner:?}'s own {host:?} field"
                );
            }
        }
        assert_eq!(judge.count(), 0, "a refused head reaches no judge");
        assert!(!dialled(&listener, SETTLE), "a refused head dials nothing");

        let conn = connector
            .open(
                other,
                NEED,
                &OpenDesc {
                    fields: &[("content-type", b"application/json".as_slice())],
                    ..desc(&far)
                },
            )
            .expect("the same head without its host field opens");
        assert!(dialled(&listener, LANDS));
        connector.close(other, conn).unwrap();
    }

    /// NO HEAD FIELD RE-TARGETS ITS REQUEST: the HTTP/2 and HTTP/3 `:authority`, and every other pseudo-field a
    /// framer would read as the request's own (`:path`, `:scheme`, `:method`, `:protocol`), in any spelling, is
    /// refused before the target is judged or dialled, as `host` is; each such refusal is counted. A framing
    /// refusal is not a re-targeting one and is not counted with them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_authority_or_any_pseudo_field_is_refused_and_counted_before_any_dial() {
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        declare(&connector, NEED, &need(), None).expect("the need");
        let far = format!("http://{addr}/v1");
        let retargeting = [
            ":authority",
            ":Authority",
            " :authority",
            ":path",
            ":scheme",
            ":method",
            ":protocol",
            "host",
        ];
        for name in retargeting {
            let fields: &[(&str, &[u8])] = &[(name, b"elsewhere.example.com".as_slice())];
            assert_eq!(
                open(
                    &connector,
                    OWNER,
                    NEED,
                    &OpenDesc {
                        fields,
                        ..desc(&far)
                    }
                ),
                Err(ConnError::Refused),
                "the opener's own {name:?} field"
            );
        }
        let counted = u64::try_from(retargeting.len()).unwrap();
        assert_eq!(
            connector.retargets_refused(),
            counted,
            "each re-targeting head is counted"
        );
        let framing: &[(&str, &[u8])] = &[("content-length", b"0".as_slice())];
        assert_eq!(
            open(
                &connector,
                OWNER,
                NEED,
                &OpenDesc {
                    fields: framing,
                    ..desc(&far)
                }
            ),
            Err(ConnError::Refused)
        );
        assert_eq!(
            connector.retargets_refused(),
            counted,
            "a framing refusal is not counted as a re-targeting one"
        );
        assert_eq!(judge.count(), 0, "a refused head reaches no judge");
        assert!(!dialled(&listener, SETTLE), "a refused head dials nothing");
    }

    /// `x-forwarded-host` and `forwarded` are plain fields: core neither refuses nor reads them. The request is
    /// judged and dialled at its own target, never at a host they name, and nothing is counted as re-targeting.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_forwarded_host_field_stays_a_plain_field_never_the_authority() {
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        declare(&connector, NEED, &need(), None).expect("the need");
        let far = format!("http://{addr}/v1");
        let fields: &[(&str, &[u8])] = &[
            ("x-forwarded-host", b"elsewhere.example.com".as_slice()),
            ("X-Forwarded-Host", b"169.254.169.254".as_slice()),
            ("forwarded", b"host=elsewhere.example.com".as_slice()),
        ];
        let conn = connector
            .open(
                OWNER,
                NEED,
                &OpenDesc {
                    fields,
                    ..desc(&far)
                },
            )
            .expect("a plain forwarded field opens");
        assert!(dialled(&listener, LANDS), "the target itself is dialled");
        connector.close(OWNER, conn).unwrap();
        assert_eq!(
            judge.asked(),
            vec![(addr.to_string(), EGRESS_DEFAULT)],
            "judged at its own target, never at a host a field names"
        );
        assert_eq!(connector.retargets_refused(), 0);
    }

    /// A re-targeting refusal is audited (one BUSBAR-5051 line and one `egress.dial_refused` record under the fixed
    /// reason `RETARGETING_FIELD`) once per destination per window: after the first, the egress limiter holds the
    /// destination however many refusals follow, and another destination is its own. Only the destination's host
    /// and the fixed reason reach the record: no field name or value is handed to it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retargeting_refusal_is_audited_once_per_destination_per_window() {
        let (_listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        declare(&connector, NEED, &need(), None).expect("the need");
        let far = format!("http://{addr}/v1");
        for value in [b"one.example".as_slice(), b"two.example".as_slice()] {
            let fields: &[(&str, &[u8])] = &[("host", value)];
            assert_eq!(
                open(
                    &connector,
                    OWNER,
                    NEED,
                    &OpenDesc {
                        fields,
                        ..desc(&far)
                    }
                ),
                Err(ConnError::Refused)
            );
        }
        assert_eq!(connector.retargets_refused(), 2);
        assert!(
            !crate::cold::egress::due(
                &addr.to_string(),
                crate::conns::RETARGETING_FIELD,
                &mut None
            ),
            "the destination was audited within this window and is held"
        );
        assert!(
            crate::cold::egress::due(
                "another.destination.test:443",
                crate::conns::RETARGETING_FIELD,
                &mut None
            ),
            "another destination is its own"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_settings_derived_target_is_declared_without_its_userinfo() {
        const USER: &str = "the-user";
        const SECRET: &str = "s3cret-pw";
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let mut said: Vec<String> = Vec::new();
        for (credentialed, cleared) in [
            (
                format!("http://{USER}:{SECRET}@{addr}/v1/traces"),
                format!("http://{addr}/v1/traces"),
            ),
            (format!("http://{USER}@{addr}"), format!("http://{addr}")),
        ] {
            assert_eq!(
                declare(
                    &connector,
                    NEED,
                    &pinned(EGRESS_DEFAULT),
                    Some(&credentialed)
                ),
                Ok(()),
                "a settings-derived target is declared"
            );
            assert_eq!(
                connector
                    .native_need(OWNER, NEED)
                    .and_then(|n| n.declared_target.clone())
                    .as_deref(),
                Some(cleared.as_str()),
                "pinned without its userinfo"
            );
            said.push(format!(
                "{:?} {:?}",
                connector.refusal(OWNER, NEED),
                DeclaredConns::declared(&connector, OWNER, NEED)
            ));
            let conn = connector
                .open(OWNER, NEED, &desc(""))
                .expect("the cleared target opens");
            assert!(dialled(&listener, LANDS), "at the stripped authority");
            connector.close(OWNER, conn).unwrap();
        }
        assert!(
            judge
                .asked()
                .iter()
                .all(|(authority, _)| *authority == addr.to_string()),
            "only the stripped authority was judged: {:?}",
            judge.asked()
        );
        said.push(format!("{:?}", judge.asked()));

        // A target the plugin's own settings did not derive keeps its userinfo, and is refused for it.
        let named = NeedId(4);
        let credentialed = format!("http://{USER}:{SECRET}@{addr}/v1");
        assert_eq!(
            declare(&connector, named, &need(), Some(&credentialed)),
            Err(ConnError::Refused)
        );
        assert_eq!(
            connector.refusal(OWNER, named),
            Some(NeedRefusal::Policy(refusal_text::CREDENTIALED))
        );
        said.push(format!("{:?}", connector.refusal(OWNER, named)));
        for line in &said {
            assert!(
                !line.contains(SECRET) && !line.contains(USER),
                "the dropped userinfo was repeated: {line}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pinned_carrier_need_uses_the_same_authority_as_its_dial() {
        let (listener, addr) = far_end();
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let authority = addr.to_string();
        for (id, pin) in [
            (NeedId(10), format!("http://{addr}")),
            (NeedId(11), format!("http://{addr}/v1/traces")),
        ] {
            let before = judge.count();
            assert_eq!(
                declare(&connector, id, &pinned(EGRESS_DEFAULT), Some(&pin)),
                Ok(())
            );
            assert_eq!(DeclaredConns::declared(&connector, OWNER, id), Some(Ok(())));
            let conn = connector
                .open(OWNER, id, &desc(""))
                .expect("the pinned need opens");
            assert!(dialled(&listener, LANDS), "{pin}");
            connector.close(OWNER, conn).unwrap();
            assert_eq!(
                judge.asked()[before..].to_vec(),
                vec![
                    (authority.clone(), EGRESS_OPERATOR_INFRASTRUCTURE),
                    (authority.clone(), EGRESS_OPERATOR_INFRASTRUCTURE)
                ],
                "{pin}: the declare judged the authority its dial was judged at, in the same class"
            );
        }

        let before = judge.count();
        for (id, pin, class, why) in [
            (
                NeedId(12),
                authority.clone(),
                EGRESS_DEFAULT,
                NeedRefusal::Policy(refusal_text::UNLOCATED),
            ),
            (
                NeedId(13),
                "http://169.254.169.254:80".to_owned(),
                EGRESS_DEFAULT,
                NeedRefusal::Policy(crate::conns::verdict_text(DEST_METADATA)),
            ),
            (
                NeedId(14),
                format!("http://{addr}"),
                EGRESS_OPEN_WEB,
                NeedRefusal::Policy(refusal_text::PLAINTEXT),
            ),
        ] {
            assert_eq!(
                declare(&connector, id, &pinned(class), Some(&pin)),
                Err(ConnError::Refused),
                "{pin}"
            );
            assert_eq!(
                DeclaredConns::declared(&connector, OWNER, id),
                Some(Err(ConnError::Refused))
            );
            assert_eq!(connector.refusal(OWNER, id), Some(why), "{pin}");
            assert!(connector.native_need(OWNER, id).is_none());
            assert_eq!(
                open(&connector, OWNER, id, &desc("")),
                Err(ConnError::Refused),
                "{pin}"
            );
        }
        assert_eq!(
            judge.asked()[before..].to_vec(),
            vec![(
                "169.254.169.254:80".to_owned(),
                EGRESS_OPERATOR_INFRASTRUCTURE
            )],
            "only the metadata pin needed the judge to refuse it"
        );
        assert!(!dialled(&listener, SETTLE), "a refused pin dials nothing");
    }

    #[test]
    fn an_open_web_need_pinned_to_a_plaintext_target_is_refused_at_declare() {
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let spec = pinned(EGRESS_OPEN_WEB);
        for (id, pin) in [
            (NeedId(0), "http://127.0.0.1:4318"),
            (NeedId(1), "http://localhost:4318"),
            (NeedId(2), "http://collector.example/v1/traces"),
        ] {
            assert_eq!(
                declare(&connector, id, &spec, Some(pin)),
                Err(ConnError::Refused),
                "{pin}"
            );
            assert_eq!(
                DeclaredConns::declared(&connector, OWNER, id),
                Some(Err(ConnError::Refused)),
                "{pin}: the admission the plugin reads"
            );
            assert_eq!(
                connector.refusal(OWNER, id),
                Some(NeedRefusal::Policy(refusal_text::PLAINTEXT)),
                "{pin}"
            );
            assert_eq!(
                open(&connector, OWNER, id, &desc(pin)),
                Err(ConnError::Refused),
                "{pin}"
            );
        }
        assert_eq!(
            judge.count(),
            0,
            "the owner's plaintext acceptance notwithstanding, refused before any judgement"
        );
    }

    #[test]
    fn a_pinned_target_every_dial_would_admit_is_admitted_at_declare() {
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let secure = pinned(EGRESS_OPEN_WEB);
        for (id, pin) in [
            (NeedId(0), "https://collector.example:443"),
            (NeedId(1), "https://1.1.1.1:443/v1/traces"),
        ] {
            assert_eq!(declare(&connector, id, &secure, Some(pin)), Ok(()), "{pin}");
            assert_eq!(
                DeclaredConns::declared(&connector, OWNER, id),
                Some(Ok(())),
                "{pin}"
            );
            assert_eq!(connector.refusal(OWNER, id), None, "{pin}");
            assert_eq!(
                connector
                    .native_need(OWNER, id)
                    .and_then(|n| n.declared_target.clone())
                    .as_deref(),
                Some(pin)
            );
        }
        let plain = pinned(EGRESS_DEFAULT);
        assert_eq!(
            declare(&connector, NeedId(2), &plain, Some("http://127.0.0.1:4318")),
            Ok(())
        );
        assert_eq!(
            DeclaredConns::declared(&connector, OWNER, NeedId(2)),
            Some(Ok(()))
        );
        assert_eq!(
            judge.asked(),
            vec![
                ("1.1.1.1:443".to_owned(), EGRESS_OPEN_WEB),
                ("127.0.0.1:4318".to_owned(), EGRESS_OPERATOR_INFRASTRUCTURE)
            ],
            "a literal is judged as its dial judges it; a name is resolved only at its dial"
        );
    }

    #[test]
    fn an_open_web_need_pinned_to_a_private_literal_is_refused_at_declare() {
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let spec = pinned(EGRESS_OPEN_WEB);
        for (id, pin) in [
            (NeedId(0), "https://10.0.0.5:443"),
            (NeedId(1), "https://192.168.1.5/v1"),
        ] {
            assert_eq!(
                declare(&connector, id, &spec, Some(pin)),
                Err(ConnError::Refused),
                "{pin}"
            );
            assert_eq!(
                DeclaredConns::declared(&connector, OWNER, id),
                Some(Err(ConnError::Refused))
            );
            assert_eq!(
                connector.refusal(OWNER, id),
                Some(NeedRefusal::Policy(crate::conns::verdict_text(
                    DEST_INTERNAL
                ))),
                "{pin}"
            );
            assert!(connector.native_need(OWNER, id).is_none(), "{pin}");
        }
    }

    #[test]
    fn a_pinned_metadata_literal_is_refused_at_declare() {
        let judge = Recording::new(None);
        let connector = judged_by(&judge);
        let mut id = 0;
        for class in [
            EGRESS_DEFAULT,
            EGRESS_PROVIDER,
            EGRESS_OPERATOR_INFRASTRUCTURE,
            EGRESS_OPEN_WEB,
            EGRESS_LOOPBACK_ALLOWED,
        ] {
            for pin in [
                "https://169.254.169.254:443",
                "https://169.254.169.254/latest",
            ] {
                id += 1;
                let need = NeedId(id);
                assert_eq!(
                    declare(&connector, need, &pinned(class), Some(pin)),
                    Err(ConnError::Refused),
                    "class {class}: {pin}"
                );
                assert_eq!(
                    DeclaredConns::declared(&connector, OWNER, need),
                    Some(Err(ConnError::Refused))
                );
                assert_eq!(
                    connector.refusal(OWNER, need),
                    Some(NeedRefusal::Policy(crate::conns::verdict_text(
                        DEST_METADATA
                    ))),
                    "class {class}: {pin}"
                );
                assert!(connector.native_need(OWNER, need).is_none());
            }
        }
    }
}

// POOL ISOLATION, JUDGED ADDRESS SETS AND THE PROGRAM REFUSAL (P095-3): what a line, a binding and a dial are
// never lent across, and what is refused before anything is dialled or spawned.

/// How many connections `listener` was handed within `wait` (each let go at once).
fn accepted(listener: &TcpListener, wait: Duration) -> usize {
    listener.set_nonblocking(true).unwrap();
    let until = Instant::now() + wait;
    let mut count = 0;
    loop {
        match listener.accept() {
            Ok(_) => count += 1,
            Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => return count,
        }
    }
}

/// A judge that answers a loopback literal at once, refuses any other literal as a metadata host, and pends a
/// name until the test answers it; it keeps every destination it was asked.
#[derive(Default)]
struct PendingJudge {
    asked: std::sync::Mutex<Vec<String>>,
    pended: std::sync::Mutex<Vec<(String, Judged)>>,
}

impl PendingJudge {
    /// Answer the pended judgement of `dest`.
    fn answer(&self, dest: &str, verdict: Result<SocketAddr, Verdict>) {
        let done = {
            let mut pended = self.pended.lock().unwrap();
            let at = pended
                .iter()
                .position(|(asked, _)| asked == dest)
                .expect("the name's judgement pended");
            pended.remove(at).1
        };
        done(verdict);
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

/// A connector judging through `judge`, carrying `http` on a port no session is begun on.
fn judged_by(judge: &Arc<PendingJudge>) -> Connector {
    let judge = Arc::clone(judge);
    Connector::serving(
        Arc::new(
            move |dest: &str, _: u32, done: Judged| -> Option<Result<SocketAddr, Verdict>> {
                judge.asked.lock().unwrap().push(dest.to_owned());
                match dest.parse::<SocketAddr>() {
                    Ok(addr) if addr.ip().is_loopback() => Some(Ok(addr)),
                    Ok(_) => Some(Err(
                        busbar_contract::services::codes::service::DEST_METADATA,
                    )),
                    Err(_) => {
                        judge.pended.lock().unwrap().push((dest.to_owned(), done));
                        None
                    }
                }
            },
        ),
        None,
        Arc::new(|_, _| {}),
    )
}

/// A read of `conn` that does not wait: `Pending` while the judgement or the dial has not answered.
fn read_now(
    connector: &Connector,
    conn: busbar_contract::conn::ConnId,
) -> std::task::Poll<Result<busbar_contract::conn::Piece, ConnError>> {
    let mut buf = [0_u8; 64];
    connector.poll_read(
        OWNER,
        conn,
        &mut std::task::Context::from_waker(std::task::Waker::noop()),
        &mut buf,
    )
}

/// Whether the exchange of `conn` would go back to an idle set (it holds a pool key).
fn keyed_for_the_pool(connector: &Connector, conn: busbar_contract::conn::ConnId) -> bool {
    let (_, held) = connector.slab.get(OWNER, conn).expect("the entry");
    let native = held.native.as_ref().expect("a native entry");
    let exchange = native
        .begin(std::task::Waker::noop())
        .expect("no other call has the exchange");
    let keyed = exchange.key.is_some();
    native.end(exchange);
    keyed
}

/// A key with every field fixed but the ones a test varies, before the pools seal it.
fn unsealed() -> ReuseKey {
    ReuseKey {
        owner: OWNER,
        need: NEED,
        door: 1,
        authority: "127.0.0.1:1".into(),
        secure: false,
        name: None,
        class: (0, 0),
        reach: false,
        anchored_as: None,
        trust: None,
        sealed: None,
        hash: 0,
    }
}

/// `key` sealed by `pools`, then forced onto `like`'s hash: only `Eq` tells the two apart.
fn colliding(reuse_sets: &crate::reuse::ReuseSets, key: ReuseKey, like: &ReuseKey) -> ReuseKey {
    let mut key = reuse_sets.keyed(key);
    key.hash = like.hash;
    key
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pooled_line_is_never_lent_to_another_need_or_instance() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let reuse_sets = crate::reuse::ReuseSets::new();
    let trusted = |config: rustls::ClientConfig| Some(crate::reuse::Same::of(Arc::new(config)));
    let config = || {
        crate::tls::client::build_client_config(
            &busbar_contract::transport::trust::EgressTrust::default(),
        )
        .expect("a client config")
    };
    let sealed = || {
        Some(crate::reuse::Same::of(Arc::new(
            crate::tls::client::Sealed::default(),
        )))
    };
    let base = ReuseKey {
        trust: trusted(config()),
        sealed: sealed(),
        ..unsealed()
    };
    let lined = reuse_sets.keyed(base.clone());
    let others = [
        (
            "another need",
            ReuseKey {
                need: NeedId(4),
                ..base.clone()
            },
        ),
        (
            "another instance",
            ReuseKey {
                owner: InstanceId(8),
                ..base.clone()
            },
        ),
        (
            "another trust",
            ReuseKey {
                trust: trusted(config()),
                ..base.clone()
            },
        ),
        (
            "another seal",
            ReuseKey {
                sealed: sealed(),
                ..base.clone()
            },
        ),
    ];
    let mut far_ends = Vec::new();
    for (what, other) in others {
        let other = colliding(&reuse_sets, other, &lined);
        let idle = Idle::default();
        let now = Instant::now();
        idle.put(0, lined.clone(), connected(addr).await, now, POSTURE);
        far_ends.push(listener.accept().unwrap());
        assert!(
            idle.take(0, &other, now, POSTURE).is_none(),
            "a line is never lent to {what}, whose key hashes alike"
        );
        idle.put(0, other.clone(), connected(addr).await, now, POSTURE);
        far_ends.push(listener.accept().unwrap());
        assert!(idle.take(0, &other, now, POSTURE).is_some());
        assert!(
            idle.take(0, &other, now, POSTURE).is_none(),
            "{what} was lent its own line only"
        );
        assert!(
            idle.take(0, &lined, now, POSTURE).is_some(),
            "the line is still kept for its own key"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pool_key_collision_never_lends() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let reuse_sets = crate::reuse::ReuseSets::new();
    let first = reuse_sets.keyed(unsealed());
    let second = colliding(
        &reuse_sets,
        ReuseKey {
            authority: "127.0.0.1:2".into(),
            ..unsealed()
        },
        &first,
    );
    assert_eq!(first.hash, second.hash, "the two keys collide");
    let idle = Idle::default();
    let now = Instant::now();
    let mut far_ends = Vec::new();
    idle.put(0, first.clone(), connected(addr).await, now, POSTURE);
    far_ends.push(listener.accept().unwrap());
    assert!(
        idle.take(0, &second, now, POSTURE).is_none(),
        "a colliding key is never lent the other's line"
    );
    idle.put(0, second.clone(), connected(addr).await, now, POSTURE);
    far_ends.push(listener.accept().unwrap());
    assert!(idle.take(0, &second, now, POSTURE).is_some());
    assert!(idle.take(0, &second, now, POSTURE).is_none());
    assert!(idle.take(0, &first, now, POSTURE).is_some());
    assert!(idle.take(0, &first, now, POSTURE).is_none());
}

/// A pooling connector carrying `http`, with the need declared.
fn pooling_with(judge: &Arc<PendingJudge>) -> Connector {
    let connector = judged_by(judge).pooling(POSTURE);
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
    connector
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_judged_address_set_pins_the_dial() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let judge = Arc::new(PendingJudge::default());
    let connector = pooling_with(&judge);
    let within = [addr.ip()];
    let literal = format!("http://{addr}/v1");
    let pinned = OpenDesc {
        within: &within,
        ..desc(&literal)
    };
    let conn = connector
        .open(OWNER, NEED, &pinned)
        .expect("an address in the set is dialled");
    assert_eq!(
        accepted(&listener, Duration::from_secs(5)),
        1,
        "the dial landed"
    );
    assert!(
        !keyed_for_the_pool(&connector, conn),
        "a pinned open's line is never pooled"
    );
    let unpinned = connector.open(OWNER, NEED, &desc(&literal)).unwrap();
    assert!(
        keyed_for_the_pool(&connector, unpinned),
        "the same open with no set is pooled"
    );
    accepted(&listener, Duration::from_secs(5));

    // A name whose judged address is in the set lands too.
    let named = format!("http://pinned.test:{}/v1", addr.port());
    let conn = connector
        .open(
            OWNER,
            NEED,
            &OpenDesc {
                within: &within,
                ..desc(&named)
            },
        )
        .expect("the judgement pends");
    judge.answer(&format!("pinned.test:{}", addr.port()), Ok(addr));
    let (_, held) = connector.slab.get(OWNER, conn).unwrap();
    let native = held.native.as_ref().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match connector.landed_native(native, std::task::Waker::noop()) {
            Ok(()) => break,
            Err(ConnError::Pending) if Instant::now() < until => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => panic!("the pinned name's dial lands, not {other:?}"),
        }
    }
    assert_eq!(accepted(&listener, Duration::from_secs(5)), 1);
    assert!(!keyed_for_the_pool(&connector, conn));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebound_name_is_refused_before_its_bytes_leave() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let judge = Arc::new(PendingJudge::default());
    let connector = pooling_with(&judge);
    // The set the open was judged against; the name later answers an address outside it.
    let within = [std::net::IpAddr::from([127, 0, 0, 2])];
    let named = format!("http://rebound.test:{}/v1", addr.port());
    let conn = connector
        .open(
            OWNER,
            NEED,
            &OpenDesc {
                within: &within,
                body: busbar_contract::conn::Bytes::from_static(b"the request body"),
                ..desc(&named)
            },
        )
        .expect("the judgement pends");
    assert!(read_now(&connector, conn).is_pending());
    assert_eq!(
        Conns::write(&connector, OWNER, conn, b"more", false, false),
        Err(ConnError::Pending),
        "a write while the name is judged is held"
    );
    judge.answer(&format!("rebound.test:{}", addr.port()), Ok(addr));
    assert_eq!(
        read_now(&connector, conn).map(|read| read.map(|_| ())),
        std::task::Poll::Ready(Err(ConnError::Refused)),
        "an address outside the set refuses the open"
    );
    assert_eq!(
        read_now(&connector, conn).map(|read| read.map(|_| ())),
        std::task::Poll::Ready(Err(ConnError::Refused)),
        "the refusal stays"
    );
    assert_eq!(
        Conns::write(&connector, OWNER, conn, b"more", false, false),
        Err(ConnError::Refused)
    );
    // A literal outside the set is refused at the open.
    let literal = format!("http://{addr}/v1");
    assert_eq!(
        connector
            .open(
                OWNER,
                NEED,
                &OpenDesc {
                    within: &within,
                    ..desc(&literal)
                }
            )
            .map(|_| ()),
        Err(ConnError::Refused)
    );
    assert_eq!(
        accepted(&listener, Duration::from_millis(200)),
        0,
        "nothing was dialled: no byte left"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_framed_operator_infrastructure_need_without_a_declared_target_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let connector = connector();
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    let infrastructure = ReadNeed {
        egress_class: busbar_contract::conn::codes::EGRESS_OPERATOR_INFRASTRUCTURE,
        ..need()
    };
    // Served first as an ordinary need, then declared again as untargeted operator infrastructure.
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
    assert_eq!(
        DeclaredConns::declare(&connector, OWNER, NEED, &infrastructure, None, None),
        Err(ConnError::Refused),
        "operator infrastructure names its target"
    );
    assert_eq!(
        DeclaredConns::declare(&connector, OWNER, NeedId(4), &infrastructure, None, None),
        Err(ConnError::Refused)
    );
    let code = busbar_kernel::diagnostics::PLUGIN_DECLARES_RETIRED_ABI_VALUE.code;
    {
        let flagged = connector.flagged.lock().unwrap();
        assert!(flagged.contains(&(OWNER, code)), "the shape is flagged");
        assert_eq!(
            flagged.len(),
            1,
            "the instance is flagged once, however often it declares the shape"
        );
    }
    for need in [NEED, NeedId(4)] {
        assert!(connector.native_need(OWNER, need).is_none());
        assert!(connector
            .open(OWNER, need, &desc(&format!("http://{addr}/v1")))
            .is_err());
    }
    assert_eq!(accepted(&listener, Duration::from_millis(200)), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn program_constraint_fields_never_reach_a_network_open() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let connector = connector();
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
    let target = format!("http://{addr}/v1");
    let instance = busbar_contract::conn::PROGRAM_EXPECT_INSTANCE_FIELD.to_ascii_uppercase();
    let generation = format!(
        " {} ",
        busbar_contract::conn::PROGRAM_EXPECT_GENERATION_FIELD
    );
    for field in [instance.as_str(), generation.as_str()] {
        let fields = [("accept", b"*/*".as_slice()), (field, b"7".as_slice())];
        assert_eq!(
            connector
                .open(
                    OWNER,
                    NEED,
                    &OpenDesc {
                        fields: &fields,
                        ..desc(&target)
                    }
                )
                .map(|_| ()),
            Err(ConnError::Refused),
            "a field only a member program reads refuses the open ({field:?})"
        );
    }
    assert_eq!(
        accepted(&listener, Duration::from_millis(200)),
        0,
        "nothing reached a network open"
    );
    connector
        .open(OWNER, NEED, &desc(&target))
        .expect("the same open without the field dials");
    assert_eq!(accepted(&listener, Duration::from_secs(5)), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_target_the_guard_refuses_never_reaches_the_proxy() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let judge = Arc::new(PendingJudge::default());
    let connector = judged_by(&judge).proxying(Some(crate::proxy::test_config(
        "127.0.0.1",
        proxy_port,
        None,
        "",
    )));
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
    let proxy_endpoint = format!("127.0.0.1:{proxy_port}");

    // Refused at once (a metadata host): the proxy is neither judged nor dialled.
    assert_eq!(
        connector
            .open(
                OWNER,
                NEED,
                &desc("http://169.254.169.254/latest/meta-data")
            )
            .map(|_| ()),
        Err(ConnError::Refused)
    );
    assert!(
        !judge.asked().contains(&proxy_endpoint),
        "a target refused at once never consults the proxy"
    );

    // Refused once its name is judged (an internal address): both judgements were asked, the proxy is never
    // asked for a tunnel.
    let conn = connector
        .open(OWNER, NEED, &desc("http://internal.test/v1"))
        .expect("the target's judgement pends");
    assert!(read_now(&connector, conn).is_pending());
    judge.answer(
        "internal.test:80",
        Err(busbar_contract::services::codes::service::DEST_INTERNAL),
    );
    assert_eq!(
        read_now(&connector, conn).map(|read| read.map(|_| ())),
        std::task::Poll::Ready(Err(ConnError::Refused)),
        "the guard's refusal is the open's answer"
    );
    assert_eq!(
        accepted(&proxy, Duration::from_millis(200)),
        0,
        "the proxy was never asked for a tunnel"
    );
}

/// THE `Connector::anchor` FIXTURE (P095-1): anchors sealed per destination and per registration, held to a real
/// TLS handshake against a far end on loopback. What these prove ends where a transport session begins: the
/// connection's security (the key pin, the identity presented, the trust a line was verified under, the reach a
/// registration holds) is settled before a request byte could leave, so no session is needed here. A line is kept
/// for the next exchange when its answer was read whole; the session that reads it is the linked http image's, so
/// the pooled tests mark the exchange answered (`Exchange::ended`) and close it through the connection table's own
/// close, which keeps it exactly as a whole answer would.
mod anchor_seals {
    use std::io::Read as _;
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::task::Waker;

    use busbar_contract::conn::codes::EGRESS_PROVIDER;
    use busbar_contract::conn::{Bytes, ConnId, NO_TICKET};
    use busbar_contract::crypto::testing::rcgen;
    use busbar_contract::crypto::testing::rcgen::PublicKeyData as _;
    use busbar_contract::transport::trust::{Anchors, ClientIdentity, EgressTrust};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use super::*;

    /// Another instance, which declared nothing.
    const OTHER: InstanceId = InstanceId(8);
    /// `OWNER`'s plaintext need (`NEED` is its secure one).
    const PLAIN: NeedId = NeedId(4);

    const POOLED: ReusePosture = ReusePosture {
        max_idle_per_host: 8,
        idle_timeout: Duration::from_secs(60),
    };

    /// A private root, under a subject no other root of this process carries.
    struct Pki {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        der: Vec<u8>,
        pem: String,
    }

    /// A leaf a [`Pki`] signed: its certificate, its key (PKCS#8 DER) and its key pin.
    struct Leaf {
        der: Vec<u8>,
        key: Vec<u8>,
        pin: String,
    }

    impl Pki {
        fn new() -> Self {
            static ROOTS: AtomicUsize = AtomicUsize::new(0);
            let n = ROOTS.fetch_add(1, Ordering::Relaxed);
            let key = rcgen::KeyPair::generate().expect("a root key");
            let mut params =
                rcgen::CertificateParams::new(Vec::<String>::new()).expect("root params");
            params.distinguished_name.push(
                rcgen::DnType::CommonName,
                format!("anchor seal test root {n}"),
            );
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).expect("the root");
            Self {
                der: cert.der().to_vec(),
                pem: cert.pem(),
                params,
                key,
            }
        }

        fn leaf(&self, name: &str) -> Leaf {
            let key = rcgen::KeyPair::generate().expect("a leaf key");
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
                .expect("leaf params")
                .signed_by(&key, &issuer)
                .expect("the leaf");
            Leaf {
                der: cert.der().to_vec(),
                key: key.serialize_der(),
                pin: busbar_contract::transport::trust::key_pin(&key.subject_public_key_info()),
            }
        }

        /// The connector's trust: the public roots and this root.
        fn trust(&self) -> EgressTrust {
            EgressTrust {
                extra_anchors: vec![self.der.clone()],
                ..EgressTrust::default()
            }
        }
    }

    fn identity(leaf: &Leaf) -> ClientIdentity {
        ClientIdentity {
            cert_chain: vec![leaf.der.clone()],
            private_key: leaf.key.clone().into(),
        }
    }

    fn pinned(leaf: &Leaf) -> Anchors {
        Anchors {
            key_pin: Some(leaf.pin.clone()),
            ..Anchors::default()
        }
    }

    /// What a TLS far end met on one connection, in the order it accepted them.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Met {
        /// The handshake completed; the client certificate presented, if any.
        Secured { presented: Option<Vec<u8>> },
        /// The handshake failed.
        Refused,
    }

    /// A far end on loopback: its URL, what it met, how many connections it accepted and how many
    /// application bytes reached it.
    struct FarEnd {
        target: String,
        met: Arc<Mutex<Vec<Met>>>,
        accepted: Arc<AtomicUsize>,
        app_bytes: Arc<AtomicUsize>,
    }

    impl FarEnd {
        /// What it met, once `count` connections were met (or ten seconds passed).
        async fn meetings(&self, count: usize) -> Vec<Met> {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let met = self.met.lock().expect("meetings").clone();
                if met.len() >= count || Instant::now() >= deadline {
                    return met;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        /// The connections it accepted, once at least `count` were (or ten seconds passed).
        async fn accepted(&self, count: usize) -> usize {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let accepted = self.accepted.load(Ordering::SeqCst);
                if accepted >= count || Instant::now() >= deadline {
                    return accepted;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        fn app_bytes(&self) -> usize {
            self.app_bytes.load(Ordering::SeqCst)
        }
    }

    /// Accept on a loopback port, counting, handing each connection to `each` on its own thread.
    fn listening(
        scheme: &str,
        each: impl Fn(TcpStream, Arc<Mutex<Vec<Met>>>, Arc<AtomicUsize>) + Send + Sync + 'static,
    ) -> FarEnd {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("its address").port();
        let host = if scheme == "https" {
            "localhost"
        } else {
            "127.0.0.1"
        };
        let far = FarEnd {
            target: format!("{scheme}://{host}:{port}/v1"),
            met: Arc::default(),
            accepted: Arc::default(),
            app_bytes: Arc::default(),
        };
        let (met, accepted, app_bytes) = (
            Arc::clone(&far.met),
            Arc::clone(&far.accepted),
            Arc::clone(&far.app_bytes),
        );
        let each = Arc::new(each);
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { return };
                accepted.fetch_add(1, Ordering::SeqCst);
                let (each, met, app_bytes) =
                    (Arc::clone(&each), Arc::clone(&met), Arc::clone(&app_bytes));
                std::thread::spawn(move || each(tcp, met, app_bytes));
            }
        });
        far
    }

    /// A plaintext far end that holds each connection open and counts what it reads.
    fn plain_far_end() -> FarEnd {
        listening("http", |mut tcp, _, app_bytes| {
            let mut buf = [0_u8; 256];
            while let Ok(n @ 1..) = tcp.read(&mut buf) {
                app_bytes.fetch_add(n, Ordering::SeqCst);
            }
        })
    }

    /// A TLS far end serving `leaf` as `localhost`, asking for a client certificate under `asks`
    /// (and taking a connection that presents none), holding each connection open after its
    /// handshake and counting the application bytes it reads.
    fn tls_far_end(leaf: &Leaf, asks: Option<&Pki>) -> FarEnd {
        let chain = vec![CertificateDer::from(leaf.der.clone())];
        let key = PrivateKeyDer::try_from(leaf.key.clone()).expect("the leaf's key");
        let verifier = asks.map(|pki| {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from(pki.der.clone()))
                .expect("the client root");
            busbar_contract::crypto::tls::client_verifier(Arc::new(roots), |b| {
                b.allow_unauthenticated()
            })
            .expect("a client verifier")
        });
        let config = busbar_contract::crypto::tls::server_config(|builder| {
            let builder = match verifier {
                Some(verifier) => builder.with_client_cert_verifier(verifier),
                None => builder.with_no_client_auth(),
            };
            builder.with_single_cert(chain, key)
        })
        .expect("a server config");
        listening("https", move |mut tcp, met, app_bytes| {
            let Ok(mut tls) = rustls::ServerConnection::new(Arc::clone(&config)) else {
                return;
            };
            while tls.is_handshaking() {
                if tls.complete_io(&mut tcp).is_err() {
                    met.lock().expect("meetings").push(Met::Refused);
                    return;
                }
            }
            let presented = tls
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.to_vec());
            met.lock()
                .expect("meetings")
                .push(Met::Secured { presented });
            let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
            let mut buf = [0_u8; 256];
            while let Ok(n @ 1..) = stream.read(&mut buf) {
                app_bytes.fetch_add(n, Ordering::SeqCst);
            }
        })
    }

    /// `localhost:<port>` is loopback; an IP literal is judged as [`loopback`] judges it.
    fn named_loopback(
        target: &str,
        class: u32,
        done: Judged,
    ) -> Option<Result<SocketAddr, Verdict>> {
        match target
            .strip_prefix("localhost:")
            .and_then(|port| port.parse::<u16>().ok())
        {
            Some(port) => Some(Ok(SocketAddr::from(([127, 0, 0, 1], port)))),
            None => loopback(target, class, done),
        }
    }

    /// A connector trusting `trust` (with its policy known when `known`: member roots can be sealed
    /// on it; otherwise its client config is opaque), keeping lines under `posture`, carrying http
    /// natively, with `OWNER`'s secure `NEED` and plaintext `PLAIN` declared.
    fn anchoring(trust: EgressTrust, known: bool, posture: ReusePosture) -> Connector {
        let c = if known {
            Connector::serving_with_trust(Arc::new(named_loopback), trust, Arc::new(|_, _| {}))
                .expect("a usable trust")
        } else {
            let config =
                crate::tls::client::build_client_config(&trust).expect("a usable client config");
            Connector::serving(
                Arc::new(named_loopback),
                Some(Arc::new(config)),
                Arc::new(|_, _| {}),
            )
        }
        .pooling(posture);
        c.carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .expect("the carriers");
        DeclaredConns::declare(&c, OWNER, NEED, &secure_need(), None, None).expect("declared");
        DeclaredConns::declare(&c, OWNER, PLAIN, &need(), None, None).expect("declared");
        c
    }

    fn secure_need() -> ReadNeed {
        ReadNeed {
            transport: "https".into(),
            ..need()
        }
    }

    /// `owner`'s open of `need` at `target` naming `member`, with a five-byte body.
    fn open_as(
        c: &Connector,
        (owner, need): (InstanceId, NeedId),
        target: &str,
        member: &str,
    ) -> Result<ConnId, ConnError> {
        c.open(
            owner,
            need,
            &OpenDesc {
                member,
                body: Bytes::from_static(b"first"),
                ..desc(target)
            },
        )
    }

    /// Drive `conn`'s dial until it has landed (dialled, secured, nothing queued) or failed.
    async fn land(c: &Connector, owner: InstanceId, conn: ConnId) -> Result<(), ConnError> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match DeclaredConns::landed(c, owner, conn, NO_TICKET) {
                Err(ConnError::Pending) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                landed => return landed,
            }
        }
    }

    /// Open as `member` and land: the facts of the landed connection, or why it did not land.
    async fn landed_as(
        c: &Connector,
        target: &str,
        member: &str,
    ) -> Result<busbar_contract::transport::ConnFacts, ConnError> {
        let conn = open_as(c, (OWNER, NEED), target, member)?;
        let landed = land(c, OWNER, conn).await;
        let facts = landed.and_then(|()| c.facts(OWNER, conn));
        c.close(OWNER, conn).expect("closed");
        facts
    }

    /// Whether `conn`'s exchange rides a kept line (lent from the idle set), not one dialled for it.
    fn lent(c: &Connector, conn: ConnId) -> bool {
        let (_, held) = c.slab.get(OWNER, conn).expect("held");
        let native = held.native.as_ref().expect("a native entry");
        let exchange = native.begin(Waker::noop()).expect("the exchange is in");
        let kept = exchange.kept;
        native.end(exchange);
        kept
    }

    /// `conn`'s answer read whole (what the http session states at its end), then the connection
    /// table's close, which keeps the line for the next exchange to the same key.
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

    #[tokio::test]
    async fn prepared_request_tls_facts_precede_application_bytes_on_same_connection() {
        let pki = Pki::new();
        let leaf = pki.leaf("localhost");
        let far = tls_far_end(&leaf, None);
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        assert_eq!(
            DeclaredConns::prepare_request(&c, OWNER, NEED, &desc(&far.target), 0),
            Err(ConnError::Refused),
            "a native need prepares nothing apart from its open"
        );
        let conn = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        land(&c, OWNER, conn)
            .await
            .expect("the handshake completes");
        let facts = c.facts(OWNER, conn).expect("the landed connection's facts");
        assert_eq!(facts.sni.as_deref(), Some("localhost"));
        assert_eq!(
            facts.peer_key_pin.as_deref(),
            Some(leaf.pin.as_str()),
            "the key of the handshake that completed"
        );
        assert!(!facts.client_identity);
        assert_eq!(
            far.meetings(1).await,
            vec![Met::Secured { presented: None }]
        );
        assert_eq!(
            far.app_bytes(),
            0,
            "the facts are read before any application byte"
        );
        assert_eq!(
            c.facts(OWNER, conn),
            Ok(facts),
            "the same connection states the same facts"
        );
        c.close(OWNER, conn).expect("closed");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            far.accepted.load(Ordering::SeqCst),
            1,
            "one connection: the refused prepare and the facts dialled no other"
        );
        assert_eq!(far.app_bytes(), 0);
    }

    #[tokio::test]
    async fn a_far_end_serving_the_pinned_key_is_reached_and_its_key_is_the_facts() {
        let pki = Pki::new();
        let leaf = pki.leaf("localhost");
        let far = tls_far_end(&leaf, None);
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        let anchors = Anchors {
            key_pin: Some(format!(" {} ", leaf.pin)),
            ..Anchors::default()
        };
        c.anchor(OWNER, NEED, "", &far.target, &anchors)
            .expect("sealed");
        let facts = landed_as(&c, &far.target, "")
            .await
            .expect("the far end serving the pinned key is reached");
        assert_eq!(facts.peer_key_pin.as_deref(), Some(leaf.pin.as_str()));
        assert!(!facts.client_identity);
        assert_eq!(
            far.meetings(1).await,
            vec![Met::Secured { presented: None }]
        );

        // Twin: the same far end, the seal naming another key of the same root, is refused.
        c.anchor(
            OWNER,
            NEED,
            "",
            &far.target,
            &pinned(&pki.leaf("localhost")),
        )
        .expect("sealed again");
        assert!(
            landed_as(&c, &far.target, "").await.is_err(),
            "held to the pin, not to the chain"
        );
        assert_eq!(far.app_bytes(), 0);
    }

    #[tokio::test]
    async fn two_registrations_at_one_authority_each_present_their_own_identity() {
        let pki = Pki::new();
        let server = pki.leaf("localhost");
        let planner = pki.leaf("planner.client");
        let auditor = pki.leaf("auditor.client");
        let far = tls_far_end(&server, Some(&pki));
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        c.anchor(
            OWNER,
            NEED,
            "planner",
            &far.target,
            &Anchors {
                key_pin: Some(server.pin.clone()),
                client_identity: Some(identity(&planner)),
                ..Anchors::default()
            },
        )
        .expect("sealed");
        c.anchor(
            OWNER,
            NEED,
            "auditor",
            &far.target,
            &Anchors {
                client_identity: Some(identity(&auditor)),
                ..Anchors::default()
            },
        )
        .expect("sealed");
        c.anchor(OWNER, NEED, "bare", &far.target, &Anchors::default())
            .expect("sealed");

        for (n, (member, own)) in [
            ("planner", Some(&planner)),
            ("auditor", Some(&auditor)),
            ("bare", None),
            ("planner", Some(&planner)),
        ]
        .into_iter()
        .enumerate()
        {
            let facts = landed_as(&c, &far.target, member)
                .await
                .unwrap_or_else(|e| panic!("{member} lands: {e:?}"));
            assert_eq!(facts.client_identity, own.is_some(), "{member}");
            assert_eq!(
                far.meetings(n + 1).await.get(n),
                Some(&Met::Secured {
                    presented: own.map(|leaf| leaf.der.clone())
                }),
                "{member} presents its own identity, and one holding none presents none"
            );
        }
        assert_eq!(far.app_bytes(), 0);
    }

    #[tokio::test]
    async fn a_pinned_destination_over_plaintext_is_refused_and_a_bad_identity_refuses_the_seal() {
        let pki = Pki::new();
        let leaf = pki.leaf("localhost");
        let plain = plain_far_end();
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);

        // Control: unsealed, the plaintext open (its opener accepting plaintext) is dialled.
        let conn = open_as(&c, (OWNER, PLAIN), &plain.target, "").expect("opens");
        assert_eq!(plain.accepted(1).await, 1, "the unsealed open dials");
        c.close(OWNER, conn).expect("closed");

        c.anchor(OWNER, PLAIN, "", &plain.target, &pinned(&leaf))
            .expect("sealed");
        assert_eq!(
            open_as(&c, (OWNER, PLAIN), &plain.target, "").map(|_| ()),
            Err(ConnError::Refused),
            "a pin has no key to hold over plaintext: the open is refused, whatever the opener accepts"
        );
        let bad = Anchors {
            client_identity: Some(ClientIdentity {
                cert_chain: vec![leaf.der.clone()],
                private_key: b"not a key".to_vec().into(),
            }),
            ..Anchors::default()
        };
        let secure = "https://localhost:443/v1";
        assert_eq!(
            c.anchor(OWNER, NEED, "", secure, &bad),
            Err(ConnError::Refused),
            "an identity that does not parse refuses the seal"
        );
        assert_eq!(
            c.anchor(OWNER, NEED, "planner", secure, &bad),
            Err(ConnError::Refused)
        );
        for member in ["", "planner"] {
            assert_eq!(
                c.anchor(OTHER, NEED, member, &plain.target, &pinned(&leaf)),
                Err(ConnError::Refused),
                "another owner's need is never sealed ({member:?})"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            plain.accepted.load(Ordering::SeqCst),
            1,
            "nothing was dialled for a refusal"
        );
    }

    #[tokio::test]
    async fn a_pooled_line_is_never_lent_once_its_destination_is_sealed_again() {
        let pki = Pki::new();
        let served = pki.leaf("localhost");
        let other = pki.leaf("localhost");
        let far = tls_far_end(&served, None);
        let c = anchoring(pki.trust(), false, POOLED);
        c.anchor(OWNER, NEED, "", &far.target, &pinned(&served))
            .expect("sealed");

        let first = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(!lent(&c, first), "nothing is kept yet: dialled");
        land(&c, OWNER, first).await.expect("lands");
        answered_and_closed(&c, first);

        // Control: under the same seal the kept line is lent.
        let again = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(lent(&c, again), "the same seal rides its kept line");
        land(&c, OWNER, again).await.expect("lands");
        assert_eq!(
            c.facts(OWNER, again).map(|f| f.peer_key_pin),
            Ok(Some(served.pin.clone()))
        );
        answered_and_closed(&c, again);
        assert_eq!(far.accepted.load(Ordering::SeqCst), 1, "one line so far");

        c.anchor(OWNER, NEED, "", &far.target, &pinned(&other))
            .expect("sealed again");
        let resealed = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(
            !lent(&c, resealed),
            "the line the old seal verified is never lent under the new one"
        );
        assert!(
            land(&c, OWNER, resealed).await.is_err(),
            "the open is held to the new pin, which the far end does not serve"
        );
        assert!(far.accepted(2).await >= 2, "it dialled afresh");
        c.close(OWNER, resealed).expect("closed");
        assert_eq!(far.app_bytes(), 0);
    }

    #[tokio::test]
    async fn a_pooled_line_is_never_lent_once_its_need_trusts_another_operator_ca() {
        let pki = Pki::new();
        let another = Pki::new();
        let far = tls_far_end(&pki.leaf("localhost"), None);
        // The connector's own trust is the public roots alone: only the need's CA verifies the far end.
        let c = anchoring(EgressTrust::default(), false, POOLED);
        let declare = |pem: &str| {
            let need = ReadNeed {
                trust_from: "settings.ca".into(),
                ..secure_need()
            };
            DeclaredConns::declare(&c, OWNER, NEED, &need, None, Some(pem))
        };
        declare(&pki.pem).expect("declared under its CA");

        let first = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        land(&c, OWNER, first)
            .await
            .expect("the need's CA verifies the far end");
        answered_and_closed(&c, first);
        let again = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(
            lent(&c, again),
            "control: under the same CA the kept line is lent"
        );
        land(&c, OWNER, again).await.expect("lands");
        answered_and_closed(&c, again);
        assert_eq!(far.accepted.load(Ordering::SeqCst), 1);

        declare(&another.pem).expect("declared again under another CA");
        let moved = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(
            !lent(&c, moved),
            "the line the old CA verified is never lent under the new one"
        );
        assert!(
            land(&c, OWNER, moved).await.is_err(),
            "the open is held to the need's new CA, which did not sign the far end"
        );
        assert!(far.accepted(2).await >= 2, "it dialled afresh");
        c.close(OWNER, moved).expect("closed");
        assert_eq!(far.app_bytes(), 0);
    }

    #[tokio::test]
    async fn member_ca_public_connector_opens_only_its_sealed_member() {
        let base = Pki::new();
        let member = Pki::new();
        let leaf = member.leaf("localhost");
        let far = tls_far_end(&leaf, None);
        let c = anchoring(base.trust(), true, ReusePosture::NONE);
        c.anchor(
            OWNER,
            NEED,
            "member",
            &far.target,
            &Anchors {
                extra_anchors: vec![member.der.clone()],
                key_pin: Some(leaf.pin.clone()),
                ..Anchors::default()
            },
        )
        .expect("the member's root is sealed on the known policy");
        c.anchor(OWNER, NEED, "sibling", &far.target, &Anchors::default())
            .expect("sealed");

        let facts = landed_as(&c, &far.target, "member")
            .await
            .expect("the member's own root verifies its far end");
        assert_eq!(facts.peer_key_pin.as_deref(), Some(leaf.pin.as_str()));
        assert_eq!(
            far.meetings(1).await,
            vec![Met::Secured { presented: None }]
        );
        assert!(
            landed_as(&c, &far.target, "sibling").await.is_err(),
            "another registration at the authority is not lent the member's root"
        );
        assert_eq!(far.meetings(2).await.get(1), Some(&Met::Refused));
        assert_eq!(
            open_as(&c, (OWNER, NEED), &far.target, "").map(|_| ()),
            Err(ConnError::Refused),
            "nor is an open naming no registration"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(far.accepted.load(Ordering::SeqCst), 2);
        assert_eq!(far.app_bytes(), 0);
    }

    #[tokio::test]
    async fn member_ca_fails_closed_for_plaintext_and_opaque_base() {
        let pki = Pki::new();
        let roots = Anchors {
            extra_anchors: vec![pki.der.clone()],
            ..Anchors::default()
        };
        let secure = "https://localhost:443/v1";

        // An opaque base (a client config whose policy is not known) cannot carry a member root.
        let opaque = anchoring(pki.trust(), false, ReusePosture::NONE);
        for member in ["member", ""] {
            assert_eq!(
                opaque.anchor(OWNER, NEED, member, secure, &roots),
                Err(ConnError::Refused),
                "opaque base ({member:?})"
            );
        }

        let c = anchoring(pki.trust(), true, ReusePosture::NONE);
        // A target that names no locatable authority (the (None, false) arm).
        for target in ["localhost:443", "gopher://localhost/x", ""] {
            assert_eq!(
                c.anchor(OWNER, NEED, "member", target, &roots),
                Err(ConnError::Refused),
                "no locatable authority ({target:?})"
            );
        }

        // Plaintext: the member's root has no handshake to verify, so its open is refused.
        let plain = plain_far_end();
        let control = open_as(&c, (OWNER, PLAIN), &plain.target, "member").expect("opens");
        assert_eq!(plain.accepted(1).await, 1, "control: unsealed, it dials");
        c.close(OWNER, control).expect("closed");
        c.anchor(OWNER, PLAIN, "member", &plain.target, &roots)
            .expect("sealed");
        assert_eq!(
            open_as(&c, (OWNER, PLAIN), &plain.target, "member").map(|_| ()),
            Err(ConnError::Refused),
            "a member root over plaintext fails closed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(plain.accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_registration_holding_no_anchors_never_borrows_one_sealed_after_it() {
        let pki = Pki::new();
        let server = pki.leaf("localhost");
        let planner = pki.leaf("planner.client");
        let far = tls_far_end(&server, Some(&pki));
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        c.anchor(OWNER, NEED, "bare", &far.target, &Anchors::default())
            .expect("sealed");
        c.anchor(
            OWNER,
            NEED,
            "planner",
            &far.target,
            &Anchors {
                key_pin: Some(server.pin.clone()),
                client_identity: Some(identity(&planner)),
                ..Anchors::default()
            },
        )
        .expect("sealed after it");

        let bare = landed_as(&c, &far.target, "bare")
            .await
            .expect("the bare registration dials under the default trust");
        assert!(!bare.client_identity);
        assert_eq!(
            far.meetings(1).await,
            vec![Met::Secured { presented: None }],
            "it never borrows the identity sealed after it"
        );
        let own = landed_as(&c, &far.target, "planner").await.expect("lands");
        assert!(own.client_identity);
        assert_eq!(
            far.meetings(2).await.get(1),
            Some(&Met::Secured {
                presented: Some(planner.der.clone())
            })
        );
    }

    #[tokio::test]
    async fn an_open_naming_no_registration_is_refused_where_the_registrations_at_its_authority_disagree(
    ) {
        let pki = Pki::new();
        let server = pki.leaf("localhost");
        let planner = pki.leaf("planner.client");
        let far = tls_far_end(&server, Some(&pki));
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        c.anchor(
            OWNER,
            NEED,
            "planner",
            &far.target,
            &Anchors {
                key_pin: Some(server.pin.clone()),
                client_identity: Some(identity(&planner)),
                ..Anchors::default()
            },
        )
        .expect("sealed");
        landed_as(&c, &far.target, "")
            .await
            .expect("control: one registration at the authority is the destination's anchors");
        assert_eq!(far.meetings(1).await.len(), 1);

        c.anchor(OWNER, NEED, "bare", &far.target, &Anchors::default())
            .expect("sealed");
        assert_eq!(
            open_as(&c, (OWNER, NEED), &far.target, "").map(|_| ()),
            Err(ConnError::Refused),
            "two registrations disagree: an open naming neither is refused"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            far.accepted.load(Ordering::SeqCst),
            1,
            "nothing was dialled for the refusal"
        );
        landed_as(&c, &far.target, "planner")
            .await
            .expect("a named registration still opens under its own seal");
    }

    #[tokio::test]
    async fn a_registrations_private_reach_admits_its_own_opens_and_nothing_else() {
        let far = plain_far_end();
        let strict = Arc::new(crate::conns::LiteralsOnly(
            crate::conns::guard::Guard::default(),
        ));
        let c = Connector::serving(strict, None, Arc::new(|_, _| {}));
        c.carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .expect("the carriers");
        let provider = ReadNeed {
            egress_class: EGRESS_PROVIDER,
            ..need()
        };
        for n in [NEED, PLAIN] {
            DeclaredConns::declare(&c, OWNER, n, &provider, None, None).expect("declared");
        }
        let open = |need: NeedId, target: &str, member: &str| {
            open_as(&c, (OWNER, need), target, member).map(|conn| {
                c.close(OWNER, conn).expect("closed");
            })
        };
        let reach = Anchors {
            private_reach: true,
            ..Anchors::default()
        };
        assert_eq!(
            open(NEED, &far.target, "inside"),
            Err(ConnError::Refused),
            "no reach yet: the guard refuses the private address"
        );
        assert_eq!(
            c.anchor(OWNER, NEED, "", &far.target, &reach),
            Err(ConnError::Refused),
            "a reach is a registration's, never a destination's"
        );
        c.anchor(OWNER, NEED, "inside", &far.target, &reach)
            .expect("sealed");
        c.anchor(OWNER, NEED, "outside", &far.target, &Anchors::default())
            .expect("sealed");
        // An admitted open stays open until the far end has accepted it, as the other far-end
        // tests here do: `open` only begins the non-blocking connect, and a close that beats the
        // loopback handshake (macOS finishes it off the connecting thread) withdraws the dial
        // before the far end can accept it.
        let reached = open_as(&c, (OWNER, NEED), &far.target, "inside")
            .expect("the registration's own open reaches");
        assert_eq!(far.accepted(1).await, 1);
        c.close(OWNER, reached).expect("closed");
        for (need, target, member, why) in [
            (
                NEED,
                "http://127.0.0.1:1/v1",
                "inside",
                "another port on the same host",
            ),
            (
                NEED,
                far.target.as_str(),
                "outside",
                "another registration at the authority",
            ),
            (
                NEED,
                far.target.as_str(),
                "",
                "an open naming no registration",
            ),
            (
                PLAIN,
                far.target.as_str(),
                "inside",
                "the same member name on another need",
            ),
        ] {
            assert_eq!(open(need, target, member), Err(ConnError::Refused), "{why}");
        }
        assert_eq!(
            c.anchor(OWNER, NEED, "inside", &far.target, &Anchors::default()),
            Ok(())
        );
        assert_eq!(
            open(NEED, &far.target, "inside"),
            Err(ConnError::Refused),
            "a withdrawn reach admits nothing"
        );
        assert_eq!(c.anchor(OWNER, NEED, "inside", &far.target, &reach), Ok(()));
        let reached = open_as(&c, (OWNER, NEED), &far.target, "inside").expect("a restored reach");
        assert_eq!(far.accepted(2).await, 2);
        c.close(OWNER, reached).expect("closed");
        let metadata = "http://169.254.169.254:80/latest";
        c.anchor(OWNER, NEED, "inside", metadata, &reach)
            .expect("sealed");
        assert_eq!(
            open(NEED, metadata, "inside"),
            Err(ConnError::Refused),
            "a reach never admits cloud metadata"
        );
        assert_eq!(
            open(NEED, &far.target, "inside"),
            Err(ConnError::Refused),
            "the registration's reach moved with its seal"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(far.accepted.load(Ordering::SeqCst), 2);
    }

    /// The far end's `host:port`, as a BUSBAR-5047 line names it.
    fn shown_host(target: &str) -> String {
        crate::conns::egress_audit::shown(target).to_owned()
    }

    /// BUSBAR-5047 (docs/diagnostics.md): a far end whose certificate chains to no root the connector trusts is
    /// refused at the security stage, and the refusal writes one coded line naming the host, no matched
    /// `advanced.tls.destinations` entry, the bundled roots and never a certificate body.
    #[tokio::test]
    async fn a_native_dial_to_an_untrusted_certificate_writes_5047() {
        crate::conns::egress_audit::capture::install();
        let untrusted = Pki::new();
        let leaf = untrusted.leaf("localhost");
        let far = tls_far_end(&leaf, None);
        // Dialled by its address: no destination entry another test installs for `localhost` applies to it.
        let target = far.target.replacen("localhost", "127.0.0.1", 1);
        let host = shown_host(&target);
        let c = anchoring(EgressTrust::default(), false, ReusePosture::NONE);
        let conn = open_as(&c, (OWNER, NEED), &target, "").expect("opens");
        assert!(
            land(&c, OWNER, conn).await.is_err(),
            "a certificate no trusted root issued is refused"
        );
        assert_eq!(
            c.failure_cause(OWNER, conn).map(|cause| cause.stage),
            Some(super::super::native_dial::stage::SECURITY),
            "refused at the security stage"
        );
        c.close(OWNER, conn).expect("closed");
        assert_eq!(far.app_bytes(), 0);

        let lines = crate::conns::egress_audit::capture::of(&host);
        assert_eq!(lines.len(), 1, "one BUSBAR-5047 line for {host}: {lines:?}");
        let line = &lines[0];
        assert_eq!(line.matched, "-", "no destination entry matched");
        assert_eq!(line.anchors, "roots", "no operator anchor is in force");
        assert!(!line.reason.is_empty(), "the line states why: {line:?}");
        for body in ["BEGIN CERTIFICATE", "MII"] {
            assert!(
                !line.reason.contains(body) && !line.message.contains(body),
                "no certificate body is written: {line:?}"
            );
        }
    }

    /// BUSBAR-5047 on a pin mismatch: the destination's sealed key pin names another key than the one the far
    /// end serves; the dial is refused and the line names the matched `advanced.tls.destinations` entry and the
    /// fingerprint of the operator anchor in force for it.
    #[tokio::test]
    async fn a_pin_mismatch_writes_5047_with_the_anchor_fingerprint() {
        crate::conns::egress_audit::capture::install();
        let pki = Pki::new();
        let served = pki.leaf("localhost");
        let far = tls_far_end(&served, None);
        let host = shown_host(&far.target);
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        // The operator's destination entry for the host, its anchor the far end's own root.
        let cfg: busbar_kernel::config::tls::OutboundTlsCfg =
            busbar_contract::yaml::from_str(&format!(
                "destinations:\n  - match: localhost\n    trust_anchors: [{:?}]\n",
                pki.pem
            ))
            .expect("outbound.tls parses");
        let store =
            crate::tls::store::TrustStore::build(&cfg, std::time::SystemTime::now(), &|_: &str| {
                None
            })
            .expect("the trust store");
        c.install_trust_store(Arc::new(store));
        c.anchor(
            OWNER,
            NEED,
            "",
            &far.target,
            &pinned(&pki.leaf("localhost")),
        )
        .expect("sealed to another key");
        let conn = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(
            land(&c, OWNER, conn).await.is_err(),
            "held to the pin, not to the chain"
        );
        assert_eq!(
            c.failure_cause(OWNER, conn).map(|cause| cause.stage),
            Some(super::super::native_dial::stage::SECURITY)
        );
        c.close(OWNER, conn).expect("closed");
        assert_eq!(far.app_bytes(), 0);

        let fingerprint = format!(
            "sha256:{}",
            busbar_contract::crypto::sha256(&pki.der)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let lines = crate::conns::egress_audit::capture::of(&host);
        assert_eq!(lines.len(), 1, "one BUSBAR-5047 line for {host}: {lines:?}");
        let line = &lines[0];
        assert_eq!(
            line.matched, "localhost",
            "the matched destination entry: {line:?}"
        );
        assert_eq!(
            line.anchors, fingerprint,
            "the operator anchor in force: {line:?}"
        );
    }

    // ---- C5-TLS-5047 + B13-ONE-PATH: the ONE durable record of a refused handshake ----
    //
    // A refused upstream handshake leaves exactly one `egress.tls_verification_failed` row in the admin
    // audit ring (what an operator's audit read returns), outcome `rejected`, principal `system`, its
    // resource `dest:<host>:trigger=<pin_mismatch|name_mismatch|unknown_issuer|other>:matched=<entries|->:anchors=<
    // fingerprints|roots>:suppressed=<n>`. The kernel's `upstream_untrusted` is a log line and a metric,
    // never a second row. Each test dials its own loopback port, so the per-host limiter and the
    // process-wide ring never mix two tests' rows.

    /// `owner`'s open of `NEED` at `target` carrying a caller header, path and body that no record may
    /// ever repeat.
    fn open_carrying_caller_data(c: &Connector, target: &str) -> ConnId {
        c.open(
            OWNER,
            NEED,
            &OpenDesc {
                member: "",
                fields: &[("x-caller-secret", b"caller-header-5047".as_slice())],
                head_target: b"/caller-path-5047",
                body: Bytes::from_static(b"caller-body-5047"),
                ..desc(target)
            },
        )
        .expect("opens")
    }

    /// No caller header, path or body appears in `text`.
    fn assert_no_caller_data(text: &str) {
        for caller in ["caller-header-5047", "caller-path-5047", "caller-body-5047"] {
            assert!(!text.contains(caller), "no caller data is recorded: {text}");
        }
    }

    /// C5 binding test 1: a native dial to a far end whose certificate chains to no root the connector
    /// trusts leaves exactly ONE durable row, outcome rejected, principal system, trigger `unknown_issuer` (an
    /// unknown issuer is not trusted, PM-DECIDES-1124 (6)), no matched entry and the bundled roots.
    #[tokio::test]
    async fn a_native_unknown_issuer_leaves_one_durable_5047_row() {
        crate::conns::egress_audit::capture::install();
        crate::conns::egress_audit::capture::ring().await;
        let untrusted = Pki::new();
        let far = tls_far_end(&untrusted.leaf("localhost"), None);
        // Dialled by its address: no destination entry another test installs for `localhost` applies.
        let target = far.target.replacen("localhost", "127.0.0.1", 1);
        let host = shown_host(&target);
        let c = anchoring(EgressTrust::default(), false, ReusePosture::NONE);
        let conn = open_as(&c, (OWNER, NEED), &target, "").expect("opens");
        assert!(land(&c, OWNER, conn).await.is_err(), "refused");
        c.close(OWNER, conn).expect("closed");
        assert_eq!(far.app_bytes(), 0);

        let rows = crate::conns::egress_audit::capture::rows(&host).await;
        assert_eq!(rows.len(), 1, "one durable row for {host}: {rows:?}");
        let row = &rows[0];
        assert_eq!(row.outcome, "rejected");
        assert_eq!(row.principal, "system");
        assert_eq!(
            row.resource,
            format!("dest:{host}:trigger=unknown_issuer:matched=-:anchors=roots:suppressed=0")
        );
    }

    /// C5 binding test 2, B13 binding tests 2 and 3: a pin mismatch on a real native dial leaves exactly
    /// ONE durable row naming trigger `pin_mismatch`, the matched destination entry and the operator
    /// anchor's fingerprint (the store of the connector that judged the dial), and neither that row nor
    /// the line repeats any header, path or body of the caller's request.
    #[tokio::test]
    async fn a_native_pin_mismatch_leaves_one_durable_5047_row_naming_its_trigger_and_no_caller_data(
    ) {
        crate::conns::egress_audit::capture::install();
        crate::conns::egress_audit::capture::ring().await;
        let pki = Pki::new();
        let far = tls_far_end(&pki.leaf("localhost"), None);
        let host = shown_host(&far.target);
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        let cfg: busbar_kernel::config::tls::OutboundTlsCfg =
            busbar_contract::yaml::from_str(&format!(
                "destinations:\n  - match: localhost\n    trust_anchors: [{:?}]\n",
                pki.pem
            ))
            .expect("outbound.tls parses");
        let store =
            crate::tls::store::TrustStore::build(&cfg, std::time::SystemTime::now(), &|_: &str| {
                None
            })
            .expect("the trust store");
        c.install_trust_store(Arc::new(store));
        c.anchor(
            OWNER,
            NEED,
            "",
            &far.target,
            &pinned(&pki.leaf("localhost")),
        )
        .expect("sealed to another key");
        let conn = open_carrying_caller_data(&c, &far.target);
        assert!(land(&c, OWNER, conn).await.is_err(), "held to the pin");
        assert_eq!(
            c.failure_cause(OWNER, conn)
                .and_then(|cause| cause.untrusted),
            Some(busbar_contract::conn::Untrusted::PinMismatch),
            "refused as not trusted"
        );
        c.close(OWNER, conn).expect("closed");
        assert_eq!(far.app_bytes(), 0);

        let fingerprint = format!(
            "sha256:{}",
            busbar_contract::crypto::sha256(&pki.der)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let rows = crate::conns::egress_audit::capture::rows(&host).await;
        assert_eq!(
            rows.len(),
            1,
            "ONE durable row per refused handshake: {rows:?}"
        );
        let row = &rows[0];
        assert_eq!(row.outcome, "rejected");
        assert_eq!(row.principal, "system");
        assert_eq!(
            row.resource,
            format!(
                "dest:{host}:trigger=pin_mismatch:matched=localhost:anchors={fingerprint}:suppressed=0"
            )
        );
        assert_no_caller_data(&row.resource);
        let lines = crate::conns::egress_audit::capture::of(&host);
        assert_eq!(lines.len(), 1, "one line: {lines:?}");
        assert_eq!(lines[0].trigger, "pin_mismatch", "{lines:?}");
        assert_no_caller_data(&lines[0].reason);
        assert_no_caller_data(&lines[0].message);
    }

    /// C5 binding test 5 (native, hang-up): a far end that reads the hello and hangs up mid-handshake is a
    /// dropped connection, never a verification failure: no BUSBAR-5047 line and no row.
    #[tokio::test]
    async fn a_native_hang_up_mid_handshake_writes_no_5047_line_or_row() {
        crate::conns::egress_audit::capture::install();
        crate::conns::egress_audit::capture::ring().await;
        let far = listening("https", |mut tcp, _, _| {
            let mut hello = [0_u8; 64];
            let _ = tcp.read(&mut hello);
            drop(tcp);
        });
        let host = shown_host(&far.target);
        let c = anchoring(EgressTrust::default(), false, ReusePosture::NONE);
        let conn = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(land(&c, OWNER, conn).await.is_err(), "the hang-up fails it");
        c.close(OWNER, conn).expect("closed");
        assert_eq!(
            crate::conns::egress_audit::capture::of(&host),
            Vec::new(),
            "a hang-up is no verification failure"
        );
        let rows = crate::conns::egress_audit::capture::rows(&host).await;
        assert!(rows.is_empty(), "and leaves no row: {rows:?}");
    }

    /// C5 binding test 5 (native, protocol fault): a far end that answers the hello in plaintext fails
    /// the handshake at the security stage, but it is a protocol fault, not a verification refusal: no
    /// BUSBAR-5047 line and no row (a fix auditing every security-stage failure fails here).
    #[tokio::test]
    async fn a_native_far_end_answering_in_plaintext_writes_no_5047_line_or_row() {
        crate::conns::egress_audit::capture::install();
        crate::conns::egress_audit::capture::ring().await;
        let far = listening("https", |mut tcp, _, _| {
            use std::io::Write as _;
            let mut hello = [0_u8; 512];
            let _ = tcp.read(&mut hello);
            let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            std::thread::sleep(Duration::from_millis(500));
        });
        let host = shown_host(&far.target);
        let c = anchoring(EgressTrust::default(), false, ReusePosture::NONE);
        let conn = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(land(&c, OWNER, conn).await.is_err(), "no TLS, no landing");
        assert_eq!(
            c.failure_cause(OWNER, conn).map(|cause| cause.stage),
            Some(super::super::native_dial::stage::SECURITY),
            "refused at the security stage"
        );
        c.close(OWNER, conn).expect("closed");
        assert_eq!(
            crate::conns::egress_audit::capture::of(&host),
            Vec::new(),
            "a protocol fault is no verification failure"
        );
        let rows = crate::conns::egress_audit::capture::rows(&host).await;
        assert!(rows.is_empty(), "and leaves no row: {rows:?}");
    }

    /// C5 binding test 6: a far end whose certificate chains to a trusted root but names only other,
    /// long hosts (rustls's refusal echoes every name the peer presents) is refused `name_mismatch`, and
    /// the line's reason is bounded: at most 256 characters, no raw control character.
    #[tokio::test]
    async fn a_long_name_mismatch_reason_is_bounded_and_escaped() {
        crate::conns::egress_audit::capture::install();
        crate::conns::egress_audit::capture::ring().await;
        let pki = Pki::new();
        let names: Vec<String> = (0..6)
            .map(|n| format!("{}{n}.long-5047.test", "a".repeat(60)))
            .collect();
        let key = rcgen::KeyPair::generate().expect("a leaf key");
        let issuer = rcgen::Issuer::from_params(&pki.params, &pki.key);
        let cert = rcgen::CertificateParams::new(names)
            .expect("leaf params")
            .signed_by(&key, &issuer)
            .expect("the leaf");
        let leaf = Leaf {
            der: cert.der().to_vec(),
            key: key.serialize_der(),
            pin: busbar_contract::transport::trust::key_pin(&key.subject_public_key_info()),
        };
        let far = tls_far_end(&leaf, None);
        let host = shown_host(&far.target);
        let c = anchoring(pki.trust(), false, ReusePosture::NONE);
        let conn = open_as(&c, (OWNER, NEED), &far.target, "").expect("opens");
        assert!(
            land(&c, OWNER, conn).await.is_err(),
            "another host's certificate"
        );
        c.close(OWNER, conn).expect("closed");

        let lines = crate::conns::egress_audit::capture::of(&host);
        assert_eq!(lines.len(), 1, "one line: {lines:?}");
        let reason = &lines[0].reason;
        assert!(!reason.is_empty(), "the line states why");
        assert!(
            reason.chars().count() <= 256,
            "the reason is bounded to 256 characters: {} in {reason}",
            reason.chars().count()
        );
        assert!(
            !reason.chars().any(char::is_control),
            "no raw control character: {reason:?}"
        );
        assert_eq!(lines[0].trigger, "name_mismatch", "{lines:?}");
        let rows = crate::conns::egress_audit::capture::rows(&host).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(
            rows[0].resource.contains(":trigger=name_mismatch:"),
            "{}",
            rows[0].resource
        );
    }
}

/// LEDGER S-R16 (`dest_judge_asks_the_deployments_one_guard`, on the native open): a native open is judged by the
/// deployment's one guard exactly as the boot composes it (`process::dest_judge` over the deployment's
/// `Destinations`, joined to the dial by `process::judge`). The operator's own `security.blocked_metadata_hosts`
/// addition is refused as metadata, by its name and before any resolution, and an egress class the guard does not
/// know is refused as no host, whatever the target: each at the open, naming why, with nothing dialled. The same
/// connector dials a target its rules admit (the control), so each refusal is the guard's rule and no other's.
mod the_deployments_one_guard {
    use super::*;

    use busbar_contract::conn::codes::EGRESS_LOOPBACK_ALLOWED;
    use busbar_contract::services::codes::{DEST_METADATA, DEST_NO_HOST};
    use busbar_kernel::config::Destinations;

    /// The operator's own addition to the metadata denylist (the deleted root test's host).
    const BLOCKED: &str = "metadata.corp.example";

    /// An egress class no ABI revision defines (the deleted root test's class).
    const UNKNOWN_CLASS: u32 = 9;

    /// A connector whose dials are judged by the deployment's one guard: private addresses blocked, `BLOCKED`
    /// added to the denylist, no listener of its own; its `http` carrier handed over, no idle connection kept,
    /// and its owner accepting plaintext (the far end is plaintext loopback).
    fn guarded() -> Connector {
        let dest = crate::process::dest_judge(&Destinations {
            block_private_addresses: true,
            blocked: vec![BLOCKED.to_owned()],
            ..Destinations::default()
        })
        .expect("the deployment's guard builds");
        let connector =
            Connector::serving(crate::process::judge(dest, &[]), None, Arc::new(|_, _| {}))
                .pooling(ReusePosture::NONE);
        connector
            .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .expect("the hand-over");
        DeclaredConns::accept_plaintext(&connector, OWNER);
        connector
    }

    /// Whether `listener` is handed a connection within `wait`.
    fn dialled(listener: &TcpListener, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        loop {
            if listener.accept().is_ok() {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_native_open_asks_the_deployments_one_guard() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
        listener.set_nonblocking(true).expect("non-blocking");
        let far = format!("http://{}/v1", listener.local_addr().expect("its address"));
        let connector = guarded();
        let unknown = NeedId(5);
        let loopback = NeedId(6);
        DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None)
            .expect("a default-class need");
        let in_unknown_class = ReadNeed {
            egress_class: UNKNOWN_CLASS,
            ..need()
        };
        DeclaredConns::declare(&connector, OWNER, unknown, &in_unknown_class, None, None)
            .expect("the class is judged at the open, not at the declaration");
        let loopback_allowed = ReadNeed {
            egress_class: EGRESS_LOOPBACK_ALLOWED,
            ..need()
        };
        DeclaredConns::declare(&connector, OWNER, loopback, &loopback_allowed, None, None)
            .expect("a loopback-allowed need");

        for target in [
            format!("http://{BLOCKED}/latest/meta-data/"),
            format!("http://{}:8080/v1", BLOCKED.to_ascii_uppercase()),
        ] {
            assert_eq!(
                connector.open(OWNER, NEED, &desc(&target)).map(drop),
                Err(ConnError::Refused),
                "the operator's own denylist addition is refused at the open: {target}"
            );
            assert_eq!(
                connector.refusal(OWNER, NEED),
                Some(crate::cold::conns::verdict_reason(DEST_METADATA, false)),
                "refused as metadata, by its name, before any resolution: {target}"
            );
        }

        assert_eq!(
            connector.open(OWNER, unknown, &desc(&far)).map(drop),
            Err(ConnError::Refused),
            "a class the guard does not know dials nothing"
        );
        assert_eq!(
            connector.refusal(OWNER, unknown),
            Some(crate::cold::conns::verdict_reason(DEST_NO_HOST, false))
        );
        assert!(
            !dialled(&listener, Duration::from_millis(200)),
            "the open in an unknown class dialled nothing"
        );

        assert_eq!(
            connector.open(OWNER, loopback, &desc(&far)).map(drop),
            Err(ConnError::Refused),
            "the loopback-allowed class alone reaches no loopback"
        );
        assert_eq!(
            connector.refusal(OWNER, loopback),
            Some(crate::cold::conns::verdict_reason(
                busbar_contract::services::codes::DEST_INTERNAL,
                false
            ))
        );
        let reach = busbar_contract::transport::trust::Anchors {
            private_reach: true,
            ..busbar_contract::transport::trust::Anchors::default()
        };
        connector
            .anchor(OWNER, loopback, "control", &far, &reach)
            .expect("the operator's reach sealed");
        let conn = connector
            .open(
                OWNER,
                loopback,
                &OpenDesc {
                    member: "control",
                    ..desc(&far)
                },
            )
            .expect("the control: the same far end under the operator's reach");
        assert!(
            dialled(&listener, Duration::from_secs(10)),
            "and it is dialled"
        );
        connector.close(OWNER, conn).unwrap();
    }
}

/// THE NATIVE EXCHANGE (P095-32): a per-member need's declaration, a write pending on a judging dial, a request
/// bound no instant can hold, and an instance forgotten across reloads. The answer-side rows (an empty head, a
/// bound spent once the answer begins, the largest bound read whole) need an answering session and are proved
/// through the linked http image (`dist/default/tests/native_dial_answers.rs`); the empty messages of a message
/// upstream at the native stream (`native_dial/tests.rs`).
mod native_exchange {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use busbar_contract::conn::codes::EGRESS_OPERATOR_INFRASTRUCTURE;
    use busbar_contract::conn::{ConnId, Ticket};
    use busbar_contract::crypto::testing::rcgen;
    use busbar_contract::crypto::testing::rcgen::PublicKeyData as _;
    use busbar_contract::transport::trust::{Anchors, EgressTrust};

    use super::*;
    use crate::conns::{due_at, Held};

    /// A need whose target each registration names (`settings.*.<key>`) is declared with no target of its own:
    /// nothing is resolved, judged or pinned at declare, and each open names its member's target. The control: a
    /// need whose target is ONE setting is refused while that setting resolved to nothing.
    #[test]
    fn actual_member_targets_declare_without_one_resolved_target() {
        let judged = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&judged);
        let connector = Connector::serving(
            Arc::new(
                move |_: &str, _: u32, _: Judged| -> Option<Result<SocketAddr, Verdict>> {
                    seen.fetch_add(1, Ordering::SeqCst);
                    Some(Err(
                        busbar_contract::services::codes::service::DEST_UNRESOLVABLE,
                    ))
                },
            ),
            None,
            Arc::new(|_, _| {}),
        );
        connector
            .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .unwrap();
        let per_member = [
            ("settings.*.url", "settings.*.client_identity"),
            ("settings.*.url", ""),
            ("settings.*.endpoint.base", "owned.push.ca"),
        ];
        for (at, (target_from, trust_from)) in (10_u32..).zip(per_member) {
            let spec = ReadNeed {
                target_from: target_from.into(),
                trust_from: trust_from.into(),
                ..need()
            };
            let id = NeedId(at);
            assert_eq!(
                DeclaredConns::declare(&connector, OWNER, id, &spec, None, None),
                Ok(()),
                "{target_from} / {trust_from}"
            );
            assert_eq!(DeclaredConns::declared(&connector, OWNER, id), Some(Ok(())));
            assert_eq!(connector.refusal(OWNER, id), None);
            let native = connector
                .native_need(OWNER, id)
                .expect("the per-member need is served natively");
            assert!(
                native.declared_target.is_none(),
                "{target_from}: no one target is resolved for every member"
            );
        }
        let one = ReadNeed {
            target_from: "settings.url".into(),
            ..need()
        };
        assert_eq!(
            DeclaredConns::declare(&connector, OWNER, NeedId(7), &one, None, None),
            Err(ConnError::Refused),
            "a need whose target is one setting is refused while it resolved to nothing"
        );
        assert_eq!(
            DeclaredConns::declared(&connector, OWNER, NeedId(7)),
            Some(Err(ConnError::Refused))
        );
        assert_eq!(
            connector.refusal(OWNER, NeedId(7)),
            Some(NeedRefusal::Policy(crate::conns::refusal_text::UNRESOLVED))
        );
        assert!(connector.native_need(OWNER, NeedId(7)).is_none());
        assert_eq!(
            judged.load(Ordering::SeqCst),
            0,
            "a declaration judges no member's destination"
        );
    }

    /// A write pending on a dial whose judgement has not answered parks its caller on its ticket; the judgement's
    /// refusal wakes that ticket, the write is then answered `Refused`, and the connection closes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pending_empty_write_wakes_on_refusal_and_closes() {
        let pended: Arc<Mutex<Option<Judged>>> = Arc::default();
        let pending = Arc::clone(&pended);
        let wakes: Arc<Mutex<Vec<(InstanceId, Ticket)>>> = Arc::default();
        let waking = Arc::clone(&wakes);
        let connector = Connector::serving(
            Arc::new(
                move |_: &str, _: u32, done: Judged| -> Option<Result<SocketAddr, Verdict>> {
                    *pending.lock().unwrap() = Some(done);
                    None
                },
            ),
            None,
            Arc::new(move |owner, ticket| waking.lock().unwrap().push((owner, ticket))),
        );
        connector
            .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .unwrap();
        DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
        let conn = connector
            .open(OWNER, NEED, &desc("http://upstream.test:80/v1"))
            .expect("the open is taken while its judgement pends");
        assert_eq!(
            connector.write(OWNER, conn, b"", true, true),
            Err(ConnError::Pending),
            "an empty write pends on the judging dial"
        );
        let mut buf = [0_u8; 64];
        assert_eq!(
            connector.read(OWNER, conn, 42, &mut buf).map(drop),
            Err(ConnError::Pending),
            "the caller parks on its ticket"
        );
        assert!(wakes.lock().unwrap().is_empty(), "nothing woke it yet");
        let refuse = pended.lock().unwrap().take().expect("the judgement pended");
        refuse(Err(
            busbar_contract::services::codes::service::DEST_METADATA,
        ));
        assert_eq!(
            *wakes.lock().unwrap(),
            vec![(OWNER, 42)],
            "the refusal wakes the parked caller's ticket"
        );
        assert_eq!(
            connector.wait(OWNER, &[conn], 42),
            Ok(0),
            "the woken connection is ready"
        );
        assert_eq!(
            connector.write(OWNER, conn, b"", false, false),
            Err(ConnError::Refused),
            "the pending write is answered the refusal"
        );
        assert_eq!(
            connector.read(OWNER, conn, 42, &mut buf).map(drop),
            Err(ConnError::Refused)
        );
        connector
            .close(OWNER, conn)
            .expect("the refused connection closes");
        assert!(
            connector.write(OWNER, conn, b"", false, false).is_err(),
            "a closed connection takes no write"
        );
        assert!(connector.read(OWNER, conn, 42, &mut buf).is_err());
    }

    /// The last instant past `now` the platform's clock can hold, to the second.
    fn last_instant(now: Instant) -> Instant {
        let (mut lo, mut hi) = (0_u64, u64::MAX);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if now.checked_add(Duration::from_secs(mid)).is_some() {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        now + Duration::from_secs(lo)
    }

    /// A plugin's `timeout_ms` is its own number, any `u64`: one past what the clock can hold is no bound of its
    /// own (never a panic, never a bound already passed), and an open carrying one, or one near the largest, opens
    /// and is never timed out at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_bound_past_the_clock_is_no_bound_of_its_own() {
        let now = Instant::now();
        assert_eq!(due_at(now, 0), None, "0 is no bound of its own");
        assert_eq!(due_at(now, 300), Some(now + Duration::from_millis(300)));
        let last = last_instant(now);
        assert_eq!(due_at(last, u64::MAX), None, "past the clock: no bound");
        assert_eq!(due_at(last, 1_000), None);
        let near_the_largest = [u64::MAX, u64::MAX - 1, 1 << 63];
        for ms in near_the_largest {
            let held = Held::new().bounded(last, ms);
            assert!(
                held.due.lock().unwrap().is_none(),
                "{ms}: a bound past the clock is none"
            );
            assert_eq!(held.within_due(), Ok(()));
            let held = Held::new().bounded(Instant::now(), ms);
            assert!(
                held.due
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_none_or(|due| due.at > now),
                "{ms}: a bound the clock holds is in the future"
            );
            assert_eq!(held.within_due(), Ok(()), "{ms}: never passed at once");
        }
        // Through the connection table: the judgement pends, so only the bound could answer the read.
        let judge = Arc::new(PendingJudge::default());
        let connector = pooling_with(&judge);
        for ms in near_the_largest {
            let conn = connector
                .open(
                    OWNER,
                    NEED,
                    &OpenDesc {
                        timeout_ms: ms,
                        ..desc("http://far.test:80/v1")
                    },
                )
                .unwrap_or_else(|error| panic!("{ms}: the open is taken, not {error:?}"));
            assert!(
                read_now(&connector, conn).is_pending(),
                "{ms}: never timed out at once"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                read_now(&connector, conn).is_pending(),
                "{ms}: and no bound passes later"
            );
            connector.close(OWNER, conn).unwrap();
        }
    }

    /// The secure need a destination and a registration are sealed on.
    const SEALED: NeedId = NeedId(5);
    /// A need declared in a retired shape (untargeted operator infrastructure): refused, and flagged once.
    const RETIRED: NeedId = NeedId(6);
    const SEALED_AT: &str = "https://localhost:8443/v1";

    /// Every per-instance record `c` holds for `owner`, by name; `conn` is the connection `owner` opened.
    fn records_of(c: &Connector, (owner, conn): (InstanceId, ConnId)) -> Vec<&'static str> {
        let mut held = Vec::new();
        if c.slab.get(owner, conn).is_ok() {
            held.push("open connections");
        }
        if c.declared.lock().unwrap().keys().any(|(o, _)| *o == owner) {
            held.push("declarations");
        }
        // The need book's page for `owner`: its needs' native records, their place in the table and its grants.
        let book = c.need_book.load();
        let page = book.owner(owner);
        if page.is_some_and(|page| page.needs.values().any(|entry| entry.native.is_some())) {
            held.push("native needs");
        }
        if c.slab.check_need(owner, NEED).is_ok()
            || book.need(owner, NEED).is_some_and(|entry| entry.table)
        {
            held.push("table needs");
        }
        if c.anchored
            .lock()
            .unwrap()
            .keys()
            .any(|(o, _, _)| *o == owner)
        {
            held.push("sealed destinations");
        }
        if c.member_anchored.lock().unwrap().0.contains_key(&owner) {
            held.push("sealed registrations");
        }
        if c.registered
            .lock()
            .unwrap()
            .keys()
            .any(|(o, _, _)| *o == owner)
        {
            held.push("registrations at a destination");
        }
        if c.reaching.lock().unwrap().0.contains_key(&owner) {
            held.push("private reaches");
        }
        if page.is_some_and(|page| page.plaintext) {
            held.push("plaintext acceptance");
        }
        if c.flagged.lock().unwrap().iter().any(|(o, _)| *o == owner) {
            held.push("flagged shapes");
        }
        held
    }

    const EVERY: [&str; 10] = [
        "open connections",
        "declarations",
        "native needs",
        "table needs",
        "sealed destinations",
        "sealed registrations",
        "registrations at a destination",
        "private reaches",
        "plaintext acceptance",
        "flagged shapes",
    ];

    /// What an instance holds once it is loaded: its needs (one in a retired shape), its plaintext grant, a
    /// sealed destination, a sealed registration with its private reach, and an open connection to `far`
    /// (returned).
    fn hold(c: &Connector, owner: InstanceId, far: &str, pin: &Anchors) -> (InstanceId, ConnId) {
        DeclaredConns::declare(c, owner, NEED, &need(), None, None).expect("the plain need");
        let secure = ReadNeed {
            transport: "https".into(),
            ..need()
        };
        DeclaredConns::declare(c, owner, SEALED, &secure, None, None).expect("the secure need");
        let retired = ReadNeed {
            egress_class: EGRESS_OPERATOR_INFRASTRUCTURE,
            ..need()
        };
        assert_eq!(
            DeclaredConns::declare(c, owner, RETIRED, &retired, None, None),
            Err(ConnError::Refused)
        );
        DeclaredConns::accept_plaintext(c, owner);
        PollConns::anchor(c, owner, SEALED, "", SEALED_AT, pin).expect("the destination sealed");
        let reaching = Anchors {
            private_reach: true,
            ..pin.clone()
        };
        PollConns::anchor(c, owner, SEALED, "planner", SEALED_AT, &reaching)
            .expect("the registration sealed with its private reach");
        let conn = c
            .open(owner, NEED, &desc(far))
            .expect("the instance opens a connection");
        (owner, conn)
    }

    /// A reload replaces an instance with one under a new id and the gone one is forgotten. Over many reloads every
    /// record a forgotten instance held is gone (its connections, declarations, native needs, table needs, seals,
    /// registrations, reaches, grants and flags), the instance that replaced it holds its own, a
    /// neighbour's are untouched, and a forgotten id declared again holds its records afresh.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_forgotten_instance_leaves_no_record_however_many_reloads() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let far = format!("http://{}/v1", listener.local_addr().unwrap());
        let config = crate::tls::client::build_client_config(&EgressTrust::default())
            .expect("a client config");
        let c = Connector::serving(
            Arc::new(loopback),
            Some(Arc::new(config)),
            Arc::new(|_, _| {}),
        );
        c.carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .unwrap();
        let key = rcgen::KeyPair::generate().expect("a key");
        let pin = Anchors {
            key_pin: Some(busbar_contract::transport::trust::key_pin(
                &key.subject_public_key_info(),
            )),
            ..Anchors::default()
        };

        let neighbour = hold(&c, OWNER, &far, &pin);
        let mut live = hold(&c, InstanceId(10), &far, &pin);
        assert_eq!(
            records_of(&c, live),
            EVERY,
            "a live instance holds its records"
        );
        let mut gone = Vec::new();
        for cycle in 11..16 {
            let next = hold(&c, InstanceId(cycle), &far, &pin);
            DeclaredConns::forget(&c, live.0);
            gone.push(live);
            live = next;
            for forgotten in &gone {
                assert_eq!(
                    records_of(&c, *forgotten),
                    Vec::<&str>::new(),
                    "a forgotten instance holds no record (reload {cycle})"
                );
            }
            assert_eq!(
                records_of(&c, live),
                EVERY,
                "the instance that replaced it holds its own (reload {cycle})"
            );
        }
        assert_eq!(
            records_of(&c, neighbour),
            EVERY,
            "a neighbour's records are untouched"
        );
        let again = hold(&c, gone[0].0, &far, &pin);
        assert_eq!(
            records_of(&c, again),
            EVERY,
            "a forgotten id declared again holds its records afresh"
        );
        assert_eq!(
            records_of(&c, gone[0]),
            EVERY[1..],
            "and the connection it held before it was forgotten stays gone"
        );
    }
}

/// THE DIAL'S BOUND AND THE REQUEST'S BOUND (P095-33). An open fixes two bounds. The DIAL'S (`PendingDial::open_timeout`)
/// is the per-open dial timeout, else the need's declared `timeout_ms`, else [`super::DEFAULT_OPEN_TIMEOUT`]; it is
/// one bound over the pended judgement, the connect and the TLS handshake, never renewed at a stage, and landing
/// spends it. The REQUEST'S (`OpenDesc::timeout_ms`, the entry's `due`) runs from the open until its answer begins;
/// it never feeds the dial's.
mod dial_and_request_bounds {
    use std::io::Read as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::task::Waker;

    use busbar_contract::conn::{ConnId, NO_TICKET};
    use busbar_contract::transport::trust::EgressTrust;

    use super::*;
    use crate::conns::native_conns::State;

    /// A far end on loopback that takes every connection and never answers on it (no TLS, no byte): how many it
    /// was handed, and the first byte each one sent.
    struct Silent {
        addr: SocketAddr,
        accepted: Arc<AtomicUsize>,
        first: Arc<Mutex<Vec<u8>>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Silent {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                worker.thread().unpark();
                let result = worker.join();
                if !std::thread::panicking() {
                    result.expect("silent far-end worker");
                }
            }
        }
    }

    impl Silent {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
            let addr = listener.local_addr().expect("its address");
            listener
                .set_nonblocking(true)
                .expect("nonblocking listener");
            let accepted = Arc::new(AtomicUsize::new(0));
            let first = Arc::new(Mutex::new(Vec::new()));
            let (taken, firsts) = (Arc::clone(&accepted), Arc::clone(&first));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopping = Arc::clone(&stop);
            let worker = std::thread::spawn(move || {
                use std::io::ErrorKind;
                let mut peers = Vec::new();
                while !stopping.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((peer, _)) => {
                            peer.set_nonblocking(true).expect("nonblocking peer");
                            taken.fetch_add(1, Ordering::SeqCst);
                            peers.push((peer, true));
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                ErrorKind::WouldBlock | ErrorKind::Interrupted
                            ) => {}
                        Err(error) => panic!("silent fixture accept: {error}"),
                    }
                    peers.retain_mut(|(peer, unread)| {
                        let mut bytes = [0; 512];
                        match peer.read(&mut bytes) {
                            Ok(0) => false,
                            Ok(_) => {
                                if *unread {
                                    firsts.lock().expect("first bytes").push(bytes[0]);
                                    *unread = false;
                                }
                                true
                            }
                            Err(error) => matches!(
                                error.kind(),
                                ErrorKind::WouldBlock | ErrorKind::Interrupted
                            ),
                        }
                    });
                    std::thread::park_timeout(Duration::from_millis(5));
                }
            });
            Self {
                addr,
                accepted,
                first,
                stop,
                worker: Some(worker),
            }
        }

        /// The connections it was handed, once `settle` has passed.
        async fn accepted_after(&self, settle: Duration) -> usize {
            tokio::time::sleep(settle).await;
            self.accepted.load(Ordering::SeqCst)
        }

        /// The first byte of its first connection, once one arrived (or five seconds passed).
        async fn first_byte(&self) -> Option<u8> {
            let until = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(byte) = self.first.lock().expect("first bytes").first() {
                    return Some(*byte);
                }
                if Instant::now() >= until {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// The TLS handshake's record type: the first byte a client's hello puts on the wire.
    const HANDSHAKE_RECORD: u8 = 22;

    /// A connector judging through `judge` (a loopback literal at once, a name pended until the test answers it),
    /// keeping no idle connection, with `tls` its client config and its `http` carrier handed over.
    fn bounded_by(judge: &Arc<PendingJudge>, tls: Option<Arc<rustls::ClientConfig>>) -> Connector {
        let judge = Arc::clone(judge);
        let connector = Connector::serving(
            Arc::new(
                move |dest: &str, _: u32, done: Judged| -> Option<Result<SocketAddr, Verdict>> {
                    judge.asked.lock().unwrap().push(dest.to_owned());
                    match dest.parse::<SocketAddr>() {
                        Ok(addr) if addr.ip().is_loopback() => Some(Ok(addr)),
                        _ => {
                            judge.pended.lock().unwrap().push((dest.to_owned(), done));
                            None
                        }
                    }
                },
            ),
            tls,
            Arc::new(|_, _| {}),
        )
        .pooling(ReusePosture::NONE);
        connector
            .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
            .expect("the hand-over");
        connector
    }

    /// The connector's client config over the public roots.
    fn client_config() -> Arc<rustls::ClientConfig> {
        Arc::new(
            crate::tls::client::build_client_config(&EgressTrust::default())
                .expect("a usable client config"),
        )
    }

    /// `OWNER`'s `NEED` declared (again) over `transport` with `timeout_ms`, its target named by the opener.
    fn declare(connector: &Connector, transport: &str, timeout_ms: u64) {
        DeclaredConns::declare(
            connector,
            OWNER,
            NEED,
            &ReadNeed {
                transport: transport.into(),
                timeout_ms,
                ..need()
            },
            None,
            None,
        )
        .expect("declared");
    }

    /// An open of `target` stating `request` as the request's whole bound.
    fn asking(target: &str, request: u64) -> OpenDesc<'_> {
        OpenDesc {
            timeout_ms: request,
            ..desc(target)
        }
    }

    /// The dial's whole bound `conn`'s open fixed (its judgement pends) and the instant its request's bound
    /// passes (`None` = the request states none).
    fn bounds(connector: &Connector, conn: ConnId) -> (Duration, Option<Instant>) {
        let (_, held) = connector.slab.get(OWNER, conn).expect("the entry");
        let request = held.due.lock().unwrap().as_ref().map(|due| due.at);
        let native = held.native.as_ref().expect("a native entry");
        let exchange = native.begin(Waker::noop()).expect("the exchange is in");
        let dial = match &exchange.state {
            State::Judging { dial, .. } => Some(dial.open_timeout),
            _ => None,
        };
        native.end(exchange);
        (dial.expect("the judgement pends"), request)
    }

    /// The stage `conn` failed at.
    fn stage_of(connector: &Connector, conn: ConnId) -> Option<u64> {
        connector
            .failure_cause(OWNER, conn)
            .map(|cause| cause.stage)
    }

    /// `conn` read by a reader that parks until it is woken (at most `wait`): what it was answered.
    async fn parked_read(
        connector: &Connector,
        conn: ConnId,
        wait: Duration,
    ) -> Result<busbar_contract::conn::Piece, ConnError> {
        let mut buf = [0_u8; 64];
        tokio::time::timeout(
            wait,
            std::future::poll_fn(|cx| connector.poll_read(OWNER, conn, cx, &mut buf)),
        )
        .await
        .expect("the parked reader is woken with an answer")
    }

    /// `conn`'s dial driven until it has landed (dialled, secured, nothing queued) or failed.
    async fn landing(connector: &Connector, conn: ConnId) -> Result<(), ConnError> {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match DeclaredConns::landed(connector, OWNER, conn, NO_TICKET) {
                Err(ConnError::Pending) if Instant::now() < until => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                landed => return landed,
            }
        }
    }

    const NAMED: &str = "http://pending.test/v1";

    /// TESTS.tsv:196. The dial's bound is the per-open dial timeout, else the declared one, else the default; the
    /// request's bound is the opener's own and never feeds the dial's. A read that pends keeps both as fixed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn declared_dial_inheritance_and_explicit_request_bounds_stay_independent() {
        for (declared, dial, request, expected) in [
            (7_000, 0, 0, Duration::from_millis(7_000)),
            (7_000, 0, 9_000, Duration::from_millis(7_000)),
            (7_000, 1_230, 9_000, Duration::from_millis(1_230)),
            (0, 1_230, 0, Duration::from_millis(1_230)),
            (0, 0, 9_000, crate::conns::DEFAULT_OPEN_TIMEOUT),
            (0, 0, 0, crate::conns::DEFAULT_OPEN_TIMEOUT),
        ] {
            let judge = Arc::new(PendingJudge::default());
            let connector = bounded_by(&judge, None);
            declare(&connector, "http", declared);
            let before = Instant::now();
            let conn = connector
                .open_request(OWNER, NEED, &asking(NAMED, request), false, dial)
                .expect("the judgement pends");
            let after = Instant::now();
            let case = (declared, dial, request);
            let (bound, due) = bounds(&connector, conn);
            assert_eq!(bound, expected, "the dial's bound of {case:?}");
            match request {
                0 => assert_eq!(due, None, "no request bound stated: {case:?}"),
                ms => {
                    let due = due.expect("the request's own bound");
                    assert!(
                        due >= before + Duration::from_millis(ms)
                            && due <= after + Duration::from_millis(ms),
                        "the request's bound is its own {ms} ms from the open: {case:?}"
                    );
                }
            }
            for _ in 0..2 {
                assert!(read_now(&connector, conn).is_pending());
            }
            assert_eq!(
                bounds(&connector, conn),
                (bound, due),
                "a read that pends keeps both bounds as the open fixed them: {case:?}"
            );
            connector.close(OWNER, conn).unwrap();
        }
    }

    /// TESTS.tsv:199. An open stating its own bound (the plugin's `open`, no dial timeout of its own) dials within
    /// it, not within the declared one; and the same bound is its request's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_legacy_explicit_open_bound_overrides_the_declared_dial_default() {
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, None);
        declare(&connector, "http", 7_000);
        let before = Instant::now();
        let conn = connector
            .open(OWNER, NEED, &asking(NAMED, 1_230))
            .expect("the judgement pends");
        let after = Instant::now();
        let (bound, due) = bounds(&connector, conn);
        assert_eq!(bound, Duration::from_millis(1_230));
        let due = due.expect("the request's bound");
        assert!(
            due >= before + Duration::from_millis(1_230)
                && due <= after + Duration::from_millis(1_230)
        );
        // The control: the same open stating none dials within the declared bound.
        let unstated = connector
            .open(OWNER, NEED, &asking(NAMED, 0))
            .expect("the judgement pends");
        assert_eq!(
            bounds(&connector, unstated),
            (Duration::from_millis(7_000), None)
        );
        connector.close(OWNER, conn).unwrap();
        connector.close(OWNER, unstated).unwrap();
    }

    /// TESTS.tsv:198. A re-declaration with another `timeout_ms` bounds only the opens made after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn re_declaration_changes_only_the_next_opens_inherited_bound() {
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, None);
        declare(&connector, "http", 7_000);
        let first = connector
            .open_request(OWNER, NEED, &asking(NAMED, 0), false, 0)
            .expect("the judgement pends");
        assert_eq!(bounds(&connector, first).0, Duration::from_millis(7_000));
        declare(&connector, "http", 12_000);
        let second = connector
            .open_request(OWNER, NEED, &asking(NAMED, 0), false, 0)
            .expect("the judgement pends");
        assert_eq!(bounds(&connector, second).0, Duration::from_millis(12_000));
        assert_eq!(
            bounds(&connector, first).0,
            Duration::from_millis(7_000),
            "the open made before the re-declaration keeps its bound"
        );
        connector.close(OWNER, first).unwrap();
        connector.close(OWNER, second).unwrap();
    }

    /// TESTS.tsv:249. An open keeps the declaration it started with across a re-declaration (its target and its
    /// bound) and dials there; the next open dials the new declaration's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redeclare_during_open_keeps_snapshot() {
        let (first_end, second_end) = (Silent::new(), Silent::new());
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, None);
        let declare_to = |end: &Silent, timeout_ms: u64| {
            DeclaredConns::declare(
                &connector,
                OWNER,
                NEED,
                &ReadNeed {
                    target_from: "settings.url".into(),
                    timeout_ms,
                    ..need()
                },
                Some(&format!("http://end.test:{}/v1", end.addr.port())),
                None,
            )
            .expect("declared");
        };
        let named = |end: &Silent| format!("end.test:{}", end.addr.port());
        declare_to(&first_end, 7_000);
        let first = connector
            .open(OWNER, NEED, &asking("", 0))
            .expect("the judgement pends");
        declare_to(&second_end, 12_000);
        assert_eq!(
            bounds(&connector, first).0,
            Duration::from_millis(7_000),
            "the open keeps the bound it started with"
        );
        judge.answer(&named(&first_end), Ok(first_end.addr));
        assert_eq!(landing(&connector, first).await, Ok(()));
        assert_eq!(
            (
                first_end.accepted_after(Duration::from_millis(200)).await,
                second_end.accepted.load(Ordering::SeqCst)
            ),
            (1, 0),
            "the open dialled the target it started with"
        );

        let next = connector
            .open(OWNER, NEED, &asking("", 0))
            .expect("the judgement pends");
        assert_eq!(bounds(&connector, next).0, Duration::from_millis(12_000));
        judge.answer(&named(&second_end), Ok(second_end.addr));
        assert_eq!(landing(&connector, next).await, Ok(()));
        assert_eq!(
            second_end.accepted_after(Duration::from_millis(200)).await,
            1,
            "the next open dials the new declaration's target"
        );
        assert_eq!(first_end.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(
            judge.asked(),
            vec![named(&first_end), named(&second_end)],
            "each open was judged once, at its own declaration's target"
        );
        connector.close(OWNER, first).unwrap();
        connector.close(OWNER, next).unwrap();
    }

    /// TESTS.tsv:197. The dial's one bound covers the pended judgement: a judgement that answers after it has passed
    /// starts no dial, and the open is answered `Timeout` at stage DEADLINE, read after read, the judgement never
    /// asked again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_declared_dial_timeout_covers_the_pended_judgement_without_replay() {
        let far = Silent::new();
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, None);
        declare(&connector, "http", 400);
        let target = format!("http://slow.test:{}/v1", far.addr.port());
        let conn = connector
            .open_request(OWNER, NEED, &asking(&target, 0), false, 0)
            .expect("the judgement pends");
        tokio::time::sleep(Duration::from_millis(700)).await;
        judge.answer(&format!("slow.test:{}", far.addr.port()), Ok(far.addr));
        for _ in 0..3 {
            assert!(
                matches!(
                    read_now(&connector, conn),
                    std::task::Poll::Ready(Err(ConnError::Timeout))
                ),
                "a judgement answered past the dial's bound is answered Timeout"
            );
            assert_eq!(
                connector.wait(OWNER, &[conn], NO_TICKET),
                Ok(0),
                "a wait names it"
            );
        }
        assert_eq!(
            stage_of(&connector, conn),
            Some(super::super::native_dial::stage::DEADLINE)
        );
        assert_eq!(
            far.accepted_after(Duration::from_millis(300)).await,
            0,
            "nothing is dialled past the bound"
        );
        assert_eq!(judge.asked().len(), 1, "the judgement is never replayed");
        connector.close(OWNER, conn).unwrap();
        assert!(matches!(
            read_now(&connector, conn),
            std::task::Poll::Ready(Err(ConnError::Closed))
        ));
    }

    /// TESTS.tsv:200. A reader parked on a judgement that never answers is woken when the dial's bound passes,
    /// with the deadline's answer (no request bound is stated to wake it instead); a late answer dials nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pending_dial_deadline_wakes_the_actual_connector_reader() {
        let far = Silent::new();
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, None);
        declare(&connector, "http", 300);
        let target = format!("http://never.test:{}/v1", far.addr.port());
        let opened = Instant::now();
        let conn = connector
            .open_request(OWNER, NEED, &asking(&target, 0), false, 0)
            .expect("the judgement pends");
        assert_eq!(bounds(&connector, conn).1, None, "no request bound");
        let read = parked_read(&connector, conn, Duration::from_secs(5)).await;
        assert_eq!(read.map(|_| ()), Err(ConnError::Timeout));
        assert!(
            opened.elapsed() >= Duration::from_millis(300),
            "not before the bound"
        );
        assert_eq!(
            stage_of(&connector, conn),
            Some(super::super::native_dial::stage::DEADLINE)
        );
        judge.answer(&format!("never.test:{}", far.addr.port()), Ok(far.addr));
        assert!(matches!(
            read_now(&connector, conn),
            std::task::Poll::Ready(Err(ConnError::Timeout))
        ));
        assert_eq!(
            far.accepted_after(Duration::from_millis(300)).await,
            0,
            "a late judgement dials nothing"
        );
        connector.close(OWNER, conn).unwrap();
    }

    /// The published default open bound is 10 s: an open that states no bound anywhere (no per-open dial timeout,
    /// no declared `timeout_ms`, no request bound) fixes exactly ten seconds; its reader is still pending one second
    /// before it (9 s), and is answered `Timeout` at stage DEADLINE once the ten seconds have passed, not before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn default_open_timeout_fires_at_its_published_value() {
        assert_eq!(crate::conns::DEFAULT_OPEN_TIMEOUT, Duration::from_secs(10));
        let far = Silent::new();
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, None);
        declare(&connector, "http", 0);
        let target = format!("http://unbounded.test:{}/v1", far.addr.port());
        let opened = Instant::now();
        let conn = connector
            .open_request(OWNER, NEED, &asking(&target, 0), false, 0)
            .expect("the judgement pends");
        assert_eq!(
            bounds(&connector, conn),
            (Duration::from_secs(10), None),
            "no bound stated anywhere: the dial's bound is ten seconds"
        );
        tokio::time::sleep(Duration::from_secs(9).saturating_sub(opened.elapsed())).await;
        assert!(
            read_now(&connector, conn).is_pending(),
            "one second before ten seconds the open has not timed out"
        );
        let read = parked_read(&connector, conn, Duration::from_secs(5)).await;
        assert_eq!(read.map(|_| ()), Err(ConnError::Timeout));
        assert!(
            opened.elapsed() >= Duration::from_secs(10),
            "not before ten seconds: {:?}",
            opened.elapsed()
        );
        assert_eq!(
            stage_of(&connector, conn),
            Some(super::super::native_dial::stage::DEADLINE)
        );
        assert_eq!(
            far.accepted_after(Duration::ZERO).await,
            0,
            "nothing dialled"
        );
        connector.close(OWNER, conn).unwrap();
    }

    /// TESTS.tsv:202. What the judgement's wait spent of the dial's bound is not given back to the TLS stage: the
    /// dial lands with what is left, its handshake begins, and the open is answered DEADLINE at the original bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pended_dns_dial_carries_its_expired_original_bound_into_the_tls_stage() {
        let far = Silent::new();
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, Some(client_config()));
        declare(&connector, "https", 2_000);
        let target = format!("https://tls.test:{}/v1", far.addr.port());
        let opened = Instant::now();
        let conn = connector
            .open_request(OWNER, NEED, &asking(&target, 90_000), false, 0)
            .expect("the judgement pends");
        tokio::time::sleep(Duration::from_millis(1_600)).await;
        judge.answer(&format!("tls.test:{}", far.addr.port()), Ok(far.addr));
        let read = parked_read(&connector, conn, Duration::from_secs(10)).await;
        let took = opened.elapsed();
        assert_eq!(read.map(|_| ()), Err(ConnError::Timeout));
        assert_eq!(
            stage_of(&connector, conn),
            Some(super::super::native_dial::stage::DEADLINE)
        );
        assert!(
            took >= Duration::from_millis(2_000),
            "not before the bound: {took:?}"
        );
        assert!(
            took < Duration::from_millis(3_200),
            "the TLS stage had only what the judgement left of the bound, not a new one: {took:?}"
        );
        assert_eq!(far.accepted.load(Ordering::SeqCst), 1, "the dial landed");
        assert_eq!(
            far.first_byte().await,
            Some(HANDSHAKE_RECORD),
            "its TLS handshake began"
        );
        connector.close(OWNER, conn).unwrap();
    }

    /// TESTS.tsv:372. The TLS handshake gets only what remains of the original open bound.
    #[tokio::test(start_paused = true)]
    async fn the_overall_open_deadline_survives_connect_and_the_tls_transition() {
        crate::conns::native_dial::USE_TOKIO_DIAL_CLOCK
            .scope((), async {
                let far = Silent::new();
                let mut conn = NativeConnection::dial(
                    carrier(CARRIER_HTTP),
                    NativeDial {
                        located: locate(&format!("https://localhost:{}/", far.addr.port()))
                            .unwrap(),
                        addr: far.addr,
                        also: Vec::new(),
                        tls: Some(client_config()),
                        anchors: None,
                        open_timeout: Duration::from_millis(1_000),
                        storage: storage(),
                        tunnel: None,
                    },
                )
                .expect("the connect begins");
                let mut cx = std::task::Context::from_waker(Waker::noop());
                // Spend 800 ms of the bound before polling the connect and TLS transition.
                tokio::time::advance(Duration::from_millis(800)).await;
                let fixture_until = Instant::now() + Duration::from_secs(5);
                loop {
                    assert!(conn.poll_flushed(&mut cx).is_pending());
                    if let Some(first) = far.first.lock().expect("first bytes").first() {
                        assert_eq!(*first, HANDSHAKE_RECORD, "the TLS handshake began");
                        break;
                    }
                    assert!(
                        Instant::now() < fixture_until,
                        "the loopback fixture is ready"
                    );
                    // Keep this task runnable while the real socket becomes ready. The virtual
                    // deadline must advance only at the explicit calls in this test.
                    tokio::task::yield_now().await;
                }
                assert_eq!(far.accepted.load(Ordering::SeqCst), 1, "the connect landed");

                tokio::time::advance(Duration::from_millis(199)).await;
                assert!(
                    conn.poll_flushed(&mut cx).is_pending(),
                    "not before the bound"
                );

                tokio::time::advance(Duration::from_millis(2)).await;
                let std::task::Poll::Ready(Err(failure)) = conn.poll_flushed(&mut cx) else {
                    panic!("the original deadline ends the silent TLS handshake");
                };
                assert_eq!(
                    failure.cause.stage,
                    super::super::native_dial::stage::DEADLINE
                );
            })
            .await;
    }

    /// TESTS.tsv:201. Landing spends the dial's bound: a landed connection outlives it. The request's bound runs on
    /// past the landing until its answer begins: unanswered, the open is answered `Timeout` once it passes; the
    /// first piece of an answer (what the read hands up, `read_waking`) spends it, and it never fires after.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn landing_spends_only_the_dial_bound_and_the_first_reply_spends_the_request_bound() {
        let far = Silent::new();
        let judge = Arc::new(PendingJudge::default());
        let connector = bounded_by(&judge, None);
        declare(&connector, "http", 300);
        let target = format!("http://{}/v1", far.addr);
        let opened = Instant::now();
        let conn = connector
            .open_request(OWNER, NEED, &asking(&target, 1_500), false, 0)
            .expect("a loopback literal dials at once");
        assert_eq!(landing(&connector, conn).await, Ok(()));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            landing(&connector, conn).await,
            Ok(()),
            "past the dial's bound, the landed connection stands"
        );
        assert_eq!(stage_of(&connector, conn), None);
        {
            let (_, held) = connector.slab.get(OWNER, conn).expect("the entry");
            assert!(
                held.due.lock().unwrap().is_some(),
                "the request's bound runs on past the landing"
            );
        }
        let rest = Duration::from_millis(1_700).saturating_sub(opened.elapsed());
        tokio::time::sleep(rest).await;
        assert_eq!(connector.wait(OWNER, &[conn], NO_TICKET), Ok(0));
        assert!(matches!(
            read_now(&connector, conn),
            std::task::Poll::Ready(Err(ConnError::Timeout))
        ));
        connector.close(OWNER, conn).unwrap();

        // The first piece of an answer: the read path spends the request's bound on it (`Held::answered`).
        let now = Instant::now();
        let replied = crate::conns::Held::new().bounded(now, 100);
        let unanswered = crate::conns::Held::new().bounded(now, 100);
        replied.answered();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(unanswered.within_due(), Err(ConnError::Timeout));
        assert_eq!(
            replied.within_due(),
            Ok(()),
            "a begun answer is never timed out by it"
        );
        assert!(replied.due.lock().unwrap().is_none());
    }

    /// PD-LIM1: the dial's bound when no open states one is DEFAULT_OPEN_TIMEOUT (10 s), and a dial held to it
    /// is still pending one millisecond short of it and failed at the deadline just past it.
    #[test]
    fn default_open_timeout_holds_at_its_boundary() {
        assert_eq!(crate::conns::DEFAULT_OPEN_TIMEOUT, Duration::from_secs(10));
        // Nothing stated (no dial timeout, no declared one): the dial's bound is the default, exactly.
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                for (declared, dial, expected) in [
                    (0, 0, crate::conns::DEFAULT_OPEN_TIMEOUT),
                    (0, 10_000, crate::conns::DEFAULT_OPEN_TIMEOUT),
                    (0, 10_001, Duration::from_millis(10_001)),
                    (0, 1, Duration::from_millis(1)),
                ] {
                    let judge = Arc::new(PendingJudge::default());
                    let connector = bounded_by(&judge, None);
                    declare(&connector, "http", declared);
                    let conn = connector
                        .open_request(OWNER, NEED, &asking(NAMED, 0), false, dial)
                        .expect("the judgement pends");
                    let (bound, _) = bounds(&connector, conn);
                    assert_eq!(
                        bound,
                        expected,
                        "the dial's bound of {:?}",
                        (declared, dial)
                    );
                    connector.close(OWNER, conn).unwrap();
                }
            });
        // A dial held to the default bound, on the paused clock: pending at 10 s - 1 ms, failed past 10 s.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("a paused runtime")
            .block_on(
                crate::conns::native_dial::USE_TOKIO_DIAL_CLOCK.scope((), async {
                    let far = Silent::new();
                    let mut conn = NativeConnection::dial(
                        carrier(CARRIER_HTTP),
                        NativeDial {
                            located: locate(&format!("https://localhost:{}/", far.addr.port()))
                                .unwrap(),
                            addr: far.addr,
                            also: Vec::new(),
                            tls: Some(client_config()),
                            anchors: None,
                            open_timeout: crate::conns::DEFAULT_OPEN_TIMEOUT,
                            storage: storage(),
                            tunnel: None,
                        },
                    )
                    .expect("the connect begins");
                    let mut cx = std::task::Context::from_waker(Waker::noop());
                    let fixture_until = Instant::now() + Duration::from_secs(5);
                    loop {
                        assert!(conn.poll_flushed(&mut cx).is_pending());
                        if !far.first.lock().expect("first bytes").is_empty() {
                            break;
                        }
                        assert!(
                            Instant::now() < fixture_until,
                            "the loopback fixture is ready"
                        );
                        tokio::task::yield_now().await;
                    }
                    tokio::time::advance(
                        crate::conns::DEFAULT_OPEN_TIMEOUT - Duration::from_millis(1),
                    )
                    .await;
                    assert!(
                        conn.poll_flushed(&mut cx).is_pending(),
                        "not before the default bound"
                    );
                    tokio::time::advance(Duration::from_millis(2)).await;
                    let std::task::Poll::Ready(Err(failure)) = conn.poll_flushed(&mut cx) else {
                        panic!("the default bound ends the silent TLS handshake");
                    };
                    assert_eq!(
                        failure.cause.stage,
                        super::super::native_dial::stage::DEADLINE
                    );
                }),
            );
    }
}

// RESOLUTION FAULTS AND PROXY VERDICTS (P095-36): who failed, as the open answers it and as its reason
// names it. A name that does not resolve is the path's failure (`Fault`, `Unreached`), never busbar's policy;
// a guard refusal is a refusal (`Refused`, `Policy`); and on the operator's proxy each keeps its own kind.

/// The answer the next read of `conn` gives, the judgement having answered: ready, the error alone.
fn answered(connector: &Connector, conn: busbar_contract::conn::ConnId) -> Result<(), ConnError> {
    match read_now(connector, conn) {
        std::task::Poll::Ready(read) => read.map(|_| ()),
        std::task::Poll::Pending => panic!("the open answers once its judgement has"),
    }
}

/// A connector judging through `judge`, carrying `http`, with `NEED` declared.
fn declared_through(judge: &Arc<PendingJudge>, proxy: Option<(&str, u16)>) -> Connector {
    let connector = judged_by(judge)
        .proxying(proxy.map(|(host, port)| crate::proxy::test_config(host, port, None, "")));
    connector
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    DeclaredConns::declare(&connector, OWNER, NEED, &need(), None, None).unwrap();
    connector
}

/// PROOF-093-B:118 (cut/TESTS.tsv:303): an open whose name pends answers, once its judgement does, `Fault` for
/// a name that did not resolve or resolved to no addresses (`DEST_UNRESOLVABLE` / `DEST_NO_ADDRESSES`) and
/// `Refused` for a guard refusal, each with the reason of its kind (`conns::pended_verdict`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pended_judgement_keeps_resolution_faults_distinct_from_refusals() {
    use busbar_contract::services::codes::service::{
        DEST_INTERNAL, DEST_METADATA, DEST_NO_ADDRESSES, DEST_UNRESOLVABLE,
    };
    let judge = Arc::new(PendingJudge::default());
    let connector = declared_through(&judge, None);
    for (host, verdict, answer) in [
        ("unresolvable.test", DEST_UNRESOLVABLE, ConnError::Fault),
        ("empty.test", DEST_NO_ADDRESSES, ConnError::Fault),
        ("internal.test", DEST_INTERNAL, ConnError::Refused),
        ("metadata.test", DEST_METADATA, ConnError::Refused),
    ] {
        let conn = connector
            .open(OWNER, NEED, &desc(&format!("http://{host}/v1")))
            .expect("the name's judgement pends");
        assert!(read_now(&connector, conn).is_pending(), "{host}");
        judge.answer(&format!("{host}:80"), Err(verdict));
        assert_eq!(answered(&connector, conn), Err(answer), "{host}");
        let reason = DeclaredConns::conn_refusal(&connector, OWNER, conn);
        let text = super::verdict_text(verdict);
        if answer == ConnError::Fault {
            assert_eq!(
                reason,
                Some(NeedRefusal::Unreached(text.to_owned())),
                "{host}"
            );
        } else {
            assert_eq!(reason, Some(NeedRefusal::Policy(text)), "{host}");
        }
        connector.close(OWNER, conn).unwrap();
    }
}

/// PROOF-093-B:147 (cut/TESTS.tsv:332): the connection table answers a pended name that does not resolve as the
/// exchange's failure: the read is `Fault`, the reason is the path's (`Unreached`), and nothing about it is a
/// refusal of busbar's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_does_not_resolve_fails_the_exchange_and_is_never_a_refusal() {
    use busbar_contract::services::codes::service::DEST_UNRESOLVABLE;
    let judge = Arc::new(PendingJudge::default());
    let connector = declared_through(&judge, None);
    let conn = connector
        .open(OWNER, NEED, &desc("http://nowhere.test/v1"))
        .expect("the name's judgement pends");
    assert!(read_now(&connector, conn).is_pending());
    judge.answer("nowhere.test:80", Err(DEST_UNRESOLVABLE));
    let failed = answered(&connector, conn);
    assert_eq!(failed, Err(ConnError::Fault), "the exchange failed");
    assert_ne!(failed, Err(ConnError::Refused), "never a refusal");
    match DeclaredConns::conn_refusal(&connector, OWNER, conn) {
        Some(NeedRefusal::Unreached(text)) => {
            assert_eq!(text, super::verdict_text(DEST_UNRESOLVABLE));
        }
        other => panic!("the path failed, not busbar's policy: {other:?}"),
    }
    assert_eq!(
        answered(&connector, conn),
        Err(ConnError::Fault),
        "and answers it again"
    );
    connector.close(OWNER, conn).unwrap();
}

/// PROOF-093-B:24 (cut/TESTS.tsv:209): a refusal names the hop that failed. (a) A target the guard refuses
/// is busbar's policy on the target. (b) Through the operator's proxy, a proxy whose own host the guard refuses
/// is the proxy's refusal (`ProxyPolicy`, `Refused`), never folded into "the proxy could not be reached".
/// (c) With no proxy, a target name that does not resolve is the path's failure (`Unreached`), never busbar's
/// policy: pended (the read is `Fault`) and answered at once alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_names_the_hop_that_failed() {
    use busbar_contract::services::codes::service::{
        DEST_INTERNAL, DEST_METADATA, DEST_UNRESOLVABLE,
    };
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}/v1", far.local_addr().unwrap());

    // (a) The target refused: the target's policy.
    let judge = Arc::new(PendingJudge::default());
    let direct = declared_through(&judge, None);
    let conn = direct
        .open(OWNER, NEED, &desc("http://internal.test/v1"))
        .expect("the name's judgement pends");
    judge.answer("internal.test:80", Err(DEST_INTERNAL));
    assert_eq!(answered(&direct, conn), Err(ConnError::Refused));
    assert_eq!(
        DeclaredConns::conn_refusal(&direct, OWNER, conn),
        Some(NeedRefusal::Policy(super::verdict_text(DEST_INTERNAL)))
    );
    direct.close(OWNER, conn).unwrap();

    // (b) The proxy's own host refused (the stand-in guard refuses a non-loopback literal as a metadata host).
    let proxied = declared_through(&judge, Some(("10.0.0.9", 3128)));
    let conn = proxied
        .open(OWNER, NEED, &desc(&target))
        .expect("the open waits on the proxy's judgement");
    assert_eq!(answered(&proxied, conn), Err(ConnError::Refused));
    assert_eq!(
        DeclaredConns::conn_refusal(&proxied, OWNER, conn),
        Some(NeedRefusal::ProxyPolicy(super::verdict_text(DEST_METADATA))),
        "the proxy's refusal, naming the proxy"
    );
    assert_eq!(
        accepted(&far, Duration::from_millis(200)),
        0,
        "the target is never dialled around a refused proxy"
    );
    proxied.close(OWNER, conn).unwrap();

    // (c) No proxy, a name that does not resolve: pended, then at once (the loopback stand-in answers every
    // name it cannot read as a loopback literal `DEST_UNRESOLVABLE` without pending).
    let conn = direct
        .open(OWNER, NEED, &desc("http://nowhere.test/v1"))
        .expect("the name's judgement pends");
    judge.answer("nowhere.test:80", Err(DEST_UNRESOLVABLE));
    assert_eq!(answered(&direct, conn), Err(ConnError::Fault));
    assert_eq!(
        DeclaredConns::conn_refusal(&direct, OWNER, conn),
        Some(NeedRefusal::Unreached(
            super::verdict_text(DEST_UNRESOLVABLE).to_owned()
        ))
    );
    direct.close(OWNER, conn).unwrap();
    let at_once = connector();
    at_once
        .carry_natively(vec![carrier(CARRIER_HTTP)], storage())
        .unwrap();
    DeclaredConns::declare(&at_once, OWNER, NEED, &need(), None, None).unwrap();
    assert!(at_once
        .open(OWNER, NEED, &desc("http://nowhere.test/v1"))
        .is_err());
    assert_eq!(
        at_once.refusal(OWNER, NEED),
        Some(NeedRefusal::Unreached(
            super::verdict_text(DEST_UNRESOLVABLE).to_owned()
        )),
        "the path's failure, never busbar's policy"
    );
}

/// PROOF-093-B:121 (cut/TESTS.tsv:306): the judgement of the operator's proxy keeps its typed answer. A proxy
/// host the guard refuses answers `Refused` with `ProxyPolicy` and the guard's own words; a proxy host whose name
/// does not resolve answers `Fault` with `ProxyUnreached`. Neither is ever the target's, and neither reaches the
/// target. The cause is the proxy's stage either way, so no provider is charged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxy_judgement_refusal_keeps_its_typed_answer() {
    use busbar_contract::services::codes::service::{DEST_METADATA, DEST_UNRESOLVABLE};
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}/v1", far.local_addr().unwrap());
    let judge = Arc::new(PendingJudge::default());

    // Refused at once by the guard.
    let refused = declared_through(&judge, Some(("10.0.0.9", 3128)));
    let conn = refused
        .open(OWNER, NEED, &desc(&target))
        .expect("the open waits on the proxy's judgement");
    assert_eq!(answered(&refused, conn), Err(ConnError::Refused));
    assert_eq!(
        DeclaredConns::conn_refusal(&refused, OWNER, conn),
        Some(NeedRefusal::ProxyPolicy(super::verdict_text(DEST_METADATA)))
    );
    assert_eq!(
        refused.failure_cause(OWNER, conn).map(|cause| cause.stage),
        Some(super::native_dial::stage::PROXY),
        "the proxy's stage"
    );
    refused.close(OWNER, conn).unwrap();

    // A proxy name whose judgement pends and does not resolve.
    let unreached = declared_through(&judge, Some(("proxy.test", 3128)));
    let conn = unreached
        .open(OWNER, NEED, &desc(&target))
        .expect("the open waits on the proxy's judgement");
    assert!(read_now(&unreached, conn).is_pending());
    judge.answer("proxy.test:3128", Err(DEST_UNRESOLVABLE));
    assert_eq!(answered(&unreached, conn), Err(ConnError::Fault));
    assert_eq!(
        DeclaredConns::conn_refusal(&unreached, OWNER, conn),
        Some(NeedRefusal::ProxyUnreached(
            super::verdict_text(DEST_UNRESOLVABLE).to_owned()
        ))
    );
    assert_eq!(
        unreached
            .failure_cause(OWNER, conn)
            .map(|cause| cause.stage),
        Some(super::native_dial::stage::PROXY),
        "the proxy's stage"
    );
    unreached.close(OWNER, conn).unwrap();
    assert_eq!(
        accepted(&far, Duration::from_millis(200)),
        0,
        "the target is never dialled around a proxy that failed"
    );
}

/// A1 4.4: an open request body that was never ended is unfinished whatever was read of its answer: on release its
/// connection is never kept for another exchange (its stream is reset, no end of the body is ever sent). The same
/// exchange with its body ended (or whole) is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_resets_an_unended_open_body_and_keeps_an_ended_one() {
    use super::native_conns::{Exchange, State};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    for open_body in [false, true] {
        let conn = connected(addr).await;
        let (_far, _) = listener.accept().unwrap();
        let exchange = Exchange {
            state: State::Dialled(conn),
            sending: None,
            stream: None,
            ended: true,
            failed: None,
            cause: None,
            refused: None,
            key: Some(key(1)),
            reopen: None,
            kept: false,
            redialled: false,
            resend: false,
            sealed: None,
            evidence: smallvec::SmallVec::new(),
            upgraded: None,
            last_text: None,
            closed_with: None,
            judged_under: crate::guard::generation(),
            open_body,
        };
        assert_eq!(
            exchange.release().is_ok(),
            !open_body,
            "an answer read to its end is kept only when its request body is not left open (open_body {open_body})"
        );
    }
}

#[test]
fn closing_a_checked_out_exchange_keeps_its_slot_retired() {
    use super::native_conns::{Exchange, NativeHeld, State};
    use std::task::Waker;

    let held = NativeHeld::new(
        Exchange {
            state: State::Gone,
            sending: None,
            stream: None,
            ended: false,
            failed: None,
            cause: None,
            refused: None,
            key: None,
            reopen: None,
            kept: false,
            redialled: false,
            resend: false,
            sealed: None,
            evidence: smallvec::SmallVec::new(),
            upgraded: None,
            last_text: None,
            closed_with: None,
            judged_under: crate::guard::generation(),
            open_body: false,
        },
        0,
    );
    let exchange = held.begin(Waker::noop()).unwrap();
    assert!(held.take().is_none());
    assert!(held.ready(Waker::noop()));
    held.end(exchange);
    assert!(held.begin(Waker::noop()).is_none());
}

/// LIM-SWEEP (cold/egress.rs): the root timer's pass sweeps the refusal limiter's keys at most once a
/// second. With a sweep taken at `t`, a key whose minute ends just after it is still held by a pass
/// 999 ms later (no sweep), and the pass at exactly one second sweeps it and hands its held repeats
/// back for the summary.
#[test]
fn sweep_holds_at_its_boundary() {
    use crate::cold::egress::{Action, Limiter};
    let mut limiter = Limiter::default();
    let t0 = Instant::now();
    let swept_at = t0 + Duration::from_secs(120);
    // A key first written 59.5 s before the sweep, and held once since: its minute ends 0.5 s after it.
    let written = swept_at - Duration::from_millis(59_500);
    assert_eq!(
        limiter
            .admit("late.test:443", Action::Dial, "refused", written)
            .0,
        Some(0)
    );
    assert_eq!(
        limiter
            .admit("late.test:443", Action::Dial, "refused", written)
            .0,
        None,
        "held within its minute"
    );
    assert_eq!(
        limiter.flush(swept_at, false).suppressed(Action::Dial),
        0,
        "the sweep at `t`: the key's minute is not over"
    );
    assert_eq!(
        limiter
            .flush(swept_at + Duration::from_millis(999), false)
            .suppressed(Action::Dial),
        0,
        "999 ms after a sweep the pass does not sweep, though the key's minute is over"
    );
    assert_eq!(
        limiter
            .flush(swept_at + Duration::from_secs(1), false)
            .suppressed(Action::Dial),
        1,
        "at one second the pass sweeps: the expired key's held repeat is handed back"
    );
}
