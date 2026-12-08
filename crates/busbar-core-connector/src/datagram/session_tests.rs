// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The datagram session over a scripted transport and fake rules: what core decides about paths, security,
//! liveness and the carry, with no socket; the scripted port hands back real sessions of a linked framer it
//! never calls.

use super::*;
use crate::datagram::secure::{PROFILE_AEAD_AES_128_GCM, PROFILE_AEAD_AES_256_GCM};
use crate::datagram::SILENCE_LIMIT;
use crate::guard::{Entry, Guard, Metadata};
use busbar_contract::conn::codes::EGRESS_DEFAULT;
use busbar_contract::net::IpNet;
use busbar_kernel::audit::auditlog::AuditRowInput;
use std::sync::{Mutex, PoisonError};

const ROUTE: u32 = 7;

fn far(n: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, n], 40_000))
}

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 50_000))
}

/// Which call of the scripted transport a reply answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum When {
    Begin,
    Rendezvous,
    Datagram,
    /// EV_PATH with exactly these flags.
    Path(u32),
    Keying,
    Emit,
}

/// What the scripted transport answers.
#[derive(Clone)]
enum Out {
    Send {
        path: u32,
        secured: bool,
        bytes: &'static [u8],
    },
    Secure {
        path: u32,
        role: u32,
        /// The far end's certificate digest (SHA-256) the session states.
        digest: [u8; 32],
    },
    Rendezvous(&'static str),
    Target(&'static str),
    Proven(u32),
    Bind(u32, Option<u32>),
    Head {
        stream: u64,
        pairs: Vec<(&'static str, &'static str)>,
    },
    Body {
        stream: u64,
        flags: u32,
        bytes: &'static [u8],
    },
    End(u64),
    Full(u64),
    Writable(u64),
}

/// What the scripted transport saw, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Path {
        path: u32,
        flags: u32,
        addr: String,
    },
    Keying {
        path: u32,
        profile: u32,
    },
    Datagram {
        path: u32,
        secured: bool,
        bytes: Vec<u8>,
    },
    Timer,
    Emit {
        stream: u64,
        pieces: u32,
        arg: u32,
        body: Option<Vec<u8>>,
    },
}

#[derive(Default)]
struct Script {
    replies: Vec<(When, Vec<Out>)>,
    seen: Vec<Seen>,
    began: Option<(u32, u32, String, Vec<u8>, String)>,
    flush: bool,
    paced: bool,
}

type Shared = Arc<Mutex<Script>>;

/// A stream head's records: one PAIR per `(name, value)`.
fn pairs(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut head = Reply::new();
    for (name, value) in pairs {
        head.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    Vec::from(head.as_bytes())
}

fn emit_out(out: &Out, sink: &mut dyn FnMut(TransportOut<'_>)) {
    match out {
        Out::Send {
            path,
            secured,
            bytes,
        } => sink(TransportOut::SendTo {
            path: *path,
            secured: *secured,
            bytes,
        }),
        Out::Secure { path, role, digest } => {
            sink(TransportOut::Secure {
                path: *path,
                role: *role,
                alg: wire::FP_SHA256,
                peer_fingerprint: digest,
            });
        }
        Out::Rendezvous(text) => sink(TransportOut::Rendezvous(text)),
        Out::Target(text) => sink(TransportOut::PathTarget(text)),
        Out::Proven(path) => sink(TransportOut::PathProven { path: *path }),
        Out::Bind(path, from) => sink(TransportOut::PathBind {
            path: *path,
            from: *from,
        }),
        Out::Head { stream, pairs: p } => {
            let head = pairs(p);
            sink(TransportOut::StreamHead {
                stream: *stream,
                end_stream: false,
                head: Records::new(&head),
            });
        }
        Out::Body {
            stream,
            flags,
            bytes,
        } => sink(TransportOut::StreamBody {
            stream: *stream,
            flags: *flags,
            bytes,
        }),
        Out::End(stream) => sink(TransportOut::StreamEnd(*stream)),
        Out::Full(stream) => sink(TransportOut::StreamFull(*stream)),
        Out::Writable(stream) => sink(TransportOut::StreamWritable(*stream)),
    }
}

/// The first reply waiting for `when`, taken and answered.
fn answer(script: &mut Script, when: When, sink: &mut dyn FnMut(TransportOut<'_>)) {
    if let Some(at) = script.replies.iter().position(|(w, _)| *w == when) {
        let (_, outs) = script.replies.remove(at);
        for out in &outs {
            emit_out(out, sink);
        }
    }
}

/// The scripted transport: a test impl of the port, answering from its script. Its sessions are real ones of the
/// linked fixture framer ([`crate::datagram::framer_tests`]), which it never calls: the session holds what it holds
/// in production, the port and a `TransportSession` of it.
struct Fake(Shared);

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

    fn flush_notice(&self) -> bool {
        self.0.lock().unwrap().flush
    }

    fn paced_notice(&self) -> bool {
        self.0.lock().unwrap().paced
    }

    fn begin(
        &self,
        conn: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        let mut script = self.0.lock().unwrap();
        script.began = Some((
            conn.role,
            conn.flags,
            String::from(conn.local),
            Vec::from(conn.head),
            String::from(conn.local_fingerprint),
        ));
        answer(&mut script, When::Begin, sink);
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

    fn event(
        &self,
        _: &mut TransportSession,
        ev: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        let mut script = self.0.lock().unwrap();
        match ev {
            TransportEvent::Rendezvous(_) => answer(&mut script, When::Rendezvous, sink),
            TransportEvent::Path { path, flags, addr } => {
                script.seen.push(Seen::Path {
                    path,
                    flags,
                    addr: String::from(addr),
                });
                answer(&mut script, When::Path(flags), sink);
            }
            TransportEvent::Keying { path, profile, .. } => {
                script.seen.push(Seen::Keying { path, profile });
                answer(&mut script, When::Keying, sink);
            }
        }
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
        let mut script = self.0.lock().unwrap();
        script.seen.push(Seen::Datagram {
            path,
            secured,
            bytes: Vec::from(bytes),
        });
        answer(&mut script, When::Datagram, sink);
        Ok(())
    }

    fn timer(
        &self,
        _: &mut TransportSession,
        _sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.0.lock().unwrap().seen.push(Seen::Timer);
        Ok(())
    }

    fn emit(
        &self,
        _: &mut TransportSession,
        stream: u64,
        pieces: u32,
        arg: u32,
        _credit: u64,
        parts: EmitParts<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        let mut script = self.0.lock().unwrap();
        script.seen.push(Seen::Emit {
            stream,
            pieces,
            arg,
            body: parts.body.map(Vec::from),
        });
        answer(&mut script, When::Emit, sink);
        Ok(())
    }
}

/// The real egress guard (the connector's own `Guard`, open private-range policy so the documentation addresses
/// these tests use are admitted) with `refused` on its blocked list: an address on it is refused by the guard
/// itself, and the real judge writes the `datagram_target_denied` row.
fn guard_refusing(refused: &[SocketAddr]) -> Guard {
    let guard = Guard {
        block_private: false,
        ..Guard::default()
    };
    refuse(&guard, refused);
    guard
}

/// Replace the guard's blocked list with `refused` (by address; the port is not part of the guard's rule).
fn refuse(guard: &Guard, refused: &[SocketAddr]) {
    let blocked = refused
        .iter()
        .map(|a| Entry::Net(IpNet::host(a.ip())))
        .collect();
    *guard
        .metadata
        .write()
        .unwrap_or_else(PoisonError::into_inner) = Arc::new(Metadata { blocked });
}

/// The audit rows the session wrote, each as `<row> <route> <values>`: the action without its `datagram_` or
/// `dtls_` prefix, then the values of the message's `name=value` words (`target_denied 7 192.0.2.9:40000`).
#[derive(Default)]
struct Audit(Mutex<Vec<String>>);

impl Audit {
    /// The session's audit, its rows kept in `rows`.
    fn writer(rows: &Arc<Audit>) -> Arc<DatagramAudit> {
        let rows = Arc::clone(rows);
        Arc::new(DatagramAudit::with_sink(
            Arc::from("calls"),
            Arc::new(move |row: AuditRowInput| {
                let action = row.action.as_str();
                let action = action
                    .strip_prefix("datagram_")
                    .or_else(|| action.strip_prefix("dtls_"))
                    .unwrap_or(action);
                let mut line = String::from(action);
                for word in row.message.split(' ') {
                    line.push(' ');
                    line.push_str(word.split_once('=').map_or(word, |(_, value)| value));
                }
                rows.0.lock().unwrap().push(line);
            }),
        ))
    }
}

/// A certificate digest from its `sha-256 AB:CD:…` text.
fn digest_of(text: &str) -> [u8; 32] {
    let hex = text
        .strip_prefix("sha-256 ")
        .expect("a sha-256 fingerprint");
    let mut digest = [0_u8; 32];
    for (byte, pair) in digest.iter_mut().zip(hex.split(':')) {
        *byte = u8::from_str_radix(pair, 16).expect("hex");
    }
    digest
}

/// The far end of a secured path: a real DTLS association on its own host certificate, told the session's
/// certificate digest, carried to and from the session over the path's address.
struct FarEnd {
    host: DtlsHostCert,
    dtls: DtlsAssociation,
    addr: SocketAddr,
    /// How many of the rig's sends toward `addr` it has already taken.
    taken: usize,
    /// What it produced that was not a record for the session (keying, opened data, failures).
    seen: Vec<SecureStep>,
}

impl FarEnd {
    /// A far end of the process's host certificate (the one every rig's session presents) at `addr`.
    fn new(role: SecureRole, addr: SocketAddr) -> Self {
        let session_cert = DtlsHostCert::mint().expect("the facade states DTLS in this test graph");
        let host = DtlsHostCert::fresh().expect("the facade states DTLS in this test graph");
        let peer = PeerDigest {
            alg: wire::FP_SHA256,
            digest: digest_of(session_cert.fingerprint_text()).to_vec(),
        };
        let dtls = host.secure(role, peer, Instant::now()).unwrap();
        FarEnd {
            host,
            dtls,
            addr,
            taken: 0,
            seen: Vec::new(),
        }
    }

    /// This far end's certificate digest, as the session is told it.
    fn digest(&self) -> [u8; 32] {
        digest_of(self.host.fingerprint_text())
    }

    /// Carry records both ways at `secs` until neither end has one more to say: the far end's own clock first,
    /// every record it sends heard by the session, every datagram the session sent it handed back.
    fn pump(&mut self, r: &mut Rig, secs: u64) {
        let now = r.at(secs);
        let mut out = Vec::new();
        self.dtls.timeout(now, &mut out);
        loop {
            let mut moved = false;
            for step in out.drain(..) {
                match step {
                    SecureStep::Send(record) => {
                        r.hear(self.addr, &record, secs);
                        moved = true;
                    }
                    other => self.seen.push(other),
                }
            }
            let sent: Vec<Vec<u8>> = r
                .sends()
                .into_iter()
                .filter(|(to, _)| *to == self.addr)
                .map(|(_, bytes)| bytes)
                .collect();
            for record in &sent[self.taken..] {
                self.dtls.input(record, now, &mut out);
                moved = true;
            }
            self.taken = sent.len();
            if !moved {
                break;
            }
        }
    }
}

/// The PATH_PROVEN rule: core heard from the path since it was made.
fn proven(path: &Path, now: Instant) -> Result<(), PathRefusal> {
    match path.last_heard {
        Some(heard) if heard >= path.made_at && heard <= now => Ok(()),
        _ => Err(PathRefusal::Rejected),
    }
}

/// A PATH_PROVEN judge: whether the path is proven at the instant.
type ProofFn = fn(&Path, Instant) -> Result<(), PathRefusal>;

#[derive(Default)]
struct Setup {
    dial: bool,
    head: Vec<u8>,
    replies: Vec<(When, Vec<Out>)>,
    refuse: Vec<SocketAddr>,
    flush: bool,
    paced: bool,
    /// The PATH_PROVEN judge (default: the made-since rule [`proven`]).
    proof: Option<ProofFn>,
}

struct Rig {
    s: DatagramSession,
    script: Shared,
    /// The egress guard the session's judge asks (shared: [`refuse`] changes what it blocks).
    guard: Guard,
    audit: Arc<Audit>,
    /// The session's host certificate: the process's real one, on the facade's DTLS.
    cert: Arc<DtlsHostCert>,
    t0: Instant,
    fx: Vec<Effect>,
}

fn rig(setup: Setup) -> Rig {
    let script = Arc::new(Mutex::new(Script {
        replies: setup.replies,
        flush: setup.flush,
        paced: setup.paced,
        ..Script::default()
    }));
    let guard = guard_refusing(&setup.refuse);
    let audit = Arc::new(Audit::default());
    let session_audit = Audit::writer(&audit);
    let targets = Arc::new(EgressTargets::new(
        Arc::new(guard.clone()),
        Arc::new(|_: u32| EGRESS_DEFAULT),
        Arc::clone(&session_audit),
    ));
    let cert = DtlsHostCert::mint().expect("the facade states DTLS in this test graph");
    let rules = Deps {
        transport: Arc::new(Fake(Arc::clone(&script))),
        route: ROUTE,
        targets,
        cert: Arc::clone(&cert),
        audit: session_audit,
        accept_proven: setup.proof.unwrap_or(proven),
    };
    let side = if setup.dial { Side::Dial } else { Side::Accept };
    let t0 = Instant::now();
    let mut fx = Vec::new();
    let s = match DatagramSession::begin(rules, side, local(), &setup.head, t0, 1, &mut fx) {
        Ok(s) => s,
        Err(e) => panic!("begin refused: {e:?}"),
    };
    Rig {
        s,
        script,
        guard,
        audit,
        cert,
        t0,
        fx,
    }
}

impl Rig {
    fn at(&self, secs: u64) -> Instant {
        self.t0 + Duration::from_secs(secs)
    }

    fn offer(&mut self) {
        let t0 = self.t0;
        self.s
            .rendezvous("the far end's description", t0, 1, &mut self.fx)
            .unwrap();
    }

    fn hear(&mut self, from: SocketAddr, bytes: &[u8], secs: u64) {
        let at = self.at(secs);
        self.s.datagram(from, bytes, at, 1, &mut self.fx);
    }

    fn timer(&mut self, secs: u64) {
        let at = self.at(secs);
        self.s.timer(at, 1, &mut self.fx);
    }

    fn send(&mut self, stream: u64, flags: u32, payload: &[u8]) -> Result<bool, RecordsDenied> {
        let t0 = self.t0;
        self.s.send(stream, flags, payload, t0, 1, &mut self.fx)
    }

    fn reply(&self, when: When, outs: Vec<Out>) {
        self.script.lock().unwrap().replies.push((when, outs));
    }

    fn seen(&self) -> Vec<Seen> {
        self.script.lock().unwrap().seen.clone()
    }

    fn told(&self, flags: u32) -> Vec<(u32, String)> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Path {
                    path,
                    flags: f,
                    addr,
                } if f == flags => Some((path, addr)),
                _ => None,
            })
            .collect()
    }

    fn emits(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| matches!(s, Seen::Emit { .. }))
            .collect()
    }

    fn sends(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.fx
            .iter()
            .filter_map(|e| match e {
                Effect::Send { to, bytes } => Some((*to, bytes.clone())),
                _ => None,
            })
            .collect()
    }

    fn pieces(&self) -> Vec<(u32, Vec<u8>)> {
        self.fx
            .iter()
            .filter_map(|e| match e {
                Effect::Piece(p) => Some((p.flags, p.bytes.clone())),
                _ => None,
            })
            .collect()
    }

    fn settled(&self) -> Vec<Lines> {
        self.fx
            .iter()
            .filter_map(|e| match e {
                Effect::Settled(lines) => Some(lines.clone()),
                _ => None,
            })
            .collect()
    }

    fn closed(&self) -> Vec<&'static str> {
        self.fx
            .iter()
            .filter_map(|e| match e {
                Effect::Closed(reason) => Some(*reason),
                _ => None,
            })
            .collect()
    }

    fn audited(&self) -> Vec<String> {
        self.audit.0.lock().unwrap().clone()
    }
}

fn lines(media: &[&str], channels: &[&str]) -> Lines {
    Lines {
        media: media.iter().map(|m| Box::from(*m)).collect(),
        channels: channels.iter().map(|c| Box::from(*c)).collect(),
    }
}

#[test]
fn begin_hands_the_transport_the_datagram_terms() {
    let opening = lines(&["audio"], &["events"]).write().unwrap();
    let dial = rig(Setup {
        dial: true,
        head: Vec::from(&opening[..]),
        replies: vec![(When::Begin, vec![Out::Rendezvous("the local offer")])],
        ..Setup::default()
    });
    assert_eq!(
        dial.script.lock().unwrap().began,
        Some((
            wire::ROLE_DATAGRAM,
            wire::CONN_DIAL,
            String::from("127.0.0.1:50000"),
            Vec::from(&opening[..]),
            String::from(dial.cert.fingerprint_text()),
        ))
    );
    assert!(matches!(
        dial.fx.first(),
        Some(Effect::Rendezvous(text)) if &**text == "the local offer"
    ));

    // An accept never states a head, whatever it was handed.
    let accept = rig(Setup {
        head: Vec::from(&opening[..]),
        ..Setup::default()
    });
    let began = accept.script.lock().unwrap().began.clone().unwrap();
    assert_eq!((began.0, began.1), (wire::ROLE_DATAGRAM, wire::CONN_ACCEPT));
    assert!(began.3.is_empty());
}

#[test]
fn a_denied_target_never_gets_a_byte_and_is_audited() {
    let mut r = rig(Setup {
        refuse: vec![far(9)],
        replies: vec![
            (
                When::Rendezvous,
                vec![
                    Out::Target("192.0.2.9:40000"),
                    Out::Target("not an address"),
                ],
            ),
            // The session tries to reach the refused address anyway, by every id it could name.
            (
                When::Path(wire::PATH_DENIED),
                vec![
                    Out::Send {
                        path: 0,
                        secured: false,
                        bytes: b"check",
                    },
                    Out::Send {
                        path: 1,
                        secured: false,
                        bytes: b"check",
                    },
                ],
            ),
        ],
        ..Setup::default()
    });
    r.offer();

    assert_eq!(
        r.told(wire::PATH_DENIED),
        vec![
            (0, String::from("192.0.2.9:40000")),
            (0, String::from("not an address"))
        ]
    );
    // The real judge wrote the refusal's own row for the address (route and address); a target with no address
    // the judge could see is refused and audited by the session.
    assert_eq!(
        r.audited(),
        vec![
            String::from("target_denied 7 192.0.2.9:40000"),
            String::from("target_denied 7 0.0.0.0:0")
        ]
    );
    assert!(r.told(wire::PATH_NEW).is_empty());
    assert!(
        r.sends().is_empty(),
        "nothing is sent toward a refused target"
    );
    assert_eq!(r.s.dropped(), 2);
}

#[test]
fn an_admitted_target_becomes_a_path() {
    let mut r = rig(Setup {
        replies: vec![(When::Rendezvous, vec![Out::Target(" 192.0.2.5:40000 ")])],
        ..Setup::default()
    });
    r.offer();
    assert_eq!(
        r.told(wire::PATH_NEW),
        vec![(1, String::from("192.0.2.5:40000"))]
    );
    assert!(r.audited().is_empty());
}

#[test]
fn a_proven_path_not_heard_is_rejected() {
    let mut r = rig(Setup {
        replies: vec![
            (When::Rendezvous, vec![Out::Target("192.0.2.5:40000")]),
            (
                When::Path(wire::PATH_NEW),
                vec![Out::Proven(1), Out::Proven(9)],
            ),
            (When::Datagram, vec![Out::Proven(1)]),
        ],
        ..Setup::default()
    });
    r.offer();
    // Path 1 was only named, never heard; path 9 does not exist.
    assert_eq!(
        r.told(wire::PATH_REJECTED),
        vec![(1, String::from("192.0.2.5:40000")), (9, String::new())]
    );
    assert!(r.told(wire::PATH_VERIFIED).is_empty());

    // Once core itself heard from its address, the same proof is accepted.
    r.hear(far(5), b"check", 1);
    assert_eq!(
        r.told(wire::PATH_VERIFIED),
        vec![(1, String::from("192.0.2.5:40000"))]
    );
}

#[test]
fn a_bind_of_a_path_that_is_not_verified_is_rejected() {
    let mut r = rig(Setup {
        replies: vec![(When::Datagram, vec![Out::Bind(1, None)])],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 0);
    assert_eq!(r.told(wire::PATH_REJECTED), vec![(1, far(1).to_string())]);
    assert!(r.told(wire::PATH_BOUND).is_empty());
}

#[test]
fn normal_close_notifies_the_peer_of_an_established_dtls_leg() {
    let mut peer = FarEnd::new(SecureRole::Client, far(1));
    let mut r = rig(Setup {
        replies: vec![(
            When::Datagram,
            vec![
                Out::Proven(1),
                Out::Bind(1, None),
                Out::Secure {
                    path: 1,
                    role: wire::DTLS_SERVER,
                    digest: peer.digest(),
                },
            ],
        )],
        ..Setup::default()
    });
    r.hear(peer.addr, b"check", 0);
    peer.pump(&mut r, 0);
    assert!(peer.seen.iter().any(|s| matches!(s, SecureStep::Keyed(_))));

    let now = r.at(1);
    r.s.close(now, 1, &mut r.fx);
    assert!(r.s.is_closed());
    peer.pump(&mut r, 1);
    assert!(
        peer.seen.iter().any(|s| matches!(
            s,
            SecureStep::Failed(crate::datagram::secure::CLOSED_BY_PEER)
        )),
        "the far peer must receive authenticated DTLS close_notify on normal close"
    );
}

#[test]
fn normal_close_notifies_the_peer_of_each_of_two_established_dtls_legs() {
    // Two verified paths, each with its own DTLS association; path 1 is bound, path 2 is not.
    let mut peer1 = FarEnd::new(SecureRole::Client, far(1));
    let mut peer2 = FarEnd::new(SecureRole::Client, far(2));
    let mut r = rig(Setup {
        replies: vec![
            (
                When::Datagram,
                vec![
                    Out::Proven(1),
                    Out::Bind(1, None),
                    Out::Secure {
                        path: 1,
                        role: wire::DTLS_SERVER,
                        digest: peer1.digest(),
                    },
                ],
            ),
            (
                When::Datagram,
                vec![
                    Out::Proven(2),
                    Out::Secure {
                        path: 2,
                        role: wire::DTLS_SERVER,
                        digest: peer2.digest(),
                    },
                ],
            ),
        ],
        ..Setup::default()
    });
    r.hear(peer1.addr, b"check", 0);
    r.hear(peer2.addr, b"check", 0);
    assert_eq!(r.s.security.len(), 2, "one association per leg");
    peer1.pump(&mut r, 0);
    peer2.pump(&mut r, 0);
    for peer in [&peer1, &peer2] {
        assert!(
            peer.seen.iter().any(|s| matches!(s, SecureStep::Keyed(_))),
            "{} is established before the close",
            peer.addr
        );
    }

    let now = r.at(1);
    r.s.close(now, 1, &mut r.fx);
    assert!(r.s.is_closed());
    peer1.pump(&mut r, 1);
    peer2.pump(&mut r, 1);
    for peer in [&peer1, &peer2] {
        assert!(
            peer.seen.iter().any(|s| matches!(
                s,
                SecureStep::Failed(crate::datagram::secure::CLOSED_BY_PEER)
            )),
            "the peer at {} must receive authenticated DTLS close_notify on normal close",
            peer.addr
        );
    }
}

#[test]
fn a_secured_send_to_a_path_that_is_not_bound_is_dropped() {
    // A real DTLS client at path 1's address: the session is the server and states this far end's digest.
    let mut far_end = FarEnd::new(SecureRole::Client, far(1));
    let mut r = rig(Setup {
        replies: vec![
            (When::Datagram, vec![Out::Proven(1), Out::Bind(1, None)]),
            (
                When::Datagram,
                vec![
                    Out::Proven(2),
                    Out::Secure {
                        path: 1,
                        role: wire::DTLS_SERVER,
                        digest: far_end.digest(),
                    },
                ],
            ),
            (
                When::Keying,
                vec![
                    Out::Send {
                        path: 2,
                        secured: true,
                        bytes: b"secret",
                    },
                    Out::Send {
                        path: 1,
                        secured: true,
                        bytes: b"secret",
                    },
                ],
            ),
        ],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 0);
    r.hear(far(2), b"b", 0);
    assert_eq!(r.told(wire::PATH_VERIFIED).len(), 2);
    assert_eq!(r.told(wire::PATH_BOUND), vec![(1, far(1).to_string())]);
    assert_eq!(r.s.security.len(), 1, "one security was made, on path 1");

    // The far end's handshake records go to path 1's security, which keys; the transport then seals to both paths.
    far_end.pump(&mut r, 0);
    assert!(r.seen().iter().any(|s| matches!(
        s,
        Seen::Keying { path: 1, profile }
            if *profile == PROFILE_AEAD_AES_128_GCM || *profile == PROFILE_AEAD_AES_256_GCM
    )));
    // The one sealed message reached the far end, opened to what the transport sent; the path that is not bound
    // got none.
    let opened: Vec<&Vec<u8>> = far_end
        .seen
        .iter()
        .filter_map(|s| match s {
            SecureStep::Opened(bytes) => Some(bytes),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec![&Vec::from(&b"secret"[..])]);
    assert!(r.sends().iter().all(|(to, _)| *to != far(2)));
    assert_eq!(r.s.dropped(), 1);
}

#[test]
fn secure_on_an_unverified_path_is_rejected() {
    let mut r = rig(Setup {
        replies: vec![(
            When::Datagram,
            vec![Out::Secure {
                path: 1,
                role: wire::DTLS_CLIENT,
                digest: [7; 32],
            }],
        )],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 0);
    assert_eq!(r.told(wire::PATH_REJECTED), vec![(1, far(1).to_string())]);
    assert!(r.s.security.is_empty(), "no security was made");

    // With no security on the path, a record-looking datagram is the session's own, clear.
    r.hear(far(1), b"\x16ok", 1);
    assert!(r.seen().contains(&Seen::Datagram {
        path: 1,
        secured: false,
        bytes: Vec::from(&b"\x16ok"[..]),
    }));
    assert!(!r.seen().iter().any(|s| matches!(s, Seen::Keying { .. })));
    assert!(r.sends().is_empty());
}

#[test]
fn a_far_certificate_that_does_not_match_is_rejected_and_audited() {
    // A real DTLS server at path 1's address, with a real certificate; the session is the client and is told a
    // digest that certificate does not have.
    let mut far_end = FarEnd::new(SecureRole::Server, far(1));
    let mut r = rig(Setup {
        replies: vec![(
            When::Datagram,
            vec![
                Out::Proven(1),
                Out::Bind(1, None),
                Out::Secure {
                    path: 1,
                    role: wire::DTLS_CLIENT,
                    digest: [7; 32],
                },
            ],
        )],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 0);
    assert_eq!(
        r.s.security.len(),
        1,
        "the session started its client handshake"
    );
    far_end.pump(&mut r, 1);
    assert_eq!(r.told(wire::PATH_REJECTED), vec![(1, far(1).to_string())]);
    assert_eq!(r.audited(), vec![String::from("fingerprint_mismatch 7")]);
    assert!(!r.seen().iter().any(|s| matches!(s, Seen::Keying { .. })));

    // The failed security is gone: a later record never keys the path.
    r.hear(far(1), b"\x16ok", 2);
    assert!(!r.seen().iter().any(|s| matches!(s, Seen::Keying { .. })));
}

#[test]
fn an_unverified_paths_sends_stop_when_the_budget_refuses() {
    use crate::datagram::UNPROVEN_PER_SECOND;
    let cap = UNPROVEN_PER_SECOND as usize;
    // One datagram past the path's per-second budget, all in the same second.
    let past_the_cap = || {
        vec![
            Out::Send {
                path: 1,
                secured: false,
                bytes: b"x",
            };
            cap + 1
        ]
    };
    let mut r = rig(Setup {
        replies: vec![
            (When::Datagram, past_the_cap()),
            (When::Datagram, vec![Out::Proven(1)]),
            (When::Datagram, past_the_cap()),
        ],
        ..Setup::default()
    });
    // Heard 10 bytes: the reflection guard allows 30 back, so it is the budget that refuses.
    r.hear(far(1), n_bytes(10), 0);
    assert_eq!(r.sends().len(), cap, "the budget allows its per-second cap");
    assert_eq!(r.s.dropped(), 1);

    // A verified path is not budgeted.
    r.hear(far(1), b"b", 0);
    r.hear(far(1), b"c", 0);
    assert_eq!(r.sends().len(), 2 * cap + 1);
    assert_eq!(r.s.dropped(), 1);
}

#[test]
fn liveness_expiry_closes_and_audits() {
    let mut r = rig(Setup {
        replies: vec![(When::Datagram, vec![Out::Proven(1), Out::Bind(1, None)])],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 1);
    assert_eq!(r.s.deadline(), Some(r.at(1) + SILENCE_LIMIT));
    r.timer(30);
    assert!(!r.s.is_closed());

    r.timer(31);
    assert!(r.s.is_closed());
    assert_eq!(r.closed(), vec!["liveness"]);
    assert_eq!(r.audited(), vec![String::from("session_ended 7 liveness")]);
    assert_eq!(
        r.emits(),
        vec![Seen::Emit {
            stream: 0,
            pieces: wire::E_CLOSE,
            arg: wire::CR_TIMEOUT,
            body: None,
        }]
    );
    assert_eq!(r.s.deadline(), None);

    // Nothing more goes either way.
    let before = r.seen().len();
    r.hear(far(1), b"late", 32);
    r.timer(40);
    assert_eq!(r.seen().len(), before);
    assert_eq!(
        r.send(1, wire::MSG_TEXT, b"x"),
        Err(RecordsDenied::Unavailable)
    );
    assert_eq!(r.closed(), vec!["liveness"]);
}

#[test]
fn a_bound_path_heard_stays_alive() {
    let mut r = rig(Setup {
        replies: vec![(When::Datagram, vec![Out::Proven(1), Out::Bind(1, None)])],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 0);
    r.hear(far(1), b"b", 20);
    r.timer(45);
    assert!(!r.s.is_closed());
    r.timer(50);
    assert_eq!(r.closed(), vec!["liveness"]);
}

fn stream_kind_head(stream: u64, kind: u32, line: u32, word: &str, head: &[u8]) -> Vec<u8> {
    let mut record = Reply::new();
    record
        .put_pod_tail(
            plane::tag::STREAM_KIND,
            &plane::StreamKindRec { kind, line },
            word.as_bytes(),
        )
        .unwrap();
    let mut bytes = Vec::from(stream.to_le_bytes());
    bytes.extend_from_slice(record.as_bytes());
    bytes.extend_from_slice(head);
    bytes
}

fn with_id(stream: u64, bytes: &[u8]) -> Vec<u8> {
    let mut piece = Vec::from(stream.to_le_bytes());
    piece.extend_from_slice(bytes);
    piece
}

#[test]
fn each_streams_first_piece_is_its_stream_kind_head() {
    let audio = vec![("kind", "audio"), ("codec", "opus")];
    let mut r = rig(Setup {
        replies: vec![(
            When::Rendezvous,
            vec![
                Out::Body {
                    stream: 7,
                    flags: wire::MSG_BINARY | wire::MSG_FIN,
                    bytes: b"before its head",
                },
                Out::Head {
                    stream: 7,
                    pairs: audio.clone(),
                },
                Out::Body {
                    stream: 7,
                    flags: wire::MSG_BINARY | wire::MSG_FIN,
                    bytes: b"frame",
                },
                Out::Body {
                    stream: 9,
                    flags: wire::MSG_TEXT | wire::MSG_FIN,
                    bytes: b"no head",
                },
                Out::Head {
                    stream: 8,
                    pairs: vec![("label", "chat")],
                },
                Out::Head {
                    stream: 7,
                    pairs: vec![("kind", "video")],
                },
                Out::Body {
                    stream: 8,
                    flags: wire::MSG_TEXT | wire::MSG_FIN,
                    bytes: b"hi",
                },
                Out::End(8),
                Out::Body {
                    stream: 8,
                    flags: wire::MSG_TEXT | wire::MSG_FIN,
                    bytes: b"after its end",
                },
            ],
        )],
        ..Setup::default()
    });
    r.offer();
    assert_eq!(
        r.pieces(),
        vec![
            (
                plane::P_HEAD,
                stream_kind_head(7, plane::SK_MEDIA, 0, "audio", &pairs(&audio))
            ),
            (plane::P_BINARY | plane::P_FIN, with_id(7, b"frame")),
            (
                plane::P_HEAD,
                stream_kind_head(
                    8,
                    plane::SK_CHANNEL,
                    1,
                    "chat",
                    &pairs(&[("label", "chat")])
                )
            ),
            (plane::P_TEXT | plane::P_FIN, with_id(8, b"hi")),
            (plane::P_END, with_id(8, b"")),
        ]
    );
    assert_eq!(r.s.unannounced(), 3);
    assert_eq!(r.s.stream_kind(7), Some(plane::SK_MEDIA));
    assert_eq!(r.s.stream_kind(8), Some(plane::SK_CHANNEL));
    assert_eq!(r.s.stream_kind(9), None);
    assert_eq!(r.settled(), vec![lines(&["audio"], &["chat"])]);
}

/// A session whose transport stated a media line on stream 1 and a channel on stream 2.
fn carrying(flush: bool, paced: bool) -> Rig {
    let mut r = rig(Setup {
        flush,
        paced,
        replies: vec![(
            When::Rendezvous,
            vec![
                Out::Head {
                    stream: 1,
                    pairs: vec![("kind", "audio")],
                },
                Out::Head {
                    stream: 2,
                    pairs: vec![("label", "chat")],
                },
            ],
        )],
        ..Setup::default()
    });
    r.offer();
    r
}

#[test]
fn flush_and_paced_go_only_toward_images_that_declared_them() {
    let mut declared = carrying(true, true);
    assert_eq!(declared.send(1, plane::MSG_FLUSH, b""), Ok(true));
    assert_eq!(
        declared.send(1, plane::MSG_BINARY | plane::MSG_PACED, b"f"),
        Ok(true)
    );
    assert_eq!(
        declared.emits(),
        vec![
            Seen::Emit {
                stream: 1,
                pieces: wire::E_FLUSH,
                arg: 0,
                body: None,
            },
            Seen::Emit {
                stream: 1,
                pieces: wire::E_BODY | wire::E_PACED,
                arg: wire::MSG_BINARY,
                body: Some(Vec::from(&b"f"[..])),
            },
        ]
    );

    let mut plain = carrying(false, false);
    assert_eq!(
        plain.send(1, plane::MSG_FLUSH, b""),
        Ok(true),
        "taken, no call"
    );
    assert_eq!(
        plain.send(1, plane::MSG_BINARY | plane::MSG_PACED, b"f"),
        Ok(true)
    );
    assert_eq!(
        plain.emits(),
        vec![Seen::Emit {
            stream: 1,
            pieces: wire::E_BODY,
            arg: wire::MSG_BINARY,
            body: Some(Vec::from(&b"f"[..])),
        }]
    );
}

#[test]
fn flush_or_paced_on_a_stream_that_is_not_media_or_not_known_is_invalid() {
    let mut r = carrying(true, true);
    assert_eq!(
        r.send(2, plane::MSG_FLUSH, b""),
        Err(RecordsDenied::Invalid)
    );
    assert_eq!(
        r.send(2, plane::MSG_TEXT | plane::MSG_PACED, b"x"),
        Err(RecordsDenied::Invalid)
    );
    assert_eq!(
        r.send(3, plane::MSG_TEXT, b"x"),
        Err(RecordsDenied::Invalid)
    );
    assert!(r.emits().is_empty());
    assert_eq!(r.send(2, plane::MSG_TEXT | plane::MSG_FIN, b"x"), Ok(true));
    let now = r.t0;
    r.s.close(now, 1, &mut r.fx);
    assert_eq!(r.closed(), vec!["closed"]);
    assert_eq!(
        r.send(2, plane::MSG_TEXT, b"x"),
        Err(RecordsDenied::Unavailable)
    );
}

#[test]
fn a_full_stream_holds_the_next_message_until_writable() {
    let mut r = carrying(false, false);
    r.reply(When::Emit, vec![Out::Full(2)]);
    assert_eq!(
        r.send(2, plane::MSG_TEXT | plane::MSG_FIN, b"one"),
        Ok(true)
    );
    assert_eq!(
        r.send(2, plane::MSG_TEXT | plane::MSG_FIN, b"two"),
        Ok(false)
    );
    assert_eq!(r.emits().len(), 1, "the held message made no call");

    r.reply(When::Datagram, vec![Out::Writable(2)]);
    r.hear(far(1), b"a", 0);
    assert!(r.fx.iter().any(|e| matches!(e, Effect::Writable(2))));
    assert_eq!(
        r.send(2, plane::MSG_TEXT | plane::MSG_FIN, b"two"),
        Ok(true)
    );
    assert_eq!(r.emits().len(), 2);
}

#[test]
fn an_accepted_leg_settles_only_once_no_opening_is_pending() {
    let mut r = rig(Setup {
        replies: vec![
            (
                When::Rendezvous,
                vec![Out::Head {
                    stream: 1,
                    pairs: vec![("kind", "audio"), ("opening-pending", "1")],
                }],
            ),
            (
                When::Datagram,
                vec![Out::Head {
                    stream: 2,
                    pairs: vec![("label", "chat"), ("opening-pending", "0")],
                }],
            ),
            (
                When::Datagram,
                vec![Out::Head {
                    stream: 3,
                    pairs: vec![("label", "more")],
                }],
            ),
        ],
        ..Setup::default()
    });
    r.offer();
    assert!(
        r.settled().is_empty(),
        "a channel the offer named is still pending"
    );

    r.hear(far(1), b"a", 0);
    assert_eq!(r.settled(), vec![lines(&["audio"], &["chat"])]);

    r.hear(far(1), b"b", 0);
    assert_eq!(r.settled().len(), 1, "settled is told once");
}

#[test]
fn a_dialled_leg_settles_after_its_answer_and_its_opening_channels() {
    let opening = lines(&["audio"], &["events"]).write().unwrap();
    let mut r = rig(Setup {
        dial: true,
        head: Vec::from(&opening[..]),
        replies: vec![
            (
                When::Begin,
                vec![
                    Out::Rendezvous("the local offer"),
                    Out::Head {
                        stream: 1,
                        pairs: vec![("kind", "audio")],
                    },
                ],
            ),
            (
                When::Datagram,
                vec![Out::Head {
                    stream: 2,
                    pairs: vec![("label", "events")],
                }],
            ),
        ],
        ..Setup::default()
    });
    assert!(r.settled().is_empty(), "no answer yet");
    r.offer();
    assert!(
        r.settled().is_empty(),
        "the opening's channel has not opened"
    );
    r.hear(far(1), b"a", 0);
    assert_eq!(r.settled(), vec![lines(&["audio"], &["events"])]);
}

#[test]
fn the_transports_wake_is_its_timer() {
    let mut r = rig(Setup::default());
    // WAKE_AT is on the clock of the call that answered it: mono 1 ns at t0, so 5 s later.
    r.s.acts.push(Act::Wake(1 + 5_000_000_000));
    let t0 = r.t0;
    r.s.apply(t0, 1, &mut r.fx);
    assert_eq!(r.s.deadline(), Some(r.at(5)));
    r.timer(4);
    assert!(!r.seen().contains(&Seen::Timer));
    r.timer(5);
    assert!(r.seen().contains(&Seen::Timer));
}

/// Bytes of `n` copies of `b`.
fn n_bytes(n: usize) -> &'static [u8] {
    const ALL: &[u8; 64] = &[b'x'; 64];
    &ALL[..n]
}

#[test]
fn a_denied_address_never_gets_a_byte_before_it_was_heard() {
    let check = || Out::Send {
        path: 1,
        secured: false,
        bytes: b"check",
    };
    let mut r = rig(Setup {
        refuse: vec![far(9)],
        replies: vec![
            (
                When::Rendezvous,
                vec![Out::Target("192.0.2.9:40000"), check()],
            ),
            (When::Path(wire::PATH_DENIED), vec![check(), check()]),
        ],
        ..Setup::default()
    });
    r.offer();
    let t0 = r.t0;
    r.s.timer(t0, 1, &mut r.fx);
    assert!(r.sends().is_empty(), "no byte toward a refused address");
    assert!(r.told(wire::PATH_NEW).is_empty(), "no path for it");
    assert_eq!(r.s.dropped(), 3);
}

#[test]
fn heard_after_deny_becomes_a_budgeted_unverified_path() {
    let reply = || Out::Send {
        path: 1,
        secured: false,
        bytes: b"r",
    };
    let mut r = rig(Setup {
        refuse: vec![far(9)],
        replies: vec![
            (When::Rendezvous, vec![Out::Target("192.0.2.9:40000")]),
            (
                When::Datagram,
                vec![reply(); crate::datagram::UNPROVEN_PER_SECOND as usize + 1],
            ),
        ],
        ..Setup::default()
    });
    r.offer();
    // The refused address sends to the session's own port itself: inbound, so it may become a heard path.
    r.hear(far(9), n_bytes(60), 1);
    assert_eq!(r.told(wire::PATH_NEW), vec![(1, far(9).to_string())]);
    assert!(r.seen().contains(&Seen::Datagram {
        path: 1,
        secured: false,
        bytes: Vec::from(n_bytes(60)),
    }));
    // Unverified: the budget (its per-second cap) holds it, well under the reflection guard's 180 bytes.
    assert_eq!(
        r.sends(),
        vec![(far(9), Vec::from(&b"r"[..])); crate::datagram::UNPROVEN_PER_SECOND as usize]
    );
    assert!(r.told(wire::PATH_VERIFIED).is_empty());
}

#[test]
fn the_reflection_ratio_caps_sends_to_an_inbound_unproven_path() {
    let ten = || Out::Send {
        path: 1,
        secured: false,
        bytes: n_bytes(10),
    };
    let mut r = rig(Setup {
        replies: vec![
            (When::Datagram, vec![ten(), ten(), ten(), ten()]),
            (When::Datagram, vec![ten(), ten()]),
            (When::Datagram, vec![Out::Proven(1)]),
            (When::Datagram, vec![ten(), ten(), ten()]),
        ],
        ..Setup::default()
    });
    // Made by hearing 10 bytes: at most 30 bytes back while it is unproven.
    r.hear(far(1), n_bytes(10), 0);
    assert_eq!(r.sends().len(), 3);
    assert_eq!(r.s.dropped(), 1);
    // 5 more bytes heard: 45 allowed in all, 30 sent, so one more 10-byte datagram and no second.
    r.hear(far(1), n_bytes(5), 0);
    assert_eq!(r.sends().len(), 4);
    assert_eq!(r.s.dropped(), 2);
    // A verified path is past the guard.
    r.hear(far(1), n_bytes(1), 0);
    r.hear(far(1), n_bytes(1), 0);
    assert_eq!(r.sends().len(), 7);
    assert_eq!(r.s.dropped(), 2);
}

#[test]
fn a_targeted_path_never_heard_takes_its_first_check() {
    let mut r = rig(Setup {
        replies: vec![
            (When::Rendezvous, vec![Out::Target("192.0.2.5:40000")]),
            (
                When::Path(wire::PATH_NEW),
                vec![Out::Send {
                    path: 1,
                    secured: false,
                    bytes: b"first check",
                }],
            ),
        ],
        ..Setup::default()
    });
    r.offer();
    // Admitted by egress and never heard: core sends first (the budget alone holds it).
    assert_eq!(r.sends(), vec![(far(5), Vec::from(&b"first check"[..]))]);
}

#[test]
fn denied_then_heard_writes_its_audit() {
    let mut r = rig(Setup {
        refuse: vec![far(9)],
        replies: vec![(When::Rendezvous, vec![Out::Target("192.0.2.9:40000")])],
        ..Setup::default()
    });
    r.offer();
    assert_eq!(
        r.audited(),
        vec![String::from("target_denied 7 192.0.2.9:40000")],
        "the judge writes the refusal's own row"
    );
    r.hear(far(9), b"a", 1);
    r.hear(far(9), b"b", 2);
    assert_eq!(
        r.audited(),
        vec![
            String::from("target_denied 7 192.0.2.9:40000"),
            String::from("denied_then_heard 7 192.0.2.9:40000")
        ],
        "once, when the path is made"
    );
}

/// The `n`th of many distinct far addresses (10.0.0.0/16, port 40000).
fn many(n: usize) -> SocketAddr {
    let hi = u8::try_from(n / 256).unwrap();
    let lo = u8::try_from(n % 256).unwrap();
    SocketAddr::from(([10, 0, hi, lo], 40_000))
}

#[test]
fn a_thousand_denied_targets_write_64_rows_and_one_closing_count() {
    let refused: Vec<SocketAddr> = (0..1_000).map(many).collect();
    let mut targets: Vec<Out> = refused
        .iter()
        .map(|a| Out::Target(Box::leak(a.to_string().into_boxed_str())))
        .collect();
    // Past the cap even an address egress would admit is refused without being judged.
    targets.push(Out::Target("192.0.2.5:40000"));
    let mut r = rig(Setup {
        refuse: refused,
        replies: vec![(When::Rendezvous, targets)],
        ..Setup::default()
    });
    r.offer();

    // The real judge writes one `datagram_target_denied` row per refusal: it refused 64 times (one row each, the
    // first 64 addresses, in order), never again, and the admitted address was never judged.
    let denied_rows: Vec<String> = (0..64)
        .map(|n| format!("target_denied {ROUTE} {}", many(n)))
        .collect();
    assert_eq!(r.audited(), denied_rows, "64 judged refusals = 64 rows");
    assert!(!r
        .audited()
        .iter()
        .any(|row| row.contains(&far(5).to_string())));
    // Every one of them is still answered PATH_DENIED, and none is a path or gets a byte.
    assert_eq!(r.told(wire::PATH_DENIED).len(), 1_001);
    assert!(r.told(wire::PATH_NEW).is_empty());
    assert!(r.sends().is_empty());
    assert_eq!(
        r.audited(),
        denied_rows,
        "no closing row before the session ends"
    );

    let t0 = r.t0;
    r.s.close(t0, 1, &mut r.fx);
    let mut closed_rows = denied_rows;
    closed_rows.push(String::from("targets_refused_unjudged 7 937"));
    assert_eq!(
        r.audited(),
        closed_rows,
        "one closing row states the count refused unjudged"
    );
}

#[test]
fn a_denied_then_heard_address_is_audited_once_per_session() {
    let mut r = rig(Setup {
        refuse: vec![far(9)],
        replies: vec![
            (When::Rendezvous, vec![Out::Target("192.0.2.9:40000")]),
            // Once heard, the transport names the same address again: judged, and denied again.
            (When::Datagram, vec![Out::Target("192.0.2.9:40000")]),
        ],
        ..Setup::default()
    });
    r.offer();
    r.hear(far(9), b"a", 1);
    let denials = |r: &Rig| {
        r.audited()
            .into_iter()
            .filter(|row| row.starts_with("target_denied"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        denials(&r),
        vec![String::from("target_denied 7 192.0.2.9:40000"); 2],
        "denied twice"
    );
    // The path is forgotten (PATH_GONE, or evicted for a newer heard address), then heard again.
    let at = r.at(1);
    let id = r.s.paths.heard(far(9), at).unwrap();
    r.s.paths.remove(id);
    r.hear(far(9), b"b", 2);
    assert_eq!(r.told(wire::PATH_NEW).len(), 2, "heard again: a new path");
    assert_eq!(denials(&r).len(), 2, "no third judgement");
    let others: Vec<String> = r
        .audited()
        .into_iter()
        .filter(|row| !row.starts_with("target_denied"))
        .collect();
    assert_eq!(
        others,
        vec![String::from("denied_then_heard 7 192.0.2.9:40000")],
        "one denied-then-heard row per address per session"
    );
}

// Row S5 "setup without end": a session that never finishes setting up still ends.

/// The handshake timeout of a stalled security (the DTLS engine's own default whole-handshake limit).
const HANDSHAKE: Duration = Duration::from_secs(40);

#[test]
fn s5_a_session_that_never_binds_a_path_ends_at_the_silence_limit_from_its_creation() {
    let mut r = rig(Setup {
        // Path 1 is heard and verified but never bound.
        replies: vec![(When::Datagram, vec![Out::Proven(1)])],
        ..Setup::default()
    });
    assert_eq!(r.s.deadline(), Some(r.t0 + SILENCE_LIMIT));
    // Datagrams from paths that are not bound never wind the clock on.
    r.hear(far(1), b"a", 5);
    r.hear(far(1), b"b", 20);
    r.hear(far(2), b"c", 29);
    assert_eq!(r.told(wire::PATH_VERIFIED).len(), 1);
    assert!(r.told(wire::PATH_BOUND).is_empty());
    assert_eq!(r.s.deadline(), Some(r.t0 + SILENCE_LIMIT));
    r.timer(29);
    assert!(!r.s.is_closed());
    r.timer(30);
    assert!(r.s.is_closed(), "ends at SILENCE_LIMIT from its creation");
    assert_eq!(r.closed(), vec!["liveness"]);
    assert_eq!(r.audited(), vec![String::from("session_ended 7 liveness")]);
    assert_eq!(r.s.deadline(), None);
}

#[test]
fn s5_a_session_whose_bound_path_is_gone_and_never_rebinds_ends_30_s_later() {
    let mut r = rig(Setup {
        replies: vec![(When::Datagram, vec![Out::Proven(1), Out::Bind(1, None)])],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 0);
    assert_eq!(r.told(wire::PATH_BOUND), vec![(1, far(1).to_string())]);
    r.hear(far(1), b"b", 10);
    assert_eq!(r.s.deadline(), Some(r.at(10) + SILENCE_LIMIT));

    // PATH_GONE for the bound path at 10 s: it is unbound and nothing rebinds.
    r.s.paths.remove(1);
    assert!(r.s.paths.bound().is_none());
    // The old address keeps sending: it is a new path that is not bound and never winds the clock on.
    r.hear(far(1), b"c", 15);
    r.hear(far(1), b"d", 39);
    assert_eq!(r.told(wire::PATH_NEW).len(), 2, "path 1, then the new path");
    assert_eq!(r.s.deadline(), Some(r.at(40)));
    r.timer(39);
    assert!(!r.s.is_closed());
    r.timer(40);
    assert!(
        r.s.is_closed(),
        "ends 30 s after the bound path was last heard"
    );
    assert_eq!(r.closed(), vec!["liveness"]);
}

#[test]
fn s5_secure_that_never_completes_ends_at_its_own_deadline_and_the_session_by_liveness() {
    // A real DTLS client toward a far end that never answers (no far end is run): the handshake stalls.
    let mut r = rig(Setup {
        replies: vec![(
            When::Datagram,
            vec![
                Out::Proven(1),
                Out::Bind(1, None),
                Out::Secure {
                    path: 1,
                    role: wire::DTLS_CLIENT,
                    digest: [7; 32],
                },
            ],
        )],
        ..Setup::default()
    });
    r.hear(far(1), b"a", 0);
    assert_eq!(r.told(wire::PATH_BOUND), vec![(1, far(1).to_string())]);
    assert_eq!(r.s.security.len(), 1, "SECURE runs on the bound path");

    // The far side keeps the bound path alive with datagrams of its own that never complete the handshake; at each
    // second the session's clock runs and the security's own deadline is owed within the handshake limit.
    let mut failed_at = None;
    // The last second the bound path was heard: bound at 0, then each datagram the far side sent while it was.
    let mut heard = 0;
    for at in 1..=HANDSHAKE.as_secs() {
        if [10, 20, 30, 39].contains(&at) {
            r.hear(far(1), b"k", at);
            heard = at;
        }
        r.timer(at);
        if !r.told(wire::PATH_REJECTED).is_empty() {
            failed_at = Some(at);
            break;
        }
        assert!(!r.s.is_closed());
        let due =
            r.s.security
                .first()
                .and_then(|(_, security)| security.deadline());
        assert!(
            due.is_some_and(|due| due <= r.t0 + HANDSHAKE),
            "the security's own deadline is owed"
        );
    }

    // By its deadline the security failed: the path is closed with PATH_REJECTED.
    let failed_at = failed_at.expect("the stalled handshake failed by its own deadline");
    assert_eq!(r.told(wire::PATH_REJECTED), vec![(1, far(1).to_string())]);
    assert!(r.s.security.is_empty());
    assert!(!r.seen().iter().any(|s| matches!(s, Seen::Keying { .. })));
    assert!(!r.s.is_closed());

    // It was the only path: whatever the far side still sends is a new, unbound path and never winds the clock
    // on, so the session ends by liveness 30 s after the closed path was last heard as the bound one.
    let end = r.s.deadline().expect("liveness is still owed");
    assert_eq!(
        end,
        r.at(heard) + SILENCE_LIMIT,
        "liveness is owed exactly the silence limit after the second the bound path was last heard"
    );
    assert!(end <= r.t0 + HANDSHAKE + SILENCE_LIMIT);
    r.hear(far(1), b"k", failed_at + 5);
    assert_eq!(r.s.deadline(), Some(end));
    let just_before = end - Duration::from_millis(1);
    r.s.timer(just_before, 1, &mut r.fx);
    assert!(!r.s.is_closed());
    r.s.timer(end, 1, &mut r.fx);
    assert!(r.s.is_closed(), "the session still ends by liveness");
    assert_eq!(r.closed(), vec!["liveness"]);
    assert_eq!(r.audited(), vec![String::from("session_ended 7 liveness")]);
}

/// A spoofed source: one address per `n` (an off-path sender can name any it likes).
fn spoof(n: u16) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, 1], 20_000 + n))
}

#[test]
fn spoofed_sources_never_lock_out_the_caller_or_evict_a_target() {
    let mut r = rig(Setup {
        replies: vec![(
            When::Rendezvous,
            vec![
                Out::Target("192.0.2.1:40000"),
                Out::Target("192.0.2.2:40000"),
            ],
        )],
        ..Setup::default()
    });
    r.s.rules.accept_proven = crate::datagram::proof::accept_proven;
    r.offer();
    // 64 spoofed sources, 32 a second (under the admission rate): each becomes a heard path (ids 3..=66) and the
    // one heard from longest ago gives way, so heard-only paths never hold more than their 16 slots.
    for n in 0..64_u16 {
        r.hear(spoof(n), b"x", u64::from(n / 32));
    }
    let heard_max = crate::datagram::HEARD_MAX_PATHS;
    let gone: Vec<u32> = r
        .told(wire::PATH_GONE)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let expected: Vec<u32> = (3..=50).collect();
    assert_eq!(gone, expected, "the oldest heard paths give way, in order");
    assert_eq!(r.s.paths.len(), 2 + heard_max);
    assert!(
        r.s.paths.get(1).is_some() && r.s.paths.get(2).is_some(),
        "a targeted path survives the flood"
    );
    assert!(r.s.paths.get(3).is_none(), "an evicted path's id is gone");
    assert_eq!(r.s.unadmitted(), 0);

    // The real caller: it still becomes a path (id 67), takes a check and is proven by its answer.
    let caller = far(9);
    r.reply(
        When::Datagram,
        vec![Out::Send {
            path: 67,
            secured: false,
            bytes: b"check",
        }],
    );
    r.hear(caller, b"hello", 2);
    assert!(r.told(wire::PATH_NEW).contains(&(67, caller.to_string())));
    assert!(r.sends().contains(&(caller, Vec::from(&b"check"[..]))));
    r.reply(
        When::Datagram,
        vec![Out::Proven(67), Out::Target("192.0.2.3:40000")],
    );
    r.hear(caller, b"answer", 3);
    assert_eq!(r.told(wire::PATH_VERIFIED), vec![(67, caller.to_string())]);
    // A PATH_TARGET still finds room after the flood.
    assert!(r.told(wire::PATH_NEW).contains(&(68, far(3).to_string())));
    let gone: Vec<u32> = r
        .told(wire::PATH_GONE)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(
        !gone.iter().any(|id| [1, 2, 67, 68].contains(id)),
        "never a targeted or verified path"
    );
}

#[test]
fn past_fifty_new_sources_a_second_are_dropped_and_counted() {
    let mut r = rig(Setup {
        replies: vec![(When::Rendezvous, vec![Out::Target("192.0.2.1:40000")])],
        ..Setup::default()
    });
    r.offer();
    for n in 0..51_u16 {
        r.hear(spoof(n), b"x", 1);
    }
    let made = r.told(wire::PATH_NEW);
    assert_eq!(made.len(), 1 + 50, "the target and 50 new sources");
    assert!(!made.iter().any(|(_, a)| *a == spoof(50).to_string()));
    assert_eq!(r.s.unadmitted(), 1, "the 51st is dropped and counted");
    let delivered = |r: &Rig| {
        r.seen()
            .iter()
            .filter(|s| matches!(s, Seen::Datagram { .. }))
            .count()
    };
    assert_eq!(delivered(&r), 50, "the 51st never reaches the transport");

    // A source that already has a path is not held by the admission rate.
    r.hear(far(1), b"y", 1);
    assert!(r.seen().contains(&Seen::Datagram {
        path: 1,
        secured: false,
        bytes: Vec::from(&b"y"[..]),
    }));
    assert_eq!(r.s.unadmitted(), 1);

    // The next second admits new sources again.
    r.hear(spoof(50), b"x", 2);
    assert!(r
        .told(wire::PATH_NEW)
        .iter()
        .any(|(_, a)| *a == spoof(50).to_string()));
    assert_eq!(r.s.unadmitted(), 1);
}

/// A datagram of the unproven size cap.
const FULL: &[u8] = &[b'y'; crate::datagram::UNPROVEN_MAX_DATAGRAM];

#[test]
fn a_never_answering_target_receives_at_most_its_grant_then_nothing() {
    use crate::datagram::{TARGET_GRANT, UNPROVEN_PER_SECOND};
    let full = || Out::Send {
        path: 1,
        secured: false,
        bytes: FULL,
    };
    let per_second = || vec![full(); UNPROVEN_PER_SECOND as usize];
    let mut replies = vec![(When::Rendezvous, vec![Out::Target("192.0.2.5:40000")])];
    // Another far address keeps the transport talking, once a second for ten seconds: every time it asks for a
    // full second's budget of the largest datagram toward the target, which never answers.
    for _ in 0..10 {
        replies.push((When::Datagram, per_second()));
    }
    let mut r = rig(Setup {
        replies,
        ..Setup::default()
    });
    r.offer();
    for secs in 1..=10 {
        r.hear(far(2), b"keepalive", secs);
    }
    let toward = |r: &Rig| -> u64 {
        r.sends()
            .iter()
            .filter(|(to, _)| *to == far(5))
            .map(|(_, b)| b.len() as u64)
            .sum()
    };
    // The grant and not a byte more, in total, whatever the time.
    assert_eq!(toward(&r), TARGET_GRANT);
    assert_eq!(
        r.sends().len() as u64,
        TARGET_GRANT / FULL.len() as u64,
        "16 datagrams"
    );
    assert_eq!(r.s.dropped(), 10 * u64::from(UNPROVEN_PER_SECOND) - 16);
}

#[test]
fn a_heard_path_that_sent_n_bytes_receives_at_most_3n() {
    let ten = || Out::Send {
        path: 1,
        secured: false,
        bytes: n_bytes(10),
    };
    let mut r = rig(Setup {
        replies: vec![
            (When::Datagram, vec![ten(); 20]),
            (When::Datagram, vec![ten(); 20]),
            (When::Datagram, vec![ten(); 20]),
        ],
        ..Setup::default()
    });
    let mut heard = 0_u64;
    for secs in [0, 2, 4] {
        r.hear(far(1), n_bytes(40), secs);
        heard += 40;
        let sent: u64 = r.sends().iter().map(|(_, b)| b.len() as u64).sum();
        // A heard path has no grant: three times what it sent, never more (and the cap is reached).
        assert_eq!(sent, REFLECTION_FACTOR * heard);
    }
}

#[test]
fn the_sessions_unverified_sends_are_capped_per_second_across_its_paths() {
    use crate::datagram::{SESSION_UNPROVEN_PER_SECOND, UNPROVEN_PER_SECOND};
    let cap = SESSION_UNPROVEN_PER_SECOND as usize;
    let per_path = UNPROVEN_PER_SECOND as usize;
    // Each path's own budget holds it to `per_path` a second: five paths' budgets fill the session's cap.
    assert_eq!(cap, 5 * per_path);
    let to = |path: u32| Out::Send {
        path,
        secured: false,
        bytes: b"x",
    };
    let mut first = vec![
        Out::Target("192.0.2.10:40000"),
        Out::Target("192.0.2.11:40000"),
        Out::Target("192.0.2.12:40000"),
        Out::Target("192.0.2.13:40000"),
        Out::Target("192.0.2.14:40000"),
        Out::Target("192.0.2.15:40000"),
    ];
    for path in 1..=6 {
        first.extend(vec![to(path); per_path]);
    }
    // A second later: 101 datagrams, none past its own path's budget.
    let mut second = Vec::new();
    for path in 1..=5 {
        second.extend(vec![to(path); 17]);
    }
    second.extend(vec![to(6); 16]);
    let mut r = rig(Setup {
        replies: vec![(When::Rendezvous, first), (When::Datagram, second)],
        ..Setup::default()
    });
    r.offer();
    assert_eq!(r.sends().len(), cap, "six paths, one session cap");
    assert_eq!(r.s.dropped(), 20);
    // One second later the window rolled: another full second's worth, and still not one more.
    r.hear(far(7), b"a", 1);
    assert_eq!(r.sends().len(), 2 * cap);
    assert_eq!(r.s.dropped(), 21);
}

#[test]
fn red_a_path_heard_but_never_sent_to_cannot_be_proven() {
    let mut r = rig(Setup {
        proof: Some(crate::datagram::proof::accept_proven),
        replies: vec![
            (When::Datagram, vec![Out::Proven(1)]),
            (
                When::Datagram,
                vec![
                    Out::Send {
                        path: 1,
                        secured: false,
                        bytes: b"ping",
                    },
                    Out::Proven(1),
                ],
            ),
            (When::Datagram, vec![Out::Proven(1)]),
        ],
        ..Setup::default()
    });
    // Heard (a spoofed source is heard too) and never sent to: no proof can be taken.
    r.hear(far(1), b"hello", 0);
    assert_eq!(r.told(wire::PATH_REJECTED), vec![(1, far(1).to_string())]);
    // Core sends to it, but nothing was heard after that send yet.
    r.hear(far(1), b"hello", 1);
    assert_eq!(r.sends(), vec![(far(1), Vec::from(&b"ping"[..]))]);
    assert_eq!(r.told(wire::PATH_REJECTED).len(), 2);
    assert!(r.told(wire::PATH_VERIFIED).is_empty());
    // Heard after core's first send: the far address answered, the proof is taken.
    r.hear(far(1), b"pong", 2);
    assert_eq!(r.told(wire::PATH_VERIFIED), vec![(1, far(1).to_string())]);
    assert_eq!(r.told(wire::PATH_REJECTED).len(), 2);
}

#[test]
fn a_far_side_naming_heard_spoofed_sources_as_targets_cannot_fill_the_table() {
    // 64 spoofed sources the egress judge refuses: each is heard, then the far side names it as a target.
    let spoofs: Vec<SocketAddr> = (0..64_u16).map(spoof).collect();
    let mut r = rig(Setup {
        refuse: spoofs.clone(),
        ..Setup::default()
    });
    for (n, addr) in spoofs.iter().enumerate() {
        let text: &'static str = Box::leak(addr.to_string().into_boxed_str());
        r.reply(When::Datagram, vec![Out::Target(text)]);
        r.hear(*addr, b"x", u64::try_from(n / 32).unwrap());
    }
    // Every naming went through the judge, was refused and audited (64 rows, S4's cap), and made no target.
    let refusals = r.audited();
    assert_eq!(refusals.len(), 64);
    assert!(refusals
        .iter()
        .all(|row| row.starts_with("target_denied 7 198.51.100.1:")));
    assert_eq!(r.told(wire::PATH_DENIED).len(), 64);
    assert_eq!(r.s.paths.targeted_made(), 0);
    // The heard paths stayed heard-only: they gave way to each other and never hold more than their slots.
    assert_eq!(r.s.paths.len(), crate::datagram::HEARD_MAX_PATHS);
    assert!(spoofs
        .iter()
        .filter_map(|a| r.s.paths.by_addr(*a))
        .all(|p| !p.targeted && p.grant == 0));
    // The real caller still becomes a path.
    let caller = far(9);
    r.hear(caller, b"hello", 2);
    assert!(r
        .told(wire::PATH_NEW)
        .iter()
        .any(|(_, a)| *a == caller.to_string()));
}

#[test]
fn heard_addresses_named_as_targets_count_toward_the_lifetime_cap() {
    use crate::datagram::MAX_TARGETED_PATHS;
    let mut r = rig(Setup::default());
    // The session already made 255 targeted paths in its life (each forgotten again).
    let t0 = r.t0;
    for n in 0..MAX_TARGETED_PATHS - 1 {
        let id = r.s.paths.make(many(n as usize), true, t0).unwrap();
        r.s.paths.remove(id);
    }
    // A heard source named as a target and admitted: the 256th targeted path, once, with no grant.
    r.reply(When::Datagram, vec![Out::Target("198.51.100.1:20000")]);
    r.hear(spoof(0), b"x", 0);
    let named = r.s.paths.by_addr(spoof(0)).unwrap();
    assert!(named.targeted);
    assert_eq!(named.grant, 0);
    assert_eq!(r.s.paths.targeted_made(), MAX_TARGETED_PATHS);
    assert!(
        r.audited().is_empty(),
        "the judge admitted the naming: no refusal row"
    );
    // The 257th naming, of another heard source: refused before it is judged, and the path stays heard-only. The
    // guard now blocks that address, so a judgement would write a refusal row.
    refuse(&r.guard, &[spoof(1)]);
    r.reply(When::Datagram, vec![Out::Target("198.51.100.1:20001")]);
    r.hear(spoof(1), b"x", 0);
    assert!(r
        .told(wire::PATH_REJECTED)
        .iter()
        .any(|(_, a)| a == "198.51.100.1:20001"));
    assert!(!r.s.paths.by_addr(spoof(1)).unwrap().targeted);
    assert!(r.audited().is_empty(), "not judged: no refusal row");
    assert_eq!(r.s.paths.targeted_made(), MAX_TARGETED_PATHS);
}

/// What the far end opened of the session's sealed sends.
fn opened(far_end: &FarEnd) -> Vec<Vec<u8>> {
    far_end
        .seen
        .iter()
        .filter_map(|s| match s {
            SecureStep::Opened(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .collect()
}

/// Whether the transport was handed `bytes` as an opened (secured) datagram.
fn opened_for_transport(r: &Rig, bytes: &[u8]) -> bool {
    r.seen()
        .iter()
        .any(|s| matches!(s, Seen::Datagram { secured: true, bytes: b, .. } if b == bytes))
}

#[test]
fn the_dtls_association_follows_an_ice_rebind_to_another_verified_path() {
    // RFC 8842 §6: every ICE candidate of a component is part of the same DTLS association, so a change of the
    // selected candidate pair is not a new association. The far end keeps its one association while its records
    // arrive from (and go to) whichever verified path ICE selected.
    let mut far_end = FarEnd::new(SecureRole::Client, far(1));
    let mut r = rig(Setup {
        replies: vec![(
            When::Datagram,
            vec![
                Out::Proven(1),
                Out::Bind(1, None),
                Out::Secure {
                    path: 1,
                    role: wire::DTLS_SERVER,
                    digest: far_end.digest(),
                },
            ],
        )],
        ..Setup::default()
    });
    r.hear(far(1), b"check", 0);
    far_end.pump(&mut r, 0);
    assert!(far_end
        .seen
        .iter()
        .any(|s| matches!(s, SecureStep::Keyed(_))));

    // A second candidate pair is verified; DTLS stays on the association made on path 1.
    r.reply(When::Datagram, vec![Out::Proven(2)]);
    r.hear(far(2), b"check", 1);
    assert_eq!(r.told(wire::PATH_VERIFIED).len(), 2);

    // The far end moved to the new pair before the transport rebinds: its records arrive on path 2.
    let mut out = Vec::new();
    far_end.dtls.seal(b"from-the-new-pair", &mut out).unwrap();
    for step in out {
        if let SecureStep::Send(record) = step {
            r.hear(far(2), &record, 1);
        }
    }
    assert!(
        opened_for_transport(&r, b"from-the-new-pair"),
        "a record of the session's association that arrives on another verified path is opened"
    );

    // PATH_REBIND to path 2: a secured send there is sealed by the same association and reaches the far end.
    r.reply(
        When::Datagram,
        vec![
            Out::Bind(2, Some(1)),
            Out::Send {
                path: 2,
                secured: true,
                bytes: b"to-the-new-pair",
            },
        ],
    );
    r.hear(far(2), b"check", 2);
    assert!(r.told(wire::PATH_BOUND).contains(&(2, far(2).to_string())));
    let to_new = r.sends().iter().filter(|(to, _)| *to == far(2)).count();
    assert_eq!(to_new, 1, "the sealed send went out on the rebound path");
    far_end.addr = far(2);
    far_end.taken = 0;
    far_end.pump(&mut r, 2);
    assert_eq!(opened(&far_end), vec![Vec::from(&b"to-the-new-pair"[..])]);

    // During the transition a record still arriving on the old admitted path is opened too.
    let mut out = Vec::new();
    far_end
        .dtls
        .seal(b"late-on-the-old-pair", &mut out)
        .unwrap();
    for step in out {
        if let SecureStep::Send(record) = step {
            r.hear(far(1), &record, 2);
        }
    }
    assert!(opened_for_transport(&r, b"late-on-the-old-pair"));
    assert_eq!(r.s.dropped(), 0);
    assert_eq!(r.s.security.len(), 1, "one association for the session");
}

#[test]
fn a_record_from_an_unverified_path_never_reaches_the_sessions_association() {
    let mut far_end = FarEnd::new(SecureRole::Client, far(1));
    let mut r = rig(Setup {
        replies: vec![(
            When::Datagram,
            vec![
                Out::Proven(1),
                Out::Bind(1, None),
                Out::Secure {
                    path: 1,
                    role: wire::DTLS_SERVER,
                    digest: far_end.digest(),
                },
            ],
        )],
        ..Setup::default()
    });
    r.hear(far(1), b"check", 0);
    far_end.pump(&mut r, 0);

    // Path 2 is heard but never verified: what it sends is the session's own, clear, and a secured send to it
    // (or a rebind to it) is refused.
    let mut out = Vec::new();
    far_end.dtls.seal(b"spoofed", &mut out).unwrap();
    let record = out
        .into_iter()
        .find_map(|s| match s {
            SecureStep::Send(record) => Some(record),
            _ => None,
        })
        .unwrap();
    r.reply(
        When::Datagram,
        vec![
            Out::Bind(2, Some(1)),
            Out::Send {
                path: 2,
                secured: true,
                bytes: b"secret",
            },
        ],
    );
    r.hear(far(2), &record, 1);
    assert!(!opened_for_transport(&r, b"spoofed"));
    assert!(r.seen().contains(&Seen::Datagram {
        path: 2,
        secured: false,
        bytes: record,
    }));
    assert!(r
        .told(wire::PATH_REJECTED)
        .contains(&(2, far(2).to_string())));
    assert!(r.sends().iter().all(|(to, _)| *to != far(2)));
    assert_eq!(r.s.dropped(), 1);
}

/// The published line bound is 64 media lines per session: of 65 media heads the transport states, the first
/// 64 are recorded (each handed up as its stream-kind head, the 64th on line 63) and the 65th is not.
#[test]
fn max_lines_admits_64_and_refuses_65() {
    assert_eq!(MAX_LINES, 64);
    let heads: Vec<Out> = (1..=65_u64)
        .map(|stream| Out::Head {
            stream,
            pairs: vec![("kind", "audio")],
        })
        .collect();
    let mut r = rig(Setup {
        replies: vec![(When::Rendezvous, heads)],
        ..Setup::default()
    });
    r.offer();
    let recorded: Vec<(u32, Vec<u8>)> = r
        .pieces()
        .into_iter()
        .filter(|(flags, _)| *flags == plane::P_HEAD)
        .collect();
    assert_eq!(recorded.len(), 64, "64 lines are recorded");
    assert_eq!(
        recorded[63].1,
        stream_kind_head(
            64,
            plane::SK_MEDIA,
            63,
            "audio",
            &pairs(&[("kind", "audio")])
        )
    );
    assert_eq!(r.s.stream_kind(64), Some(plane::SK_MEDIA));
    assert_eq!(r.s.stream_kind(65), None, "the 65th line is not recorded");
}

/// A session whose transport states `n` media lines, one per stream 1..=n.
fn with_media_lines(n: usize) -> Rig {
    let heads = (1..=n)
        .map(|stream| Out::Head {
            stream: u64::try_from(stream).expect("fits"),
            pairs: vec![("kind", "audio")],
        })
        .collect();
    let mut r = rig(Setup {
        replies: vec![(When::Rendezvous, heads)],
        ..Setup::default()
    });
    r.offer();
    r
}

fn head_pieces(r: &Rig) -> usize {
    r.pieces()
        .iter()
        .filter(|(flags, _)| *flags == plane::P_HEAD)
        .count()
}

/// LIM-MAX_LINES: a session records MAX_LINES media lines: each stream's head is recorded and
/// handed to the plane.
#[test]
fn lim_max_lines_at_limit_accepted() {
    let r = with_media_lines(MAX_LINES);
    assert_eq!(head_pieces(&r), MAX_LINES, "every line's head is handed on");
    for stream in 1..=MAX_LINES {
        assert_eq!(
            r.s.stream_kind(u64::try_from(stream).expect("fits")),
            Some(plane::SK_MEDIA),
            "line {stream} is recorded"
        );
    }
}

/// LIM-MAX_LINES: the media line past MAX_LINES is not recorded and no head is handed on for it.
#[test]
fn lim_max_lines_over_limit_refused() {
    let r = with_media_lines(MAX_LINES + 1);
    assert_eq!(
        head_pieces(&r),
        MAX_LINES,
        "only the bound's heads are handed on"
    );
    assert_eq!(
        r.s.stream_kind(u64::try_from(MAX_LINES + 1).expect("fits")),
        None,
        "the line past the bound is not recorded"
    );
}
