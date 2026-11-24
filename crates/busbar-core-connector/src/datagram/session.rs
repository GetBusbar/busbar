// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE DATAGRAM SESSION (D-MEDIA-GENERIC-PATH, IF §8.7, §12.13): core's side of one transport-kind datagram
//! session, as pure state. No socket, no task and no clock read is in here: the port driver hands it each
//! datagram that arrived on the session's own UDP port and the time, and carries out the [`Effect`]s it
//! answers (datagrams to send, the local description, pieces for the plane, the settled lines, the close).
//!
//! Every answer of the transport is judged by the generic rules, whatever the transport's protocol is:
//! * PATH_TARGET: the far address is judged by the egress judge before a path id exists for it or a byte goes
//!   to it (EV_PATH PATH_NEW, or PATH_DENIED: never a byte before that address itself sent to the session's port;
//!   once it has, it is an inbound heard path like any other, audited `denied_then_heard`).
//! * PATH_PROVEN: accepted only for a path core itself heard from since it was made (EV_PATH PATH_VERIFIED,
//!   else PATH_REJECTED). PATH_BIND / PATH_REBIND: only a verified path is bound (PATH_BOUND, else
//!   PATH_REJECTED); the bound path's silence past [`SILENCE_LIMIT`](super::SILENCE_LIMIT) ends the session.
//! * SEND_TO: a clear datagram goes only to a known path, held to the unproven budget while the path is not
//!   verified; a secured one only to the bound path, sealed by that path's datagram security. Anything else is
//!   dropped and counted. On top of the budget, ONE rule for every unverified path: the bytes core sends it never
//!   exceed its grant plus [`REFLECTION_FACTOR`] times the bytes core received from it on this session. The grant
//!   is [`TARGET_GRANT`](super::TARGET_GRANT) for a path made by an admitted PATH_TARGET (on a dial core sends the
//!   first checks to an address that has not answered yet) and 0 for a path made by hearing a datagram from a new
//!   address (including one whose PATH_TARGET was denied), so neither a target that never answers nor a spoofed
//!   source turns the port into an amplifier. A path that was first heard keeps a grant of 0 even if a PATH_TARGET
//!   later names it. Per session, at most [`MAX_TARGETED_PATHS`] paths are made by PATH_TARGET in its whole life
//!   (forgetting one gives nothing back; the next is PATH_REJECTED, counted) and at most
//!   [`SESSION_UNPROVEN_PER_SECOND`](super::SESSION_UNPROVEN_PER_SECOND) datagrams a rolling second go to its
//!   unverified paths, all paths together.
//! * SECURE: only on a verified path, with the host certificate; the far certificate is compared with the
//!   stated digest before any keying is exported (EV_KEYING), a mismatch is PATH_REJECTED and audited.
//! * STREAM_*: each stream whose head names a media kind (`kind`) or a channel label (`label`) gets one
//!   core-written `P_HEAD` before its first message (the stream id, one STREAM_KIND record, then the
//!   transport's own head records unchanged); a message on any other stream is never delivered.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_kernel::media::{LegPiece, Lines};
use busbar_kernel::plugin_records::RecordsDenied;
use busbar_plugin_abi::plane;
use busbar_plugin_abi::records::{tag, Records, Reply, Writer};
use busbar_plugin_abi::transport as wire;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;
use foldhash::HashMap;

use super::budget::SessionWindow;
use super::{
    DatagramAudit, HostCertificate, Keying, Path, PathId, PathRefusal, PathSecurity, Paths,
    PeerDigest, SecureRole, SecureStep, SendBudget, Silence, TargetJudge, MAX_PATHS,
    MAX_TARGETED_PATHS,
};

/// The most media lines, and the most channels, one session records.
const MAX_LINES: usize = 64;

/// The text a [`PathSecurity`] fails with when the far certificate does not match the digest the session
/// stated (`SecureStep::Failed(FINGERPRINT_MISMATCH)`): the session audits `dtls_fingerprint_mismatch` for it.
pub const FINGERPRINT_MISMATCH: &str = super::secure::FINGERPRINT_MISMATCH;

/// The first byte of a datagram-security record (content types 20..=63): on a path whose security runs, such
/// a datagram is the security's; anything else is the session's own.
const SECURITY_RECORD: std::ops::RangeInclusive<u8> = 20..=63;

pub use super::REFLECTION_FACTOR;

/// The most `datagram_target_denied` rows one session writes. Past it every PATH_TARGET is refused without being
/// judged (the judge writes a row per refusal), counted, and the count is one closing row when the session ends.
const DENIED_ROWS: usize = 64;

/// Which side of the rendezvous a session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// `CONN_ACCEPT`: core hands the far end's offer to the session and wants the local answer.
    Accept,
    /// `CONN_DIAL`: the session offers the opening; the far end's answer arrives later.
    Dial,
}

/// What one session is built with.
pub struct Deps {
    /// The admitted datagram transport image's port.
    pub transport: Arc<dyn TransportPort>,
    /// The plane route whose session opened this one (its egress class, its audit rows).
    pub route: u32,
    /// The egress judge of every PATH_TARGET.
    pub targets: Arc<dyn TargetJudge>,
    /// The host certificate datagram security presents.
    pub cert: Arc<dyn HostCertificate>,
    /// The audit rows the session writes.
    pub audit: Arc<dyn DatagramAudit>,
    /// A fresh send budget for one unverified path (`budget::new_budget`).
    pub new_budget: fn(Instant) -> Box<dyn SendBudget>,
    /// The bound path's silence clock (`liveness::new_silence`).
    pub new_silence: fn(Instant) -> Box<dyn Silence>,
    /// The PATH_PROVEN judge (`proof::accept_proven`).
    pub accept_proven: fn(&Path, Instant) -> Result<(), PathRefusal>,
}

/// What the session asks of its driver, in order.
pub enum Effect {
    /// A datagram for the session's own UDP port to send.
    Send {
        /// The far address.
        to: SocketAddr,
        /// The datagram.
        bytes: Vec<u8>,
    },
    /// The transport's local description (an accepted session's answer, a dialled one's offer).
    Rendezvous(Box<str>),
    /// A piece for the plane (`DatagramLeg::next`).
    Piece(LegPiece),
    /// The leg's lines settled: media kinds in line order, channel labels in open order. Told once.
    Settled(Lines),
    /// A held stream may take the next message.
    Writable(u64),
    /// The session ended (reason, static text). Told once; nothing follows it.
    Closed(&'static str),
}

/// One live transport session: the calls a datagram session takes, its handle inside. The one production form
/// is the port's own session; a test supplies a scripted one.
pub(crate) trait Live: Send {
    /// `TransportPort::event`.
    fn event(
        &mut self,
        ev: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
    /// `TransportPort::datagram`.
    fn datagram(
        &mut self,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
    /// `TransportPort::timer`.
    fn timer(&mut self, sink: &mut dyn FnMut(TransportOut<'_>)) -> Result<(), PortError>;
    /// `TransportPort::emit` on `stream` (no credit: a datagram session takes none).
    fn emit(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: EmitParts<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
}

/// Begins live transport sessions, and says what the image declared about its datagram sessions.
pub(crate) trait Opener: Send + Sync {
    /// `TransportPort::begin`.
    fn begin(
        &self,
        conn: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<Box<dyn Live>, PortError>;
    /// `TransportPort::flush_notice` (D_FLUSH).
    fn flush_notice(&self) -> bool;
    /// `TransportPort::paced_notice` (D_PACED).
    fn paced_notice(&self) -> bool;
}

/// A transport image's port as an [`Opener`].
struct Ported(Arc<dyn TransportPort>);

/// One session of a [`Ported`] transport: dropping it drops the transport's session.
struct PortedSession {
    port: Arc<dyn TransportPort>,
    handle: TransportSession,
}

impl Opener for Ported {
    fn begin(
        &self,
        conn: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<Box<dyn Live>, PortError> {
        let handle = self.0.begin(conn, sink)?;
        Ok(Box::new(PortedSession {
            port: Arc::clone(&self.0),
            handle,
        }))
    }

    fn flush_notice(&self) -> bool {
        self.0.flush_notice()
    }

    fn paced_notice(&self) -> bool {
        self.0.paced_notice()
    }
}

impl Live for PortedSession {
    fn event(
        &mut self,
        ev: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.port.event(&mut self.handle, ev, sink)
    }

    fn datagram(
        &mut self,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.port
            .datagram(&mut self.handle, path, secured, bytes, sink)
    }

    fn timer(&mut self, sink: &mut dyn FnMut(TransportOut<'_>)) -> Result<(), PortError> {
        self.port.timer(&mut self.handle, sink)
    }

    fn emit(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: EmitParts<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.port
            .emit(&mut self.handle, stream, pieces, arg, 0, parts, sink)
    }
}

/// [`Deps`] with the transport as an [`Opener`] (what a test scripts).
pub(crate) struct Rules {
    pub(crate) opener: Arc<dyn Opener>,
    pub(crate) route: u32,
    pub(crate) targets: Arc<dyn TargetJudge>,
    pub(crate) cert: Arc<dyn HostCertificate>,
    pub(crate) audit: Arc<dyn DatagramAudit>,
    pub(crate) new_budget: fn(Instant) -> Box<dyn SendBudget>,
    pub(crate) new_silence: fn(Instant) -> Box<dyn Silence>,
    pub(crate) accept_proven: fn(&Path, Instant) -> Result<(), PathRefusal>,
}

/// One answer of the transport, kept until its call returned (a `TransportOut` borrows the transport's
/// buffer; the session acts on it only after the call).
enum Act {
    Send {
        path: u32,
        secured: bool,
        bytes: Vec<u8>,
    },
    Secure {
        path: u32,
        role: u32,
        alg: u32,
        digest: Vec<u8>,
    },
    Rendezvous(Box<str>),
    Target(Box<str>),
    Proven(u32),
    Bind {
        path: u32,
        from: Option<u32>,
    },
    Head {
        stream: u64,
        head: Vec<u8>,
    },
    Body {
        stream: u64,
        flags: u32,
        bytes: Vec<u8>,
    },
    End(u64),
    Full(u64),
    Writable(u64),
    Wake(u64),
    Close,
    /// Connection bytes or an upgrade: a datagram session writes none.
    Fault,
}

/// What the session owes the transport next, in order.
enum Ev {
    Path {
        path: u32,
        flags: u32,
        addr: Box<str>,
    },
    Keying {
        path: u32,
        keying: Keying,
    },
    Datagram {
        path: u32,
        secured: bool,
        bytes: Vec<u8>,
    },
}

/// One stream with an accepted head.
struct Stream {
    /// A media line (`SK_MEDIA`), else a channel (`SK_CHANNEL`).
    media: bool,
    /// The transport answered `StreamFull`: the plane's next message waits for `StreamWritable`.
    full: bool,
    /// `StreamEnd` or `StreamReset` came: nothing more goes either way.
    ended: bool,
}

/// One transport-kind datagram session, as core's pure state.
pub struct DatagramSession {
    live: Option<Box<dyn Live>>,
    rules: Rules,
    side: Side,
    /// The image stated D_FLUSH / D_PACED.
    flush: bool,
    paced: bool,
    paths: Paths,
    /// Far addresses the egress judge refused: never a path, never a byte.
    denied: Vec<SocketAddr>,
    /// The `datagram_target_denied` rows this session caused (at most [`DENIED_ROWS`]).
    denial_rows: usize,
    /// PATH_TARGETs refused unjudged past [`DENIED_ROWS`] (the closing row's count).
    unjudged: u64,
    /// Addresses already audited `denied_then_heard` (one row per address per session).
    heard_audited: Vec<SocketAddr>,
    /// The send budget of each unverified path that has been sent to.
    budgets: Vec<(PathId, Box<dyn SendBudget>)>,
    /// The session's own window over every datagram to any of its unverified paths.
    window: SessionWindow,
    /// The datagram security of each path SECURE ran on.
    security: Vec<(PathId, Box<dyn PathSecurity>)>,
    silence: Box<dyn Silence>,
    events: VecDeque<Ev>,
    /// The answers of the call under way (emptied per call, kept for the next).
    acts: Vec<Act>,
    /// The transport's WAKE_AT.
    wake: Option<Instant>,
    lines: Lines,
    /// A dial's opening (empty for an accept).
    opened: Lines,
    /// A dialled session has taken the far end's answer.
    answered: bool,
    /// The last `opening-pending` a stream head stated.
    pending: bool,
    /// `Effect::Settled` was told.
    settled: bool,
    streams: HashMap<u64, Stream>,
    closed: bool,
    dropped: u64,
    unannounced: u64,
    /// Datagrams from sources with no path past the admission rate (never a path, never delivered).
    unadmitted: u64,
}

/// `addr`'s display text, as EV_PATH carries it.
fn addr_text(addr: SocketAddr) -> Box<str> {
    Box::from(crate::StackText::<{ crate::SOCKET_TEXT }>::of(&addr).as_str())
}

/// The instant a transport's WAKE_AT names, on the clock of the call that answered it (`now` is `mono_ns`).
fn wake_at(now: Instant, mono_ns: u64, ns: u64) -> Instant {
    now.checked_add(Duration::from_nanos(ns.saturating_sub(mono_ns)))
        .unwrap_or(now)
}

/// A transport that refused or failed a call.
fn refused(error: &PortError) -> RecordsDenied {
    match error {
        PortError::Failed { .. } | PortError::Call(_) => RecordsDenied::Unavailable,
        PortError::Refused { .. } => RecordsDenied::Invalid,
    }
}

/// The bytes of a stream's one core-written `P_HEAD`: the stream id (8 bytes LE), one STREAM_KIND record
/// (`StreamKindRec{kind, line}` + `word`), then the transport's head records `pairs` unchanged.
fn stream_head(stream: u64, kind: u32, line: u32, word: &str, pairs: &[u8]) -> Option<Vec<u8>> {
    let mut record =
        Reply::with_capacity(std::mem::size_of::<plane::StreamKindRec>() + word.len() + 16);
    record
        .put_pod_tail(
            plane::tag::STREAM_KIND,
            &plane::StreamKindRec { kind, line },
            word.as_bytes(),
        )
        .ok()?;
    let id = stream.to_le_bytes();
    let mut bytes = Vec::with_capacity(id.len() + record.len() + pairs.len());
    bytes.extend_from_slice(&id);
    bytes.extend_from_slice(record.as_bytes());
    bytes.extend_from_slice(pairs);
    Some(bytes)
}

/// A value a leg's lines keep: non-empty, no control character (the transport writes it into a description).
fn line_word(word: &str, media: bool) -> bool {
    !word.is_empty() && !word.chars().any(char::is_control) && !(media && word.contains(' '))
}

fn capture(out: TransportOut<'_>, acts: &mut Vec<Act>) {
    match out {
        TransportOut::SendTo {
            path,
            secured,
            bytes,
        } => acts.push(Act::Send {
            path,
            secured,
            bytes: Vec::from(bytes),
        }),
        TransportOut::Secure {
            path,
            role,
            alg,
            peer_fingerprint,
        } => acts.push(Act::Secure {
            path,
            role,
            alg,
            digest: Vec::from(peer_fingerprint),
        }),
        TransportOut::Rendezvous(text) => acts.push(Act::Rendezvous(Box::from(text))),
        TransportOut::PathTarget(text) => acts.push(Act::Target(Box::from(text))),
        TransportOut::PathProven { path } => acts.push(Act::Proven(path)),
        TransportOut::PathBind { path, from } => acts.push(Act::Bind { path, from }),
        TransportOut::StreamHead { stream, head, .. } => acts.push(Act::Head {
            stream,
            head: Vec::from(head.rest()),
        }),
        TransportOut::StreamBody {
            stream,
            flags,
            bytes,
        } => acts.push(Act::Body {
            stream,
            flags,
            bytes: Vec::from(bytes),
        }),
        TransportOut::StreamEnd(stream) | TransportOut::StreamReset { stream, .. } => {
            acts.push(Act::End(stream));
        }
        TransportOut::StreamFull(stream) => acts.push(Act::Full(stream)),
        TransportOut::StreamWritable(stream) => acts.push(Act::Writable(stream)),
        TransportOut::WakeAt(ns) => acts.push(Act::Wake(ns)),
        TransportOut::Close { .. } => acts.push(Act::Close),
        TransportOut::WirePart { .. }
        | TransportOut::WireSealed { .. }
        | TransportOut::Upgrade { .. }
        | TransportOut::Leftover(_) => acts.push(Act::Fault),
        // A connection's statements with no meaning for a datagram session: nothing to do.
        TransportOut::WireEnd { .. }
        | TransportOut::Session { .. }
        | TransportOut::StreamBusy
        | TransportOut::NoNewStreams
        | TransportOut::StreamTrailers { .. }
        | TransportOut::StreamOpened(_)
        // Row 18: a datagram session's timer answer states TAKEN 0 (it has no input).
        | TransportOut::Taken(_) => {}
    }
}

impl DatagramSession {
    /// Begin the transport's session: `ROLE_DATAGRAM`, `CONN_ACCEPT` or `CONN_DIAL`, `local` = the session's
    /// bound address, `head` = the opening for a dial, the host certificate's fingerprint. Its first answer is
    /// applied (a dial's local offer is `Effect::Rendezvous`).
    ///
    /// # Errors
    /// The transport refused (`Invalid`) or failed (`Unavailable`) `begin`, or closed the session in it.
    pub fn begin(
        deps: Deps,
        side: Side,
        local: SocketAddr,
        head: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<Self, RecordsDenied> {
        let Deps {
            transport,
            route,
            targets,
            cert,
            audit,
            new_budget,
            new_silence,
            accept_proven,
        } = deps;
        let rules = Rules {
            opener: Arc::new(Ported(transport)),
            route,
            targets,
            cert,
            audit,
            new_budget,
            new_silence,
            accept_proven,
        };
        Self::begin_on(rules, side, local, head, now, mono_ns, fx)
    }

    /// [`Self::begin`] over any [`Opener`].
    pub(crate) fn begin_on(
        rules: Rules,
        side: Side,
        local: SocketAddr,
        head: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<Self, RecordsDenied> {
        let mut acts = Vec::new();
        let local_text = crate::StackText::<{ crate::SOCKET_TEXT }>::of(&local);
        let (flags, head) = match side {
            Side::Accept => (wire::CONN_ACCEPT, &[][..]),
            Side::Dial => (wire::CONN_DIAL, head),
        };
        let live = {
            let conn = ConnIn {
                role: wire::ROLE_DATAGRAM,
                flags,
                alpn: "",
                sni: "",
                peer: "",
                local: local_text.as_str(),
                tls_peer_cert: &[],
                leftover: &[],
                head,
                local_fingerprint: rules.cert.fingerprint_text(),
                mono_ns,
            };
            rules
                .opener
                .begin(&conn, &mut |out| capture(out, &mut acts))
                .map_err(|e| refused(&e))?
        };
        let silence = (rules.new_silence)(now);
        let (flush, paced) = (rules.opener.flush_notice(), rules.opener.paced_notice());
        let mut session = DatagramSession {
            live: Some(live),
            rules,
            side,
            flush,
            paced,
            paths: Paths::new(),
            denied: Vec::new(),
            denial_rows: 0,
            unjudged: 0,
            heard_audited: Vec::new(),
            budgets: Vec::new(),
            window: SessionWindow::new(),
            security: Vec::new(),
            silence,
            events: VecDeque::new(),
            acts,
            wake: None,
            lines: Lines::default(),
            opened: match side {
                Side::Accept => Lines::default(),
                Side::Dial => Lines::read(head).unwrap_or_default(),
            },
            answered: false,
            pending: false,
            settled: false,
            streams: HashMap::default(),
            closed: false,
            dropped: 0,
            unannounced: 0,
            unadmitted: 0,
        };
        session.apply(now, mono_ns, fx);
        session.settle(now, mono_ns, fx);
        if session.closed {
            return Err(RecordsDenied::Unavailable);
        }
        Ok(session)
    }

    /// The far end's description (`EV_RENDEZVOUS`): an accepted session's offer, a dialled one's answer.
    ///
    /// # Errors
    /// `Unavailable` for a closed session; the transport's refusal (`Invalid`) or failure (`Unavailable`),
    /// which closes it.
    pub fn rendezvous(
        &mut self,
        description: &str,
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<(), RecordsDenied> {
        if self.closed {
            return Err(RecordsDenied::Unavailable);
        }
        self.call(now, mono_ns, fx, |live, sink| {
            live.event(TransportEvent::Rendezvous(description), sink)
        })?;
        if self.side == Side::Dial {
            self.answered = true;
        }
        self.settle(now, mono_ns, fx);
        if self.closed {
            return Err(RecordsDenied::Unavailable);
        }
        Ok(())
    }

    /// One datagram that arrived on the session's port from `from`. A new address becomes a path (heard);
    /// a security record on a path whose security runs goes to it; anything else to the transport, clear.
    pub fn datagram(
        &mut self,
        from: SocketAddr,
        bytes: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) {
        if self.closed {
            return;
        }
        // An address that itself sent to this port is inbound: it may become a heard path, even one whose
        // PATH_TARGET egress refused (the reflection guard holds what core sends it until it is verified).
        let id = match self.paths.heard(from, now) {
            Some(id) => id,
            None => match self.paths.make_heard(from, now) {
                Ok((id, gone)) => {
                    // A heard-only path gave way (its id is gone): forget what core kept for it, tell PATH_GONE.
                    if let Some(gone) = gone {
                        self.budgets.retain(|(p, _)| *p != gone.id);
                        self.security.retain(|(p, _)| *p != gone.id);
                        self.events.push_back(Ev::Path {
                            path: gone.id,
                            flags: wire::PATH_GONE,
                            addr: addr_text(gone.addr),
                        });
                    }
                    if let Some(at) = self.denied.iter().position(|a| *a == from) {
                        self.denied.remove(at);
                        if !self.heard_audited.contains(&from) {
                            self.heard_audited.push(from);
                            self.rules.audit.denied_then_heard(self.rules.route, from);
                        }
                    }
                    self.events.push_back(Ev::Path {
                        path: id,
                        flags: wire::PATH_NEW,
                        addr: addr_text(from),
                    });
                    id
                }
                Err(super::paths::HeardRefusal::Throttled) => {
                    self.unadmitted += 1;
                    return;
                }
                Err(super::paths::HeardRefusal::Full) => {
                    self.dropped += 1;
                    return;
                }
            },
        };
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.paths.count_received(id, len);
        if self.paths.bound().is_some_and(|b| b.id == id) {
            self.silence.heard(now);
        }
        let record = bytes.first().is_some_and(|b| SECURITY_RECORD.contains(b));
        let mut steps = Vec::new();
        let secured = match self.security_of(id) {
            Some(sec) if record => {
                sec.input(bytes, now, &mut steps);
                true
            }
            _ => false,
        };
        if secured {
            self.steps(id, steps, now, fx);
        } else {
            self.events.push_back(Ev::Datagram {
                path: id,
                secured: false,
                bytes: Vec::from(bytes),
            });
        }
        self.settle(now, mono_ns, fx);
    }

    /// The deadline passed: the bound path's silence (past the limit the session ends, "liveness"), each
    /// path security's retransmit clock, then the transport's own WAKE_AT.
    pub fn timer(&mut self, now: Instant, mono_ns: u64, fx: &mut Vec<Effect>) {
        if self.closed {
            return;
        }
        if self.silence.expired(now) {
            self.end(wire::CR_TIMEOUT, "liveness", true, now, fx);
            return;
        }
        let mut at = 0;
        while at < self.security.len() {
            let mut steps = Vec::new();
            let path = self.security[at].0;
            if self.security[at].1.deadline().is_some_and(|d| d <= now) {
                self.security[at].1.timeout(now, &mut steps);
            }
            self.steps(path, steps, now, fx);
            // A failed security removed itself: the next one is now at `at`.
            if self.security.get(at).is_some_and(|(id, _)| *id == path) {
                at += 1;
            }
        }
        if self.wake.is_some_and(|w| w <= now) {
            self.wake = None;
            let _ = self.call(now, mono_ns, fx, |live, sink| live.timer(sink));
        }
        self.settle(now, mono_ns, fx);
    }

    /// When [`Self::timer`] is next owed; `None` once closed.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        if self.closed {
            return None;
        }
        let security = self
            .security
            .iter()
            .filter_map(|(_, sec)| sec.deadline())
            .min();
        [self.silence.deadline(), security, self.wake]
            .into_iter()
            .flatten()
            .min()
    }

    /// The plane's EX_MSG on `stream` (`flags` = its MSG_*): `E_FLUSH` alone for MSG_FLUSH toward an image
    /// that stated D_FLUSH (no call toward any other), else `E_BODY` with the message's MSG_TEXT/BINARY/FIN as
    /// its arg and, for MSG_PACED toward an image that stated D_PACED, `E_PACED`.
    /// Ok(true) = taken; Ok(false) = the stream is held (StreamFull): retry after Effect::Writable(stream).
    ///
    /// # Errors
    /// `Unavailable` for a closed session (or one the call closed); `Invalid` for a stream with no accepted
    /// head or one that ended, or MSG_FLUSH / MSG_PACED on a stream that is not a media line.
    pub fn send(
        &mut self,
        stream: u64,
        flags: u32,
        payload: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<bool, RecordsDenied> {
        if self.closed {
            return Err(RecordsDenied::Unavailable);
        }
        let Some(open) = self.streams.get(&stream).filter(|s| !s.ended) else {
            return Err(RecordsDenied::Invalid);
        };
        if flags & (plane::MSG_FLUSH | plane::MSG_PACED) != 0 && !open.media {
            return Err(RecordsDenied::Invalid);
        }
        if open.full {
            return Ok(false);
        }
        let taken = if flags & plane::MSG_FLUSH != 0 {
            if !self.flush {
                return Ok(true);
            }
            self.call(now, mono_ns, fx, |live, sink| {
                live.emit(stream, wire::E_FLUSH, 0, EmitParts::default(), sink)
            })
        } else {
            let paced = if flags & plane::MSG_PACED != 0 && self.paced {
                wire::E_PACED
            } else {
                0
            };
            let arg = flags & (wire::MSG_TEXT | wire::MSG_BINARY | wire::MSG_FIN);
            let parts = EmitParts {
                body: Some(payload),
                ..EmitParts::default()
            };
            self.call(now, mono_ns, fx, |live, sink| {
                live.emit(stream, wire::E_BODY | paced, arg, parts, sink)
            })
        };
        if taken.is_err() {
            return Err(RecordsDenied::Unavailable);
        }
        self.settle(now, mono_ns, fx);
        if self.closed {
            return Err(RecordsDenied::Unavailable);
        }
        Ok(true)
    }

    /// The kind `stream`'s core-written head stated (`SK_MEDIA` or `SK_CHANNEL`), ended or not; `None` before it.
    #[must_use]
    pub fn stream_kind(&self, stream: u64) -> Option<u32> {
        self.streams.get(&stream).map(|s| {
            if s.media {
                plane::SK_MEDIA
            } else {
                plane::SK_CHANNEL
            }
        })
    }

    /// Core ends the session: the transport's goodbye (`E_CLOSE`, CR_NORMAL; only its SEND_TOs are acted on),
    /// then `Effect::Closed("closed")`. Nothing is called on the transport after it.
    pub fn close(&mut self, now: Instant, _mono_ns: u64, fx: &mut Vec<Effect>) {
        if self.closed {
            return;
        }
        self.end(wire::CR_NORMAL, "closed", false, now, fx);
    }

    /// Whether the session has ended (closed by core, by the transport, or failed).
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Datagrams core did not send or take: SEND_TOs refused by the rules, datagrams from refused addresses or
    /// past the path cap.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Messages the transport stated on a stream with no accepted head (never delivered).
    #[must_use]
    pub fn unannounced(&self) -> u64 {
        self.unannounced
    }

    /// Datagrams from sources with no path that came past
    /// [`NEW_SOURCES_PER_SECOND`](super::NEW_SOURCES_PER_SECOND) in one second: dropped, never made a path.
    #[must_use]
    pub fn unadmitted(&self) -> u64 {
        self.unadmitted
    }

    fn security_of(&mut self, path: PathId) -> Option<&mut Box<dyn PathSecurity>> {
        self.security
            .iter_mut()
            .find(|(id, _)| *id == path)
            .map(|(_, sec)| sec)
    }

    /// Call the transport once and apply its answer. A failed call ends the session (audited).
    fn call(
        &mut self,
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
        call: impl FnOnce(&mut dyn Live, &mut dyn FnMut(TransportOut<'_>)) -> Result<(), PortError>,
    ) -> Result<(), RecordsDenied> {
        let Some(mut live) = self.live.take() else {
            return Err(RecordsDenied::Unavailable);
        };
        let mut acts = std::mem::take(&mut self.acts);
        acts.clear();
        let result = call(&mut *live, &mut |out| capture(out, &mut acts));
        self.live = Some(live);
        self.acts = acts;
        match result {
            Ok(()) => {
                self.apply(now, mono_ns, fx);
                Ok(())
            }
            Err(e) => {
                self.acts.clear();
                self.fail("transport_failed", fx);
                Err(refused(&e))
            }
        }
    }

    /// Act on what the last call answered, in order.
    fn apply(&mut self, now: Instant, mono_ns: u64, fx: &mut Vec<Effect>) {
        let mut acts = std::mem::take(&mut self.acts);
        for act in acts.drain(..) {
            if self.closed {
                break;
            }
            match act {
                Act::Send {
                    path,
                    secured,
                    bytes,
                } => self.send_to(path, secured, bytes, now, fx),
                Act::Secure {
                    path,
                    role,
                    alg,
                    digest,
                } => self.secure(path, role, alg, digest, now, fx),
                Act::Rendezvous(text) => fx.push(Effect::Rendezvous(text)),
                Act::Target(text) => self.target(&text, now),
                Act::Proven(path) => self.proven(path, now),
                Act::Bind { path, from } => self.bind(path, from, now),
                Act::Head { stream, head } => self.head(stream, &head, fx),
                Act::Body {
                    stream,
                    flags,
                    bytes,
                } => self.body(stream, flags, &bytes, fx),
                Act::End(stream) => {
                    if let Some(open) = self.streams.get_mut(&stream).filter(|s| !s.ended) {
                        open.ended = true;
                        fx.push(Effect::Piece(LegPiece {
                            flags: plane::P_END,
                            bytes: Vec::from(stream.to_le_bytes()),
                        }));
                    }
                }
                Act::Full(stream) => {
                    if let Some(open) = self.streams.get_mut(&stream) {
                        open.full = true;
                    }
                }
                Act::Writable(stream) => {
                    if let Some(open) = self.streams.get_mut(&stream).filter(|s| s.full) {
                        open.full = false;
                        fx.push(Effect::Writable(stream));
                    }
                }
                Act::Wake(ns) => self.wake = Some(wake_at(now, mono_ns, ns)),
                Act::Close => self.finish("transport_closed", fx),
                Act::Fault => self.fail("transport_fault", fx),
            }
        }
        acts.clear();
        self.acts = acts;
    }

    /// Deliver what the session owes the transport, in order (each answer may owe more), then tell the settled
    /// lines once they are.
    fn settle(&mut self, now: Instant, mono_ns: u64, fx: &mut Vec<Effect>) {
        while let Some(ev) = self.events.pop_front() {
            if self.closed {
                break;
            }
            let _ = match ev {
                Ev::Path { path, flags, addr } => self.call(now, mono_ns, fx, |live, sink| {
                    live.event(
                        TransportEvent::Path {
                            path,
                            flags,
                            addr: &addr,
                        },
                        sink,
                    )
                }),
                Ev::Keying { path, keying } => self.call(now, mono_ns, fx, |live, sink| {
                    live.event(
                        TransportEvent::Keying {
                            path,
                            profile: keying.profile,
                            material: keying.material.as_slice(),
                        },
                        sink,
                    )
                }),
                Ev::Datagram {
                    path,
                    secured,
                    bytes,
                } => self.call(now, mono_ns, fx, |live, sink| {
                    live.datagram(path, secured, &bytes, sink)
                }),
            };
        }
        self.events.clear();
        self.tell_settled(fx);
    }

    /// `Effect::Settled`, once: an accepted leg when it has a line or a channel and no opening is pending; a
    /// dialled leg once its answer was taken, no opening is pending and every channel its opening named has
    /// opened.
    fn tell_settled(&mut self, fx: &mut Vec<Effect>) {
        if self.settled || self.closed || self.pending {
            return;
        }
        let ready = match self.side {
            Side::Accept => !self.lines.is_empty(),
            Side::Dial => {
                self.answered
                    && self
                        .opened
                        .channels
                        .iter()
                        .all(|c| self.lines.channels.contains(c))
            }
        };
        if ready {
            self.settled = true;
            fx.push(Effect::Settled(self.lines.clone()));
        }
    }

    /// EV_PATH `flags` on `path`, with its address.
    fn tell(&mut self, path: u32, flags: u32) {
        let addr = self
            .paths
            .get(path)
            .map_or_else(|| Box::<str>::from(""), |p| addr_text(p.addr));
        self.events.push_back(Ev::Path { path, flags, addr });
    }

    /// PATH_TARGET: judged before a path id exists or a byte goes to it. Refused: PATH_DENIED on path 0 with
    /// the text the session named, and the address is never sent to (nor a path made by hearing it).
    fn target(&mut self, text: &str, now: Instant) {
        let denied = |text: &str| Ev::Path {
            path: 0,
            flags: wire::PATH_DENIED,
            addr: Box::from(text),
        };
        if self.denial_rows >= DENIED_ROWS {
            // Past the cap: refused without judging (judging writes a row), counted for the closing row.
            self.unjudged = self.unjudged.saturating_add(1);
            self.events.push_back(denied(text));
            return;
        }
        let Ok(addr) = text.trim().parse::<SocketAddr>() else {
            // No address to judge: refused, and audited here (the judge never saw it).
            self.denial_rows += 1;
            self.rules
                .audit
                .target_denied(self.rules.route, SocketAddr::from(([0, 0, 0, 0], 0)));
            self.events.push_back(denied(text));
            return;
        };
        if self.denied.contains(&addr) {
            self.events.push_back(denied(text));
            return;
        }
        // Past the targeted paths the session may make in its life: refused before it is judged (nothing to audit,
        // nothing made), counted. A heard path named here would become one more targeted path and is refused too
        // (it stays heard-only); only an address that is already a targeted path is not refused here.
        if !self.paths.by_addr(addr).is_some_and(|p| p.targeted)
            && self.paths.targeted_made() >= MAX_TARGETED_PATHS
        {
            self.dropped += 1;
            self.events.push_back(Ev::Path {
                path: 0,
                flags: wire::PATH_REJECTED,
                addr: Box::from(text),
            });
            return;
        }
        // The judge audits its own refusals (`datagram_target_denied`).
        if self.rules.targets.judge(self.rules.route, addr).is_err() {
            self.denial_rows += 1;
            if self.denied.len() < MAX_PATHS {
                self.denied.push(addr);
            }
            self.events.push_back(denied(text));
            return;
        }
        match self.paths.make(addr, true, now) {
            Ok(id) => {
                self.events.push_back(Ev::Path {
                    path: id,
                    flags: wire::PATH_NEW,
                    addr: addr_text(addr),
                });
            }
            Err(_) => {
                self.dropped += 1;
                self.events.push_back(Ev::Path {
                    path: 0,
                    flags: wire::PATH_REJECTED,
                    addr: Box::from(text),
                });
            }
        }
    }

    /// PATH_PROVEN: verified only when the proof judge accepts it (core heard from the path after it first sent to it).
    fn proven(&mut self, path: u32, now: Instant) {
        let accepted = self
            .paths
            .get(path)
            .is_some_and(|p| (self.rules.accept_proven)(p, now).is_ok());
        if accepted && self.paths.verify(path).is_ok() {
            self.tell(path, wire::PATH_VERIFIED);
        } else {
            self.tell(path, wire::PATH_REJECTED);
        }
    }

    /// PATH_BIND / PATH_REBIND: only a verified path; the silence clock restarts on it.
    fn bind(&mut self, path: u32, from: Option<u32>, now: Instant) {
        if self.paths.bind(path, from).is_ok() {
            self.silence.rebound(now);
            self.tell(path, wire::PATH_BOUND);
        } else {
            self.tell(path, wire::PATH_REJECTED);
        }
    }

    /// SECURE: only on a verified path with no security yet, a role and a digest this host checks.
    fn secure(
        &mut self,
        path: u32,
        role: u32,
        alg: u32,
        digest: Vec<u8>,
        now: Instant,
        fx: &mut Vec<Effect>,
    ) {
        let role = match role {
            wire::DTLS_CLIENT => SecureRole::Client,
            wire::DTLS_SERVER => SecureRole::Server,
            _ => return self.tell(path, wire::PATH_REJECTED),
        };
        let length = match alg {
            wire::FP_SHA256 => 32,
            wire::FP_SHA384 => 48,
            wire::FP_SHA512 => 64,
            _ => return self.tell(path, wire::PATH_REJECTED),
        };
        let verified = self.paths.get(path).is_some_and(|p| p.verified);
        if !verified || digest.len() != length || self.security_of(path).is_some() {
            return self.tell(path, wire::PATH_REJECTED);
        }
        let Ok(mut sec) = self
            .rules
            .cert
            .secure(role, PeerDigest { alg, digest }, now)
        else {
            return self.tell(path, wire::PATH_REJECTED);
        };
        // A client starts its handshake on its first clock.
        let mut steps = Vec::new();
        sec.timeout(now, &mut steps);
        self.security.push((path, sec));
        self.steps(path, steps, now, fx);
    }

    /// What a path's security produced: records to send on the path, opened data and keying for the transport,
    /// or its failure (the security is dropped, PATH_REJECTED, a certificate mismatch audited, the path closed).
    fn steps(&mut self, path: PathId, steps: Vec<SecureStep>, now: Instant, fx: &mut Vec<Effect>) {
        for step in steps {
            match step {
                SecureStep::Send(bytes) => match self.paths.get(path).map(|p| p.addr) {
                    Some(to) => {
                        self.paths.sent(path, now);
                        fx.push(Effect::Send { to, bytes });
                    }
                    None => self.dropped += 1,
                },
                SecureStep::Opened(bytes) => self.events.push_back(Ev::Datagram {
                    path,
                    secured: true,
                    bytes,
                }),
                SecureStep::Keyed(keying) => self.events.push_back(Ev::Keying { path, keying }),
                SecureStep::Failed(reason) => {
                    self.security.retain(|(id, _)| *id != path);
                    if reason == FINGERPRINT_MISMATCH {
                        self.rules.audit.fingerprint_mismatch(self.rules.route);
                    }
                    self.tell(path, wire::PATH_REJECTED);
                    // The path is closed: unbound and forgotten, so what its address still sends is a new,
                    // unbound path and never keeps the session alive past its silence.
                    self.paths.remove(path);
                    return;
                }
            }
        }
    }

    /// SEND_TO: clear to a known path (budgeted while it is not verified), secured only to the bound path
    /// through its security. Anything else is dropped and counted.
    fn send_to(
        &mut self,
        path: u32,
        secured: bool,
        bytes: Vec<u8>,
        now: Instant,
        fx: &mut Vec<Effect>,
    ) {
        let Some((addr, verified)) = self.paths.get(path).map(|p| (p.addr, p.verified)) else {
            self.dropped += 1;
            return;
        };
        if secured {
            let bound = self.paths.bound().is_some_and(|b| b.id == path);
            let mut steps = Vec::new();
            let sealed = match self.security_of(path) {
                Some(sec) if bound => sec.seal(&bytes, &mut steps).is_ok(),
                _ => false,
            };
            if sealed {
                self.steps(path, steps, now, fx);
            } else {
                self.dropped += 1;
            }
            return;
        }
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if !verified {
            // The one rule of an unverified path (its grant plus 3x what it sent), then the session's window over
            // all its unverified paths, both before the path's budget counts the datagram: a refusal costs nothing.
            if !self
                .paths
                .get(path)
                .is_some_and(|p| p.may_send_unverified(len))
                || !self.window.room(now)
            {
                self.dropped += 1;
                return;
            }
            let make = self.rules.new_budget;
            let at = match self.budgets.iter().position(|(id, _)| *id == path) {
                Some(at) => at,
                None => {
                    self.budgets.push((path, make(now)));
                    self.budgets.len() - 1
                }
            };
            if !self.budgets[at].1.allow(bytes.len(), now) {
                self.dropped += 1;
                return;
            }
            self.window.take(now);
            self.paths.count_sent_unverified(path, len);
        }
        // The first send is what a later PATH_PROVEN is judged against (`proof::accept_proven`).
        self.paths.sent(path, now);
        fx.push(Effect::Send { to: addr, bytes });
    }

    /// A stream head: its `opening-pending` is read; the first head of a stream that names a media kind
    /// (`kind`) or a channel label (`label`) becomes that stream's one core-written `P_HEAD`.
    fn head(&mut self, stream: u64, head: &[u8], fx: &mut Vec<Effect>) {
        let mut kind = None;
        let mut label = None;
        for rec in Records::new(head) {
            let Ok(rec) = rec else {
                break;
            };
            if rec.tag != tag::PAIR {
                continue;
            }
            let Ok((name, value)) = rec.pair() else {
                continue;
            };
            let Ok(value) = std::str::from_utf8(value) else {
                continue;
            };
            match name {
                "kind" if kind.is_none() => kind = Some(value.trim()),
                "label" => label = Some(value.trim()),
                "opening-pending" => self.pending = value.trim() != "0",
                _ => {}
            }
        }
        if self.streams.contains_key(&stream) {
            return;
        }
        let (media, word) = match (kind, label) {
            (Some(kind), _) => (true, kind),
            (None, Some(label)) => (false, label),
            (None, None) => return,
        };
        let named = if media {
            &self.lines.media
        } else {
            &self.lines.channels
        };
        if !line_word(word, media) || named.len() >= MAX_LINES {
            return;
        }
        let line = if media {
            named.len()
        } else {
            self.lines.media.len() + named.len()
        };
        let kind = if media {
            plane::SK_MEDIA
        } else {
            plane::SK_CHANNEL
        };
        let Ok(line) = u32::try_from(line) else {
            return;
        };
        let Some(bytes) = stream_head(stream, kind, line, word, head) else {
            return;
        };
        if media {
            self.lines.media.push(Box::from(word));
        } else {
            self.lines.channels.push(Box::from(word));
        }
        self.streams.insert(
            stream,
            Stream {
                media,
                full: false,
                ended: false,
            },
        );
        fx.push(Effect::Piece(LegPiece {
            flags: plane::P_HEAD,
            bytes,
        }));
    }

    /// One message: delivered on a stream with an accepted head that has not ended; else dropped and counted.
    fn body(&mut self, stream: u64, flags: u32, bytes: &[u8], fx: &mut Vec<Effect>) {
        if !self.streams.get(&stream).is_some_and(|s| !s.ended) {
            self.unannounced += 1;
            return;
        }
        let mut kind = 0;
        if flags & wire::MSG_TEXT != 0 {
            kind |= plane::P_TEXT;
        }
        if flags & wire::MSG_BINARY != 0 {
            kind |= plane::P_BINARY;
        }
        if flags & wire::MSG_FIN != 0 {
            kind |= plane::P_FIN;
        }
        let id = stream.to_le_bytes();
        let mut piece = Vec::with_capacity(id.len() + bytes.len());
        piece.extend_from_slice(&id);
        piece.extend_from_slice(bytes);
        fx.push(Effect::Piece(LegPiece {
            flags: kind,
            bytes: piece,
        }));
    }

    /// Core ends the session: the transport's goodbye (`E_CLOSE` with `reason_code`; only its SEND_TOs are
    /// acted on), the audit row when `audited`, then `Effect::Closed(reason)`.
    fn end(
        &mut self,
        reason_code: u32,
        reason: &'static str,
        audited: bool,
        now: Instant,
        fx: &mut Vec<Effect>,
    ) {
        if let Some(mut live) = self.live.take() {
            let mut acts = std::mem::take(&mut self.acts);
            acts.clear();
            let _ = live.emit(
                0,
                wire::E_CLOSE,
                reason_code,
                EmitParts::default(),
                &mut |out| capture(out, &mut acts),
            );
            drop(live);
            for act in acts.drain(..) {
                if let Act::Send {
                    path,
                    secured,
                    bytes,
                } = act
                {
                    self.send_to(path, secured, bytes, now, fx);
                }
            }
            self.acts = acts;
        }
        if audited {
            self.rules.audit.session_ended(self.rules.route, reason);
        }
        self.finish(reason, fx);
    }

    /// The session failed: audited, then closed.
    fn fail(&mut self, reason: &'static str, fx: &mut Vec<Effect>) {
        if self.closed {
            return;
        }
        self.rules.audit.session_ended(self.rules.route, reason);
        self.finish(reason, fx);
    }

    /// Closed: the transport's session is dropped and nothing more is sent or called.
    fn finish(&mut self, reason: &'static str, fx: &mut Vec<Effect>) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.live = None;
        if self.unjudged > 0 {
            self.rules
                .audit
                .targets_refused_unjudged(self.rules.route, self.unjudged);
        }
        self.security.clear();
        self.budgets.clear();
        self.events.clear();
        self.wake = None;
        fx.push(Effect::Closed(reason));
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
