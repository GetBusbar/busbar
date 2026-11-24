// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE DATAGRAM SESSION (D-MEDIA-GENERIC-PATH, IF §8.7, §12.13): core's side of one transport-kind datagram
//! session, as pure state. No socket, no task and no clock read is in here: the port driver hands it each
//! datagram that arrived on the session's own UDP port and the time, and carries out the [`Effect`]s it
//! answers (datagrams to send, the local description, pieces for the plane, the settled lines, the close).
//!
//! Every answer of the transport is judged by the generic rules, whatever the transport's protocol is:
//! * PATH_TARGET: the far address is judged by the egress judge before a path id exists for it or a byte goes
//!   to it (EV_PATH PATH_NEW, or PATH_DENIED and never a byte, not even when it later sends to the port).
//! * PATH_PROVEN: accepted only for a path core itself heard from since it was made (EV_PATH PATH_VERIFIED,
//!   else PATH_REJECTED). PATH_BIND / PATH_REBIND: only a verified path is bound (PATH_BOUND, else
//!   PATH_REJECTED); the bound path's silence past [`SILENCE_LIMIT`](super::SILENCE_LIMIT) ends the session.
//! * SEND_TO: a clear datagram goes only to a known path, held to the unproven budget while the path is not
//!   verified; a secured one only to the bound path, sealed by that path's datagram security. Anything else is
//!   dropped and counted.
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

use super::{
    DatagramAudit, HostCertificate, Keying, Path, PathId, PathRefusal, PathSecurity, Paths,
    PeerDigest, SecureRole, SecureStep, SendBudget, Silence, TargetJudge, MAX_PATHS,
};

/// The most media lines, and the most channels, one session records.
const MAX_LINES: usize = 64;

/// The text a [`PathSecurity`] fails with when the far certificate does not match the digest the session
/// stated (`SecureStep::Failed(FINGERPRINT_MISMATCH)`): the session audits `dtls_fingerprint_mismatch` for it.
pub const FINGERPRINT_MISMATCH: &str = "the far certificate does not match the stated digest";

/// The first byte of a datagram-security record (content types 20..=63): on a path whose security runs, such
/// a datagram is the security's; anything else is the session's own.
const SECURITY_RECORD: std::ops::RangeInclusive<u8> = 20..=63;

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
    /// The send budget of each unverified path that has been sent to.
    budgets: Vec<(PathId, Box<dyn SendBudget>)>,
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
        | TransportOut::StreamOpened(_) => {}
    }
}

impl DatagramSession {
    /// Begin the transport's session (red: not yet built).
    ///
    /// # Errors
    /// Not yet.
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

    pub(crate) fn begin_on(
        rules: Rules,
        side: Side,
        local: SocketAddr,
        head: &[u8],
        now: Instant,
        mono_ns: u64,
        _fx: &mut Vec<Effect>,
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
        Ok(DatagramSession {
            live: Some(live),
            rules,
            side,
            flush: false,
            paced: false,
            paths: Paths::new(),
            denied: Vec::new(),
            budgets: Vec::new(),
            security: Vec::new(),
            silence,
            events: VecDeque::new(),
            acts,
            wake: None,
            lines: Lines::default(),
            opened: Lines::default(),
            answered: false,
            pending: false,
            settled: false,
            streams: HashMap::default(),
            closed: false,
            dropped: 0,
            unannounced: 0,
        })
    }

    /// The far end's description (red: not yet built).
    ///
    /// # Errors
    /// Not yet.
    pub fn rendezvous(
        &mut self,
        _description: &str,
        _now: Instant,
        _mono_ns: u64,
        _fx: &mut Vec<Effect>,
    ) -> Result<(), RecordsDenied> {
        Ok(())
    }

    /// One datagram (red: not yet built).
    pub fn datagram(
        &mut self,
        _from: SocketAddr,
        _bytes: &[u8],
        _now: Instant,
        _mono_ns: u64,
        _fx: &mut Vec<Effect>,
    ) {
    }

    /// The deadline passed (red: not yet built).
    pub fn timer(&mut self, _now: Instant, _mono_ns: u64, _fx: &mut Vec<Effect>) {}

    /// When the timer is owed (red: not yet built).
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        None
    }

    /// The plane's EX_MSG (red: not yet built).
    ///
    /// # Errors
    /// Always, for now.
    pub fn send(
        &mut self,
        _stream: u64,
        _flags: u32,
        _payload: &[u8],
        _now: Instant,
        _mono_ns: u64,
        _fx: &mut Vec<Effect>,
    ) -> Result<bool, RecordsDenied> {
        Err(RecordsDenied::Unavailable)
    }

    /// The stream's kind (red: not yet built).
    #[must_use]
    pub fn stream_kind(&self, _stream: u64) -> Option<u32> {
        None
    }

    /// Core ends the session (red: not yet built).
    pub fn close(&mut self, _now: Instant, _mono_ns: u64, _fx: &mut Vec<Effect>) {}

    /// Whether the session has ended (red: not yet built).
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Datagrams dropped (red: not yet built).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Messages on unannounced streams (red: not yet built).
    #[must_use]
    pub fn unannounced(&self) -> u64 {
        self.unannounced
    }

    fn apply(&mut self, _now: Instant, _mono_ns: u64, _fx: &mut Vec<Effect>) {
        self.acts.clear();
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
