// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NATIVE DIAL: one outbound connection framed by an admitted MIN-3 transport instance in its client role
//! (ABI-MIN3-INTERFACE §8.7 ROLE_CLIENT; dial decision v2, sections 2 and 3; deletion plan step E2).
//!
//! Core owns the socket, the connection security and the judgement of the address; the framer turns core's
//! request head and body into bytes and the far end's bytes back into lanes. This file drives that:
//!
//! 1. [`locate`]: the destination URL by core's scheme table (a scheme, whether it is secured, its default port
//!    and the carrier it means; anything else is refused).
//! 2. [`NativeConnection::dial`]: a non-blocking connect to the address the caller judged (the name's other
//!    admitted addresses tried in order on a refused connect), then the client TLS handshake where secured,
//!    offering the instance's own `alpn(ROLE_CLIENT)` list and holding the far end to the destination's sealed
//!    key pin.
//! 3. [`NativeConnection::poll_send_head`]: `begin(ROLE_CLIENT)` on the first exchange (after the handshake
//!    agreed its protocol), then `emit(0, E_HEAD)` with the head's records and each `defaults(ROLE_CLIENT)` line
//!    the head lacks; the framer's STREAM_OPENED names the stream. Body pieces are `emit(stream, E_BODY)`, the
//!    message's end `emit(stream, E_END)`.
//! 4. [`NativeConnection::poll_read`]: the far end's bytes go to `ingest`; what the framer answers is handed up
//!    in the connection table's own [`Piece`] terms: the head as one field block carrying the status (classified
//!    by core, never by the framer), the body, the trailers, the end.
//!
//! MEMORY (the owner's allocation ruling): nothing is made for a dialled connection before it is used. The
//! socket and the TLS state are made by `dial`; the framer's session at the first exchange; the outbound byte
//! buffer and the per-stream inbox when bytes are queued, each released (wiped, then its memory given back) when
//! it empties. Every buffer that held request or answer bytes is a [`SecureVec`], wiped in one block. No reuse set,
//! no table, no cap of its own: what a session can make the engine hold is bounded by the windows the session
//! itself stated (`outbound::credit`), per stream and per connection.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future as _;
use std::io::{self, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use busbar_contract::conn::{ConnCause, Piece, PieceKind};
use busbar_contract::ids::StreamId;
use busbar_contract::secure::SecureVec;
use busbar_contract::storage::StorageSource;
use busbar_contract::transport::fields::{HOP_BY_HOP, LINE_END, SEPARATOR};
use busbar_contract::transport::wire::{WireFault, WireStatusClass};
use busbar_kernel::config_validate::schemes::{dial_scheme_of_url, DialScheme};
use busbar_plugin_sdk::plane::CARRIER_DEFAULT;
use busbar_plugin_sdk::records::{record_size, tag, Fixed, PairRec, U64Rec, Writer};
use busbar_plugin_sdk::transport as wire;
use busbar_ports::transport::{ConnIn, TransportPort};

use crate::framed_stream::session::{Act, Ended, TransportConn};
use crate::io::{Direction, Registered};

#[cfg(test)]
#[path = "native_dial/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/declared_upgrade.rs"]
mod declared_upgrade;

// Where the dial meets the outbound parts (delivery, sealing, credit, the proxy tunnel, the race over
// a name's addresses): the dial keeps its socket, its TLS session and its queue, and decides nothing
// about those itself.
#[path = "native_dial/drive.rs"]
pub(crate) mod drive;
pub use drive::Tunnel;

use crate::outbound::connect::{Lane, Race, Step as RaceStep};
use crate::outbound::delivery::{Reason, Role};
use crate::outbound::seal::Slots;
use crate::outbound::tunnel::{Dialling, Step};
use crate::outbound::wire::Wire;

/// One socket read. A stack buffer, wiped after each read: it never outlives the call.
pub(crate) const READ_CHUNK: usize = 16 * 1024;

/// The status numbering a native HTTP head is stated in (the far end's `WireStatus` namespace, as the HTTP
/// transport stated it on the old path, so the breaker's records keep their keys across the switch).
const HTTP_NAMESPACE: &str = "http";

/// The cause stages a failed connection reports (`ConnCause::stage`), the connection table's own numbering.
pub mod stage {
    pub use busbar_contract::conn::codes::{
        CAUSE_CONNECT as CONNECT, CAUSE_DEADLINE as DEADLINE, CAUSE_FRAMER as FRAMER,
        CAUSE_SECURITY as SECURITY,
    };

    /// A failure at the operator's proxy (the tunnel refused, the proxy unreachable, its own TLS): the proxy's,
    /// never a provider's. No breaker is charged for it.
    pub const PROXY: u64 = crate::outbound::tunnel::CAUSE_PROXY;
}

/// The admitted MIN-3 transport instance that carries one outbound carrier, as the connector holds it. The
/// root builds it once at boot from its carrier table (two reference counts); it is held for the process.
#[derive(Clone)]
pub struct NativeCarrier {
    /// The image identity (the instance name), for causes and logs.
    pub instance: Arc<str>,
    /// The opened port.
    pub port: Arc<dyn TransportPort>,
    /// `busbar_plugin_sdk::plane::CARRIER_*`.
    pub carrier: u32,
    /// `limits.stream_stall_ms` for the session's held lanes (`None` = the kind's default).
    pub stall_ms: Option<u32>,
    /// The transport frames messages, not a byte stream (its describe states `D_MESSAGES`): an exchange it
    /// carries opens with an upgrade, carries messages both ways after it, and its connection is never kept.
    pub messages: bool,
    /// The head fields the transport writes itself on its opening (its describe's `D_OWNED_HEAD`, lowercase):
    /// core never sends a plane's line of one of these names.
    pub owned_head: Arc<[Box<str>]>,
}

impl std::fmt::Debug for NativeCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeCarrier")
            .field("instance", &self.instance)
            .field("carrier", &self.carrier)
            .finish_non_exhaustive()
    }
}

/// The longest host a destination may name: a DNS name's 253 bytes (RFC 1035 2.3.4) with its
/// trailing dot and a byte to spare, which also holds any bracketed IPv6 literal. A longer host
/// names nothing a resolver can find, and is refused at [`locate`].
const HOST_MAX: usize = 255;

/// `host:port` with a port of at most five digits.
const AUTHORITY_MAX: usize = HOST_MAX + 1 + 5;

/// `host:port` held inline, in the located place itself: locating a destination allocates nothing.
#[derive(Clone)]
pub struct Authority {
    len: u16,
    bytes: [u8; AUTHORITY_MAX],
}

impl Authority {
    /// `host:port`, or `None` when the host is longer than [`HOST_MAX`].
    fn of(host: &str, port: u16) -> Option<Self> {
        use std::io::Write as _;
        if host.len() > HOST_MAX {
            return None;
        }
        let mut bytes = [0_u8; AUTHORITY_MAX];
        let free = {
            let mut at = &mut bytes[..];
            at.write_all(host.as_bytes()).ok()?;
            write!(at, ":{port}").ok()?;
            at.len()
        };
        let len = u16::try_from(AUTHORITY_MAX - free).ok()?;
        Some(Self { len, bytes })
    }

    /// `host:port` already written out, or `None` when it is longer than any located authority.
    pub(crate) fn of_text(text: &str) -> Option<Self> {
        let mut bytes = [0_u8; AUTHORITY_MAX];
        bytes
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        let len = u16::try_from(text.len()).ok()?;
        Some(Self { len, bytes })
    }

    /// The text, `host:port`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Written from a `&str` and ASCII digits only: always UTF-8.
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or_default()
    }
}

impl std::ops::Deref for Authority {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for Authority {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Authority {}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl std::fmt::Display for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a destination URL dials, by core's scheme table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// `host:port` as the judge reads it (an IPv6 literal keeps its brackets).
    pub authority: Authority,
    /// The dial runs connection security from its first byte.
    pub secure: bool,
    /// The carrier that will frame this exchange.
    pub carrier: u32,
    /// The scheme's row: `scheme.carrier(named)` checks a carrier a plane names explicitly.
    pub scheme: DialScheme,
}

impl Located {
    /// The name offered in SNI where secured (the host, without brackets); `None` in the clear.
    /// Borrowed from [`Self::authority`]: the host is held once.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        if !self.secure {
            return None;
        }
        let host = self
            .authority
            .rsplit_once(':')
            .map_or(self.authority.as_str(), |(host, _)| host);
        Some(host.trim_start_matches('[').trim_end_matches(']'))
    }
}

/// Why [`locate`] refused a destination: its words are written only when it is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocateRefused {
    /// Core's scheme table refused the scheme or its carrier.
    Scheme(busbar_kernel::config_validate::schemes::SchemeRefused),
    /// The target names no host, carries userinfo, or its host or port is malformed: the words
    /// naming the part that is wrong.
    Target(&'static str),
}

impl std::fmt::Display for LocateRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Scheme(refused) => std::fmt::Display::fmt(refused, f),
            Self::Target(words) => f.write_str(words),
        }
    }
}

impl std::error::Error for LocateRefused {}

/// Read `target` by core's one scheme table (`busbar_kernel::config_validate::schemes`, dial decision v2 section
/// 3.2), which configuration validation reads too. Userinfo is refused (it is never a destination's, and
/// configuration validation refuses it first).
///
/// # Errors
/// The refusal, its words naming the scheme or the part that is wrong.
pub fn locate(target: &str) -> Result<Located, LocateRefused> {
    locate_on(target, CARRIER_DEFAULT)
}

/// Locate a target and check that its scheme permits the requested carrier.
pub(crate) fn locate_on(target: &str, carrier: u32) -> Result<Located, LocateRefused> {
    let row = dial_scheme_of_url(target).map_err(LocateRefused::Scheme)?;
    let (secure, port) = (row.secured, row.default_port);
    let carrier = row.carrier(carrier).map_err(LocateRefused::Scheme)?;
    let rest = target.split_once("://").map_or("", |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(LocateRefused::Target("the destination names no host"));
    }
    if authority.contains('@') {
        return Err(LocateRefused::Target(
            "the destination carries userinfo, which is never dialled",
        ));
    }
    let (host, explicit) = split_port(authority).map_err(LocateRefused::Target)?;
    if host.is_empty() {
        return Err(LocateRefused::Target("the destination names no host"));
    }
    let port = explicit.unwrap_or(port);
    // Held inline in the located place; the SNI name is read back from it ([`Located::name`]).
    let authority = Authority::of(host, port).ok_or(LocateRefused::Target(
        "the destination's host is longer than any DNS name",
    ))?;
    Ok(Located {
        authority,
        secure,
        carrier,
        scheme: row,
    })
}

/// `host` and its explicit port, if any. An IPv6 literal is bracketed; a port is 1..=65535.
fn split_port(authority: &str) -> Result<(&str, Option<u16>), &'static str> {
    let at = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or("the destination's IPv6 literal is not closed")?;
        match &authority[close + 1..] {
            "" => return Ok((authority, None)),
            rest if rest.starts_with(':') => close + 1,
            _ => return Err("the destination's host is not followed by a port"),
        }
    } else {
        match authority.rfind(':') {
            Some(at) => at,
            None => return Ok((authority, None)),
        }
    };
    let port = authority[at + 1..]
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or("the destination's port is not 1..=65535")?;
    Ok((&authority[..at], Some(port)))
}

/// What one dial needs. The caller has judged `addr` for `located.authority` under its own policy.
pub struct NativeDial {
    /// Where the destination dials ([`locate`]).
    pub located: Located,
    /// The judged address.
    pub addr: SocketAddr,
    /// The name's other admitted addresses, in the resolver's order: a refused connect moves to the next.
    pub also: Vec<SocketAddr>,
    /// The connector's client TLS config where `located.secure` (the destination's sealed config wins).
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// The destination's sealed anchors: the key pin the far end is held to and the identity presented.
    pub anchors: Option<Arc<crate::tls::client::Sealed>>,
    /// The bound on connect and handshake.
    pub open_timeout: Duration,
    /// The connection's storage account: what the framer's session charges its answers to.
    pub storage: StorageSource,
    /// The operator's proxy this dial goes through; `None` = straight to the target. With a tunnel, `addr`
    /// and `also` are the proxy's judged addresses, and the plaintext rule was applied to the target's.
    pub tunnel: Option<Tunnel>,
}

/// One request head as core hands it to the framer. Its values are moved in, not copied; the target and every
/// value are wiped when the head is dropped, which is right after its records are encoded.
pub struct NativeHead {
    /// The method (`GET`, `POST`).
    pub method: Vec<u8>,
    /// The request target: path and query.
    pub target: Vec<u8>,
    /// The fields, in order, credentials included (applied by core's auth binding before this point).
    pub fields: Vec<(String, Vec<u8>)>,
    /// The body's whole length when core holds it before the head goes (`H_BODY_LEN`); `None` = streamed.
    pub body_len: Option<u64>,
    /// The instant the request's deadline ends; the head states what remains of it when it goes
    /// (`H_BUDGET_NS`, IF §8.7 `emit`). `None` = no deadline.
    pub budget: Option<Instant>,
    /// The operator accepted plaintext for this destination (the route's own judged acceptance or an
    /// exact per-destination entry, never the app-wide acceptance): only then may a sealed value of this
    /// head cross a connection that is not secured.
    pub sealed_in_clear: bool,
}

impl Drop for NativeHead {
    fn drop(&mut self) {
        drop(SecureVec::from(std::mem::take(&mut self.target)));
        for (_, value) in self.fields.drain(..) {
            drop(SecureVec::from(value));
        }
    }
}

/// The words of a `STREAM_BUSY` answer.
const BUSY: &str = "the connection takes no new stream now";

/// The words of a secured connection whose carrier ended with no TLS close_notify before it.
const CUT: &str =
    "the far end's carrier ended without its TLS close_notify: an answer not yet ended may be \
                   cut short, and is failed";

/// Why a native dial failed: the stage, whether it was core's own outbound head the framer refused (a local
/// fault: no destination is charged for it), and the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeFailure {
    /// The stage and the error's own text; `outbound` = core's own emit was refused.
    pub cause: ConnCause,
}

impl NativeFailure {
    /// A failure at `stage`, in `text`.
    pub(crate) fn at(stage: u64, text: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self {
            cause: ConnCause {
                stage,
                text: text.into(),
                outbound: false,
                untrusted: None,
            },
        }
    }

    /// The far end's handshake was refused because it is not the destination the operator configured
    /// (`why`): stage SECURITY, in `text`, the cause marked not trusted, so the walk refuses the unit as
    /// not trusted and charges no breaker for it.
    pub(crate) fn untrusted(
        why: busbar_contract::conn::Untrusted,
        text: impl Into<std::borrow::Cow<'static, str>>,
    ) -> Self {
        let mut failure = Self::at(stage::SECURITY, text);
        failure.cause.untrusted = Some(why);
        failure
    }

    /// The transport answered `STREAM_BUSY`: the connection takes no new stream now. Nothing of the
    /// request left the engine.
    fn busy() -> Self {
        Self::at(stage::FRAMER, BUSY)
    }

    /// The failure is a `STREAM_BUSY` ([`Self::busy`]): the request goes to another connection.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.cause.stage == stage::FRAMER && self.cause.text == BUSY
    }

    fn outbound(text: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self {
            cause: ConnCause {
                stage: stage::FRAMER,
                text: text.into(),
                outbound: true,
                untrusted: None,
            },
        }
    }
}

impl std::fmt::Display for NativeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.cause.text)
    }
}

impl std::error::Error for NativeFailure {}

/// What the framer handed up for one stream and its reader has not taken yet.
enum Inbound {
    /// The head: its status, its reason phrase (HTTP/1.1 only), the length it declared, and its field block.
    Head {
        status: Option<u32>,
        declared_len: Option<u64>,
        block: SecureVec,
    },
    /// Body bytes; `taken` of them were already handed up.
    Body {
        bytes: SecureVec,
        taken: usize,
        /// The piece ends its message (a message stream `MSG_FIN`; always, on a byte stream).
        last: bool,
        /// The kind of the message the piece belongs to, as the transport stated it (`MSG_TEXT`: `true`;
        /// `MSG_BINARY`: `false`). `None` on a byte stream, and on a piece no kind was stated for.
        text: Option<bool>,
    },
    /// The trailers' field block.
    Trailers(SecureVec),
    /// STREAM_END.
    End,
    /// STREAM_RESET, with the wire's code.
    Reset(u32),
}

/// One open stream: its inbox (made when its first piece arrives, released when it empties) and its state.
struct Stream {
    id: u64,
    inbox: VecDeque<Inbound>,
    /// STREAM_FULL: core must not emit on it until STREAM_WRITABLE.
    full: bool,
    /// The end (or a reset) was handed up: the stream is over.
    over: bool,
    /// The head was handed up (a later field block is the trailers).
    answered: bool,
    /// A message stream only: the kind of the message whose pieces are arriving and whose last has not
    /// arrived yet (what a fragment that states no kind of its own belongs to). `None` between messages.
    arriving: Option<bool>,
    /// The kind of the message the body piece last handed up belongs to ([`Inbound::Body`]'s `text`).
    last_text: Option<bool>,
    /// The code of the STREAM_RESET that was handed up as the stream failure; `None` until then, and
    /// for a stream that ended in order.
    close_code: Option<u32>,
}

impl Stream {
    fn new(id: u64) -> Self {
        Self {
            id,
            inbox: VecDeque::new(),
            full: false,
            over: false,
            answered: false,
            arriving: None,
            last_text: None,
            close_code: None,
        }
    }

    /// One STREAM_BODY for this stream reader. `messages` = the stream carries messages (a message-framing
    /// upstream): the piece ends its message only with `MSG_FIN`, and is of the kind its flags state. The
    /// transport states the kind on every fragment; a fragment that states none belongs to the message
    /// that is arriving, and outside a message it has no kind (it is never taken for text).
    fn push_body(&mut self, messages: bool, flags: u32, bytes: &[u8]) {
        let last = !messages || flags & wire::MSG_FIN != 0;
        let text = if messages {
            let text = match flags & (wire::MSG_TEXT | wire::MSG_BINARY) {
                wire::MSG_TEXT => Some(true),
                wire::MSG_BINARY => Some(false),
                _ => self.arriving,
            };
            self.arriving = if last { None } else { text };
            text
        } else {
            None
        };
        self.inbox.push_back(Inbound::Body {
            bytes: SecureVec::from(bytes),
            taken: 0,
            last,
            text,
        });
    }
}

/// The next waiting piece of `one`, copied into `buf` (and released from the inbox once whole).
fn take_from(
    one: &mut Stream,
    buf: &mut [u8],
    far_end_closed: bool,
    fields: Option<&mut SecureVec>,
) -> Option<Result<Piece, NativeFailure>> {
    let id = StreamId(one.id);
    let first = one.inbox.front_mut()?;
    let piece = match first {
        Inbound::Head {
            status,
            declared_len,
            block,
        } => {
            if block.len() <= buf.len() {
                buf[..block.len()].copy_from_slice(block.as_slice());
            } else if fields.is_none() {
                return Some(Err(NativeFailure::at(
                    stage::FRAMER,
                    "the far end's head does not fit the reader's buffer",
                )));
            }
            let code = *status;
            Piece {
                kind: PieceKind::Fields,
                stream: id,
                len: block.len(),
                end: true,
                status: code.map(class_of),
                status_code: code,
                status_namespace: code.map(|_| std::borrow::Cow::Borrowed(HTTP_NAMESPACE)),
                retry_after_secs: retry_after(block.as_slice()),
                fault: code.and_then(fault_of),
                reason: None,
                declared_len: *declared_len,
            }
        }
        Inbound::Body {
            bytes,
            taken,
            last,
            text,
        } => {
            // What the reader is handed now is of this message: every part of a piece read in parts
            // says so, not only its last.
            one.last_text = *text;
            let rest = &bytes.as_slice()[*taken..];
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            *taken += n;
            let whole = *taken == bytes.len();
            let piece = plain_piece(PieceKind::Body, id, n, whole && *last);
            if !whole {
                return Some(Ok(piece));
            }
            piece
        }
        Inbound::Trailers(block) => {
            if block.len() <= buf.len() {
                buf[..block.len()].copy_from_slice(block.as_slice());
            } else if fields.is_none() {
                return Some(Err(NativeFailure::at(
                    stage::FRAMER,
                    "the far end's trailers do not fit the reader's buffer",
                )));
            }
            plain_piece(PieceKind::Fields, id, block.len(), true)
        }
        Inbound::End => {
            one.over = true;
            plain_piece(PieceKind::Completion, id, 0, true)
        }
        Inbound::Reset(code) => {
            let code = *code;
            one.over = true;
            // Kept for the reader: on a message wire it is the code the far end closed with.
            one.close_code = Some(code);
            one.inbox.clear();
            return Some(Err(crate::cold::conns::native_reset(code, far_end_closed)));
        }
    };
    let taken = one.inbox.pop_front();
    if piece.len > buf.len() {
        if let (Some(out), Some(Inbound::Head { block, .. } | Inbound::Trailers(block))) =
            (fields, taken)
        {
            *out = block;
        }
    }
    if one.inbox.is_empty() {
        one.inbox = VecDeque::new();
    }
    Some(Ok(piece))
}

/// Where the connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Connecting,
    Handshaking,
    Open,
    Failed,
    Closed,
}

/// One dialled connection framed by a ROLE_CLIENT [`TransportConn`].
pub struct NativeConnection {
    carrier: NativeCarrier,
    located: Located,
    sock: Registered<TcpStream>,
    /// The steps below the session: connect, the proxy's own TLS, the CONNECT, the target's TLS.
    dialling: Dialling,
    /// Delivery, sealed values, credit and lending state of this connection's lanes.
    wire: Wire,
    /// Which of the name's admitted addresses is connected to, when.
    race: Race,
    /// The first lane's socket (`sock`) is in flight.
    first_live: bool,
    /// The other address family's socket, while the race has one in flight.
    second: Option<(Registered<TcpStream>, SocketAddr)>,
    /// The race's next wake.
    race_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The race's time zero.
    started: Instant,
    /// The drive under way's one clock reading ([`Self::now`]); `None` until it needs the time.
    reading: Option<(Instant, u64)>,
    last_connect_error: Option<io::Error>,
    /// Bytes the proxy sent past its answer's head: the tunnel's first bytes.
    tunnelled: SecureVec,
    /// Sealed values a `STREAM_BUSY` handed back, or the exchange offered for a head sent again.
    handed_back: Option<Slots>,
    peer: SocketAddr,
    phase: Phase,
    tls: Option<rustls::ClientConnection>,
    /// The destination's sealed anchors where they pin the key the far end is held to (shared, not
    /// copied).
    pin: Option<Arc<crate::tls::client::Sealed>>,
    presented: Arc<AtomicBool>,
    peer_key_pin: Option<String>,
    /// The trust store that judged this dial, named by its refused handshake's BUSBAR-5047 record (the
    /// dialling connector's own, [`Self::judged_by`]; the process's where the maker stated none).
    judge: crate::egress_audit::Judge,
    /// The protocol the handshake agreed, held inline (an ALPN id is a few bytes).
    agreed: Option<smallvec::SmallVec<[u8; 16]>>,
    storage: StorageSource,
    session: Option<TransportConn>,
    /// Bytes for the socket (ciphertext under TLS), wiped as the socket takes them, released when empty.
    out: SecureVec,
    lanes: BTreeMap<u64, Stream>,
    /// The socket's read buffer, [`READ_CHUNK`] long once the first read made it, zero between reads.
    chunk: Vec<u8>,
    /// How many pieces have ever been queued on the inbox of any stream: a read that queued some is a read that moved.
    arrived: u64,
    /// The framer's WAKE_AT, as a host instant, and the timer that fires it.
    wake: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The far end ended its stream.
    eof: bool,
    /// The framer answered CLOSE: once `out` is written, the connection ends.
    closing: bool,
    open_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    flushed: u64,
    cause: Option<ConnCause>,
}

impl std::fmt::Debug for NativeConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeConnection")
            .field("instance", &self.carrier.instance)
            .field("authority", &self.located.authority)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

/// A framer wake due within this is one it asked for at once (WAKE_AT now): the framer reads the time after
/// the drive does, by the length of its own call.
const WAKE_NOW: Duration = Duration::from_millis(10);

/// A timer on the process's one runtime, whichever thread polls it, due `after` past `from`: a reading the
/// operation already took, so arming a timer reads no clock of its own.
fn timer_at(from: Instant, after: Duration) -> Pin<Box<tokio::time::Sleep>> {
    let _entered = crate::io::enter_process_runtime();
    match from.checked_add(after) {
        Some(due) => Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
            due,
        ))),
        // Past what an instant can hold: the runtime's own far future.
        None => Box::pin(tokio::time::sleep(after)),
    }
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static USE_TOKIO_DIAL_CLOCK: ();
}

/// One reading of the clock a dialled session runs on ([`crate::off_path::framing::session_clock`]: the
/// instant and, taken with it, the host's `mono` that WAKE_AT and `ConnIn.mono_ns` are stated in), counted.
fn read_clock() -> (Instant, u64) {
    busbar_contract::work_count::tally(busbar_contract::work_count::Work::ClockRead);
    #[cfg(test)]
    {
        crate::clock::reads::read();
        if USE_TOKIO_DIAL_CLOCK.try_with(|()| ()).is_ok() {
            return (
                tokio::time::Instant::now().into_std(),
                busbar_plugin_sdk::host_side::host_vt::vt::mono(),
            );
        }
    }
    crate::off_path::framing::session_clock()
}

fn io_failure(stage: u64) -> impl Fn(io::Error) -> NativeFailure {
    move |error| crate::cold::conns::native_failed(stage, &error)
}

/// A session that ended, as the connection's failure: its words are spelled out of line, only as
/// the connection fails.
fn session_failure(ended: &Ended) -> NativeFailure {
    match ended {
        Ended::Capacity => NativeFailure::at(
            stage::FRAMER,
            "the framer's answer exceeded the connection's storage account",
        ),
        ended => crate::cold::conns::session_ended(ended),
    }
}

impl NativeConnection {
    /// Begin the connect to `dial.addr` and set up the client handshake where the destination is secured.
    /// Returns at once; the polls below drive the connect and the handshake.
    ///
    /// # Errors
    /// A synchronous refusal: a secured destination with no client config, a name that is not a server name,
    /// the socket's own refusal when no other address is left.
    pub fn dial(carrier: NativeCarrier, dial: NativeDial) -> Result<Self, NativeFailure> {
        let NativeDial {
            located,
            addr,
            also,
            tls,
            anchors,
            open_timeout,
            storage,
            tunnel,
        } = dial;
        let dialling = drive::dialling_for(tunnel, located.secure)?;
        let presented = Arc::new(AtomicBool::new(false));
        let tls = if located.secure {
            let base = anchors
                .as_ref()
                .and_then(|sealed| sealed.tls.clone())
                .or(tls)
                .ok_or_else(|| {
                    NativeFailure::at(
                        stage::SECURITY,
                        "the destination asks for connection security and none is set",
                    )
                })?;
            // rustls takes the protocol offer in the config: this connection's copy carries the instance's own
            // client offer, made once for this handshake and dropped with the connection.
            let mut config = (*base).clone();
            config.alpn_protocols =
                crate::off_path::conns::client_alpn(carrier.port.alpn(wire::ROLE_CLIENT));
            if anchors
                .as_ref()
                .is_some_and(|sealed| sealed.key_pin.is_some())
            {
                config.resumption = rustls::client::Resumption::disabled();
            }
            if let Some(identity) = anchors.as_ref().and_then(|sealed| sealed.identity.clone()) {
                config.client_auth_cert_resolver = Arc::new(crate::tls::client::Presenting::new(
                    identity,
                    Arc::clone(&presented),
                ));
            }
            let host = located.name().unwrap_or_default();
            let name = rustls::pki_types::ServerName::try_from(host)
                .map(|name| name.to_owned())
                .map_err(|error| crate::cold::conns::not_server_name(&error))?;
            Some(
                rustls::ClientConnection::new(Arc::new(config), name)
                    .map_err(|error| crate::cold::conns::native_failed(stage::SECURITY, &error))?,
            )
        } else {
            None
        };
        // The race over the name's admitted addresses: each its share of the open deadline, the other
        // address family started after a short delay. Its first connect begins here. The dial's one clock
        // reading is the race's time zero and the open deadline's start.
        let started = read_clock().0;
        let mut addrs: smallvec::SmallVec<[SocketAddr; 8]> = smallvec::SmallVec::new();
        addrs.push(addr);
        addrs.extend(also);
        let deadline_ns = u64::try_from(open_timeout.as_nanos()).unwrap_or(u64::MAX);
        let mut race = Race::new(&addrs, 0, deadline_ns);
        let mut refused = None;
        let (sock, peer) = loop {
            match race.step(0) {
                RaceStep::Connect(Lane::First, at) => {
                    match crate::socket::connect(at).and_then(crate::io::register) {
                        Ok(sock) => break (sock, at),
                        Err(error) => {
                            refused = Some(error);
                            race.failed(Lane::First, 0);
                        }
                    }
                }
                RaceStep::Connect(Lane::Second, _) | RaceStep::Wait(_) | RaceStep::Failed => {
                    let error = refused.unwrap_or_else(|| io::Error::other("no address to dial"));
                    // Through a proxy the addresses are the proxy's own.
                    let stage = if dialling.tunnelled() {
                        stage::PROXY
                    } else {
                        stage::CONNECT
                    };
                    return Err(crate::cold::conns::native_failed(stage, &error));
                }
            }
        };
        Ok(Self {
            carrier,
            located,
            sock,
            dialling,
            wire: Wire::new(Role::Attempt),
            race,
            first_live: true,
            second: None,
            race_timer: None,
            started,
            reading: None,
            last_connect_error: None,
            tunnelled: SecureVec::new(),
            handed_back: None,
            peer,
            phase: Phase::Connecting,
            tls,
            pin: anchors.filter(|sealed| sealed.key_pin.is_some()),
            presented,
            peer_key_pin: None,
            judge: crate::egress_audit::Judge::Process,
            agreed: None,
            storage,
            session: None,
            out: SecureVec::new(),
            lanes: BTreeMap::new(),
            chunk: Vec::new(),
            arrived: 0,
            wake: None,
            eof: false,
            closing: false,
            open_deadline: Some(timer_at(started, open_timeout)),
            flushed: 0,
            cause: None,
        })
    }

    // ---------------------------------------------------------------------------------------------------------
    // The exchange.

    /// Finish the handshake and begin the transport session before inspecting its capabilities or sending
    /// a request. Readiness here emits no request head or body.
    pub(crate) fn poll_session(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), NativeFailure>> {
        self.drive();
        if let Err(failure) = self.progress(cx) {
            return Poll::Ready(Err(failure));
        }
        if self.phase != Phase::Open {
            return Poll::Pending;
        }
        if self.closing || self.eof {
            return Poll::Ready(Err(NativeFailure::at(
                stage::FRAMER,
                "the connection is closing: it takes no new exchange",
            )));
        }
        if let Err(failure) = self.begin_session() {
            return Poll::Ready(Err(self.fail(failure)));
        }
        Poll::Ready(Ok(()))
    }

    /// Open one exchange: on the first, `begin(ROLE_CLIENT)` once the handshake agreed its protocol; then
    /// `emit(0, E_HEAD)` with `head`'s records, and E_END at once unless `body_follows`. `head` is taken (and
    /// wiped) once its records are encoded. Ready with the stream the framer opened.
    pub fn poll_send_head(
        &mut self,
        cx: &mut Context<'_>,
        head: &mut Option<NativeHead>,
        body_follows: bool,
    ) -> Poll<Result<u64, NativeFailure>> {
        std::task::ready!(self.poll_session(cx))?;
        // The head is lent, not taken: its owner keeps it while the request may still be sent again
        // (`outbound::redial::keeps_head`) and wipes it by dropping it. Its sealed values leave its fields
        // here, into slots the engine alone holds; on a head sent again they are offered back
        // (`offer_sealed`) and nothing is taken from the fields a second time.
        let Some(lent) = head.as_mut() else {
            return Poll::Ready(Err(NativeFailure::outbound("no head to send")));
        };
        let again = self.handed_back.take();
        let in_clear = lent.sealed_in_clear;
        // A refusal here is the engine's own and of this request alone: the connection is untouched.
        let records = match self.seal_and_encode(lent, again, in_clear) {
            Ok(records) => records,
            Err(failure) => return Poll::Ready(Err(failure)),
        };
        let stream = match self.emit(0, wire::E_HEAD, 0, &records) {
            Ok(Some(stream)) => stream,
            Ok(None) if self.handed_back.is_some() => {
                // STREAM_BUSY: no stream opened, nothing written, nothing of the head kept. Not a fault
                // and not the connection's failure: the exchange offers the same head elsewhere.
                return Poll::Ready(Err(NativeFailure::busy()));
            }
            Ok(None) => {
                return Poll::Ready(Err(self.fail(NativeFailure::outbound(
                    "the transport answered a request head without opening a stream",
                ))))
            }
            Err(failure) => return Poll::Ready(Err(self.fail(failure))),
        };
        drop(records);
        self.lanes.insert(stream, Stream::new(stream));
        if !body_follows {
            self.wire.emitting_end(stream);
            if let Err(failure) = self.emit(stream, wire::E_END, 0, &[]) {
                return Poll::Ready(Err(self.fail(failure)));
            }
        }
        if let Err(failure) = self.progress(cx) {
            return Poll::Ready(Err(failure));
        }
        Poll::Ready(Ok(stream))
    }

    /// The sealed values of the head about to be sent again (handed back by a `STREAM_BUSY`, or by a
    /// failed attempt on another connection): offered here, then `poll_send_head`.
    pub(crate) fn offer_sealed(&mut self, slots: Slots) {
        self.handed_back = Some(slots);
    }

    /// One body piece on `stream`, then E_END when `end`. Ready with the bytes taken: `0` while the stream is
    /// held by STREAM_FULL or the socket has not taken what is queued (the wake comes with the next readiness).
    pub fn poll_send_body(
        &mut self,
        cx: &mut Context<'_>,
        stream: u64,
        bytes: &[u8],
        end: bool,
    ) -> Poll<Result<usize, NativeFailure>> {
        self.drive();
        if let Err(failure) = self.progress(cx) {
            return Poll::Ready(Err(failure));
        }
        let Some(open) = self.lanes.get(&stream) else {
            return Poll::Ready(Err(NativeFailure::outbound(
                "a body for a stream that is not open",
            )));
        };
        let full = open.full;
        // The room is the session's own windows (per stream and per connection), never a figure of the
        // engine's: one request with a full window cannot fill the socket queue and starve the others.
        let room = self.body_room(stream);
        if full || (room == 0 && !bytes.is_empty()) {
            return Poll::Pending;
        }
        let take = bytes.len().min(room);
        if take > 0 {
            self.wire.emitting_body(stream, take as u64);
            if let Err(failure) = self.emit(stream, wire::E_BODY, 0, &bytes[..take]) {
                return Poll::Ready(Err(self.fail(failure)));
            }
        }
        if end && take == bytes.len() {
            self.wire.emitting_end(stream);
            if let Err(failure) = self.emit(stream, wire::E_END, 0, &[]) {
                return Poll::Ready(Err(self.fail(failure)));
            }
        }
        if let Err(failure) = self.progress(cx) {
            return Poll::Ready(Err(failure));
        }
        Poll::Ready(Ok(take))
    }

    /// The next piece of `stream` into `buf`, in the connection table's terms. A body larger than `buf` is
    /// handed in parts; a head whose field block does not fit is refused (the caller's buffer is the
    /// connection table's own read bound).
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        stream: u64,
        buf: &mut [u8],
    ) -> Poll<Result<Piece, NativeFailure>> {
        self.poll_read_fields(cx, stream, buf, None)
    }

    pub(crate) fn poll_read_fields(
        &mut self,
        cx: &mut Context<'_>,
        stream: u64,
        buf: &mut [u8],
        mut fields: Option<&mut SecureVec>,
    ) -> Poll<Result<Piece, NativeFailure>> {
        self.drive();
        loop {
            if let Some(piece) = self.take_piece(stream, buf, fields.as_deref_mut()) {
                // The reader took body bytes: on a multiplexed session that is the credit that reopens the
                // stream window (`CONSUMED`), given once half the window is owed.
                if let Ok(taken) = &piece {
                    if taken.kind == PieceKind::Body && taken.len > 0 {
                        if let Err(failure) = self.give_credit(stream, taken.len) {
                            return Poll::Ready(Err(self.fail(failure)));
                        }
                    }
                }
                return Poll::Ready(piece);
            }
            if let Some(cause) = &self.cause {
                return Poll::Ready(Err(NativeFailure {
                    cause: cause.clone(),
                }));
            }
            match self.progress(cx) {
                Err(failure) => return Poll::Ready(Err(failure)),
                Ok(true) => continue,
                Ok(false) => {}
            }
            // This drive may have met the connection's failure (a secured carrier cut with no
            // close_notify): its cause is the answer, as at the top of the loop.
            if self.take_piece_ready(stream) || self.cause.is_some() {
                continue;
            }
            if self.ended_short() {
                return Poll::Ready(Err(NativeFailure::at(
                    stage::CONNECT,
                    "the far end closed the connection before the answer ended",
                )));
            }
            return Poll::Pending;
        }
    }

    /// The far end is gone and nothing more of the answer can come: the session closed, or the far
    /// end's EOF was read and the framer owes no turn. A framer whose run stopped short of the bytes it
    /// was handed (its run budget, or an answer with no room for every record) asks to be woken at
    /// once (WAKE_AT now); the far end may have closed long before those bytes are framed, so the
    /// pieces still in them are waited for, not taken for a cut. The wake was polled in this drive
    /// (`timer_ready`), so the reader is woken when it fires.
    fn ended_short(&mut self) -> bool {
        if self.phase == Phase::Closed {
            return true;
        }
        if !self.eof {
            return false;
        }
        if self.closing || !self.session.as_ref().is_some_and(TransportConn::is_live) {
            return true;
        }
        !self.turn_owed()
    }

    /// The framer asked to be woken at once. A wake further off (the request ceiling, a keep-alive) is no turn owed
    /// for bytes held now.
    fn turn_owed(&mut self) -> bool {
        let due = self.wake.as_ref().map(|wake| wake.deadline().into_std());
        due.is_some_and(|due| due.saturating_duration_since(self.now().0) <= WAKE_NOW)
    }

    /// Whether the next read of `stream` will not pend: a piece is waiting, or the connection failed or
    /// ended. Otherwise the connection is moved as far as it goes and `cx`'s waker is kept on its socket
    /// and its timer, so a wait over several connections names the one that answered.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>, stream: u64) -> bool {
        self.drive();
        if self.take_piece_ready(stream) || self.cause.is_some() {
            return true;
        }
        match self.progress(cx) {
            Err(_) => true,
            Ok(_) => self.take_piece_ready(stream) || self.ended_short(),
        }
    }

    /// Everything queued for the socket is on it.
    pub fn poll_flushed(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), NativeFailure>> {
        self.drive();
        if let Err(failure) = self.progress(cx) {
            return Poll::Ready(Err(failure));
        }
        if self.phase == Phase::Open && self.out.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    /// Core is done with `stream` before its end (the caller went away): `emit(stream, E_RESET)` and forget it.
    pub fn reset(&mut self, stream: u64) {
        self.reset_stream(stream, false);
    }

    /// Core cuts `stream` while its request body is still open (an open body never given its end): the framer
    /// still holds the stream even when its answer is over, so it is reset (`emit(stream, E_RESET)`) all the
    /// same and never ended (no E_END), then forgotten.
    pub fn cut(&mut self, stream: u64) {
        self.reset_stream(stream, true);
    }

    fn reset_stream(&mut self, stream: u64, body_open: bool) {
        self.drive();
        let Some(gone) = self.lanes.remove(&stream) else {
            return;
        };
        let over = gone.over && !body_open;
        drop(gone);
        if !over && self.session.as_ref().is_some_and(TransportConn::is_live) {
            // Code 0: core's own cancel, no wire code (the framer maps it to its protocol's cancel). Only this
            // stream is reset: the others on the connection finish.
            self.wire.stopping(stream, Reason::Cancelled);
            let _ = self.emit(stream, wire::E_RESET, 0, &[]);
        }
        let _ = self.over(stream, false);
        self.release_idle_answers();
    }

    /// The exchange on `stream` ended and its reader took everything: the stream is forgotten.
    pub fn finish(&mut self, stream: u64) {
        self.drive();
        if self
            .lanes
            .get(&stream)
            .is_some_and(|one| one.over && one.inbox.is_empty())
        {
            self.lanes.remove(&stream);
            let _ = self.over(stream, false);
            self.release_idle_answers();
        }
    }

    /// THE IDLE POINT of a dialled connection: with no stream left, the session's answer array and output
    /// block (wiped) go with their charges, so what an idle connection is charged is never what its largest
    /// answer needed. Anything an answer still holds is kept (`Held`), never cut.
    fn release_idle_answers(&mut self) {
        if !self.lanes.is_empty() {
            return;
        }
        if let Some(session) = self.session.as_mut() {
            // Every answer was acted on by `apply_last`, which only reads the actions: with no stream left
            // nothing waits on them, so they go (their bytes wiped) and then the storage goes.
            let acts = session.actions();
            acts.clear();
            let _kept = acts.release_idle();
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // State.

    /// The connection can still carry an exchange.
    #[must_use]
    pub fn live(&self) -> bool {
        matches!(
            self.phase,
            Phase::Connecting | Phase::Handshaking | Phase::Open
        ) && !self.closing
            && !self.eof
            && self.session.as_ref().is_none_or(TransportConn::is_live)
    }

    /// Live, no stream open, nothing queued for the socket: the next exchange to the same destination may ride it.
    #[must_use]
    pub fn reusable(&self) -> bool {
        self.lanes.is_empty() && self.session_reusable()
    }

    /// The session carries several lanes at once and takes another now: a second exchange may open
    /// while one is open. The session's own statement (`SESSION`, `STREAM_BUSY`, its refusal of new lanes),
    /// never the protocol's name.
    #[must_use]
    pub fn multiplexes(&self) -> bool {
        self.session_multiplexes()
    }

    /// The connection runs connection security.
    #[must_use]
    pub fn secured(&self) -> bool {
        self.tls.is_some()
    }

    /// The protocol the handshake agreed, if any.
    #[must_use]
    pub fn agreed_alpn(&self) -> Option<&[u8]> {
        self.agreed.as_deref()
    }

    /// The far end's key pin, read off its verified leaf certificate.
    #[must_use]
    pub fn peer_key_pin(&self) -> Option<&str> {
        self.peer_key_pin.as_deref()
    }

    /// This dial was judged by the trust `judge` names, the one its TLS configuration was taken from (the
    /// dialling connector's store as that selection loaded it, the instance's own configuration, a need's
    /// network store and anchor): its refused handshake's BUSBAR-5047 record names that trust's entries
    /// and anchors, never the process's.
    #[must_use]
    pub(crate) fn judged_by(mut self, judge: crate::egress_audit::Judge) -> Self {
        self.judge = judge;
        self
    }

    /// Whether the handshake presented busbar's client identity.
    #[must_use]
    pub fn client_identity(&self) -> bool {
        self.presented.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Every byte the socket has taken.
    #[must_use]
    pub fn flushed(&self) -> u64 {
        self.flushed
    }

    /// Where the destination dials.
    #[must_use]
    pub fn located(&self) -> &Located {
        &self.located
    }

    /// The address the connection reached.
    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Why the connection failed, once it has.
    #[must_use]
    pub fn cause(&self) -> Option<&ConnCause> {
        self.cause.as_ref()
    }

    /// `emit(0, E_CLOSE, CR_NORMAL)` when the session is live, then one non-blocking attempt to write what it
    /// answered; the connection is dropped (its buffers wiped) on return.
    pub fn close(mut self) {
        self.drive();
        let now = self.session.is_some().then(|| self.now().0);
        if let (Some(session), Some(now)) = (self.session.as_mut(), now) {
            if session.close(wire::CR_NORMAL, now).is_ok() {
                // E_CLOSE's answer is parts like any other: checked, then queued as one run.
                let _ = self.apply_outbound();
            }
        }
        if let Some(tls) = self.tls.as_mut() {
            tls.send_close_notify();
        }
        let _ = self.drain_target();
        // The engine's own TLS session to the proxy, where the proxy is reached over TLS, closes last.
        self.dialling.close(&mut self.out);
        let _ = self.write_now();
        self.outbound_gone(Reason::Shutdown);
    }

    // ---------------------------------------------------------------------------------------------------------
    // The driving.

    /// A drive begins (each entry that moves the connection or crosses into the session is one): the last
    /// drive's reading is not this one's.
    fn drive(&mut self) {
        self.reading = None;
    }

    /// THE DRIVE'S CLOCK (one clock reading per operation; the drive is the operation): [`read_clock`], taken
    /// the first time the drive needs the time and kept for the rest of it. Every crossing of one drive
    /// (begin, emit, ingest, timer, credit, close) states that one reading, the race and the framer's WAKE_AT
    /// are read against it, and a drive that needs no time reads none.
    fn now(&mut self) -> (Instant, u64) {
        *self.reading.get_or_insert_with(read_clock)
    }

    /// Move the connection as far as it goes without waiting: the connect, the handshake, the queued bytes,
    /// the socket's bytes into the framer, the framer's timer. `Ok(true)` = something was handed up.
    fn progress(&mut self, cx: &mut Context<'_>) -> Result<bool, NativeFailure> {
        if let Some(cause) = &self.cause {
            return Err(NativeFailure {
                cause: cause.clone(),
            });
        }
        let result = self.progress_inner(cx);
        result.map_err(|failure| self.fail(failure))
    }

    fn progress_inner(&mut self, cx: &mut Context<'_>) -> Result<bool, NativeFailure> {
        if matches!(self.phase, Phase::Connecting | Phase::Handshaking) {
            if let Some(deadline) = self.open_deadline.as_mut() {
                if deadline.as_mut().poll(cx).is_ready() {
                    return Err(self.open_deadline_passed());
                }
            }
        }
        if self.phase == Phase::Connecting {
            // The race over the name's addresses, then the first step below the session (the proxy's own
            // TLS, the CONNECT). The phase stays `Connecting` to the dial's caller until the tunnel, where
            // there is one, is open.
            self.progress_connect(cx)?;
            if self.socket_connecting() {
                return Ok(false);
            }
        }
        // The target's TLS writes nothing until the tunnel under it is open.
        self.drain_target()?;
        let wrote = self.write_ready(cx);
        self.unless_closed(wrote)?;
        let read = self.read_ready(cx);
        let handed = self.unless_closed(read)?;
        // What the reads queued goes out in this same drive: the proxy's answer that opens a tunnel
        // queues the target's ClientHello, and a handshake record queues the answer to it. Nothing the
        // far end sends can wake the drive before those bytes reach it, so they are written now.
        if !self.out.is_empty() {
            let wrote = self.write_ready(cx);
            self.unless_closed(wrote)?;
        }
        if self.phase == Phase::Handshaking {
            self.finish_handshake()?;
        }
        let woke = self.timer_ready(cx)?;
        if self.closing && self.out.is_empty() {
            self.phase = Phase::Closed;
        }
        Ok(handed || woke)
    }

    /// The handshake has ended: hold the far end to the pin, note the agreed protocol, open for exchanges.
    fn finish_handshake(&mut self) -> Result<(), NativeFailure> {
        let Some(tls) = self.tls.as_ref() else {
            return Ok(());
        };
        if tls.is_handshaking() {
            return Ok(());
        }
        self.peer_key_pin = tls
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|leaf| crate::tls::client::peer_key_pin(leaf.as_ref()));
        if let Some(pin) = self
            .pin
            .as_ref()
            .and_then(|sealed| sealed.key_pin.as_deref())
        {
            if self.peer_key_pin.as_deref() != Some(pin) {
                // The handshake completed, so no refusal of it was recorded (a pin the verifier refused fails
                // the handshake in `feed`, which returns before this runs): this is the ONE BUSBAR-5047 line
                // and record of this refused handshake, besides the not-trusted class the failure carries.
                const WHY: &str = "the far end's key does not match the destination's pinned key";
                let why = busbar_contract::conn::Untrusted::PinMismatch;
                crate::egress_audit::tls_refused(
                    self.located.authority.as_str(),
                    why.word(),
                    WHY,
                    &self.judge,
                    &mut None,
                );
                return Err(NativeFailure::untrusted(why, WHY));
            }
        }
        self.agreed = tls.alpn_protocol().map(smallvec::SmallVec::from_slice);
        self.open_deadline = None;
        self.phase = Phase::Open;
        Ok(())
    }

    /// `begin(ROLE_CLIENT)`, once, after the handshake.
    fn begin_session(&mut self) -> Result<(), NativeFailure> {
        if self.session.is_some() {
            return Ok(());
        }
        let (at, mono_ns) = self.now();
        let alpn = self
            .agreed
            .as_deref()
            .and_then(|id| std::str::from_utf8(id).ok())
            .unwrap_or_default();
        // On a tunnelled dial the transport is told the target's judged address (nothing, where the proxy
        // resolves the name), never the proxy's.
        let told = match self.dialling.tunnel_peer() {
            None => Some(self.peer),
            Some(target) => target,
        };
        let peer = told.map(|addr| crate::StackText::<{ crate::SOCKET_TEXT }>::of(&addr));
        let leaf = self
            .tls
            .as_ref()
            .and_then(|tls| tls.peer_certificates())
            .and_then(|chain| chain.first())
            .map(|leaf| -> &[u8] { leaf.as_ref() });
        let conn = ConnIn {
            role: wire::ROLE_CLIENT,
            flags: 0,
            alpn,
            sni: self.located.name().unwrap_or_default(),
            peer: peer.as_ref().map_or("", |text| text.as_str()),
            local: "",
            tls_peer_cert: leaf.unwrap_or_default(),
            leftover: &[],
            head: &[],
            local_fingerprint: "",
            mono_ns,
        };
        let session = TransportConn::begin(
            Arc::clone(&self.carrier.port),
            &conn,
            self.carrier.stall_ms,
            at,
            self.storage.clone(),
        )
        .map_err(|ended| session_failure(&ended))?;
        self.session = Some(session);
        self.apply_last()?;
        Ok(())
    }

    /// One `emit` and what its answer asks; `Ok(Some(stream))` when it answered STREAM_OPENED.
    fn emit(
        &mut self,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: &[u8],
    ) -> Result<Option<u64>, NativeFailure> {
        let at = self.now().0;
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| NativeFailure::outbound("no framing session"))?;
        session
            .emit(stream, piece, arg, bytes, at)
            .map_err(|ended| {
                let mut failure = session_failure(&ended);
                failure.cause.outbound = matches!(ended, Ended::Port(_));
                failure
            })?;
        self.apply_last()
    }

    /// Hand the socket's bytes to the framer while it reads; `Ok(true)` = a piece was handed up.
    fn read_ready(&mut self, cx: &mut Context<'_>) -> Result<bool, NativeFailure> {
        // The connection's own read buffer, made at its first read and zero between reads.
        let mut chunk = std::mem::take(&mut self.chunk);
        if chunk.len() != READ_CHUNK {
            chunk.resize(READ_CHUNK, 0);
        }
        let handed = self.read_into(cx, &mut chunk);
        self.chunk = chunk;
        handed
    }

    /// [`Self::read_ready`] over `chunk`, which every read leaves zeroed.
    fn read_into(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Result<bool, NativeFailure> {
        let mut handed = false;
        loop {
            // After the framer's CLOSE the session takes no further call: what the far end sends after it
            // (its own end included) is never read, and the answers it came with stand.
            if self.eof || self.closing || self.socket_connecting() {
                break;
            }
            // A multiplexed session is always read: the windows it stated bound what can arrive, and a slow
            // reader stalls its own stream only. A session with one stream is read when its reader holds
            // nothing.
            if !self.reads_socket() {
                break;
            }
            let read = self
                .sock
                .poll_io_sized(Direction::Read, chunk.len(), cx, |socket| {
                    (&*socket).read(&mut *chunk)
                });
            let n = match read {
                Poll::Pending => break,
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(error)) => {
                    chunk.fill(0);
                    return Err(io_failure(stage::CONNECT)(error));
                }
            };
            let fed = self.feed(&chunk[..n], n == 0);
            chunk[..n].fill(0);
            handed |= fed?;
            if n == 0 {
                self.eof = true;
                break;
            }
        }
        Ok(handed)
    }

    /// Bytes the socket read: through TLS where secured, then to `ingest`. `end` = the far end's EOF.
    fn feed(&mut self, bytes: &[u8], end: bool) -> Result<bool, NativeFailure> {
        // Below the session first: the proxy's own TLS and its answer to the CONNECT take the bytes while
        // the tunnel is made, and a tunnel through a TLS proxy unwraps every later read.
        let lowered = self.below_session(bytes)?;
        if matches!(
            self.dialling.step(),
            Step::ProxyHandshake | Step::Tunnelling
        ) {
            if end {
                return Err(drive::proxy_failure(crate::outbound::tunnel::ProxyFailure(
                    std::borrow::Cow::Borrowed(
                        "the proxy closed the connection before the tunnel was open",
                    ),
                )));
            }
            return Ok(false);
        }
        let bytes = lowered.as_ref().map_or(bytes, |inner| inner.as_slice());
        let mut plain = SecureVec::new();
        // THE END OF A SECURED STREAM IS THE FAR END'S close_notify, never the carrier's: a carrier that ends
        // without one may have been cut by anyone on the path, and a framer that reads to the end (a
        // close-delimited answer) would take the cut for a whole answer. So the framer is told of the end
        // only once the far end authenticated it; after it, nothing more on the carrier is read
        // (RFC 8446 section 6.1).
        let mut authenticated_end = false;
        let mut cut = false;
        if let Some(tls) = self.tls.as_mut() {
            let mut rest = bytes;
            while !rest.is_empty() {
                if tls
                    .read_tls(&mut rest)
                    .map_err(io_failure(stage::SECURITY))?
                    == 0
                {
                    break;
                }
                // A refused handshake keeps rustls's words plus the remedy core states for an unknown issuer or a CA
                // served as the leaf (the operator docs, "A self-signed upstream"), as every dialled handshake does.
                // A far end that is not the destination configured (a certificate that does not name the host, a
                // key off its pin) is refused as not trusted.
                // The classification writes the refusal's one BUSBAR-5047 record, for a verification refusal
                // only; a read error (above) and the end-of-stream read (below) write none.
                let audited = (self.located.authority.as_str(), &self.judge);
                let state = tls
                    .process_new_packets()
                    .map_err(|error| crate::cold::tls::handshake_failed(&error, Some(audited)))?;
                let ready = state.plaintext_bytes_to_read();
                if ready > 0 {
                    // Read straight into the zeroed room the buffer lends: no scratch zeroes per read.
                    plain
                        .read_into(ready, busbar_contract::secure::Tail::Wipe, |room| {
                            tls.reader().read_exact(room).map(|()| room.len())
                        })
                        .map_err(|_| NativeFailure::at(stage::FRAMER, "tls read buffer"))?
                        .map_err(io_failure(stage::SECURITY))?;
                }
                authenticated_end = state.peer_has_closed();
            }
            if end {
                tls.read_tls(&mut io::empty())
                    .map_err(io_failure(stage::SECURITY))?;
                authenticated_end = tls
                    .process_new_packets()
                    .map_err(|error| crate::cold::tls::handshake_failed(&error, None))?
                    .peer_has_closed();
            }
            cut = end && !authenticated_end;
            self.dialling
                .drain_target(tls, &mut self.out)
                .map_err(io_failure(stage::SECURITY))?;
            if self.phase == Phase::Handshaking {
                if end {
                    return Err(NativeFailure::at(
                        stage::CONNECT,
                        "the far end closed the connection during the handshake",
                    ));
                }
                return Ok(false);
            }
        } else {
            plain
                .extend(bytes)
                .map_err(|_| NativeFailure::at(stage::FRAMER, "read buffer"))?;
        }
        if authenticated_end {
            // The far end is done: what follows its close_notify is never read.
            self.eof = true;
        }
        let cut = cut && self.cause.is_none();
        if cut {
            // What was handed up stands (a reader takes its waiting pieces first); what had not ended fails
            // with this cause, and the connection is never kept.
            self.cause = Some(ConnCause {
                stage: stage::SECURITY,
                text: std::borrow::Cow::Borrowed(CUT),
                outbound: false,
                untrusted: None,
            });
        }
        let ended = if self.tls.is_some() {
            authenticated_end
        } else {
            end
        };
        if self.session.is_none() {
            // Bytes before any exchange: nothing asked for them.
            return if plain.is_empty() {
                Ok(false)
            } else {
                Err(NativeFailure::at(
                    stage::FRAMER,
                    "the far end sent bytes before any request",
                ))
            };
        }
        let before = self.arrived;
        if !plain.is_empty() {
            self.ingest(plain.as_slice())?;
        }
        // After the framer's CLOSE the session takes no further call: an end met in the same feed as
        // the answer that closed it (a TLS answer and its close_notify in one read) is not handed to
        // it, and the answers it came with stand.
        if ended && self.session.as_ref().is_some_and(TransportConn::is_live) {
            self.ingest(&[])?;
        }
        let handed = self.arrived > before;
        // A cut carrier is not the failure while the turns the framer owes would frame the far end's close.
        if cut
            && self.frames_messages()
            && self.phase == Phase::Open
            && !self.closing
            && self.far_close_after_turns()
        {
            self.cause = None;
        }
        Ok(handed)
    }

    fn ingest(&mut self, bytes: &[u8]) -> Result<(), NativeFailure> {
        let at = self.now().0;
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| NativeFailure::at(stage::FRAMER, "no framing session"))?;
        session
            .ingest(bytes, at)
            .map_err(|ended| session_failure(&ended))?;
        self.apply_last().map(|_| ())
    }

    /// The framer's WAKE_AT has passed: `timer`.
    fn timer_ready(&mut self, cx: &mut Context<'_>) -> Result<bool, NativeFailure> {
        let Some(wake) = self.wake.as_mut() else {
            return Ok(false);
        };
        if wake.as_mut().poll(cx).is_pending() {
            return Ok(false);
        }
        self.wake = None;
        if self.closing {
            // The framer's CLOSE ended the session: its timer is not called.
            return Ok(false);
        }
        self.turn()
    }

    /// One `timer` of the framer; `Ok(true)` = a piece was handed up.
    fn turn(&mut self) -> Result<bool, NativeFailure> {
        self.wake = None;
        let before = self.arrived;
        let at = self.now().0;
        if let Some(session) = self.session.as_mut() {
            session.timer(at).map_err(|ended| session_failure(&ended))?;
            self.apply_last()?;
        }
        Ok(self.arrived > before)
    }

    /// Act on the session's last answer, in order. `Ok(Some(stream))` = it carried STREAM_OPENED.
    ///
    /// Everything the answer writes or states about the connection goes through the outbound driver first
    /// (`apply_outbound`): the parts are checked against the output rules, the sealed grammar and the
    /// windows, then queued for the socket as one run with the sealed values in place. A breach writes
    /// nothing of the answer. What is left here is what the far end sent up: heads, bodies, trailers, ends
    /// and resets for the lanes' readers, the transport's timer, and its per-stream backpressure.
    fn apply_last(&mut self) -> Result<Option<u64>, NativeFailure> {
        let outcome = self.apply_outbound()?;
        let opened = outcome.opened;
        // A message-framing upstream body pieces are messages: a piece ends its frame only with MSG_FIN.
        let messages = self.frames_messages();
        let Self {
            session,
            lanes,
            arrived,
            wake,
            reading,
            ..
        } = self;
        let Some(session) = session.as_mut() else {
            return Ok(None);
        };
        let acts = session.actions();
        for act in acts.iter() {
            match act {
                // The driver's: already checked, queued and recorded.
                Act::Session(_)
                | Act::Opened(_)
                | Act::Busy
                | Act::NoNewLanes
                | Act::WirePart { .. }
                | Act::WireSealed(_)
                | Act::WireEnd { .. }
                | Act::Close { .. } => {}
                Act::Wake(at) => {
                    // The drive's own reading ([`Self::now`]): the wake is armed against it, never
                    // before the framer's time (the reading was taken before the crossing that asked).
                    let (now, mono_now) = *reading.get_or_insert_with(read_clock);
                    let after = Duration::from_nanos(at.saturating_sub(mono_now));
                    *wake = Some(timer_at(now, after));
                }
                Act::Upgrade { .. } => {
                    return Err(NativeFailure::at(
                        stage::FRAMER,
                        "the transport asked to upgrade a dialled connection",
                    ));
                }
                Act::Full(stream) => {
                    if let Some(one) = lanes.get_mut(stream) {
                        one.full = true;
                    }
                }
                Act::Writable(stream) => {
                    if let Some(one) = lanes.get_mut(stream) {
                        one.full = false;
                    }
                }
                Act::Head {
                    stream,
                    end_stream,
                    head,
                } => {
                    let Some(one) = lanes.get_mut(stream) else {
                        continue;
                    };
                    let inbound = head_of(head.as_slice(), one.answered)?;
                    one.answered = true;
                    one.inbox.push_back(inbound);
                    *arrived += 1;
                    if *end_stream {
                        one.inbox.push_back(Inbound::End);
                        *arrived += 1;
                    }
                }
                Act::Body {
                    stream,
                    bytes,
                    flags,
                } => {
                    let Some(one) = lanes.get_mut(stream) else {
                        continue;
                    };
                    one.push_body(messages, *flags, bytes.as_slice());
                    *arrived += 1;
                }
                Act::Trailers { stream, pairs } => {
                    let Some(one) = lanes.get_mut(stream) else {
                        continue;
                    };
                    one.inbox
                        .push_back(Inbound::Trailers(field_block(pairs.as_slice())?));
                    *arrived += 1;
                }
                Act::End(stream) => {
                    if let Some(one) = lanes.get_mut(stream) {
                        one.inbox.push_back(Inbound::End);
                        *arrived += 1;
                    }
                }
                Act::Reset { stream, code, .. } => {
                    if let Some(one) = lanes.get_mut(stream) {
                        one.inbox.push_back(Inbound::Reset(*code));
                        *arrived += 1;
                    }
                }
            }
        }
        // Last, because giving credit is a call into the session and replaces the answer just
        // acted on: the body bytes this answer carried for lanes the engine has left are
        // credited in full now (no reader will ever take them), so the connection's window does
        // not shrink behind a request that was cancelled or failed over.
        self.credit_left(&outcome.left)?;
        Ok(opened)
    }

    /// Whether `stream` has a piece waiting.
    fn take_piece_ready(&self, stream: u64) -> bool {
        self.lanes
            .get(&stream)
            .is_some_and(|one| !one.inbox.is_empty())
    }

    /// The next waiting piece of `stream`, copied into `buf` (and released from the inbox once whole).
    fn take_piece(
        &mut self,
        stream: u64,
        buf: &mut [u8],
        fields: Option<&mut SecureVec>,
    ) -> Option<Result<Piece, NativeFailure>> {
        let one = self.lanes.get_mut(&stream)?;
        take_from(one, buf, self.eof, fields)
    }

    /// The length of the field block of `stream` head, when the head is its next waiting piece: what a reader
    /// that takes the head whole sizes its buffer by (a FETCH, which holds the head to its own cap).
    pub(crate) fn waiting_head_len(&self, stream: u64) -> Option<usize> {
        let one = self.lanes.get(&stream)?;
        match one.inbox.front()? {
            Inbound::Head { block, .. } => Some(block.len()),
            _ => None,
        }
    }

    /// The test's framer in place of the session `begin` makes, its statement acted on as `begin_session`
    /// acts on `begin`'s (a FETCH carried by a test-double transport).
    #[cfg(test)]
    pub(crate) fn framed_by(
        &mut self,
        answer: crate::need::net::Framer,
    ) -> Result<(), NativeFailure> {
        self.session = Some(TransportConn::lean(answer, false, Instant::now()));
        self.apply_last().map(|_| ())
    }

    /// `stream` [`Stream::last_text`]: the kind of the message its body piece last handed up belongs to.
    /// `None` on a byte stream, before any body piece, and for a stream the connection no longer has.
    pub(crate) fn message_text(&self, stream: u64) -> Option<bool> {
        let one = self.lanes.get(&stream)?;
        one.last_text
    }

    /// `stream` [`Stream::close_code`]: the code of the STREAM_RESET its reader was handed as the
    /// stream failure. Asked right after that read: the stream is still the connection's then (it is
    /// forgotten by `reset`, which the exchange calls as it lets the connection go).
    pub(crate) fn close_code(&self, stream: u64) -> Option<u32> {
        let one = self.lanes.get(&stream)?;
        one.close_code
    }

    /// Plaintext for the socket, through TLS where secured.
    /// Write what the socket takes now; wake on writability while bytes remain.
    fn write_ready(&mut self, cx: &mut Context<'_>) -> Result<(), NativeFailure> {
        let before = self.flushed;
        while !self.out.is_empty() && !self.socket_connecting() && !self.head_open() {
            let want = self.out.len();
            let out = &self.out;
            match self
                .sock
                .poll_io_sized(Direction::Write, want, cx, |socket| {
                    (&*socket).write(out.as_slice())
                }) {
                Poll::Pending => break,
                Poll::Ready(Ok(0)) => {
                    return Err(NativeFailure::at(
                        stage::CONNECT,
                        "the socket took no bytes",
                    ))
                }
                Poll::Ready(Ok(n)) => {
                    self.out.consume(n);
                    self.flushed = self.flushed.saturating_add(n as u64);
                }
                Poll::Ready(Err(error)) => return Err(io_failure(stage::CONNECT)(error)),
            }
        }
        self.out.shrink_when_empty(0);
        if self.flushed != before {
            // What the operating system accepted is the delivery evidence of every stream.
            self.socket_took();
        }
        Ok(())
    }

    /// The far end's close is in hand (C-45): the session is closing and the last of what waits for the reader (of
    /// `stream`, or of any stream) is an end or a reset, so Busbar did not choose the close.
    fn far_end_closed(&self, stream: Option<u64>) -> bool {
        let last = |(id, one): (&u64, &Stream)| {
            stream.is_none_or(|only| only == *id)
                && matches!(one.inbox.back(), Some(Inbound::End | Inbound::Reset(_)))
        };
        self.closing && self.lanes.iter().any(last)
    }

    /// Gives the framer the turns it asks for at once, while they move something (at most 64), then says whether the
    /// far end's close is in hand: if so what is queued goes nowhere. One path for a failed socket and a cut carrier.
    fn far_close_after_turns(&mut self) -> bool {
        let mut moved = None;
        for _ in 0..64 {
            if self.closing || moved == Some((self.arrived, self.out.len())) {
                break;
            }
            moved = Some((self.arrived, self.out.len()));
            // Its own clock reading: the reads before may have taken longer than a wake counts as now.
            self.drive();
            if !self.turn_owed() || self.turn().is_err() {
                break;
            }
        }
        let closed = self.far_end_closed(None);
        if closed {
            self.out.clear();
        }
        closed
    }

    /// What a write or a read of the socket `met`, except that on an open message wire its failure never hides a
    /// close the far end had already sent (C-45): what it sent is read first, whatever still waits for a reader, and
    /// with its close in hand what is queued goes nowhere and the close stands. With none the failure does.
    ///
    /// Bounded: all that was in the socket at the failure fits its receive buffer, and no more than that is read;
    /// then the framer is given the turns it asks for at once, while they move something.
    fn unless_closed<T: Default>(
        &mut self,
        met: Result<T, NativeFailure>,
    ) -> Result<T, NativeFailure> {
        if met.is_ok() || !self.frames_messages() || self.phase != Phase::Open {
            return met;
        }
        let mut room = self.sock.socket().recv_buffer_size().unwrap_or(0);
        let mut chunk = SecureVec::zeroed(READ_CHUNK);
        while !self.closing && !self.eof && room > 0 {
            let want = room.min(READ_CHUNK);
            // Straight from the socket: neither the reader's backlog nor a readiness not yet seen holds it back.
            let Ok(n) = (&*self.sock.socket()).read(&mut chunk[..want]) else {
                break;
            };
            if self.feed(&chunk[..n], n == 0).is_err() {
                break;
            }
            self.eof |= n == 0;
            room -= n;
        }
        if self.far_close_after_turns() {
            return Ok(T::default());
        }
        // A cut met on the way is not why the connection failed; a close Busbar chose keeps its own cause.
        if !self.closing {
            self.cause = None;
        }
        met
    }

    /// What a stream's leave queued (its reset, its end's credit) goes to the socket now: one non-blocking
    /// write attempt with no waker, as at the close. On a shared connection the exchange that leaves may be
    /// the last one driving it: no drive follows, and bytes left queued would never reach the far end. The
    /// queue is held back as `write_ready` holds it (a connect under way, a head whose sealed values are
    /// not all covered); a failure is left to the next drive, which reads it.
    pub(crate) fn write_queued(&mut self) {
        if self.cause.is_some() || self.socket_connecting() || self.drain_target().is_err() {
            return;
        }
        if !self.head_open() {
            let _ = self.write_now();
        }
    }

    /// One non-blocking write attempt with no waker (the close path).
    fn write_now(&mut self) -> io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let n = (&*self.sock.socket()).write(self.out.as_slice())?;
        self.out.consume(n);
        self.flushed = self.flushed.saturating_add(n as u64);
        self.socket_took();
        Ok(())
    }

    /// Record the failure once; every later call answers it.
    fn fail(&mut self, failure: NativeFailure) -> NativeFailure {
        if self.cause.is_none() {
            self.cause = Some(failure.cause.clone());
        }
        self.phase = Phase::Failed;
        // Every open request's delivery verdict is frozen as the socket's progress stands, and every
        // sealed value still held for it is wiped. A stream whose values the exchange takes back to send
        // again (`stream_over(stream, true)`) is read before this by `Exchange::attempt_failed`: the
        // lanes are therefore left to the exchanges, and only the bytes go.
        self.wire_failed(&failure);
        self.lanes.clear();
        self.out.clear();
        self.out.shrink_when_empty(0);
        failure
    }

    /// The request head as the framer's records: H_METHOD, H_PATH, H_AUTHORITY, H_SCHEME, PAIR* (the head's
    /// fields, then each default line it lacks), then H_BUDGET_NS and H_BODY_LEN where known, in that order
    /// (IF §8.7: a ROLE_CLIENT head ends in core-written H_BUDGET_NS? then H_BODY_LEN?). `budget` is what
    /// remains of the head's deadline now, `Some` exactly when `head.budget` is. Sized once; the buffer is
    /// wiped when dropped.
    fn head_records(
        &self,
        head: &NativeHead,
        budget: Option<Duration>,
    ) -> Result<SecureVec, NativeFailure> {
        let method = std::str::from_utf8(&head.method)
            .map_err(|_| NativeFailure::outbound("the request method is not text"))?;
        let path = std::str::from_utf8(&head.target)
            .map_err(|_| NativeFailure::outbound("the request target is not text"))?;
        let host = self
            .located
            .authority
            .strip_suffix(if self.located.secure { ":443" } else { ":80" })
            .unwrap_or(self.located.authority.as_str());
        let scheme = if self.located.secure { "https" } else { "http" };
        let defaults = self.carrier.port.defaults(wire::ROLE_CLIENT);
        let lacking = |name: &str| {
            !head
                .fields
                .iter()
                .any(|(have, _)| have.eq_ignore_ascii_case(name))
        };
        let text = |s: &str| record_size(s.len());
        let pair = |name: &str, value: &[u8]| {
            record_size(std::mem::size_of::<PairRec>() + name.len() + value.len())
        };
        let mut extent = [text(method), text(path), text(host), text(scheme)]
            .into_iter()
            .try_fold(0_usize, |sum, one| one.and_then(|n| sum.checked_add(n)));
        for (name, value) in &head.fields {
            extent = extent.and_then(|sum| pair(name, value).and_then(|n| sum.checked_add(n)));
        }
        for (name, value) in defaults.iter().filter(|(name, _)| lacking(name)) {
            extent = extent
                .and_then(|sum| pair(name, value.as_bytes()).and_then(|n| sum.checked_add(n)));
        }
        let pod = record_size(std::mem::size_of::<U64Rec>());
        for wanted in [budget.is_some(), head.body_len.is_some()] {
            if wanted {
                extent = extent.and_then(|sum| pod.and_then(|n| sum.checked_add(n)));
            }
        }
        let extent = extent
            .ok_or_else(|| NativeFailure::outbound("the request head is too large to encode"))?;
        let mut records = SecureVec::zeroed(extent);
        let mut writer = Fixed::new(&mut records[..]);
        let written = (|| {
            writer.put_text(tag::H_METHOD, method)?;
            writer.put_text(tag::H_PATH, path)?;
            writer.put_text(tag::H_AUTHORITY, host)?;
            writer.put_text(tag::H_SCHEME, scheme)?;
            for (name, value) in &head.fields {
                writer.put_pair(tag::PAIR, name, value)?;
            }
            for (name, value) in defaults.iter().filter(|(name, _)| lacking(name)) {
                writer.put_pair(tag::PAIR, name, value.as_bytes())?;
            }
            if let Some(budget) = budget {
                let ns = u64::try_from(budget.as_nanos()).unwrap_or(u64::MAX).max(1);
                writer.put_pod(tag::H_BUDGET_NS, &U64Rec { value: ns })?;
            }
            if let Some(len) = head.body_len {
                writer.put_pod(tag::H_BODY_LEN, &U64Rec { value: len })?;
            }
            Ok::<usize, busbar_plugin_sdk::records::Full>(writer.len())
        })()
        .map_err(|_| NativeFailure::outbound("the request head did not fit its own size"))?;
        records.truncate(written);
        Ok(records)
    }
}

impl Drop for NativeConnection {
    fn drop(&mut self) {
        // The buffers wipe themselves; the inboxes hold `SecureVec`s; the sealed values' slots wipe when the
        // driver lets go of them. Nothing else holds request bytes.
        self.outbound_gone(Reason::CallerGone);
        self.lanes.clear();
    }
}

/// A STREAM_HEAD's records as the piece handed up: H_STATUS, then PAIR* as the field block (hop-by-hop fields
/// dropped). A second head on a stream (an interim 1xx answer is the framer's to absorb) is refused.
fn head_of(records: &[u8], answered: bool) -> Result<Inbound, NativeFailure> {
    if answered {
        return Err(NativeFailure::at(
            stage::FRAMER,
            "the transport handed up a second head on one stream",
        ));
    }
    use busbar_plugin_sdk::host_side::codec::head::{head_parts, HeadFault, HeadPart};
    let mut status = None;
    let mut declared_len = None;
    // The records are read by the sdk (`head_parts`); core reads content-length itself.
    head_parts(records, &mut |part| match part {
        HeadPart::Status(value) => status = Some(value),
        HeadPart::Field(name, value) => {
            if name.eq_ignore_ascii_case("content-length") {
                declared_len = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok());
            }
        }
    })
    .map_err(|fault| {
        NativeFailure::at(
            stage::FRAMER,
            match fault {
                HeadFault::Record => "a malformed head record",
                HeadFault::Status => "a malformed status",
                HeadFault::Field => "a malformed head field",
            },
        )
    })?;
    Ok(Inbound::Head {
        status,
        declared_len,
        block: field_block(records)?,
    })
}

/// The PAIR records of `records` as one field block, `name: value\r\n` per field, hop-by-hop fields (and those
/// a `connection` field nominates) dropped. Sized once.
fn field_block(records: &[u8]) -> Result<SecureVec, NativeFailure> {
    let malformed = |_| NativeFailure::at(stage::FRAMER, "a malformed head field");
    let pairs = || busbar_plugin_sdk::host_side::codec::head::head_fields(records);
    // A first pass refuses a malformed field and notes whether a `connection` field names more
    // hop-by-hop fields; its lists are read in place, from the records, never gathered.
    let mut nominates = false;
    for pair in pairs() {
        let (name, _) = pair.map_err(malformed)?;
        nominates |= name.eq_ignore_ascii_case("connection");
    }
    // Compared without case, in place: no lowered copy of the name is made.
    let kept = |name: &str| {
        !HOP_BY_HOP.iter().any(|hop| hop.eq_ignore_ascii_case(name))
            && !(nominates
                && pairs().filter_map(Result::ok).any(|(field, list)| {
                    field.eq_ignore_ascii_case("connection")
                        && list
                            .split(|b| *b == b',')
                            .any(|n| n.trim_ascii().eq_ignore_ascii_case(name.as_bytes()))
                }))
    };
    let mut size = 0_usize;
    for pair in pairs() {
        let (name, value) = pair.map_err(malformed)?;
        if kept(name) {
            size = size.saturating_add(name.len() + SEPARATOR.len() + value.len() + LINE_END.len());
        }
    }
    let mut block = SecureVec::with_capacity(size)
        .map_err(|_| NativeFailure::at(stage::FRAMER, "head buffer"))?;
    for pair in pairs() {
        let (name, value) = pair.map_err(malformed)?;
        if kept(name) {
            block.extend_from_slice(name.as_bytes());
            block.extend_from_slice(SEPARATOR);
            block.extend_from_slice(value);
            block.extend_from_slice(LINE_END);
        }
    }
    Ok(block)
}

/// The far end's `retry-after`, in seconds: a number of them, or a date (RFC 9110 section 10.2.3; v1.5.5
/// honoured both). The wall clock is read once, and only for a date.
fn retry_after(block: &[u8]) -> Option<u64> {
    block
        .split(|b| *b == b'\n')
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let at = line.windows(SEPARATOR.len()).position(|w| w == SEPARATOR)?;
            Some((&line[..at], &line[at + SEPARATOR.len()..]))
        })
        .find(|(name, _)| name.eq_ignore_ascii_case(b"retry-after"))
        .and_then(|(_, value)| {
            let text = std::str::from_utf8(value).ok()?.trim();
            text.parse().ok().or_else(|| {
                // The engine's one clock reader (`busbar_contract::clock`), its wall half.
                let now = busbar_contract::clock::system_now().wall_ns / 1_000_000_000;
                crate::outbound::retry_after::seconds(text, now)
            })
        })
}

/// Core's class of an HTTP status (the leg of the fee decision): 2xx success, 4xx the caller's, 5xx the far end's.
fn class_of(status: u32) -> WireStatusClass {
    match status {
        200..=299 => WireStatusClass::Success,
        400..=499 => WireStatusClass::CallerFault,
        500..=599 => WireStatusClass::FarEndFault,
        _ => WireStatusClass::Other,
    }
}

/// Core's breaker reading of an HTTP status: the table the HTTP transport stated on the old path, now core's.
///
/// A redirect (3xx) is the destination's failure, never the caller's: it names a fresh destination the
/// remote side chose after the guard judged this one, so it is never followed and never relayed as the
/// answer (docs/security.md, "Redirects are refused, never followed"). Read as the caller's, it would be
/// relayed to the plane with its `location`.
fn fault_of(status: u32) -> Option<WireFault> {
    match status {
        401 | 403 => Some(WireFault::Hard),
        300..=399 | 408 | 500..=599 => Some(WireFault::Transient),
        429 => Some(WireFault::RateLimit),
        400..=499 => Some(WireFault::Caller),
        _ => None,
    }
}

fn plain_piece(kind: PieceKind, stream: StreamId, len: usize, end: bool) -> Piece {
    Piece {
        kind,
        stream,
        len,
        end,
        status: None,
        status_code: None,
        status_namespace: None,
        retry_after_secs: None,
        fault: None,
        reason: None,
        declared_len: None,
    }
}

#[cfg(test)]
mod limit_bounds {
    use super::*;

    #[test]
    fn host_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(HOST_MAX, 255);
        let at_limit = "a".repeat(HOST_MAX);
        let held = Authority::of(&at_limit, 443).expect("a 255-byte host is held");
        assert_eq!(held.as_str(), format!("{at_limit}:443"));
        let over = "a".repeat(HOST_MAX + 1);
        assert!(
            Authority::of(&over, 443).is_none(),
            "a 256-byte host is refused"
        );
    }

    #[test]
    fn authority_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(AUTHORITY_MAX, 261);
        assert_eq!(AUTHORITY_MAX, HOST_MAX + 1 + 5);
        // The longest located authority (a 255-byte host, a five-digit port) fills it exactly.
        let longest = Authority::of(&"h".repeat(HOST_MAX), 65_535).expect("the longest authority");
        assert_eq!(longest.as_str().len(), AUTHORITY_MAX);
        // Written-out text: exactly AUTHORITY_MAX bytes is held, one more is refused.
        let at_limit = format!("{}:65535", "h".repeat(HOST_MAX));
        assert_eq!(at_limit.len(), AUTHORITY_MAX);
        let held = Authority::of_text(&at_limit).expect("261 bytes are held");
        assert_eq!(held.as_str(), at_limit);
        let over = format!("{}:65535", "h".repeat(HOST_MAX + 1));
        assert!(Authority::of_text(&over).is_none(), "262 bytes are refused");
    }
}
