// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Frames, connections and the closed codes that describe what happened to them.

use core::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::response_delivery::CarrierProgressReader;
use crate::storage::{StorageCredit, StorageDenied, StorageSource};

/// Which way bytes are moving.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Direction {
    /// From the client toward the node.
    Inbound,
    /// From the node toward the client or an upstream.
    Outbound,
}

/// The transport's own reading of a frame's outcome class.
///
/// This is the kernel-derived leg of the fee decision. It is per-frame meta, never a session-level
/// fact, so a composed layer cannot overwrite a lower layer's reading.
///
/// Named by what it is — the WIRE's four-way reading — because the contract family carries one
/// other status class, `busbar_contract::upstream::StatusClass`, the nine-way reading a plane's
/// dialect makes of an upstream's answer, and one name per meaning is the rule: the two are
/// compared by the ledger, never confused by a reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum WireStatusClass {
    /// The upstream reported success.
    Success,
    /// The request was refused because of the caller.
    CallerFault,
    /// The far end failed.
    FarEndFault,
    /// The upstream reported something outside the three classes above.
    Other,
}

/// The transport's reading of what an answer means to the BREAKER — the fault, where the answer
/// was one, and whose.
///
/// A separate fact from [`WireStatusClass`], on purpose: that class is the fee decision's leg and
/// is read by the ledger; this one is read by the breaker, and the two disagree where the money and
/// the destination's health do (a request the far end throttled is not billed to the destination,
/// yet it is the destination that is busy). The transport states each from its own declared table
/// of its own numbering, so no reader above it ever reads a code band.
///
/// `None` on a piece (no reading stated) is read as the caller's: the breaker records nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum WireFault {
    /// The caller's own fault: the destination is healthy and nothing is recorded against it.
    Caller,
    /// A transient fault of the destination: it counts toward a trip, the stated wait floors the
    /// cooldown.
    Transient,
    /// The destination throttled this request; transient for breaker health, with rate-limit retry policy.
    RateLimit,
    /// The destination is down for every caller (a refused credential or account): every pool's
    /// cell for it trips.
    Hard,
    /// The destination answered and is healthy, whatever the answer's status: a SUCCESS is
    /// recorded against it, and the answer is relayed as it came.
    Healthy,
}

impl WireFault {
    /// The reading a piece's `FAULT_*` byte states; `None` for `FAULT_NONE` or a byte no reading
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            crate::abi::transport::FAULT_CALLER => Some(Self::Caller),
            crate::transport::codes::FAULT_TRANSIENT => Some(Self::Transient),
            crate::transport::codes::FAULT_RATE_LIMIT => Some(Self::RateLimit),
            crate::transport::codes::FAULT_HARD => Some(Self::Hard),
            crate::abi::transport::FAULT_HEALTHY => Some(Self::Healthy),
            _ => None,
        }
    }
}

/// Which frame carries a transport's status class.
///
/// A transport that reports its status on the first response frame decides the fee at that frame.
/// A transport that reports it in a trailer decides at the terminal frame, and a stream that dies
/// before its trailer therefore posts the lower evidence. A transport with neither contributes no
/// status leg at all, and the plane's own finish class becomes the sole source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum StatusAt {
    /// On the first response frame.
    FirstFrame,
    /// On the terminal frame.
    Terminal,
}

/// How a transport delimits what arrives.
///
/// Load-bearing, not descriptive. A stream that cannot decode a frame is out of step and every
/// later byte on it is suspect, so the session closes; a datagram that cannot be decoded is one
/// datagram, and the next one is unaffected — so it is discarded and the session stands. Reading a
/// decode failure without knowing which of the two it happened on turns a forged packet into a
/// dropped session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Framing {
    /// Bytes in order, with no delimiters of their own: losing sync loses the connection.
    Stream,
    /// Self-delimiting messages, each independent of the last.
    Datagram,
}

/// The exact status an upstream put on an answer, in the numbering that spelled it.
///
/// Two transports both report "a number", and the numbers mean unrelated things: one numbering's
/// `503` and another's `14` can both say the upstream is unavailable, while the second's `5`
/// (`NOT_FOUND`) and the first's `5` (nothing) share a spelling and no meaning at all. Carrying the
/// number without its namespace pushes the disambiguation onto every reader, and a reader that
/// guesses wrong on the money path silently stops recording breaker failures for a whole protocol.
///
/// So the namespace travels WITH the number, in one field rather than two: an answer has exactly
/// one status, and a second field would let a caller construct a frame claiming two.
///
/// The namespace is a KEY, not an arm. This was two arms — one per transport family the tree
/// happened to ship — and the tree reads it by matching both by name, deliberately, so that a third
/// numbering could not be answered for by silence. That made the family list part of the type: a
/// fourth family was an edit at every reader, in fifty places, none of which had anything to say
/// about it beyond "not mine". The key says the same thing once. A reader asks its own namespace's
/// question and gets `None` from every other numbering BECAUSE THE NAMESPACES DIFFER, which is the
/// reading it wanted, and a family this tree has never heard of costs it nothing.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub struct WireStatus {
    /// The numbering that spelled this status, as the reporting transport declares it in its
    /// claim row ([`crate::abi::transport::Claim::status_namespace`]).
    ///
    /// Owned by the validated declaration snapshot; unknown namespace keys remain opaque.
    #[serde(serialize_with = "serialize_namespace")]
    pub namespace: Arc<str>,
    /// The number the upstream put on the answer, in that numbering and unmangled.
    ///
    /// Wide enough for every numbering rather than each family's own width: narrowing to what a
    /// particular reader's table takes is that reader's business, and doing it here would need an
    /// arm per family again.
    pub code: u32,
}

impl WireStatus {
    /// A status in the numbering that spelled it.
    #[must_use]
    pub fn new(namespace: impl Into<Arc<str>>, code: u32) -> Self {
        Self {
            namespace: namespace.into(),
            code,
        }
    }

    /// The number, when this status is in the numbering asked for. `None` otherwise — never a
    #[must_use]
    pub fn in_namespace(&self, namespace: &str) -> Option<u32> {
        (self.namespace.as_ref() == namespace).then_some(self.code)
    }
}

/// A frame's transport-level meta.
///
/// Byte counts are always present. The transport-unit count is present only where the transport
/// declares that it decodes the payload, which is how a media transport reports units the byte
/// count cannot express.
///
/// The status legs travel together and on the SAME frame: the coarse class, the exact numeric
/// status the upstream put on the answer, and the wait the upstream asked for. The class alone
/// cannot say whether a 4xx was a bad request or a withdrawn credential, and a reader that has to
/// tell those apart — the breaker's classification does, because one is the caller's fault and the
/// other takes every sibling lane down with it — needs the number. The wait is here for the same
/// reason: it is a fact ABOUT THIS ANSWER, so it rides the answer's frame rather than being
/// re-derived from a header the layer above never sees.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct FrameMeta {
    /// How many bytes this frame carried on the wire.
    pub bytes: u64,
    /// The transport's own unit count, where it decodes the payload.
    pub transport_units: Option<u64>,
    /// The transport's status reading, where it carries one.
    pub status: Option<WireStatusClass>,
    /// The exact numeric status the upstream reported, WITH THE NAMESPACE THAT SPELLED IT, where
    /// the transport's wire has one.
    ///
    /// Present only on the frame that carries [`FrameMeta::status`], and only for a transport
    /// whose protocol puts a number on an answer. `None` is honest: it says this transport read
    /// no number here, never that the upstream returned zero.
    ///
    /// The namespace is not decoration. A bare number is unreadable without knowing which
    /// vocabulary wrote it: `14` is `UNAVAILABLE` in a trailer numbering and is not a status at all
    /// in a status-line one, so a reader handed the number alone matches it against the status-line
    /// bands, finds no band, and calls a dead upstream the caller's fault. [`WireStatus`] makes
    /// that mistake unspellable.
    pub status_code: Option<WireStatus>,
    /// The wait the upstream asked for on this answer, in WHOLE SECONDS.
    ///
    /// Already parsed: both RFC 9110 forms (`delay-seconds` and an HTTP-date) resolve to a count
    /// of seconds from the instant the transport read the answer, floored at zero for a date
    /// already in the past. Carrying the raw header instead would push a clock reading onto a
    /// layer that no longer has the answer's arrival instant.
    pub retry_after_secs: Option<u64>,
    /// The frame's bytes are a TEXT message, not a binary one, on a wire whose messages are one or
    /// the other (ws's TEXT and BINARY opcodes). THE BIT'S ONE HOME: a framer states it as
    /// [`crate::transport::codes::PIECE_TEXT`], the host reads it here, and a reader of the frame
    /// reads nothing else. `false` (the [`Default`]) is binary, the meaning every transport whose
    /// wire draws no such line keeps; it is not serialized, so a binary frame's record is unchanged.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub text: bool,
}

/// Why a frame was dropped without changing any state.
///
/// A discard is not a refusal: it costs nothing, posts nothing, ends no unit and closes no session.
/// It is counted into the arrival aggregate so a flood is visible without being individually
/// journaled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum DiscardCode {
    /// The bytes did not decode.
    Malformed,
    /// The frame correlated to nothing the node is holding.
    UnknownCorrelation,
    /// The source could not be the one it claims to be.
    ForgedSource,
    /// The frame repeats one already seen.
    Duplicate,
    /// The frame arrived outside the window it would have been valid in.
    OutOfWindow,
    /// The frame is of a shape this plane does not carry.
    Unsupported,
}

/// Why a connection is being closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum CloseReason {
    /// An orderly close.
    Normal,
    /// The far side closed first.
    PeerClosed,
    /// The node is draining.
    Drain,
    /// Codec state was poisoned by a panic.
    Poisoned,
    /// The principal's authority was withdrawn.
    Revoked,
    /// A deadline expired.
    Timeout,
    /// The transport itself failed.
    TransportFailed,
    /// A money reason closed the session.
    CapacityExhausted,
}

/// The closed set of transport failures.
///
/// Each maps one-to-one onto a unit end, so a transport never invents an outcome the ledger has no
/// row for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum TransportError {
    /// The far side refused the connection.
    Refused,
    /// A deadline expired.
    Timeout,
    /// The connection was reset mid-stream.
    Reset,
    /// The connection was closed.
    Closed,
    /// The secure handshake failed.
    HandshakeFailed,
    /// Key material could not be resolved.
    KeyUnavailable,
    /// The destination address was not admissible.
    AddressRefused,
    /// The far side stopped reading and the buffer is full.
    Backpressure,
    /// The bytes violated the transport's own framing.
    Framing,
    /// A handoff was offered by a layer this one does not compose over, or the stream it handed up
    /// was not the shape this layer can adopt.
    ///
    /// Distinct from [`TransportError::Framing`]: nothing was wrong with the bytes. The two legs
    /// simply did not agree on what they were doing, and a session that continued on that basis
    /// would be one nobody declared.
    HandoffMismatch,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TransportError {}

/// A plane could not read the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Decode {
    /// The bytes are not this dialect's shape.
    Malformed,
    /// The shape is understood but the operation is not one this plane declares.
    UnsupportedOperation,
    /// A declared fact key was absent where the dialect requires it.
    MissingDeclaredFact,
    /// The frame is larger than the plane's own framing allows.
    Oversize,
}

impl fmt::Display for Decode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Decode {}

/// A plane could not write the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Encode {
    /// The unit cannot be expressed in this dialect.
    Unrepresentable,
    /// The per-call scratch pad hit its abuse ceiling.
    ScratchExhausted,
    /// A minted secret's placeholder did not appear exactly once at its declared location.
    SecretPlaceholder,
    /// Codec state for this connection is poisoned.
    Poisoned,
}

impl fmt::Display for Encode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Encode {}

/// What a presented client certificate says about its holder.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CertFacts {
    /// The subject distinguished name.
    pub subject: String,
    /// The issuer distinguished name.
    pub issuer: String,
    /// The certificate's fingerprint.
    pub fingerprint: String,
}

/// What the bottom transport layer knows about an arrival, before any plane is chosen.
///
/// Locations resolve against this record, and they re-resolve after an upgrade, because an upgrade
/// replaces the layer the record describes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ArrivalRecord {
    /// The peer's source address as the bottom layer saw it.
    pub source: String,
    /// The local port the bytes arrived on.
    pub port: u16,
    /// The protocol named during the handshake, where one was.
    pub alpn: Option<String>,
    /// The name offered during the handshake, where one was.
    pub sni: Option<String>,
    /// The presented client certificate, where one was.
    pub peer_cert: Option<CertFacts>,
    /// The composed transport stack, bottom layer first.
    pub transport_chain: Vec<&'static str>,
}

/// What opens a session's first unit on a session transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Unit0Trigger {
    /// The first bytes on the connection.
    FirstBytes,
    /// The first delimited line.
    FirstLine,
    /// The first framed message.
    FirstMessage,
    /// The first datagram.
    FirstDatagram,
    /// The in-band upgrade itself.
    Upgrade,
    /// The transport's own handshake.
    Handshake,
}

/// A declared binding from a signalling exchange to the session it hands off to.
///
/// The handoff is what stops a media session being adopted by whoever dials it: the binding names
/// the transport fact both legs must agree on, and a mismatch is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Handoff {
    /// The transport the signalling ran over.
    pub from: &'static str,
    /// The transport the session continues on.
    pub to: &'static str,
    /// The transport fact key both legs must agree on.
    pub binding_fact: &'static str,
}

/// A connection a transport accepted or dialled.
///
/// The type index calls this a cloneable, reference-counted handle: the frame pump takes one
/// clone, and writing, closing and upgrading take another. Cloning the handle does not duplicate
/// the connection.
#[derive(Clone)]
pub struct Conn(Arc<dyn ConnHandle>);

impl Conn {
    /// Wrap a transport's own connection.
    #[must_use]
    pub fn new(handle: Arc<dyn ConnHandle>) -> Self {
        Self(handle)
    }

    /// The connection's node-local identity.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.0.id()
    }

    /// The peer's source address.
    #[must_use]
    pub fn peer(&self) -> String {
        self.0.peer()
    }
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn").field("id", &self.0.id()).finish()
    }
}

/// A raw stream paired with read-only progress from its actual carrier boundary.
///
/// Host assembly supplies the genuine pair. Arbitrary byte-stream implementations or publicly
/// constructed observations do not establish physical writes. `C` is the host's concrete carrier
/// type: the stream is held by value, never erased.
pub struct ConnectionIo<C> {
    /// The stream at the supported raw carrier boundary.
    pub io: C,
    /// Observations maintained by that same carrier's private write producer.
    pub progress: Arc<dyn CarrierProgressReader>,
    /// The trusted listener/origin's actual shared storage account; holding it reserves no bytes.
    /// Each security or framing allocation must acquire its real backing credit before allocation.
    pub storage: StorageSource,
}

impl<C> ConnectionIo<C> {
    /// The same connection with its stream replaced by `wrap(io)`: progress and storage move
    /// unchanged, so the observation stays that of the original carrier.
    pub fn map<S>(self, wrap: impl FnOnce(C) -> S) -> ConnectionIo<S> {
        ConnectionIo {
            io: wrap(self.io),
            progress: self.progress,
            storage: self.storage,
        }
    }
}

impl<C> fmt::Debug for ConnectionIo<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionIo").finish_non_exhaustive()
    }
}

/// The core↔transport connection-security seam (DECISIONS #40): an opaque wrap a binding's
/// security applies to carrier `C`, yielding the secured stream `S`.
pub trait ConnectionSecurity<C, S>: Send + Sync {
    /// Apply this binding's connection security to a freshly accepted/dialled raw stream, handing
    fn wrap<'a>(&'a self, io: ConnectionIo<C>) -> SecuredIoFut<'a, S>;
}

/// The one boxed future [`ConnectionSecurity::wrap`] returns — named for the same reason
pub type SecuredIoFut<'a, S> =
    Pin<Box<dyn Future<Output = std::io::Result<SecuredIo<S>>> + Send + 'a>>;

/// Actual TLS handshake metadata copied before the provider's connection is erased.
/// Bytes reserve their original connection account before allocation and retain that credit.
pub struct HandshakeInfo {
    bytes: crate::secure::SecureVec,
    alpn_len: Option<usize>,
    server_name: Option<std::ops::Range<usize>>,
    _credit: StorageCredit,
}

impl HandshakeInfo {
    /// Capture actual negotiated ALPN and received server-side SNI. On a dial, `server_name`
    /// is the configured DNS name actually sent as SNI, never a claim of received negotiation.
    pub fn capture(
        source: &StorageSource,
        alpn: Option<&[u8]>,
        server_name: Option<&str>,
    ) -> Result<Self, StorageDenied> {
        let alpn_len = alpn.map(<[u8]>::len);
        let start = alpn_len.unwrap_or(0);
        let length = start
            .checked_add(server_name.map_or(0, str::len))
            .ok_or(StorageDenied)?;
        let credit = source.try_reserve(length)?;
        let mut bytes =
            crate::secure::SecureVec::with_capacity(length).map_err(|_| StorageDenied)?;
        if bytes.capacity() > length {
            return Err(StorageDenied);
        }
        if let Some(alpn) = alpn {
            bytes.extend(alpn).map_err(|_| StorageDenied)?;
        }
        if let Some(name) = server_name {
            bytes.extend(name.as_bytes()).map_err(|_| StorageDenied)?;
        }
        Ok(Self {
            bytes,
            alpn_len,
            server_name: server_name.map(|_| start..length),
            _credit: credit,
        })
    }
    /// Actual ALPN bytes, preserving absence and deferring protocol-specific text validation.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn_len.map(|len| &self.bytes.as_slice()[..len])
    }
    /// The original received/configured SNI text as described by [`Self::capture`].
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_ref().map(|range| {
            std::str::from_utf8(&self.bytes.as_slice()[range.clone()])
                .expect("handshake name copied from UTF-8")
        })
    }
}
impl fmt::Debug for HandshakeInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeInfo")
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// The peer's leaf certificate, the exact DER bytes its handshake verified, copied once into
/// storage charged to the connection's account. Empty, with nothing reserved or allocated, when
/// the peer presented no certificate. Whoever holds it lends the bytes; nothing re-encodes them.
#[derive(Default)]
pub struct PeerCertificate {
    // Declaration order: the bytes are wiped and freed before their credit retires.
    bytes: crate::secure::SecureVec,
    _credit: Option<StorageCredit>,
}

impl PeerCertificate {
    /// Reserve the certificate's bytes on `source`, then copy `der` exactly. Empty `der` reserves
    /// and allocates nothing. A denial leaves nothing reserved.
    pub fn capture(source: &StorageSource, der: &[u8]) -> Result<Self, StorageDenied> {
        if der.is_empty() {
            return Ok(Self::default());
        }
        Self::charged(source.try_reserve(der.len())?, der)
    }

    /// Copy `der` into storage whose credit the caller already reserved: exactly its length.
    pub fn charged(credit: StorageCredit, der: &[u8]) -> Result<Self, StorageDenied> {
        if credit.len() != der.len() {
            return Err(StorageDenied);
        }
        if der.is_empty() {
            return Ok(Self::default());
        }
        let mut bytes =
            crate::secure::SecureVec::with_capacity(der.len()).map_err(|_| StorageDenied)?;
        if bytes.capacity() > der.len() {
            return Err(StorageDenied);
        }
        bytes.extend(der).map_err(|_| StorageDenied)?;
        Ok(Self {
            bytes,
            _credit: Some(credit),
        })
    }

    /// The certificate's DER bytes, or empty.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl std::ops::Deref for PeerCertificate {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for PeerCertificate {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for PeerCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerCertificate")
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// A secured stream and the peer leaf certificate verified by its handshake. `S` is the
/// security layer's concrete stream type, held by value.
pub struct SecuredIo<S> {
    /// The stream returned by the completed security handshake.
    pub io: S,
    /// Verified peer leaf certificate, charged to [`Self::storage`]; empty when none is supplied.
    /// The accepting layer takes it by move for the connection's facts.
    pub peer_certificate: PeerCertificate,
    /// Actual TLS metadata, mandatory for TLS even when ALPN/SNI are absent; None is plaintext.
    pub tls_handshake: Option<HandshakeInfo>,
    /// Logical protocol-byte progress maintained by the returned stream's carrier producer.
    ///
    /// A TLS implementation supplies its post-handshake plaintext reader, not the raw
    /// ciphertext reader received by [`ConnectionSecurity::wrap`].
    pub progress: Arc<dyn CarrierProgressReader>,
    /// The original trusted storage origin, preserved across the security wrapper.
    /// The secured stream privately retains credits for its own separately allocated backing.
    pub storage: StorageSource,
}

impl<S> fmt::Debug for SecuredIo<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecuredIo")
            .field("peer_certificate_bytes", &self.peer_certificate.len())
            .finish_non_exhaustive()
    }
}

impl<S> SecuredIo<S> {
    /// Wrap a secured stream whose handshake supplies no peer certificate to the caller.
    pub fn anonymous(io: ConnectionIo<S>) -> Self {
        Self {
            io: io.io,
            peer_certificate: PeerCertificate::default(),
            tls_handshake: None,
            progress: io.progress,
            storage: io.storage,
        }
    }
}

impl<S: futures::io::AsyncRead + Unpin> futures::io::AsyncRead for SecuredIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: futures::io::AsyncWrite + Unpin> futures::io::AsyncWrite for SecuredIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    /// Passed on whole: the trait's default writes only the first slice, which splits a session's
    /// one vectored write of an answer into a socket write per slice.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_close(cx)
    }
}

/// The byte stream under a connection, detached from the layer that owned it.
pub struct RawStream<S> {
    io: S,
    from: &'static str,
    peer: String,
}

impl<S> RawStream<S> {
    /// Detach a stream from the layer that owned it, naming that layer.
    #[must_use]
    pub fn new(from: &'static str, peer: String, io: S) -> Self {
        Self { io, from, peer }
    }

    /// Which transport handed this stream up.
    #[must_use]
    pub fn from(&self) -> &'static str {
        self.from
    }

    /// The peer's source address, carried across the handoff so the adopting layer does not have to
    #[must_use]
    pub fn peer(&self) -> &str {
        &self.peer
    }

    /// Take the stream itself. Consuming, because there is exactly one owner after a handoff.
    #[must_use]
    pub fn into_io(self) -> S {
        self.io
    }
}

impl<S> fmt::Debug for RawStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawStream")
            .field("from", &self.from)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// What a transport puts behind a [`Conn`].
pub trait ConnHandle: Send + Sync {
    /// The connection's node-local identity.
    fn id(&self) -> u64;

    /// The peer's source address.
    fn peer(&self) -> String;
}

/// What connection security established on a connection, as facts (never material): the name the
/// dialler offered, the protocol the two ends agreed, and what the far end's certificate says.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ConnFacts {
    /// The server name offered during the handshake.
    pub sni: Option<String>,
    /// The protocol the handshake agreed.
    pub alpn: Option<String>,
    /// What the far end's presented certificate says about its holder.
    pub peer_cert: Option<CertFacts>,
    /// The claim the host resolved this connection to — the dialled target's scheme, or the claim
    /// the accepting binding resolved; `None` is the entry's first claim.
    pub claim: Option<String>,
    /// THE FAR END'S KEY, as the connector observed it on a secured dial: the pin of its leaf
    /// certificate's SubjectPublicKeyInfo ([`crate::transport::trust::key_pin`]); `None` = the
    /// connection carried no certificate (it is not secured). A dial whose trust anchors pin a key
    /// is refused when this is not that key, and this still names what the far end served.
    pub peer_key_pin: Option<String>,
    /// Whether busbar presented its client identity in the handshake (a mutual handshake the far end
    /// asked for, under trust anchors that carry one).
    pub client_identity: bool,
}

/// Which end of a connection a framing state is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Side {
    /// The end that accepted the connection.
    Accept,
    /// The end that dialled it.
    Dial,
}

fn serialize_namespace<S: serde::Serializer>(
    namespace: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(namespace)
}
