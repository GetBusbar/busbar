// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE MIN-3 TRANSPORT SESSION, DRIVEN BY THE ONE TASK THAT OWNS IT (IF §8.7, §11.3, §12.22, §13).
//!
//! A framer is a transport instance's `TransportPort`; one `TransportSession` frames one connection. Core
//! owns the socket: [`drive`] reads it and hands the bytes to `ingest`, sends core's pieces with `emit`,
//! calls `timer` at the WAKE_AT the framer asked for, obeys PAUSE/RESUME, and hands an UPGRADE back to its
//! caller with the connection. What the connector owes the framer beyond that, and checks here:
//!
//! * **The answer grammar the adapter cannot judge** (§11.3, charged to C1): STREAM_FULL only in an `emit`
//!   answer and only for that emit's stream (or the stream its STREAM_OPENED names); STREAM_WRITABLE only in
//!   an `ingest` or `timer` answer; an `emit(E_CLOSE)` answer is WRITE* then at most one CLOSE; a ROLE_CLIENT
//!   `emit(0, E_HEAD)` answers STREAM_OPENED; datagram answers have no place in a byte-stream session. A
//!   breach charges the instance (`Instance::charge`: quarantine, audit `plugin_fault`) and ends the session.
//! * **The per-stream `held` bit** (round 16): STREAM_FULL holds the stream and arms its stall deadline
//!   (`limits.stream_stall_ms`, [`super::StreamHolds`]); while held, core calls no `emit` for it and pulls
//!   nothing from the feed behind it, while its siblings flow; STREAM_WRITABLE or the stream end releases
//!   it; at the deadline core calls `emit(stream, E_RESET, RESET_STALLED)`, ends the feed as for a peer reset
//!   and counts `transport_stream_stalled_total`.
//! * **Core's own refusals** (round 9): a stream core ends with no plane able to render it is
//!   `emit(stream, E_REFUSE, status | E_REFUSE_HEAD_SENT?, core text)`; the framer maps it to its wire.
//! * **Core's own close** (round 16): when core ends a live session (drain, revoke, timeout, capacity, a
//!   violation, done) it calls `emit(0, E_CLOSE, CR_*)` exactly once, writes the answer under the write
//!   timeout (the shutdown grace for CR_DRAIN), applies its CLOSE (absent = graceful), and only then drops the
//!   handle; never after the framer answered CLOSE, after EOF, after a socket failure, or to a quarantined
//!   instance (counted instead).
//! * **ALPN by role** (round 9): a listener serving an instance advertises its `alpn(ROLE_SERVER)`, a dial through it offers its `alpn(ROLE_CLIENT)`; never one list for
//!   both.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::outbound::delivery::Reason;
use crate::outbound::records::{self, Out};
use crate::outbound::wire::Fault;
use crate::response_delivery::{DeliveryControl, DeliveryLedger, ResponseHandles};
use busbar_contract::response_delivery::{CarrierProgressReader, ResponseKey, ResponseStop};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::records::RecErr;
use busbar_plugin_sdk::transport as wire;
use busbar_ports::transport::{ConnIn, EmitParts, TransportOut, TransportPort, TransportSession};
use busbar_ports::PortError;
use foldhash::HashMap;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use super::StreamHolds;

#[path = "session_delivery.rs"]
mod delivery;
#[path = "session_storage.rs"]
mod storage;
pub use delivery::Delivery;
use delivery::DeliveryIo;
pub use storage::{Name, Payload, Span};

/// A complete callback answer whose backing charge follows its consumer: what it asks of core, in order,
/// and the socket bytes its WIRE_PART records name, held in the session's one output buffer.
/// Both are the session's own, kept across answers and always cleared together, so no span outlives
/// the bytes it names.
#[derive(Debug)]
pub struct Actions {
    items: storage::Items<Act>,
    out: storage::Output,
}

impl Actions {
    pub(crate) fn new(
        source: &busbar_contract::storage::StorageSource,
    ) -> Result<Self, busbar_contract::storage::StorageDenied> {
        Ok(Self {
            items: storage::Items::new(source)?,
            out: storage::Output::new(source)?,
        })
    }

    /// An action that carries no socket bytes (those go through [`Self::part`]).
    pub(crate) fn push(&mut self, act: Act) -> Result<(), busbar_contract::storage::StorageDenied> {
        debug_assert!(!matches!(act, Act::WirePart { .. }));
        self.items.push(act)
    }

    /// WIRE_PART: the borrowed bytes appended to the output buffer, the action naming them (their
    /// stream and their class, [`records::WIRE_PAYLOAD`] or [`records::WIRE_CONTROL`]) pushed.
    pub(crate) fn part(
        &mut self,
        stream: u64,
        class: u32,
        bytes: &[u8],
    ) -> Result<(), busbar_contract::storage::StorageDenied> {
        let bytes = self.out.append(bytes)?;
        self.items.push(Act::WirePart {
            stream,
            class,
            bytes,
        })
    }

    /// Every action goes and every byte held is wiped.
    pub(crate) fn clear(&mut self) {
        self.items.clear();
        self.out.clear();
    }

    pub(crate) fn last_mut(&mut self) -> Option<&mut Act> {
        self.items.last_mut()
    }

    /// IDLE RELEASE, between answers only: the action array and the output buffer (wiped) go with
    /// their charges; the next answer makes them again. Actions or bytes still held are never let
    /// go here ([`storage::Held`]: nothing changes).
    pub(crate) fn release_idle(&mut self) -> Result<(), storage::Held> {
        if !self.items.is_empty() {
            return Err(storage::Held);
        }
        self.out.release_idle()?;
        self.items.release_idle()
    }

    /// The connection took the socket bytes, given from this buffer (the only copy, charged): they
    /// are wiped now, and the actions stay to be taken in order.
    fn handed_over(&mut self) {
        self.out.clear();
    }

    /// The actions, taken out in order. Their socket bytes were given to the connection already; the
    /// caller clears the buffer when it is done, however it stops.
    fn drain(&mut self) -> std::vec::Drain<'_, Act> {
        self.items.drain()
    }

    /// Read the captured actions in order.
    #[must_use]
    pub fn as_slice(&self) -> &[Act] {
        self.items.as_slice()
    }

    /// The bytes a WIRE_PART's span names.
    #[must_use]
    pub fn bytes(&self, span: Span) -> &[u8] {
        self.out.unwritten(span)
    }
}

impl std::ops::Deref for Actions {
    type Target = [Act];
    fn deref(&self) -> &[Act] {
        self.as_slice()
    }
}

/// A breach of the per-call answer grammar (count, order, place): `RecErr::Size`, as the adapter's own
/// grammar breaches are.
const GRAMMAR: FaultReason = FaultReason::BadRecords(RecErr::Size);

/// The bytes one socket read takes while a burst of input is arriving.
const READ_CHUNK: usize = 16 * 1024;

/// The bytes the session task holds in itself for a read when no burst buffer is made: a small request
/// fits whole, so a connection waiting for its first byte, or between requests, holds no heap block.
const FIRST_READ: usize = 512;

/// The neutral status core refuses a stream with when the feed behind it ends before the stream does.
const FEED_GONE_STATUS: u32 = 500;

/// The text that refusal carries (core text, never plugin text, I2).
const FEED_GONE_TEXT: &str = "the exchange feeding this stream ended before the stream did";

/// What one transport answer asks of core, owned: a `TransportOut` borrows the framer's buffer, and the
/// session task acts on it only after the call returned. Socket bytes are copied into the session's one
/// output buffer ([`Actions`]) and named by a [`Span`]; bytes for the plane keep their own [`Payload`].
///
/// THE ONE SET OF OUTPUT RULES (transport 1.0): the only record that carries connection bytes is
/// [`Act::WirePart`]. There is no plain write, no abort or quiescent fact, no pause or resume: a
/// failed stream is its [`Act::WireEnd`], and the engine stops reading the connection itself.
#[derive(Debug)]
pub enum Act {
    /// SESSION: what `begin` states the session is (whether it carries several lanes at once, and
    /// the windows it then holds the engine's inbound body to).
    Session(records::Session),
    /// STREAM_BUSY: the head of an `emit(0, E_HEAD)` was not taken; nothing opened, nothing written.
    Busy,
    /// NO_NEW_STREAMS: the far end is closing; open lanes finish, none may open.
    NoNewLanes,
    /// WIRE_PART: bytes for the connection, in order, held in the session's charged output buffer.
    WirePart {
        /// The stream the bytes belong to; 0 is the connection itself.
        stream: u64,
        /// [`records::WIRE_PAYLOAD`] or [`records::WIRE_CONTROL`].
        class: u32,
        /// The bytes.
        bytes: Span,
    },
    /// WIRE_SEALED: the engine writes these bytes of a sealed value here (a dialled request's head).
    WireSealed(records::WireSealed),
    /// WIRE_END: nothing more will name this stream.
    WireEnd {
        /// The stream whose output ended.
        stream: u64,
        /// END_FLUSH, END_SHUTDOWN or END_FAILED.
        how: u32,
        /// END_NO_BODY or 0 on a successful end; an opaque diagnostic on END_FAILED.
        arg: u32,
    },
    /// CLOSE: close the connection (`abort` = without flushing).
    Close {
        /// CLOSE_ABORT rather than CLOSE_GRACEFUL.
        abort: bool,
    },
    /// WAKE_AT: call `timer` at this host `mono` time (nanoseconds).
    Wake(u64),
    /// UPGRADE + LEFTOVER: hand the connection to `protocol`'s transport with the bytes read past the head.
    Upgrade {
        /// The protocol named (an upgrade token).
        protocol: Name,
        /// The bytes the framer read past the head.
        leftover: Payload,
    },
    /// STREAM_HEAD: a stream head records.
    Head {
        /// The stream.
        stream: u64,
        /// SH_END_STREAM: no body follows.
        end_stream: bool,
        /// The nested head records, as written.
        head: Payload,
    },
    /// STREAM_BODY.
    Body {
        /// The stream.
        stream: u64,
        /// MSG_* for a message stream, 0 for a byte stream.
        flags: u32,
        /// The body bytes.
        bytes: Payload,
    },
    /// STREAM_END.
    End(u64),
    /// STREAM_RESET: the far end reset the stream.
    Reset {
        /// The stream.
        stream: u64,
        /// The wire's code.
        code: u32,
        /// [`records::RESET_NOT_PROCESSED`] when the far end states it did not act on the stream.
        flags: u32,
    },
    /// STREAM_TRAILERS.
    Trailers {
        /// The stream.
        stream: u64,
        /// The PAIR records, as written.
        pairs: Payload,
    },
    /// STREAM_OPENED: the id the framer gave the stream a ROLE_CLIENT `emit(0, E_HEAD)` opened.
    Opened(u64),
    /// STREAM_FULL, accepted: the stream is held.
    Full(u64),
    /// STREAM_WRITABLE for a held stream: it is released.
    Writable(u64),
}

impl Act {
    /// The item the delivery driver reads for this act, and where its bytes are. Heads, trailers,
    /// timers, upgrades and flow records are not the driver's.
    pub(crate) fn driven(&self) -> Option<(Out, Option<Span>)> {
        Some(match self {
            Self::Session(session) => (Out::Session(*session), None),
            Self::Opened(stream) => (Out::Opened(*stream), None),
            Self::Busy => (Out::Busy, None),
            Self::NoNewLanes => (Out::NoNewLanes, None),
            Self::WirePart {
                stream,
                class,
                bytes,
            } => (
                Out::Part {
                    part: records::WirePart {
                        stream: *stream,
                        class: *class,
                        _r: 0,
                    },
                    // A part past the record's own bound is outside these rules: the driver reads
                    // the zero as L1.
                    len: u32::try_from(bytes.len()).unwrap_or(0),
                },
                Some(*bytes),
            ),
            Self::WireSealed(sealed) => (Out::Sealed(*sealed), None),
            Self::WireEnd { stream, how, arg } => (
                Out::End(records::WireEnd {
                    stream: *stream,
                    how: *how,
                    arg: *arg,
                }),
                None,
            ),
            Self::Body { stream, bytes, .. } => (
                Out::Body {
                    stream: *stream,
                    len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                },
                None,
            ),
            Self::End(stream) => (Out::Ended(*stream), None),
            Self::Reset {
                stream,
                code,
                flags,
            } => (
                Out::Reset(records::StreamReset {
                    stream: *stream,
                    code: *code,
                    flags: *flags,
                }),
                None,
            ),
            Self::Close { .. } => (Out::Close, None),
            Self::Wake(_)
            | Self::Upgrade { .. }
            | Self::Head { .. }
            | Self::Trailers { .. }
            | Self::Full(_)
            | Self::Writable(_) => return None,
        })
    }
}

/// The call an answer is the answer to, as far as its grammar depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Called {
    Begin,
    Ingest,
    /// `emit` on `stream` (0 for a ROLE_CLIENT E_HEAD that opens one), with its piece.
    Emit {
        stream: u64,
        piece: u32,
    },
    Timer,
    /// `emit(0, E_CLOSE, ..)`.
    Close,
    /// `emit(0, E_IDLE)`, the idle notice: its answer carries no record the session takes.
    Idle,
}

/// The connector's side of the answer grammar and of the held lanes, with no port in it: every
/// `TransportOut` of one call goes through [`Answers::take`], then [`Answers::finish`] judges the whole
/// answer and returns what it asks of core.
pub(crate) struct Answers {
    holds: StreamHolds,
    called: Called,
    now: Instant,
    acts: Actions,
    source: busbar_contract::storage::StorageSource,
    capacity_failed: bool,
    /// `begin`'s answer stated the session (SESSION, once).
    stated: bool,
    /// This answer is STREAM_BUSY: the head was not taken.
    busy: bool,
    /// STREAM_FULL lanes of this answer, judged at its end (STREAM_OPENED may come later in it).
    full: FullLanes,
    opened: Option<u64>,
    /// An `emit(E_CLOSE)` answer already carried its CLOSE.
    closing: bool,
    broke: Option<FaultReason>,
    /// The answers of one gathered turn (a stall's resets, then a due timer) go into the one array: the
    /// next answer's start keeps what is there.
    gathering: bool,
    /// This answer carried a CLOSE (kept as the CLOSE is taken, so the judgement reads no list).
    closed: bool,
    /// Row 18: the TAKEN of this `ingest` or `timer` answer (the bytes of its input the framer consumed).
    taken: Option<u32>,
}

/// The STREAM_FULL lanes one answer named, as far as the answer's judgement needs them: whether there
/// was one, the first, and whether any other differed from it (no list is kept).
#[derive(Default)]
struct FullLanes {
    first: Option<u64>,
    mixed: bool,
}

impl FullLanes {
    fn push(&mut self, stream: u64) {
        match self.first {
            None => self.first = Some(stream),
            Some(first) => self.mixed |= first != stream,
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    /// Whether any stream named is not `mine`.
    fn any_but(&self, mine: Option<u64>) -> bool {
        self.mixed || self.first.is_some_and(|first| Some(first) != mine)
    }
}

impl Answers {
    fn with_source(
        stall_ms: Option<u32>,
        now: Instant,
        source: busbar_contract::storage::StorageSource,
    ) -> Result<Self, busbar_contract::storage::StorageDenied> {
        Ok(Self {
            holds: StreamHolds::new(stall_ms),
            called: Called::Begin,
            now,
            acts: Actions::new(&source)?,
            full: FullLanes::default(),
            source,
            capacity_failed: false,
            stated: false,
            busy: false,
            opened: None,
            closing: false,
            broke: None,
            gathering: false,
            closed: false,
            taken: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn new(stall_ms: Option<u32>, now: Instant) -> Self {
        use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
        Self::with_source(
            stall_ms,
            now,
            ProcessAdmission::new(1).connection_storage(AdmissionClass::Data),
        )
        .expect("test source")
    }

    /// The next answer is `called`'s, at `now`.
    pub(crate) fn start(&mut self, called: Called, now: Instant) {
        self.called = called;
        self.now = now;
        if !self.gathering {
            self.acts.clear();
        }
        self.closed = false;
        self.full.clear();
        self.opened = None;
        self.busy = false;
        self.closing = false;
        self.broke = None;
        self.capacity_failed = false;
        self.taken = None;
    }

    fn breach(&mut self) {
        self.broke.get_or_insert(GRAMMAR);
    }

    /// One record of the answer, in order. After a breach the rest is ignored.
    pub(crate) fn take(&mut self, out: &TransportOut<'_>) {
        if self.capture(out).is_err() {
            self.capacity_failed = true;
        }
    }

    fn capture(
        &mut self,
        out: &TransportOut<'_>,
    ) -> Result<(), busbar_contract::storage::StorageDenied> {
        if self.broke.is_some() || self.capacity_failed {
            return Ok(());
        }
        if self.called == Called::Idle {
            // The idle notice is answered with no record but METRIC (which the adapter keeps for
            // the metrics and never hands here): anything else is FAULT BadRecords.
            self.breach();
            return Ok(());
        }
        if self.called == Called::Close {
            // The E_CLOSE answer grammar: parts (and the end marks of the lanes the close ends),
            // then at most one CLOSE, and nothing after it.
            match *out {
                TransportOut::WirePart {
                    stream,
                    payload,
                    bytes,
                } if !self.closing => {
                    self.acts
                        .part(stream, records::part_stated(stream, payload).class, bytes)?
                }
                TransportOut::WireEnd { stream, how, arg } if !self.closing => {
                    self.acts.push(Act::WireEnd { stream, how, arg })?;
                }
                TransportOut::Close { abort } if !self.closing => {
                    self.closing = true;
                    self.acts.push(Act::Close { abort })?;
                    self.closed = true;
                }
                _ => self.breach(),
            }
            return Ok(());
        }
        match *out {
            TransportOut::WirePart {
                stream,
                payload,
                bytes,
            } => self
                .acts
                .part(stream, records::part_stated(stream, payload).class, bytes)?,
            TransportOut::WireSealed {
                stream,
                slot,
                offset,
                len,
            } => self.acts.push(Act::WireSealed(records::sealed_stated(
                stream, slot, offset, len,
            )))?,
            TransportOut::WireEnd { stream, how, arg } => {
                self.acts.push(Act::WireEnd { stream, how, arg })?;
            }
            // SESSION is `begin`'s statement and nothing else's, exactly once.
            TransportOut::Session {
                multiplex,
                stream_window,
                conn_window,
            } => {
                if self.called == Called::Begin && !self.stated {
                    self.stated = true;
                    self.acts.push(Act::Session(records::session_stated(
                        multiplex,
                        stream_window,
                        conn_window,
                    )))?;
                } else {
                    self.breach();
                }
            }
            // STREAM_BUSY answers an `emit` whose pieces include E_HEAD on stream 0, alone (the
            // driver checks "alone").
            TransportOut::StreamBusy => match self.called {
                Called::Emit { stream: 0, piece }
                    if piece & wire::E_HEAD != 0 && !self.busy && self.opened.is_none() =>
                {
                    self.busy = true;
                    self.acts.push(Act::Busy)?;
                }
                _ => self.breach(),
            },
            TransportOut::NoNewStreams => self.acts.push(Act::NoNewLanes)?,
            TransportOut::Close { abort } => {
                self.acts.push(Act::Close { abort })?;
                self.closed = true;
            }
            TransportOut::WakeAt(ns) => self.acts.push(Act::Wake(ns))?,
            TransportOut::Upgrade { protocol } => self.acts.push(Act::Upgrade {
                protocol: Name::copy(&self.source, protocol)?,
                leftover: Payload::copy(&self.source, &[])?,
            })?,
            TransportOut::Leftover(bytes) => match self.acts.last_mut() {
                Some(Act::Upgrade { leftover, .. }) => leftover.append(bytes)?,
                _ => self.breach(),
            },
            TransportOut::StreamHead {
                stream,
                end_stream,
                head,
            } => self.acts.push(Act::Head {
                stream,
                end_stream,
                head: Payload::copy(&self.source, head.rest())?,
            })?,
            TransportOut::StreamBody {
                stream,
                flags,
                bytes,
            } => self.acts.push(Act::Body {
                stream,
                flags,
                bytes: Payload::copy(&self.source, bytes)?,
            })?,
            TransportOut::StreamEnd(stream) => self.acts.push(Act::End(stream))?,
            TransportOut::StreamReset {
                stream,
                code,
                not_processed,
            } => {
                self.holds.release(stream);
                self.acts.push(Act::Reset {
                    stream,
                    code,
                    flags: records::reset_stated(stream, code, not_processed).flags,
                })?;
            }
            TransportOut::StreamTrailers { stream, pairs } => self.acts.push(Act::Trailers {
                stream,
                pairs: Payload::copy(&self.source, pairs.rest())?,
            })?,
            TransportOut::StreamOpened(stream) => {
                if self.busy || self.opened.replace(stream).is_some() {
                    self.breach();
                } else {
                    self.acts.push(Act::Opened(stream))?;
                }
            }
            TransportOut::StreamFull(stream) => match self.called {
                Called::Emit { piece, .. } if piece != wire::E_CONSUMED => {
                    self.full.push(stream);
                }
                _ => self.breach(),
            },
            TransportOut::StreamWritable(stream) => match self.called {
                Called::Ingest | Called::Timer => {
                    if self.holds.release(stream) {
                        self.acts.push(Act::Writable(stream))?;
                    }
                }
                _ => self.breach(),
            },
            // Row 18: the bytes of the input the framer consumed, as the adapter proved them (exactly
            // one, within the input: its rule, not judged a second time here); only `ingest` and
            // `timer` answers carry it.
            TransportOut::Taken(n) => match self.called {
                Called::Ingest | Called::Timer => self.taken = Some(n),
                _ => self.breach(),
            },
            // SEND_TO, SECURE, RENDEZVOUS, the connectivity-check terms and candidate messages, PATH_BIND: datagram answers, which a
            // byte-stream session cannot carry.
            _ => self.breach(),
        }
        Ok(())
    }

    /// The whole answer judged: what it asks of core stays in the session's own array, in order; or the breach.
    pub(crate) fn finish(&mut self) -> Result<(), FaultReason> {
        if self.capacity_failed {
            self.acts.clear();
            self.full.clear();
            return Err(GRAMMAR);
        }
        if let Some(reason) = self.broke.take() {
            self.acts.clear();
            self.full.clear();
            return Err(reason);
        }
        // `begin` states the session, exactly once (both roles): the driver reads the windows and
        // whether several lanes are carried from it, never from a protocol name.
        if self.called == Called::Begin && !self.stated {
            self.acts.clear();
            self.full.clear();
            return Err(GRAMMAR);
        }
        if let Called::Emit { stream, piece } = self.called {
            // A head on stream 0 is answered STREAM_OPENED, or STREAM_BUSY and nothing held.
            let opens = stream == 0 && piece & wire::E_HEAD != 0;
            if (opens && self.opened.is_none() && !self.busy)
                || (self.busy && !self.full.is_empty())
            {
                self.acts.clear();
                self.full.clear();
                return Err(GRAMMAR);
            }
            let mine = if stream == 0 {
                self.opened
            } else {
                Some(stream)
            };
            if self.full.any_but(mine) {
                self.acts.clear();
                self.full.clear();
                return Err(GRAMMAR);
            }
            // A set that carries E_END ends the stream as E_END alone does.
            let ends = piece & (wire::E_END | wire::E_RESET | wire::E_REFUSE) != 0;
            if ends {
                // The stream end releases it: nothing more is emitted on it.
                self.holds.release(stream);
            } else if let (Some(held), false) = (mine, self.full.is_empty()) {
                self.holds.hold(held, self.now);
                if self.acts.push(Act::Full(held)).is_err() {
                    self.capacity_failed = true;
                    self.acts.clear();
                    return Err(GRAMMAR);
                }
            }
        }
        self.full.clear();
        Ok(())
    }

    pub(crate) fn is_held(&self, stream: u64) -> bool {
        self.holds.is_held(stream)
    }

    pub(crate) fn next_stall(&self) -> Option<Instant> {
        self.holds.next_deadline()
    }

    pub(crate) fn take_stalled(&mut self, now: Instant) -> &[u64] {
        self.holds.take_stalled(now)
    }

    pub(crate) fn stalled(&self) -> &[u64] {
        self.holds.stalled()
    }
}

/// Why a [`TransportConn`] call ended the session (the handle is dropped, which cancels the session).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// The host's admitted callback storage could not retain the complete answer; no prefix is emitted.
    Capacity,
    /// The framer broke the per-call answer grammar (§11.3): its instance was charged (quarantine, audit
    /// `plugin_fault`).
    Fault(FaultReason),
    /// The call itself failed (REFUSED, FAILED, FAULT, quarantined, deadline): the port's own error.
    Port(PortError),
    /// Core asked for something the session no longer takes (a call after it was over, an `emit` on a held
    /// stream, E_CLOSE through `emit`, a refusal status outside 400..=599): nothing was called.
    Misuse(&'static str),
}

/// Where a session's calls go. Production has the one form, a port and its handle; the tests script the
/// answers (no trait: there is one production implementation).
enum Backend {
    Port {
        port: Arc<dyn TransportPort>,
        handle: TransportSession,
    },
    #[cfg(test)]
    Script(tests::Script),
}

/// One live transport session: the port, its handle, and the connector's checks around every call.
pub struct TransportConn {
    backend: Option<Backend>,
    answers: Answers,
    /// The framer answered CLOSE.
    framer_closed: bool,
    /// EOF was ingested.
    peer_closed: bool,
    /// The socket failed.
    lost: bool,
    /// E_CLOSE was sent; the handle remains owned until its output is flushed or abandoned.
    core_closed: bool,
    /// Row 18: what core keeps of the framer's input, and the requests it is answering.
    input: Input,
}

/// ROW 18, WHAT THE FRAMER LEAVES IS CORE'S (interface move; designer 1 13:57, designer 2 14:00). Every
/// `ingest` answer states TAKEN, the bytes of its input the framer consumed; the rest is never dropped.
///
/// * A DIAL leaves nothing: bytes past a complete upstream answer are the request-desync class. The
///   answer stands, the session closes (never reused), counted and audited ([`TransportConn::desync`]).
/// * An ACCEPTED connection's leftover after a request core read to its end is the next request: kept,
///   nothing more read while it is held, and offered first once that request is answered.
/// * When core ends an answer before its request was read to its end (a refusal, a limit, an early
///   error), or the framer states it takes no new stream while core holds its leftover, nothing more is
///   offered as a request: the session closes once that answer is out.
/// * When the framer answers UPGRADE (to the 101 of a request read to its end) while core holds its
///   leftover, those bytes are the UPGRADED session's first read, exactly once (T7, designer 2A-move
///   15:46): they move out of this input into the UPGRADE's leftover, after the framer's own LEFTOVER
///   ([`Upgrade::leftover`]), and are never offered to this framer. Core adopts the connection with
///   them as `begin`'s leftover; an upgrade core does not adopt closes the connection with them.
///
/// The requests are followed on a connection that carries one stream at a time; a multiplexing wire
/// frames every stream apart, so an unread body there is never a request. A wire `begin` stated as one
/// stream at a time shows it multiplexes only by HTTP/2's own stream numbering (2A-sec 02:30): a
/// second request open beside the first while every request the connection ever opened is on an odd
/// stream (a peer's HTTP/2 streams are odd, RFC 9113 5.1.1). An HTTP/1.1 framer numbers its requests
/// one after another from 1, so two of them open at once (pipelined, framed together) always include
/// an even one: pipelining never passes for multiplexing, and the reset-closes rule (T1) still holds.
///
/// A connection whose first bytes are the HTTP/2 client connection preface ([`H2_PREFACE`], RFC 9113
/// 3.4: prior knowledge over cleartext) multiplexes from its first byte, and nothing is followed. That
/// proof is the peer's whole preface at the connection's start, read by core itself from the socket
/// (never what a framer says), so a single request the peer resets (RST_STREAM) does not close the
/// session as an unread HTTP/1.1 body would. An HTTP/1.1 framer refuses those bytes (`HTTP/2.0` is no
/// HTTP/1.x request line), so they never open a request that could be followed; anything else at the
/// start, or the preface's bytes later, proves nothing and the reset-closes rule (T1) holds.
#[derive(Default)]
struct Input {
    /// `begin` stated ROLE_SERVER (an accepted connection); otherwise the session is a dial.
    accepted: bool,
    /// The session follows its requests: accepted and carrying one stream at a time (stated at begin;
    /// cleared for good once HTTP/2's stream numbering shows two requests open at once, [`Input::note`]).
    follows: bool,
    /// A request was opened on an even stream: no peer's HTTP/2 stream, so this wire never shows it
    /// multiplexes (set for good).
    numbered_even: bool,
    /// The bytes the framer left of its last input, kept (charged, wiped with the buffer).
    held: Option<Payload>,
    /// The requests being answered, each with whether it was read to its end (STREAM_END, or a head
    /// stated with SH_END_STREAM).
    answering: smallvec::SmallVec<[(u64, bool); 2]>,
    /// The framer stated NO_NEW_STREAMS.
    no_new: bool,
    /// Nothing more is read or offered: the session closes once the answers it owes are out.
    closes_after: bool,
    /// Consecutive non-empty inputs the framer took nothing of (designer 1 binding c: two is a fault).
    untaken: u8,
    /// The connection's first bytes are still read against [`H2_PREFACE`] (a followed session only,
    /// until they match it whole or differ from it).
    preface_open: bool,
    /// How many of [`H2_PREFACE`]'s bytes the connection's first bytes matched so far.
    preface_at: u8,
}

/// The HTTP/2 client connection preface (RFC 9113 3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

impl Input {
    /// What `begin` stated: the role, and whether the session carries several streams at once.
    fn stated(role: u32, multiplex: bool) -> Self {
        let accepted = role == wire::ROLE_SERVER;
        Self {
            accepted,
            follows: accepted && !multiplex,
            preface_open: accepted && !multiplex,
            ..Self::default()
        }
    }

    /// The connection's bytes as read from the socket, in order (never a re-offered leftover): while
    /// its start is still open, matched against [`H2_PREFACE`]. The whole preface shows an HTTP/2 wire
    /// by prior knowledge: from here on nothing is followed. Called before the framer frames the bytes,
    /// so a request head in the same read is already not followed.
    fn read(&mut self, bytes: &[u8]) {
        if !self.preface_open || bytes.is_empty() {
            return;
        }
        let want = H2_PREFACE
            .get(usize::from(self.preface_at)..)
            .unwrap_or_default();
        let matched = want.iter().zip(bytes).take_while(|(a, b)| a == b).count();
        if matched < want.len().min(bytes.len()) {
            // A byte off the preface: this connection's start proves nothing, for good.
            self.preface_open = false;
            return;
        }
        // At most the preface's 24 bytes.
        self.preface_at = self
            .preface_at
            .saturating_add(u8::try_from(matched).unwrap_or(u8::MAX));
        if usize::from(self.preface_at) >= H2_PREFACE.len() {
            self.preface_open = false;
            if self.follows && !self.numbered_even {
                self.follows = false;
                self.answering.clear();
            }
        }
    }

    /// The requests an `ingest` answer framed: heads open them, ends mark them read to their end, a
    /// reset drops them. A reset (the peer's or the framer's own) of a request not read to its end is
    /// as an answer core ended early (T1, designer 2A 15:31): the rest of its body was never read, so
    /// nothing after it is a request and the session closes once the answers it owes are out.
    fn note(&mut self, acts: &[Act]) {
        for act in acts {
            match act {
                Act::NoNewLanes => self.no_new = true,
                Act::Head {
                    stream, end_stream, ..
                } if self.follows => {
                    // HTTP/2 numbers a peer's streams odd; an even one is no HTTP/2 request, and
                    // this wire never shows it multiplexes (an HTTP/1.1 framer's second request).
                    if stream.is_multiple_of(2) {
                        self.numbered_even = true;
                    }
                    // A second request open while another is still being answered, every request of
                    // the connection on an odd stream: HTTP/2's own numbering of several streams at
                    // once, which `begin` could not state (a cleartext connection whose peer speaks
                    // HTTP/2 by prior knowledge). Every stream is framed apart, no unread body is
                    // ever a request, and from here on nothing is followed. Two HTTP/1.1 requests
                    // open at once (pipelined, framed together) are numbered one after another, so
                    // one of them is even and they prove nothing: they are still followed (T1).
                    if !self.numbered_even && self.answering.iter().any(|(s, _)| s != stream) {
                        self.follows = false;
                        self.answering.clear();
                        continue;
                    }
                    if !self.answering.iter().any(|(s, _)| s == stream) {
                        self.answering.push((*stream, *end_stream));
                    }
                }
                Act::End(stream) if self.follows => {
                    if let Some(entry) = self.answering.iter_mut().find(|(s, _)| s == stream) {
                        entry.1 = true;
                    }
                }
                Act::Reset { stream, .. } if self.follows => self.answered(*stream),
                _ => {}
            }
        }
    }

    /// Core ended its answer on `stream` (E_END, E_REFUSE or E_RESET). Before its request was read to
    /// its end: the session closes once the answer is out.
    fn answered(&mut self, stream: u64) {
        if let Some(at) = self.answering.iter().position(|(s, _)| *s == stream) {
            let (_, read) = self.answering.remove(at);
            if !read {
                self.closes_after = true;
            }
        }
    }
}

impl std::fmt::Debug for TransportConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportConn")
            .field("live", &self.backend.is_some())
            .finish_non_exhaustive()
    }
}

/// A call's port method, with its arguments.
#[derive(Clone, Copy)]
pub(crate) enum Call<'a> {
    Ingest(&'a [u8]),
    Emit {
        stream: u64,
        piece: u32,
        arg: u32,
        /// The bytes of credit an `E_CONSUMED` gives, else 0.
        credit: u64,
        /// One entry per byte-carrying piece of the set (`parts_of` for one piece).
        parts: EmitParts<'a>,
    },
    Timer,
}

impl TransportConn {
    /// The delivery driver refused the answer whole: nothing of it was written. A breach of the
    /// output rules charges the instance like every grammar breach and ends the session; the queue's
    /// own refusal (no memory for the run) charges nobody.
    fn reject_output(&mut self, fault: Fault) -> Ended {
        if !fault.charged() {
            self.backend = None;
            return Ended::Capacity;
        }
        tracing::error!(
            fault = ?fault,
            "transport_fault: the session broke a rule of the output rules; nothing of that answer is written"
        );
        match self.backend.take() {
            Some(Backend::Port { handle, .. }) => {
                let _ = handle.instance().charge(GRAMMAR);
            }
            #[cfg(test)]
            Some(Backend::Script(script)) => script.charged(GRAMMAR),
            None => {}
        }
        Ended::Fault(GRAMMAR)
    }
    /// The immutable admitted connection account; upgrades retain this origin rather than
    /// constructing another process budget or selecting a class from protocol input.
    #[must_use]
    pub fn storage(&self) -> &busbar_contract::storage::StorageSource {
        &self.answers.source
    }

    /// `begin` the framer's session on a connection (`conn`: role, flags, the negotiated ALPN, SNI, peer,
    /// local, the peer certificate, leftover, head, `mono_ns`), holding lanes under `stall_ms`
    /// (`limits.stream_stall_ms`, `None` = the default). `storage` is the original trusted listener
    /// or dial account, required before any callback copy. Returns the session and its funded answer.
    pub fn begin(
        port: Arc<dyn TransportPort>,
        conn: &ConnIn<'_>,
        stall_ms: Option<u32>,
        now: Instant,
        storage: busbar_contract::storage::StorageSource,
    ) -> Result<Self, Ended> {
        let mut answers =
            Answers::with_source(stall_ms, now, storage).map_err(|_| Ended::Capacity)?;
        answers.start(Called::Begin, now);
        let handle = port
            .begin(conn, &mut |out| answers.take(&out))
            .map_err(Ended::Port)?;
        let mut session = Self {
            backend: Some(Backend::Port { port, handle }),
            answers,
            framer_closed: false,
            peer_closed: false,
            lost: false,
            core_closed: false,
            input: Input::default(),
        };
        session.judged()?;
        // `begin` stated the session (SESSION, exactly once: judged above); with the role, that is
        // what its leftover input means, decided here once.
        let multiplex = session
            .answers
            .acts
            .iter()
            .any(|act| matches!(act, Act::Session(stated) if records::multiplexes(stated)));
        session.input = Input::stated(conn.role, multiplex);
        Ok(session)
    }

    /// A scripted session has no `begin`: its first actions state what `begin` would have (a session
    /// that carries several lanes with the reference windows, or one that carries one stream).
    #[cfg(test)]
    pub(crate) fn scripted_as(
        script: tests::Script,
        stall_ms: Option<u32>,
        now: Instant,
        multiplex: bool,
    ) -> Self {
        let session = if multiplex {
            records::session_stated(true, 1 << 20, 4 << 20)
        } else {
            records::session_stated(false, 0, 0)
        };
        Self::scripted_stating(script, stall_ms, now, session)
    }

    /// A session whose framer answers by `answer` alone (no state, nothing recorded): what a test of a
    /// connection that drives a session (the native dial's) puts in place of a port's.
    #[cfg(test)]
    pub(crate) fn lean(answer: crate::need::net::Framer, multiplex: bool, now: Instant) -> Self {
        Self::scripted_as(tests::lean_script(answer), None, now, multiplex)
    }

    /// The reading the last crossing of this session stated (tests only).
    #[cfg(test)]
    pub(crate) fn stated_now(&self) -> Instant {
        self.answers.now
    }

    /// As [`Self::scripted_as`], stating exactly `session` (a test of the windows states small ones).
    #[cfg(test)]
    pub(crate) fn scripted_stating(
        script: tests::Script,
        stall_ms: Option<u32>,
        now: Instant,
        session: records::Session,
    ) -> Self {
        let mut answers = Answers::new(stall_ms, now);
        answers.stated = true;
        answers
            .acts
            .push(Act::Session(session))
            .expect("test session");
        Self {
            backend: Some(Backend::Script(script)),
            answers,
            framer_closed: false,
            peer_closed: false,
            lost: false,
            core_closed: false,
            // A scripted session is a dial unless its test states otherwise ([`Self::state_role`]).
            input: Input::stated(wire::ROLE_CLIENT, records::multiplexes(&session)),
        }
    }

    /// The role a scripted session's `begin` would have stated (tests only).
    #[cfg(test)]
    pub(crate) fn state_role(&mut self, role: u32) {
        let multiplex = self
            .answers
            .acts
            .iter()
            .any(|act| matches!(act, Act::Session(stated) if records::multiplexes(stated)));
        self.input = Input::stated(role, multiplex);
    }

    /// The session's own answer array: what the last answer (or a gathered turn) asks of core, until the
    /// driver drains it. It is made with the session, cleared per answer, grown in place, freed with it.
    pub fn actions(&mut self) -> &mut Actions {
        &mut self.answers.acts
    }

    /// Whether the session still takes calls.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.backend.is_some() && !self.framer_closed && !self.lost && !self.core_closed
    }

    /// Whether `stream` is held (core must not `emit` on it, nor pull its feed).
    #[must_use]
    pub fn is_held(&self, stream: u64) -> bool {
        self.answers.is_held(stream)
    }

    /// The soonest stall deadline of a held stream.
    #[must_use]
    pub fn next_stall(&self) -> Option<Instant> {
        self.answers.next_stall()
    }

    /// Bytes read from the connection; empty = EOF (after which core never sends E_CLOSE). Nothing is
    /// read while core holds what the framer left ([`Self::holds_input`]) or once the session closes
    /// after its answer ([`Self::ends_after_answer`]): such bytes are refused, never framed.
    pub fn ingest(&mut self, bytes: &[u8], now: Instant) -> Result<&mut Actions, Ended> {
        if self.input.closes_after {
            return Err(Ended::Misuse(
                "bytes read after an answer that closes the session",
            ));
        }
        if self.input.held.is_some() {
            return Err(Ended::Misuse(
                "bytes read while the framer's leftover input is held",
            ));
        }
        if bytes.is_empty() {
            self.peer_closed = true;
        }
        self.input.read(bytes);
        self.offer(bytes, now)?;
        Ok(&mut self.answers.acts)
    }

    /// Row 18, INBOUND PIPELINING: the bytes the framer left after a request read to its end, offered
    /// first as the next `ingest`, once every request before them is answered ([`Self::offers_input`]).
    pub fn reoffer(&mut self, now: Instant) -> Result<&mut Actions, Ended> {
        if !self.offers_input() {
            return Err(Ended::Misuse("no leftover input is due"));
        }
        let Some(held) = self.input.held.take() else {
            return Err(Ended::Misuse("no leftover input is due"));
        };
        // The held copy is wiped when it drops, after the offer.
        self.offer(held.as_slice(), now)?;
        Ok(&mut self.answers.acts)
    }

    /// Core holds bytes the framer left of its last input (an accepted connection's next request).
    #[must_use]
    pub fn holds_input(&self) -> bool {
        self.input.held.is_some()
    }

    /// The held bytes are due: the session is live, takes new streams, and owes no answer before them.
    #[must_use]
    pub fn offers_input(&self) -> bool {
        self.input.held.is_some()
            && self.is_live()
            && !self.input.closes_after
            && self.input.answering.is_empty()
    }

    /// The session closes once the answers it owes are out: core ended an answer before its request
    /// was read to its end, or the framer takes no new stream while core held its leftover. Nothing more
    /// is read, and nothing is offered as a request.
    #[must_use]
    pub fn ends_after_answer(&self) -> bool {
        self.input.closes_after
    }

    /// ONE INPUT, ONE CALL (row 18): `ingest(bytes)`, then what its TAKEN leaves. The adapter judged
    /// that the answer states exactly one TAKEN within the input (FAULT otherwise), and the session
    /// takes that TAKEN as proved, with no default (T4): an answer without one, or one past the input,
    /// is a breach of the grammar, never "the framer took everything".
    fn offer(&mut self, bytes: &[u8], now: Instant) -> Result<(), Ended> {
        self.call(Called::Ingest, Call::Ingest(bytes), now)?;
        let Some(left) = self
            .answers
            .taken
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| bytes.get(n..))
        else {
            return Err(self.charge(GRAMMAR));
        };
        let taken = bytes.len() - left.len();
        self.track(0);
        // No spin (designer 1, binding c): an input of which nothing is taken, twice in a row.
        if taken == 0 && !left.is_empty() {
            self.input.untaken += 1;
            if self.input.untaken >= 2 {
                return Err(self.charge(GRAMMAR));
            }
        } else {
            self.input.untaken = 0;
        }
        if left.is_empty() {
            return Ok(());
        }
        if !self.input.accepted {
            self.desync(now);
            return Ok(());
        }
        match Payload::copy(&self.answers.source, left) {
            Ok(held) => self.input.held = Some(held),
            Err(_) => {
                self.backend = None;
                return Err(Ended::Capacity);
            }
        }
        // The framer takes no new stream: what it left is never a request.
        if self.input.no_new {
            self.input.closes_after = true;
        }
        Ok(())
    }

    /// Row 18, OUTBOUND RESIDUE (the request-desync class): the far end's bytes ran past a complete
    /// answer on a dial. What the answer framed stands; the rest is never framed and the session is
    /// over now (the handle drops: the line is never parked for reuse). Counted and audited, rate-limited
    /// per instance; the framer is not charged (the bytes are the far end's).
    fn desync(&mut self, now: Instant) {
        match &self.backend {
            Some(Backend::Port { handle, .. }) => {
                let instance = handle.instance();
                crate::cold::conns::residue_closed(Some((instance.slot, &*instance.name)), now);
            }
            #[cfg(test)]
            Some(Backend::Script(_)) => crate::cold::conns::residue_closed(None, now),
            None => {}
        }
        self.backend = None;
    }

    /// The framer broke the answer grammar: its instance is charged (quarantine, audit `plugin_fault`)
    /// and the session ends.
    fn charge(&mut self, reason: FaultReason) -> Ended {
        match self.backend.take() {
            Some(Backend::Port { handle, .. }) => {
                let _ = handle.instance().charge(reason);
            }
            #[cfg(test)]
            Some(Backend::Script(script)) => script.charged(reason),
            None => {}
        }
        Ended::Fault(reason)
    }

    /// The WAKE_AT the framer asked for has passed. Its answer states requests as an `ingest` answer
    /// does, and they are followed alike (row 18 T2).
    pub fn timer(&mut self, now: Instant) -> Result<&mut Actions, Ended> {
        // A gathered turn keeps what came before this answer in the array: only this answer is new.
        let from = if self.answers.gathering {
            self.answers.acts.len()
        } else {
            0
        };
        self.call(Called::Timer, Call::Timer, now)?;
        self.track(from);
        Ok(&mut self.answers.acts)
    }

    /// Row 18: the requests an `ingest` or a `timer` answer states (heads, ends, resets,
    /// NO_NEW_STREAMS), from `from` on in the session's array, followed on an accepted connection.
    /// The framer taking no new stream while core holds its leftover closes the session after the
    /// answers it owes.
    fn track(&mut self, from: usize) {
        if !self.input.accepted {
            return;
        }
        self.input
            .note(self.answers.acts.as_slice().get(from..).unwrap_or_default());
        if self.input.no_new && self.input.held.is_some() {
            self.input.closes_after = true;
        }
    }

    /// Core sends `piece` on `stream`: exactly one of E_HEAD, E_BODY, E_TRAILERS, E_END, E_RESET or
    /// E_REFUSE, with its bytes (E_END and E_RESET carry none). A held stream takes only E_RESET and
    /// E_REFUSE, which end it. The port's call takes the piece as a set and one entry per
    /// byte-carrying piece ([`parts_of`]): one piece here is a set of one.
    pub fn emit(
        &mut self,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: &[u8],
        now: Instant,
    ) -> Result<&mut Actions, Ended> {
        if piece == wire::E_CLOSE {
            return Err(Ended::Misuse("E_CLOSE goes through TransportConn::close"));
        }
        if piece == wire::E_CONSUMED {
            return Err(Ended::Misuse(
                "E_CONSUMED goes through TransportConn::consumed",
            ));
        }
        if !matches!(
            piece,
            wire::E_HEAD
                | wire::E_BODY
                | wire::E_TRAILERS
                | wire::E_END
                | wire::E_RESET
                | wire::E_REFUSE
        ) {
            return Err(Ended::Misuse("an emit of no one piece"));
        }
        if matches!(piece, wire::E_END | wire::E_RESET) && !bytes.is_empty() {
            return Err(Ended::Misuse("an end or a reset carries no bytes"));
        }
        if self.answers.is_held(stream) && !matches!(piece, wire::E_RESET | wire::E_REFUSE) {
            return Err(Ended::Misuse("an emit on a held stream"));
        }
        let call = Call::Emit {
            stream,
            piece,
            arg,
            credit: 0,
            parts: parts_of(piece, bytes),
        };
        self.call(Called::Emit { stream, piece }, call, now)
    }

    /// ONE TURN, ONE WRITE: [`Self::emit`], its answer judged on its own and kept after the turn's
    /// answers already in the session's array, so the turn's bytes go to the connection together.
    fn emit_gathered(
        &mut self,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: &[u8],
        now: Instant,
    ) -> Result<(), Ended> {
        self.answers.gathering = true;
        let answered = self.emit(stream, piece, arg, bytes, now).map(|_| ());
        self.answers.gathering = false;
        answered
    }

    /// ONE CROSSING FOR WHAT IS READY (transport 1.0: `emit`'s `pieces` is a set): `set` is pieces
    /// of `stream` in the contract's order, each of E_HEAD, E_BODY, E_TRAILERS and E_END at most
    /// once ([`gather`] built it), sent in ONE call with one entry per piece. `arg` is E_BODY's
    /// when a body is in the set, else E_HEAD's. A set of one is [`Self::emit`] exactly.
    /// `gathered`: the answer is kept after the turn's answers already in the session's array.
    fn emit_set(
        &mut self,
        stream: u64,
        set: &[Piece],
        now: Instant,
        gathered: bool,
    ) -> Result<(), Ended> {
        let [first, rest @ ..] = set else {
            return Err(Ended::Misuse("an emit of no piece"));
        };
        if rest.is_empty() {
            return if gathered {
                self.emit_gathered(stream, first.piece, first.arg, &first.bytes, now)
            } else {
                self.emit(stream, first.piece, first.arg, &first.bytes, now)
                    .map(|_| ())
            };
        }
        let mut pieces = 0;
        let mut parts = EmitParts::default();
        let (mut head_arg, mut body_arg) = (None, None);
        for piece in set {
            // Each piece once, in the contract's order: a later piece's bit is above every bit before.
            if piece.piece & SET_PIECES == 0
                || !piece.piece.is_power_of_two()
                || piece.piece <= pieces
            {
                return Err(Ended::Misuse("a set out of the contract's order"));
            }
            pieces |= piece.piece;
            let bytes: &[u8] = &piece.bytes;
            match piece.piece {
                wire::E_HEAD => {
                    parts.head = Some(bytes);
                    head_arg = Some(piece.arg);
                }
                wire::E_BODY => {
                    parts.body = Some(bytes);
                    body_arg = Some(piece.arg);
                }
                wire::E_TRAILERS => parts.trailers = Some(bytes),
                _ if bytes.is_empty() => parts.end = Some(&[]),
                _ => return Err(Ended::Misuse("an end or a reset carries no bytes")),
            }
        }
        if self.answers.is_held(stream) {
            return Err(Ended::Misuse("an emit on a held stream"));
        }
        let call = Call::Emit {
            stream,
            piece: pieces,
            arg: body_arg.or(head_arg).unwrap_or(0),
            credit: 0,
            parts,
        };
        self.answers.gathering = gathered;
        let answered = self
            .call(
                Called::Emit {
                    stream,
                    piece: pieces,
                },
                call,
                now,
            )
            .map(|_| ());
        self.answers.gathering = false;
        answered
    }

    /// The reader of `stream` took `count` inbound body bytes: `emit(stream, E_CONSUMED)` with the
    /// count in the call's `credit`. Only for a session that stated S_MULTIPLEX (the delivery driver
    /// says when, and how much: `Wire::taken`, `Wire::over`); a session with one stream is given no
    /// credit, the engine stops reading its connection instead.
    pub fn consumed(
        &mut self,
        stream: u64,
        count: u64,
        now: Instant,
    ) -> Result<&mut Actions, Ended> {
        if count == 0 {
            return Err(Ended::Misuse("a credit of no bytes"));
        }
        let call = Call::Emit {
            stream,
            piece: wire::E_CONSUMED,
            arg: 0,
            credit: count,
            parts: EmitParts::default(),
        };
        self.call(
            Called::Emit {
                stream,
                piece: wire::E_CONSUMED,
            },
            call,
            now,
        )
    }

    /// Core ends `stream` refused with no plane able to render it: `emit(stream, E_REFUSE, status |
    /// E_REFUSE_HEAD_SENT?, text)`. `status` is neutral, 400..=599; `text` is core's own.
    pub fn refuse(
        &mut self,
        stream: u64,
        status: u32,
        head_sent: bool,
        text: &str,
        now: Instant,
    ) -> Result<&mut Actions, Ended> {
        if !(400..=599).contains(&status) {
            return Err(Ended::Misuse("a refusal status outside 400..=599"));
        }
        let arg = status
            | if head_sent {
                wire::E_REFUSE_HEAD_SENT
            } else {
                0
            };
        self.emit(stream, wire::E_REFUSE, arg, text.as_bytes(), now)
    }

    /// Every held stream whose stall deadline has passed at `now` is reset with
    /// `emit(stream, E_RESET, RESET_STALLED)`. Returns those lanes, ascending (the caller ends each feed as for
    /// a peer reset and counts `transport_stream_stalled_total`), and what the answers asked of core.
    pub fn stall(&mut self, now: Instant) -> Result<(&[u64], &mut Actions), Ended> {
        let count = self.answers.take_stalled(now).len();
        self.answers.acts.clear();
        self.answers.gathering = true;
        let mut reset = Ok(());
        for at in 0..count {
            let stream = self.answers.stalled()[at];
            if let Err(ended) = self.emit(stream, wire::E_RESET, wire::RESET_STALLED, &[], now) {
                reset = Err(ended);
                break;
            }
        }
        self.answers.gathering = false;
        reset?;
        let Answers { holds, acts, .. } = &mut self.answers;
        Ok((holds.stalled(), acts))
    }

    /// [`Self::timer`], its answer added to what the turn already gathered (a stall's resets).
    fn timer_gathered(&mut self, now: Instant) -> Result<(), Ended> {
        self.answers.gathering = true;
        let answered = self.timer(now).map(|_| ());
        self.answers.gathering = false;
        answered
    }

    /// The socket failed: nothing more can be written, so no E_CLOSE will be sent.
    pub fn mark_lost(&mut self) {
        self.lost = true;
        self.backend = None;
    }

    /// Core ends the live session itself with `reason` (CR_*): `emit(0, E_CLOSE, reason)`, once. `None` = not
    /// sent, because the framer already answered CLOSE, EOF was ingested, the socket failed, or the instance
    /// is quarantined (the caller counts it). Either way the session takes no further call; the caller
    /// writes the answer's bytes, applies its CLOSE, and then drops this value.
    pub fn close(&mut self, reason: u32, now: Instant) -> Result<Option<&mut Actions>, Ended> {
        if self.core_closed || self.framer_closed {
            return Ok(None);
        }
        let quarantined = match &self.backend {
            Some(Backend::Port { handle, .. }) => !handle.instance().is_live(),
            #[cfg(test)]
            Some(Backend::Script(script)) => script.quarantined,
            None => true,
        };
        if quarantined || self.peer_closed || self.lost {
            self.backend = None;
            return Ok(None);
        }
        let call = Call::Emit {
            stream: 0,
            piece: wire::E_CLOSE,
            arg: reason,
            credit: 0,
            parts: EmitParts::default(),
        };
        self.call(Called::Close, call, now)?;
        self.core_closed = true;
        Ok(Some(&mut self.answers.acts))
    }

    /// Whether the session's transport takes the idle notice: its image stated D_IDLE
    /// ([`TransportPort::idle_notice`]). No other image is ever sent it.
    fn takes_idle_notice(&self) -> bool {
        match &self.backend {
            Some(Backend::Port { port, .. }) => port.idle_notice(),
            #[cfg(test)]
            Some(Backend::Script(script)) => script.idle_notice,
            None => false,
        }
    }

    /// THE IDLE POINT, the session's part (owner's ruling: keep while active, release when idle;
    /// the caller has found no stream open and no byte read since the tick before): the idle notice
    /// `emit(0, E_IDLE)` goes to a transport that stated D_IDLE and is still live, so it lets go of
    /// what it keeps between messages; then the session's own answer array and output buffer
    /// (wiped) go with their charges. Called once per idle spell: the next spell starts only once
    /// bytes were read again.
    ///
    /// # Errors
    /// The notice's call failed, or its answer carried a record (FAULT BadRecords).
    pub fn release_idle(&mut self, now: Instant) -> Result<(), Ended> {
        if self.is_live() && !self.peer_closed && self.takes_idle_notice() {
            let call = Call::Emit {
                stream: 0,
                piece: wire::E_IDLE,
                arg: 0,
                credit: 0,
                parts: EmitParts::default(),
            };
            self.call(Called::Idle, call, now)?;
        }
        // Between answers the array and the buffer hold nothing; were an answer's still held,
        // they would be kept ([`storage::Held`]), never cut.
        let _kept = self.answers.acts.release_idle();
        Ok(())
    }

    fn call(
        &mut self,
        called: Called,
        call: Call<'_>,
        now: Instant,
    ) -> Result<&mut Actions, Ended> {
        if !self.is_live() {
            return Err(Ended::Misuse("a call after the session was over"));
        }
        let Self {
            backend, answers, ..
        } = self;
        let Some(live) = backend.as_mut() else {
            return Err(Ended::Misuse("a call after the session was over"));
        };
        answers.start(called, now);
        let sink = &mut |out: TransportOut<'_>| answers.take(&out);
        let answered = match live {
            Backend::Port { port, handle } => match call {
                Call::Ingest(bytes) => port.ingest(handle, bytes, sink),
                Call::Emit {
                    stream,
                    piece,
                    arg,
                    credit,
                    parts,
                } => port.emit(handle, stream, piece, arg, credit, parts, sink),
                Call::Timer => port.timer(handle, sink),
            },
            #[cfg(test)]
            Backend::Script(script) => script.answer(call, sink),
        };
        if let Err(error) = answered {
            self.backend = None;
            return Err(Ended::Port(error));
        }
        self.judged()?;
        // Row 18 T7: an UPGRADE takes what core kept of the input as the upgraded session's first
        // read. The adapter takes UPGRADE (+ LEFTOVER) only as the whole answer to an
        // `emit(E_HEAD)` of a 101, so it is the answer's last act; an `ingest` answer never carries
        // it, and nothing is kept on a dial (it closes on its residue).
        if let Some(Act::Upgrade { leftover, .. }) = self.answers.acts.last_mut() {
            if let Some(held) = self.input.held.take() {
                // The framer's own LEFTOVER was read before what it left: it comes first.
                if leftover.is_empty() {
                    *leftover = held;
                } else if leftover.append(held.as_slice()).is_err() {
                    self.backend = None;
                    return Err(Ended::Capacity);
                }
            }
        }
        // Row 18: core ended its answer on the stream. Whether its request was read to its end
        // decides what may follow on the connection.
        if let Called::Emit { stream, piece } = called {
            if piece & (wire::E_END | wire::E_REFUSE | wire::E_RESET) != 0 {
                self.input.answered(stream);
            }
        }
        Ok(&mut self.answers.acts)
    }

    /// The answer just taken, judged; a breach charges the instance and ends the session.
    fn judged(&mut self) -> Result<(), Ended> {
        match self.answers.finish() {
            Ok(()) => {
                if self.answers.closed {
                    self.framer_closed = true;
                }
                Ok(())
            }
            Err(_) if self.answers.capacity_failed => {
                self.backend = None;
                Err(Ended::Capacity)
            }
            Err(reason) => Err(self.charge(reason)),
        }
    }
}

/// ONE PIECE AS THE PORT'S PARTS: `emit` takes a piece set and one entry per byte-carrying piece, in
/// the contract's fixed order. A head, a body and trailers carry their bytes in their own entry; an
/// end's entry is empty; a reset, a close and a credit carry none.
///
/// REFUSE-TEXT: the contract gives E_REFUSE one entry, core's own text. The port's `EmitParts` has no
/// field for it yet (the patch is `for-others/ports-refuse-text.patch`), so the refusal goes with its
/// status and without the text: the stream is refused all the same, never served. When the field
/// lands, the E_REFUSE arm below names it and nothing else changes.
fn parts_of(piece: u32, bytes: &[u8]) -> EmitParts<'_> {
    let mut parts = EmitParts::default();
    match piece {
        wire::E_HEAD => parts.head = Some(bytes),
        wire::E_BODY => parts.body = Some(bytes),
        wire::E_TRAILERS => parts.trailers = Some(bytes),
        wire::E_END => parts.end = Some(&[]),
        wire::E_REFUSE => parts.refuse = Some(bytes),
        _ => {}
    }
    parts
}

/// The session counters the connector keeps for the kernel's recorder.
#[derive(Debug, Default)]
pub struct SessionCounters {
    /// `transport_stream_stalled_total`: lanes reset with E_RESET(RESET_STALLED).
    pub stalled: AtomicU64,
    /// E_CLOSE calls not made because the session was already over (CLOSE answered, EOF, a lost socket,
    /// a quarantined instance).
    pub close_skipped: AtomicU64,
}

/// One piece core sends on a stream (§8.7 `emit`): E_HEAD, E_BODY, E_TRAILERS, E_END, E_RESET or E_REFUSE.
#[derive(Debug)]
pub struct Piece {
    /// E_*.
    pub piece: u32,
    /// The piece's argument (SH_END_STREAM, MSG_*, a reset code, a refusal status).
    pub arg: u32,
    /// The piece's bytes (head records, body, PAIR records, core text).
    pub bytes: Payload,
}

/// Core's side of one stream: its pieces, in order. A ROLE_SERVER session's core attaches one for each
/// stream the framer opened (STREAM_HEAD); a ROLE_CLIENT session's core attaches one with `stream` 0 whose
/// first piece is the E_HEAD that opens the stream, and `opened` learns the id the framer gave it. While the
/// stream is held its receiver is not polled, so the sender's bounded channel fills and core's producer
/// waits: that is how backpressure reaches the far end's own window.
#[derive(Debug)]
pub struct Feed {
    /// The stream (0 = open a new one, ROLE_CLIENT).
    pub stream: u64,
    /// The pieces.
    pub pieces: mpsc::Receiver<Piece>,
    /// ROLE_CLIENT: told the opened stream id.
    pub opened: Option<oneshot::Sender<u64>>,
}

/// A reserved registration command, sent in original host-head order before exposing a response.
pub struct RegisterResponse {
    /// The original admitted response identity; host stream numbers are never reused.
    pub key: ResponseKey,
    /// Receipt of the actual bounded ledger admission, including scoped finalizer handles.
    pub admitted: oneshot::Sender<Result<ResponseHandles, ResponseStop>>,
}
impl std::fmt::Debug for RegisterResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterResponse")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// What the framer handed core for a stream, owned, in order.
#[derive(Debug)]
pub enum Inbound {
    /// STREAM_HEAD.
    Head {
        /// The stream.
        stream: u64,
        /// No body follows.
        end_stream: bool,
        /// The nested head records.
        head: Payload,
    },
    /// STREAM_BODY.
    Body {
        /// The stream.
        stream: u64,
        /// MSG_* or 0.
        flags: u32,
        /// The bytes.
        bytes: Payload,
    },
    /// STREAM_END.
    End(u64),
    /// STREAM_TRAILERS.
    Trailers {
        /// The stream.
        stream: u64,
        /// The PAIR records.
        pairs: Payload,
    },
    /// STREAM_RESET: the far end reset the stream; its feed is dropped.
    Reset {
        /// The stream.
        stream: u64,
        /// The wire's code.
        code: u32,
    },
    /// Core reset the stream at its stall deadline (E_RESET(RESET_STALLED)): end the feeding exchange as for a
    /// peer reset. Its feed is dropped.
    Stalled(u64),
}

/// What [`drive`] is given beside the session and the connection.
#[derive(Debug)]
pub struct Wiring {
    /// The connection's delivery driver and its answers' owners: empty for a fresh connection, the
    /// ledger handed over for an adopted upgrade.
    pub delivery: DeliveryLedger,
    /// The session's ends of its three lanes to core: the registrations, the feeds and the inbound
    /// items. Made at first use and let go at the idle point ([`lanes`]), or made already (an
    /// adopted upgrade's, [`SessionLanes::made`]).
    pub lanes: SessionLanes,
    /// Core ends the session with this CR_* reason; a dropped sender is CR_NORMAL.
    pub close: oneshot::Receiver<u32>,
    /// The conn's write timeout.
    pub write_timeout: Duration,
    /// The shutdown grace, which bounds the E_CLOSE(CR_DRAIN) flush instead.
    pub drain_grace: Duration,
    /// The counters.
    pub counters: Arc<SessionCounters>,
    /// The list the housekeeping tick walks to take back idle read blocks (the listener's); `None`
    /// keeps a read block, once made, until the connection ends.
    pub read_holders: Option<Arc<ReadHolders>>,
}

/// Core's ends of a connection's three lanes.
#[derive(Debug)]
pub struct CoreEnds {
    /// Dedicated bounded admission queue, independent of held or full body feeds.
    pub registrations: mpsc::Sender<RegisterResponse>,
    /// Feeds core attaches as lanes appear (and, ROLE_CLIENT, as it opens them).
    pub feeds: mpsc::Sender<Feed>,
    /// The framer's stream items, in order.
    pub inputs: mpsc::Receiver<Inbound>,
}

/// The session's ends of the same lanes.
#[derive(Debug)]
struct SessionEnds {
    registrations: mpsc::Receiver<RegisterResponse>,
    feeds: mpsc::Receiver<Feed>,
    /// When it is full the task stops reading the connection.
    inbound: mpsc::Sender<Inbound>,
}

/// Where the session leaves core's ends of lanes it made, for core to take: made at accept, and
/// small (no channel in it). Its lock is taken once when the session makes the lanes and once when
/// core takes them, never per item.
#[derive(Debug, Default)]
struct Handoff {
    ends: std::sync::Mutex<Option<CoreEnds>>,
    /// `ends` holds lanes core has not taken yet.
    ready: std::sync::atomic::AtomicBool,
    /// Core's task, woken when the lanes are left for it.
    wake: futures::task::AtomicWaker,
}

impl Handoff {
    fn leave(&self, ends: CoreEnds) {
        *self
            .ends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ends);
        self.ready.store(true, Ordering::Release);
        self.wake.wake();
    }

    fn take(&self) -> Option<CoreEnds> {
        if !self.ready.swap(false, Ordering::AcqRel) {
            return None;
        }
        self.ends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// THE LANES OF ONE ACCEPTED CONNECTION, MADE AT FIRST USE (owner's ruling: keep while active,
/// release when idle). A bounded channel reserves its first block of slots when it is made, so
/// nothing is made at accept: the session makes the three lanes when its first stream item is
/// ready for core, leaves core's ends in the hand-off, and keeps them while the connection is
/// active. At the idle point (no stream open, nothing in flight, no byte read for a tick) it lets
/// its ends go; core, finding the inbound lane closed while the session goes on, lets its ends go
/// too, and both are made again by the next request. One make and one hand-off per idle spell,
/// none per request.
pub fn lanes() -> (CoreLanes, SessionLanes) {
    let handoff = Arc::new(Handoff::default());
    (
        CoreLanes {
            handoff: Some(Arc::clone(&handoff)),
            ends: None,
        },
        SessionLanes {
            handoff: Some(handoff),
            ends: None,
        },
    )
}

/// Core's side of a connection's lanes ([`lanes`], or [`CoreLanes::made`]).
#[derive(Debug)]
pub struct CoreLanes {
    /// `None`: the lanes were made already and are never let go (an adopted upgrade's).
    handoff: Option<Arc<Handoff>>,
    ends: Option<CoreEnds>,
}

impl CoreLanes {
    /// Lanes made already, kept for the session's life.
    #[must_use]
    pub fn made(ends: CoreEnds) -> Self {
        Self {
            handoff: None,
            ends: Some(ends),
        }
    }

    /// The registrations lane, once the lanes are made (they are while a request is in flight).
    #[must_use]
    pub fn registrations(&self) -> Option<&mpsc::Sender<RegisterResponse>> {
        self.ends.as_ref().map(|ends| &ends.registrations)
    }

    /// The feeds lane, once the lanes are made (they are while a request is in flight).
    #[must_use]
    pub fn feeds(&self) -> Option<&mpsc::Sender<Feed>> {
        self.ends.as_ref().map(|ends| &ends.feeds)
    }

    /// No further item is taken (the session is over).
    pub fn close_inputs(&mut self) {
        if let Some(ends) = &mut self.ends {
            ends.inputs.close();
        }
    }

    /// The next stream item; `None` once the session is gone. Lanes the session let go at its
    /// idle point are let go here too (after every item they still held), and the next ones the
    /// session makes are taken from the hand-off. Cancel-safe: dropped between items, nothing is
    /// lost.
    pub async fn next_input(&mut self) -> Option<Inbound> {
        loop {
            if let Some(ends) = &mut self.ends {
                match ends.inputs.recv().await {
                    Some(input) => return Some(input),
                    // Made already: the lane closed because the session is gone.
                    None if self.handoff.is_none() => return None,
                    // Let go at the session's idle point: core's ends go too.
                    None => self.ends = None,
                }
            }
            let handoff = self.handoff.as_ref()?;
            let ends = poll_fn(|cx| {
                handoff.wake.register(cx.waker());
                match handoff.take() {
                    Some(ends) => Poll::Ready(ends),
                    None => Poll::Pending,
                }
            })
            .await;
            self.ends = Some(ends);
        }
    }

    /// Whether a stream item waits for core now: in the made lanes, or in lanes the session left in
    /// the hand-off (made at its first item since its idle point). Taken without waiting.
    #[must_use]
    pub fn input_waiting(&self) -> bool {
        self.ends
            .as_ref()
            .is_some_and(|ends| !ends.inputs.is_empty())
            || self
                .handoff
                .as_ref()
                .is_some_and(|handoff| handoff.ready.load(Ordering::Acquire))
    }

    /// Whether core holds made lanes now (tests).
    #[must_use]
    pub fn is_made(&self) -> bool {
        self.ends.is_some()
    }
}

/// The session's side of a connection's lanes ([`lanes`], or [`SessionLanes::made`]).
#[derive(Debug)]
pub struct SessionLanes {
    /// `None`: the lanes were made already and are never let go (an adopted upgrade's).
    handoff: Option<Arc<Handoff>>,
    ends: Option<SessionEnds>,
}

impl SessionLanes {
    /// Lanes made already, kept for the session's life: the session's ends of channels whose other
    /// ends core holds.
    #[must_use]
    pub fn made(
        registrations: mpsc::Receiver<RegisterResponse>,
        feeds: mpsc::Receiver<Feed>,
        inbound: mpsc::Sender<Inbound>,
    ) -> Self {
        Self {
            handoff: None,
            ends: Some(SessionEnds {
                registrations,
                feeds,
                inbound,
            }),
        }
    }

    /// The lanes, made now if they are not (the first stream item since accept or since the idle
    /// point): core's ends are left in the hand-off and core's task is woken.
    fn make(&mut self) {
        if self.ends.is_some() {
            return;
        }
        let Some(handoff) = &self.handoff else {
            return;
        };
        let (registrations, registered) = mpsc::channel(1);
        let (feeds, fed) = mpsc::channel(1);
        let (inbound, inputs) = mpsc::channel(1);
        handoff.leave(CoreEnds {
            registrations,
            feeds,
            inputs,
        });
        self.ends = Some(SessionEnds {
            registrations: registered,
            feeds: fed,
            inbound,
        });
    }

    /// THE IDLE POINT: the session's ends go (core's follow, [`CoreLanes::next_input`]), and so do
    /// lanes core never took. Lanes made already are kept.
    fn release_idle(&mut self) {
        let Some(handoff) = &self.handoff else {
            return;
        };
        self.ends = None;
        drop(handoff.take());
    }

    /// The feeds core attached already (the session reads no more after EOF).
    fn try_feed(&mut self) -> Option<Feed> {
        self.ends.as_mut()?.feeds.try_recv().ok()
    }
}

/// The next item of a lane, or never while the lane is not made.
async fn lane_recv<T>(lane: Option<&mut mpsc::Receiver<T>>) -> Option<T> {
    match lane {
        Some(lane) => lane.recv().await,
        None => std::future::pending().await,
    }
}

/// A permit for the inbound lane, or never while it is not made.
async fn lane_reserve(
    lane: Option<&mpsc::Sender<Inbound>>,
) -> Result<mpsc::Permit<'_, Inbound>, mpsc::error::SendError<()>> {
    match lane {
        Some(lane) => lane.reserve().await,
        None => std::future::pending().await,
    }
}

/// How a driven session ended.
#[derive(Debug)]
pub enum Outcome<S> {
    /// The framer answered CLOSE; its bytes were written and the connection closed.
    Closed,
    /// The peer closed the connection and no stream was left.
    PeerClosed,
    /// Core ended the session with this CR_* reason (E_CLOSE sent, or skipped and counted).
    CoreClosed(u32),
    /// The socket failed.
    Lost(std::io::Error),
    /// A call failed, or the framer broke the answer grammar (its instance charged).
    Ended(Ended),
    /// The framer answered UPGRADE to an `emit(E_HEAD)` of H_STATUS(101) (§12.27): the connection, the
    /// session (which still owns the response until the next transport's `begin` returns OK), the protocol
    /// and the leftover bytes go back to core (boxed: every other outcome is small, and an upgrade
    /// ends a session once).
    Upgraded(Box<Upgrade<S>>),
}

/// What an UPGRADE hands back to core ([`Outcome::Upgraded`]).
#[derive(Debug)]
pub struct Upgrade<S> {
    /// Original progress and response ownership survive the transport handoff.
    pub delivery: Delivery,
    /// The HTTP session.
    pub conn: TransportConn,
    /// The connection.
    pub io: S,
    /// The protocol named.
    pub protocol: Name,
    /// The bytes read past the head: the framer's own LEFTOVER, then what it left of its input (row
    /// 18 T7), in the order they were read. The ONLY copy: the adopting transport's `begin` takes it as
    /// its first read; an upgrade core does not adopt closes the connection with it, never offered.
    pub leftover: Payload,
    /// The upgraded answer's feed: the stream the 101 was emitted on and the receiver of its
    /// remaining pieces. The adopting session serves it as stream 1 (§12.27; delivery evidence
    /// E.5): core re-attaches it there, so the answer's body (its messages) and its end keep
    /// flowing from the same producer. `None` = the session fed no stream, or more than one, when
    /// it upgraded (HTTP/1.1 feeds exactly the answering one).
    pub feed: Option<(u64, mpsc::Receiver<Piece>)>,
}

impl<S> Outcome<S> {
    /// Dispose an unadopted upgrade's exact writer before freezing its failed delivery facts.
    /// Other outcomes have already disposed their writer inside the original session owner.
    pub fn retire(self) {
        if let Self::Upgraded(upgrade) = self {
            let Upgrade {
                delivery, io, conn, ..
            } = *upgrade;
            drop(conn);
            drop(io);
            delivery.writer_retired();
        }
    }
}

/// One stream core feeds.
struct Slot {
    pieces: mpsc::Receiver<Piece>,
    /// A piece taken from `pieces` to see whether it joins a set ([`gather`]) that did not, and that
    /// its turn then did not emit: it is this stream next piece, before anything in `pieces`.
    ahead: Option<Piece>,
    held: bool,
    head_sent: bool,
}

/// Core's feeds, by stream, and the ROLE_CLIENT openings waiting for their first piece.
#[derive(Default)]
struct Slots {
    by_stream: HashMap<u64, Slot>,
    opening: VecDeque<(mpsc::Receiver<Piece>, Option<oneshot::Sender<u64>>)>,
}

impl Slots {
    /// The one stream core is feeding, taken out with its feed: what an upgrade hands on.
    fn take_only(&mut self) -> Option<(u64, mpsc::Receiver<Piece>)> {
        if self.by_stream.len() != 1 {
            return None;
        }
        let stream = *self.by_stream.keys().next()?;
        // A piece already taken out of the feed cannot be handed on with it. None is: a set is
        // never gathered after an interim (1xx) head, and the 101 is the upgrade's first piece.
        if self.by_stream.get(&stream)?.ahead.is_some() {
            return None;
        }
        self.by_stream
            .remove(&stream)
            .map(|slot| (stream, slot.pieces))
    }
}

/// The next piece of a stream that is not held (`None` = that feed ended), or of the first opening.
enum Next {
    Piece(u64, Option<Piece>),
    Opening(Option<Piece>),
}

fn next_piece(slots: &mut Slots) -> impl std::future::Future<Output = Next> + '_ {
    poll_fn(move |cx| {
        for (stream, slot) in &mut slots.by_stream {
            if slot.held {
                continue;
            }
            if let Some(piece) = slot.ahead.take() {
                return Poll::Ready(Next::Piece(*stream, Some(piece)));
            }
            if let Poll::Ready(piece) = slot.pieces.poll_recv(cx) {
                return Poll::Ready(Next::Piece(*stream, piece));
            }
        }
        if let Some((pieces, _)) = slots.opening.front_mut() {
            if let Poll::Ready(piece) = pieces.poll_recv(cx) {
                return Poll::Ready(Next::Opening(piece));
            }
        }
        Poll::Pending
    })
}

/// What applying an answer leaves the loop to do.
enum Flow {
    Go,
    /// The framer answered a graceful CLOSE: its bytes are out, flushed, and the write side shut.
    Closed,
    /// The framer answered CLOSE_ABORT.
    Aborted,
    /// The delivery driver refused the answer whole: nothing of it was written.
    Rejected(Fault),
    Lost(std::io::Error),
    /// A call the answer made necessary (a credit) ended the session.
    Ended(Ended),
    /// The framer handed the connection on: the protocol, the bytes read past the head, and the
    /// one feed core was giving when it did ([`Upgrade::feed`]).
    Upgrade(Name, Payload, Option<(u64, mpsc::Receiver<Piece>)>),
}

/// An answer the delivery driver placed ([`Task::placed`]): taken already, or left to carry.
enum Placed {
    /// Taken on the caller's stack (it asked nothing of the connection), or refused.
    Taken(Flow),
    /// It writes or shuts: [`Task::carry`] gives it to the connection.
    Carry(Box<delivery::Answered>),
}

/// What one act of a placed answer leaves to do ([`Task::take`]).
enum Then {
    Next,
    /// Shut the connection's write side (END_SHUTDOWN), then take the next act.
    Shut,
    /// Shut the connection's write side, then the session is closed (a graceful CLOSE).
    ShutThenClosed,
    Done(Flow),
}

/// Whether `act` can ask for the connection's write side to be shut ([`Then::Shut`],
/// [`Then::ShutThenClosed`]): such an answer is carried, never taken on the caller's stack.
fn shuts(act: &Act) -> bool {
    matches!(
        act,
        Act::WireEnd {
            how: records::END_SHUTDOWN,
            ..
        } | Act::Close { abort: false }
    )
}

/// The loop's state beside the session.
struct Task {
    slots: Slots,
    pending: VecDeque<Inbound>,
    wake_at: Option<Instant>,
    /// An answer's bytes were flushed to the socket since the read rooms were last wiped.
    flushed: bool,
    /// The connection's write side was shut down (an END_SHUTDOWN, a graceful CLOSE).
    shut: bool,
}

impl Task {
    fn new() -> Self {
        Self {
            slots: Slots::default(),
            pending: VecDeque::new(),
            wake_at: None,
            flushed: false,
            shut: false,
        }
    }

    /// ONE ANSWER, APPLIED. The delivery driver takes it first, whole: checked against the output
    /// rules, then its parts placed for the connection as one run (a breach places nothing). The run
    /// goes to the connection from the session's own buffer and is flushed; only then are the
    /// answer's other acts taken in order
    /// (stream items queued for core, the timer, an end that closes, a CLOSE, an UPGRADE). However it
    /// ends, the session's output buffer is wiped before it returns.
    async fn apply<S: AsyncWrite + Unpin>(
        &mut self,
        acts: &mut Actions,
        io: &mut DeliveryIo<S>,
        write_timeout: Duration,
        clock: &mut Option<(Instant, u64)>,
    ) -> Flow {
        let flow = match self.placed(acts, io, clock) {
            Placed::Taken(flow) => flow,
            // Boxed, made only for an answer that writes or shuts and let go once it is carried:
            // the write's state is not part of the session task, which an idle connection holds
            // whole.
            Placed::Carry(answered) => {
                Box::pin(self.apply_acts(*answered, acts, io, write_timeout, clock)).await
            }
        };
        acts.clear();
        flow
    }

    /// ONE ANSWER, PLACED: handed to the delivery driver, checked whole and its parts placed. An
    /// answer that asks nothing of the connection (no byte to write, no shutdown: `begin`'s
    /// statement of the session alone, a head read) is taken here, on the caller's stack, so
    /// nothing is made for it (owner's allocation ruling: an accepted connection waiting for its
    /// first byte makes nothing); any other is left to [`Self::carry`]. The caller clears `acts`.
    fn placed<S>(
        &mut self,
        acts: &mut Actions,
        io: &mut DeliveryIo<S>,
        clock: &mut Option<(Instant, u64)>,
    ) -> Placed {
        if acts.is_empty() {
            return Placed::Taken(Flow::Go);
        }
        let answered = match io.answered(acts) {
            Ok(answered) => answered,
            Err(fault) => return Placed::Taken(Flow::Rejected(fault)),
        };
        if answered.wrote() || acts.iter().any(shuts) {
            return Placed::Carry(Box::new(answered));
        }
        acts.handed_over();
        for act in acts.drain() {
            // No act here shuts (`shuts` sent every one that can to `carry` above): each is taken
            // whole, and only an end of the session stops the answer.
            if let Then::Done(flow) = self.take(act, clock) {
                return Placed::Taken(flow);
            }
        }
        Placed::Taken(Flow::Go)
    }

    async fn apply_acts<S: AsyncWrite + Unpin>(
        &mut self,
        answered: delivery::Answered,
        acts: &mut Actions,
        io: &mut DeliveryIo<S>,
        write_timeout: Duration,
        clock: &mut Option<(Instant, u64)>,
    ) -> Flow {
        self.carry(
            std::slice::from_ref(&answered),
            acts,
            io,
            write_timeout,
            clock,
        )
        .await
    }

    /// ONE FEED TURN, ONE WRITE: `piece` of `stream` is emitted, and so is every further piece of
    /// the stream core has already queued: what joins it ([`gather`]: a small answer's head, body
    /// and end) in the same `emit` call, the rest each in its own, every call answered and checked
    /// whole on its own as it is made (the driver is told of each piece before its answer is judged).
    /// The answers' runs then go to the connection in one write, flushed once, on this task: no
    /// wait, no timer and no hand-over between "the answer is ready" and "written". The turn stops
    /// gathering at an answer that asks core for more than bytes (an end, a hold, a timer), at a
    /// held or ended stream, or when the feed has nothing more ready. However it ends, the
    /// session's output buffer is wiped before it returns.
    async fn feed<S: AsyncWrite + Unpin>(
        &mut self,
        conn: &mut TransportConn,
        io: &mut DeliveryIo<S>,
        (stream, piece): (u64, Piece),
        write_timeout: Duration,
        clock: &mut Option<(Instant, u64)>,
    ) -> Flow {
        // Boxed, made for this turn and let go after it (as `apply`'s write): an idle session task
        // holds none of the turn's gathered answers or its write.
        let flow = Box::pin(self.feed_turn(conn, io, (stream, piece), write_timeout, clock)).await;
        conn.actions().clear();
        flow
    }

    async fn feed_turn<S: AsyncWrite + Unpin>(
        &mut self,
        conn: &mut TransportConn,
        io: &mut DeliveryIo<S>,
        (stream, piece): (u64, Piece),
        write_timeout: Duration,
        clock: &mut Option<(Instant, u64)>,
    ) -> Flow {
        // The wake's one reading: every emit of the turn is stated at it.
        let (now, _) = wake_clock(clock);
        let mut answered: smallvec::SmallVec<[delivery::Answered; 4]> = smallvec::SmallVec::new();
        let mut set: smallvec::SmallVec<[Piece; 4]> = smallvec::SmallVec::new();
        let mut piece = piece;
        loop {
            let gathered = !answered.is_empty();
            let from = if gathered { conn.actions().len() } else { 0 };
            set.clear();
            set.push(piece);
            // What core has ready that joins this piece crosses with it, in one call.
            let mut ahead = gather(&mut self.slots, stream, &mut set);
            let emitted = emit_pieces(
                conn,
                &mut self.slots,
                io.ledger(),
                stream,
                &set,
                now,
                gathered,
            );
            if let Err(ended) = emitted {
                return Flow::Ended(ended);
            }
            let acts = conn.actions();
            let checked = if gathered {
                io.answered_next(acts, from)
            } else {
                io.answered(acts)
            };
            match checked {
                Ok(answer) => answered.push(answer),
                Err(fault) => return Flow::Rejected(fault),
            }
            let bytes_only = acts.as_slice()[from..]
                .iter()
                .all(|act| matches!(act, Act::WirePart { .. }));
            let Some(slot) = self.slots.by_stream.get_mut(&stream) else {
                // The stream output ended: nothing more is emitted on it.
                break;
            };
            if !bytes_only || !conn.is_live() || !io.ledger().takes_pieces(stream) || slot.held {
                // A piece taken to see whether it joined stays the stream next.
                slot.ahead = ahead.take();
                break;
            }
            // Only what core has already queued: the turn never waits for a piece.
            match ahead.take().or_else(|| slot.pieces.try_recv().ok()) {
                Some(next) => piece = next,
                None => break,
            }
        }
        self.carry(&answered, conn.actions(), io, write_timeout, clock)
            .await
    }

    /// The turn's answers, checked and placed: their runs go to the connection in one write and are
    /// flushed; only then are their other acts taken, in order.
    async fn carry<S: AsyncWrite + Unpin>(
        &mut self,
        answered: &[delivery::Answered],
        acts: &mut Actions,
        io: &mut DeliveryIo<S>,
        write_timeout: Duration,
        clock: &mut Option<(Instant, u64)>,
    ) -> Flow {
        let deadline = tokio::time::Instant::from_std(wake_clock(clock).0) + write_timeout;
        if answered.iter().any(delivery::Answered::wrote) {
            // The one copy of the answers' bytes is the session's own, charged: the connection is
            // given them from it. A write that fails returns here, and the caller wipes them.
            if let Err(error) = io.deliver(answered, acts, deadline).await {
                return Flow::Lost(error);
            }
            self.flushed = true;
        }
        // The connection took the runs: the session's copy is wiped now, and the acts stay to be
        // taken in order.
        acts.handed_over();
        for act in acts.drain() {
            let then_closed = match self.take(act, clock) {
                Then::Next => continue,
                Then::Done(flow) => return flow,
                Then::Shut => false,
                Then::ShutThenClosed => true,
            };
            if let Err(error) = io.shut(deadline).await {
                return Flow::Lost(error);
            }
            self.shut = true;
            if then_closed {
                return Flow::Closed;
            }
        }
        Flow::Go
    }

    /// ONE ACT of an answer whose runs the connection took, taken in order: what it asks of core,
    /// and whether the connection's write side is to be shut now (the only act that waits on the
    /// connection; [`shuts`] names the acts that can ask it).
    fn take(&mut self, act: Act, clock: &mut Option<(Instant, u64)>) -> Then {
        match act {
            // The driver's: checked, placed, written and recorded already.
            Act::Session(_)
            | Act::Busy
            | Act::NoNewLanes
            | Act::WirePart { .. }
            | Act::WireSealed(_)
            | Act::Opened(_) => {}
            Act::WireEnd { stream, how, .. } => {
                // Nothing more is emitted on a stream whose output ended.
                self.slots.by_stream.remove(&stream);
                if how == records::END_SHUTDOWN && !self.shut {
                    return Then::Shut;
                }
            }
            Act::Close { abort } => {
                if abort {
                    return Then::Done(Flow::Aborted);
                }
                if !self.shut {
                    return Then::ShutThenClosed;
                }
                return Then::Done(Flow::Closed);
            }
            Act::Wake(ns) => {
                let (now, mono) = wake_clock(clock);
                self.wake_at = Some(now + Duration::from_nanos(ns.saturating_sub(mono)));
            }
            Act::Upgrade { protocol, leftover } => {
                return Then::Done(Flow::Upgrade(protocol, leftover, self.slots.take_only()));
            }
            Act::Head {
                stream,
                end_stream,
                head,
            } => self.pending.push_back(Inbound::Head {
                stream,
                end_stream,
                head,
            }),
            Act::Body {
                stream,
                flags,
                bytes,
            } => self.pending.push_back(Inbound::Body {
                stream,
                flags,
                bytes,
            }),
            Act::End(stream) => self.pending.push_back(Inbound::End(stream)),
            Act::Trailers { stream, pairs } => {
                self.pending.push_back(Inbound::Trailers { stream, pairs });
            }
            Act::Reset { stream, code, .. } => {
                self.slots.by_stream.remove(&stream);
                self.pending.push_back(Inbound::Reset { stream, code });
            }
            Act::Full(stream) => {
                if let Some(slot) = self.slots.by_stream.get_mut(&stream) {
                    slot.held = true;
                }
            }
            Act::Writable(stream) => {
                if let Some(slot) = self.slots.by_stream.get_mut(&stream) {
                    slot.held = false;
                }
            }
        }
        Then::Next
    }

    /// Whether nothing is left for this session to carry after EOF.
    fn idle(&self) -> bool {
        self.slots.by_stream.is_empty() && self.slots.opening.is_empty() && self.pending.is_empty()
    }

    /// THE IDLE POINT, the loop's part: with nothing left to carry ([`Self::idle`]), the emptied
    /// stream table and queues go; the next stream makes them again.
    fn release_idle(&mut self) {
        if self.idle() {
            self.slots = Slots::default();
            self.pending = VecDeque::new();
        }
    }
}

/// The session's last answer applied, and then every credit the driver says is owed
/// (`emit(E_CONSUMED)`, whose own answer is applied in turn): for a stream that is over, what it
/// still held or owed; and for body the answer carried of a stream the engine has left
/// (`wire::Outcome::left`), every byte at once. ONE MECHANISM, BOTH ROLES: the dial gives the same
/// credits from the same driver (`native_dial`, `credit_left`); here the ledger keeps them in one
/// list ([`DeliveryLedger::take_owed`]) and each is taken from it as it is given, so none is given
/// twice. A credit's own answer can owe more (it is applied before the next is taken).
async fn applied<S: AsyncWrite + Unpin>(
    task: &mut Task,
    answered: delivery::Answered,
    conn: &mut TransportConn,
    io: &mut DeliveryIo<S>,
    write_timeout: Duration,
    clock: &mut Option<(Instant, u64)>,
) -> Flow {
    let flow = task
        .apply_acts(answered, conn.actions(), io, write_timeout, clock)
        .await;
    conn.actions().clear();
    match flow {
        Flow::Go => owed(task, conn, io, write_timeout, clock).await,
        flow => flow,
    }
}

/// The driver's write turn: the session's answer placed ([`Task::placed`]), then [`applied`]. A
/// turn's future exists only while the turn runs: kept inline it would reserve its largest frame in
/// the connection's driver even while the connection is idle, so it is boxed, and only when the
/// answer writes or shuts, or a credit is owed. An answer that asks nothing of the connection
/// (`begin`'s statement of the session alone) is taken without it, and an accepted connection
/// waiting for its first byte makes nothing (owner's allocation ruling).
async fn turn<S: AsyncWrite + Unpin>(
    task: &mut Task,
    conn: &mut TransportConn,
    io: &mut DeliveryIo<S>,
    write_timeout: Duration,
    clock: &mut Option<(Instant, u64)>,
) -> Flow {
    let flow = match task.placed(conn.actions(), io, clock) {
        Placed::Taken(flow) => flow,
        Placed::Carry(answered) => {
            return Box::pin(applied(task, *answered, conn, io, write_timeout, clock)).await
        }
    };
    conn.actions().clear();
    match flow {
        Flow::Go if io.ledger().owes() => {
            Box::pin(owed(task, conn, io, write_timeout, clock)).await
        }
        flow => flow,
    }
}

/// Every credit the driver says is owed after an answer was applied (see [`applied`]), each
/// credit's own answer applied in turn.
async fn owed<S: AsyncWrite + Unpin>(
    task: &mut Task,
    conn: &mut TransportConn,
    io: &mut DeliveryIo<S>,
    write_timeout: Duration,
    clock: &mut Option<(Instant, u64)>,
) -> Flow {
    loop {
        let mut gave = false;
        while let Some((stream, count)) = io.ledger().take_owed() {
            if !conn.is_live() {
                continue;
            }
            let (now, _) = wake_clock(clock);
            if let Err(ended) = conn.consumed(stream, count, now) {
                return Flow::Ended(ended);
            }
            gave = true;
            break;
        }
        if !gave {
            return Flow::Go;
        }
        match task.apply(conn.actions(), io, write_timeout, clock).await {
            Flow::Go => {}
            flow => return flow,
        }
    }
}

/// The session ended on a call: what the record of every answer still open says of it.
fn retire_for<S>(io: &mut DeliveryIo<S>, ended: &Ended) {
    match ended {
        Ended::Fault(_) => io.ledger().faulted(),
        Ended::Port(_) => io.ledger().gone(Reason::Protocol),
        // The engine's own stops: its storage refused the answer, or it asked what no session takes.
        Ended::Capacity | Ended::Misuse(_) => io.ledger().gone(Reason::Cancelled),
    }
}

/// The session ended on `ended`: every open answer has its verdict before the outcome is built.
fn over<S>(io: &mut DeliveryIo<S>, ended: Ended) -> Outcome<S> {
    retire_for(io, &ended);
    Outcome::Ended(ended)
}

/// How the loop ends for a flow that is not [`Flow::Go`]. Every answer still open has its verdict
/// frozen here, with the reason the session ended for, before the connection is let go.
fn finished<S>(flow: Flow, mut conn: TransportConn, mut io: DeliveryIo<S>) -> Outcome<S> {
    match flow {
        // The transport closed the session with these answers unfinished.
        Flow::Go | Flow::Closed | Flow::Aborted => {
            io.ledger().gone(Reason::Protocol);
            Outcome::Closed
        }
        Flow::Rejected(fault) => {
            if fault.charged() {
                io.ledger().faulted();
            } else {
                io.ledger().gone(Reason::Cancelled);
            }
            Outcome::Ended(conn.reject_output(fault))
        }
        // The writer is dropped first, then the carrier's last reading freezes what is open
        // (`caller_gone`): see `DeliveryIo`'s drop.
        Flow::Lost(error) => {
            conn.mark_lost();
            Outcome::Lost(error)
        }
        Flow::Ended(ended) => over(&mut io, ended),
        Flow::Upgrade(protocol, leftover, feed) => {
            let (io, delivery) = io.into_parts();
            Outcome::Upgraded(Box::new(Upgrade {
                delivery,
                conn,
                io,
                protocol,
                leftover,
                feed,
            }))
        }
    }
}

/// [`finished`], and then what the framer's closing answer handed core is core's. A framer that
/// closes the connection (CLOSE or CLOSE_ABORT) in the answer that also hands up the peer's last items
/// (transport-ws on a caller's last message and its close frame read in one ingest: STREAM_BODY,
/// STREAM_END, CLOSE) leaves them in `task.pending`; they go up the inbound lane in order, as the
/// items read before EOF do. The outcome is fixed first (every open answer's verdict frozen, the
/// connection let go), and what core feeds the session is let go before the lane is waited on: nothing
/// can be written now, so no answer core is producing waits on this session while core reads the lane.
/// A stream the closing answer itself opened is not served: its head and items stay unread. A core
/// that let the lane go takes nothing more. The hand-up ends at the first of: every item taken, the
/// lane let go, core's close, and the drain grace (one timer for the whole hand-up): core may never
/// read the lane again (it stops at a revocation, a deadline, a drain or the session ceiling), and the
/// connection task must not wait on it for ever. What is left then is dropped. A framer that aborts
/// (`Flow::Aborted`, a bad frame) hands up the same way: the items before the bad frame were read
/// validly.
async fn finished_handing_up<S>(
    flow: Flow,
    conn: TransportConn,
    io: DeliveryIo<S>,
    task: &mut Task,
    lanes: &mut SessionLanes,
    close: &mut oneshot::Receiver<u32>,
    drain_grace: Duration,
) -> Outcome<S> {
    let closed = matches!(flow, Flow::Closed | Flow::Aborted);
    let outcome = finished(flow, conn, io);
    if !closed || task.pending.is_empty() {
        return outcome;
    }
    task.slots = Slots::default();
    lanes.make();
    let Some(ends) = lanes.ends.as_mut() else {
        return outcome;
    };
    ends.feeds.close();
    while ends.feeds.try_recv().is_ok() {}
    ends.registrations.close();
    while ends.registrations.try_recv().is_ok() {}
    let mut opened: smallvec::SmallVec<[u64; 2]> = smallvec::SmallVec::new();
    let mut grace = std::pin::pin!(tokio::time::sleep(drain_grace));
    while let Some(item) = task.pending.pop_front() {
        let stream = match &item {
            Inbound::Head { stream, .. } => {
                opened.push(*stream);
                continue;
            }
            Inbound::Body { stream, .. }
            | Inbound::Trailers { stream, .. }
            | Inbound::Reset { stream, .. } => *stream,
            Inbound::End(stream) | Inbound::Stalled(stream) => *stream,
        };
        if opened.contains(&stream) {
            continue;
        }
        let permit = tokio::select! {
            biased;
            _ = &mut *close => break,
            () = &mut grace => break,
            permit = ends.inbound.reserve() => permit,
        };
        match permit {
            Ok(permit) => permit.send(item),
            Err(_) => break,
        }
    }
    outcome
}

/// THE WAKE'S CLOCK: the session clock's one reading for this wake (the OS instant and the host's
/// `mono` taken together), read the first time the wake asks and kept for the rest of it.
fn wake_clock(at: &mut Option<(Instant, u64)>) -> (Instant, u64) {
    *at.get_or_insert_with(crate::off_path::framing::session_clock)
}

/// Core closes the session with `reason`: E_CLOSE once (or skipped and counted), its bytes written under
/// the write timeout (the drain grace for CR_DRAIN), its CLOSE applied; the handle drops when `conn` does,
/// after the bytes are out. Every answer still open then has its verdict: `shutdown` for a drain,
/// `cancelled` when core ended the session for its own reason.
async fn close_by_core<S: AsyncWrite + Unpin>(
    mut conn: TransportConn,
    mut io: DeliveryIo<S>,
    reason: u32,
    write_timeout: Duration,
    drain_grace: Duration,
    counters: &SessionCounters,
    clock: &mut Option<(Instant, u64)>,
) -> Outcome<S> {
    let limit = if reason == wire::CR_DRAIN {
        drain_grace.min(write_timeout)
    } else {
        write_timeout
    };
    let gone = if reason == wire::CR_DRAIN {
        Reason::Shutdown
    } else {
        Reason::Cancelled
    };
    let (now, _) = wake_clock(clock);
    let deadline = tokio::time::Instant::from_std(now) + limit;
    match conn.close(reason, now) {
        Ok(Some(_)) => {}
        Ok(None) => {
            counters.close_skipped.fetch_add(1, Ordering::Relaxed);
            io.ledger().gone(gone);
            return Outcome::CoreClosed(reason);
        }
        Err(ended) => return over(&mut io, ended),
    }
    // The goodbye goes through the driver like every answer: a breach writes nothing of it.
    let answered = match io.answered(conn.actions()) {
        Ok(answered) => answered,
        Err(fault) => {
            // Refused: none of its bytes is given, and the session's buffer is wiped now.
            conn.actions().clear();
            return finished(Flow::Rejected(fault), conn, io);
        }
    };
    let abort = conn
        .actions()
        .iter()
        .any(|act| matches!(act, Act::Close { abort: true }));
    // The connection is given its bytes from the session's own (charged) buffer, which is wiped only
    // after the write, however it ended. An early return drops `io`: the writer first, then the
    // verdicts from the carrier's last reading.
    let written = io.write_out(&answered, conn.actions(), deadline).await;
    conn.actions().clear();
    if let Err(error) = written {
        return Outcome::Lost(error);
    }
    if !abort {
        if let Err(error) = io.flush(deadline).await {
            return Outcome::Lost(error);
        }
        if let Err(error) = io.shut(deadline).await {
            return Outcome::Lost(error);
        }
    }
    io.ledger().gone(gone);
    drop(conn);
    Outcome::CoreClosed(reason)
}

/// THE SESSION TASK: drives `conn` (already begun; its actions hold the begin answer) over `io` until
/// the framer closes, the peer closes with nothing left to carry, core closes it, the socket fails, a
/// call fails, the transport breaks the output rules, or the framer upgrades the connection.
///
/// ONE MECHANISM, BOTH ROLES: an accepted connection's output is driven by the delivery driver the dial
/// uses (`wiring.delivery`, in the answering role). The session calls the transport and owns the
/// socket; the driver checks every answer, queues its bytes, and says what was delivered.
///
/// The task holds what the session is made of ONCE: it is made here, before the task, and the task
/// takes it as it is. (An `async fn` keeps each argument twice for its whole life, the argument and
/// the local the body moves it into: for an idle connection, the room of a second session.)
pub fn drive<S>(
    conn: TransportConn,
    io: S,
    progress: Arc<dyn CarrierProgressReader>,
    wiring: Wiring,
) -> impl std::future::Future<Output = Outcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    drive_inner(conn, io, progress, wiring, None, None)
}

/// A quiet session without its active driver. Dropping it still retires the genuine writer.
pub struct Parked<S> {
    /// The same protocol instance, including its stream numbering and partial input.
    pub conn: TransportConn,
    io: DeliveryIo<S>,
}

impl<S> Parked<S> {
    /// Recover the original connection and delivery ownership for the next active spell.
    pub fn into_parts(self) -> (TransportConn, S, Delivery) {
        let (io, delivery) = self.io.into_parts();
        (self.conn, io, delivery)
    }
}

impl<S: AsyncRead + Unpin> Parked<S> {
    /// Read the first byte without retaining a driver's read room or select state.
    /// The caller ingests this byte before rebuilding the driver; it is never replayed.
    pub async fn first_byte(&mut self, byte: &mut [u8; 1]) -> std::io::Result<usize> {
        tokio::io::AsyncReadExt::read(&mut self.io, byte).await
    }
}

/// Core's policy for closing a connection when a truncated feed has drained. It is
/// consulted only at feed EOF, after earlier pieces and their transport output flushed.
pub type FeedEnd = Arc<dyn Fn(u64) -> Option<u32> + Send + Sync>;

/// Hand a quiet connection back at a housekeeping tick, with a core-owned feed completion policy
/// ([`FeedEnd`]). The receiver owns the live session when the hand-back succeeds; otherwise the
/// returned outcome owns its usual terminal facts.
pub fn drive_parking_with_feed_end<S>(
    conn: TransportConn,
    io: S,
    progress: Arc<dyn CarrierProgressReader>,
    wiring: Wiring,
    parked: Option<oneshot::Sender<Parked<S>>>,
    feed_end: Option<FeedEnd>,
) -> impl std::future::Future<Output = Outcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    drive_inner(conn, io, progress, wiring, parked, feed_end)
}

fn drive_inner<S>(
    mut conn: TransportConn,
    io: S,
    progress: Arc<dyn CarrierProgressReader>,
    wiring: Wiring,
    mut parked: Option<oneshot::Sender<Parked<S>>>,
    feed_end: Option<FeedEnd>,
) -> impl std::future::Future<Output = Outcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Wiring {
        delivery,
        mut lanes,
        mut close,
        write_timeout,
        drain_grace,
        counters,
        read_holders,
    } = wiring;
    let mut io = DeliveryIo::new(io, Delivery::new(delivery, progress));
    let mut task = Task::new();
    // Nothing is made for reading until bytes arrive: see `ReadRoom`.
    let mut room = ReadRoom::new(conn.storage().clone(), read_holders);
    // Counted in the housekeeping tick's list from accept, nothing made for it: a connection that
    // never sends a byte reaches the idle point like one gone quiet after a request, so what
    // `begin` made goes too.
    room.join();
    async move {
        let mut eof = false;
        let mut feeds_open = true;
        let mut registrations_open = true;

        let mut clock = None;
        // A write turn's future exists only while the turn runs (see [`turn`]).
        match turn(&mut task, &mut conn, &mut io, write_timeout, &mut clock).await {
            Flow::Go => {}
            flow => {
                return Box::pin(finished_handing_up(
                    flow,
                    conn,
                    io,
                    &mut task,
                    &mut lanes,
                    &mut close,
                    drain_grace,
                ))
                .await
            }
        }

        loop {
            // THE WAKE'S CLOCK: one reading per pass of the loop (a pass is one wake), taken the first
            // time the pass needs it. Before the wait only the close below reads it, and it returns.
            let mut clock = None;
            if eof && task.idle() {
                while let Some(feed) = lanes.try_feed() {
                    attach(&mut task.slots, feed);
                }
                if task.idle() && !io.ledger().has_responses() {
                    // Dropping `io` freezes what is left (`caller_gone`).
                    return Outcome::PeerClosed;
                }
            }
            // The far end is gone with an answer still open: its owner is told to stop it now (hyper's
            // default: no half-close), whether or not the owner ever writes again.
            if eof {
                io.ledger().caller_eof();
            }
            if !feeds_open && task.idle() && !eof && !io.ledger().has_responses() {
                // Each close is boxed where it is made (once, at the end): the goodbye's write is not
                // part of the task an idle connection holds.
                return Box::pin(close_by_core(
                    conn,
                    io,
                    wire::CR_NORMAL,
                    write_timeout,
                    drain_grace,
                    &counters,
                    &mut clock,
                ))
                .await;
            }
            // The answer's bytes are out: what the reads wrote is wiped now, before the wait.
            if std::mem::take(&mut task.flushed) {
                room.wipe_used();
            }
            // ROW 18, INBOUND. Core ended an answer before its request was read to its end (or the
            // framer takes no new stream while core held its leftover): once the answers it owes are
            // out, the session closes; the unread bytes are never offered to the framer as a request.
            if conn.ends_after_answer() && !io.ledger().has_responses() {
                return Box::pin(close_by_core(
                    conn,
                    io,
                    wire::CR_NORMAL,
                    write_timeout,
                    drain_grace,
                    &counters,
                    &mut clock,
                ))
                .await;
            }
            // What the framer left after a request read to its end is the next request: offered
            // first, as the next `ingest`, once every request before it is answered.
            if conn.offers_input() {
                let (now, _) = wake_clock(&mut clock);
                if let Err(ended) = conn.reoffer(now) {
                    return over(&mut io, ended);
                }
                match turn(&mut task, &mut conn, &mut io, write_timeout, &mut clock).await {
                    Flow::Go => {}
                    flow => return finished(flow, conn, io),
                }
                continue;
            }
            // THE IDLE POINT (owner's ruling: keep while active, release when idle): the housekeeping
            // tick found no byte read since the tick before. With no stream open and nothing the
            // delivery driver still carries, everything the connection made for its requests goes:
            // the read block (wiped), the loop's tables, the driver's arrays, the session's answer
            // storage (wiped), and the transport is told (E_IDLE, once per idle spell, to an image
            // that stated D_IDLE). Nothing here runs on a request's path.
            if room.answer_release(!task.idle() || !io.ledger().is_quiet()) {
                task.release_idle();
                io.ledger().release_idle();
                lanes.release_idle();
                let (now, _) = wake_clock(&mut clock);
                if let Err(ended) = conn.release_idle(now) {
                    return over(&mut io, ended);
                }
                // A protocol timer must still be driven. Adopted lanes stay with their
                // supervisor, which owns the caller's session and its ceiling.
                if !eof
                    && conn.is_live()
                    && !conn.peer_closed
                    && task.wake_at.is_none()
                    && conn.next_stall().is_none()
                    && lanes.handoff.is_some()
                {
                    if let Some(sender) = parked.take() {
                        let _ = sender.send(Parked { conn, io });
                        return Outcome::Closed;
                    }
                }
            }
            // The soonest of: the framer's timer, a held stream stall, and a stream the engine reset
            // whose end mark the transport still owes.
            let deadline = [
                task.wake_at,
                conn.next_stall(),
                io.ledger().next_overdue(write_timeout),
            ]
            .into_iter()
            .flatten()
            .min();
            let sleep_until = deadline.map(tokio::time::Instant::from_std);
            // The engine stops reading the connection itself: while core has not taken what was read, and
            // while a session with one stream holds body its reader is behind on.
            // Nor while core holds what the framer left (row 18: it is offered first), nor once the
            // session closes after its answer.
            let can_read = io.ledger().reads_socket()
                && task.pending.is_empty()
                && !eof
                && !conn.holds_input()
                && !conn.ends_after_answer();
            let can_feed = !task.slots.by_stream.is_empty() || !task.slots.opening.is_empty();
            // The first stream item since accept or since the idle point makes the lanes to core.
            if !task.pending.is_empty() {
                lanes.make();
            }
            let (registered, fed, inbound) = match lanes.ends.as_mut() {
                Some(ends) => (
                    Some(&mut ends.registrations),
                    Some(&mut ends.feeds),
                    Some(&ends.inbound),
                ),
                None => (None, None, None),
            };
            let step = tokio::select! {
                biased;
                reason = &mut close => Step::Close(reason.unwrap_or(wire::CR_NORMAL)),
                registration = lane_recv(registered), if registrations_open => {
                    match registration {
                        Some(registration) => {
                            // The answer's owner is bound to the stream the transport announced; an
                            // answer on a stream it never opened is refused.
                            let admitted = io.ledger().admit_announced(registration.key);
                            if let Err(Ok(handles)) = registration.admitted.send(admitted) {
                                // The receipt never reached a producer or a reader: the answer is
                                // stopped like any other, by its own handle.
                                handles.cancel.cancel(ResponseStop::Cancelled);
                            }
                        }
                        None => registrations_open = false,
                    }
                    Step::Again
                },
                event = next_io(&mut io, &mut room, &mut conn, &mut clock, can_read, sleep_until) => event,
                permit = lane_reserve(inbound), if !task.pending.is_empty() => match permit {
                    Ok(permit) => match task.pending.pop_front() {
                        Some(item) => {
                            let took = match &item {
                                Inbound::Body { stream, bytes, .. } => Some((*stream, bytes.len() as u64)),
                                _ => None,
                            };
                            permit.send(item);
                            took.map_or(Step::Again, |(stream, len)| Step::Took(stream, len))
                        }
                        None => Step::Again,
                    },
                    Err(_) => Step::Close(wire::CR_NORMAL),
                },
                feed = lane_recv(fed), if feeds_open => match feed {
                    Some(feed) => {
                        attach(&mut task.slots, feed);
                        Step::Again
                    }
                    None => {
                        feeds_open = false;
                        Step::Again
                    }
                },
                next = next_piece(&mut task.slots), if can_feed => Step::Feed(next),
            };
            let step = match step {
                Step::Again => continue,
                step => step,
            };
            let (now, _) = wake_clock(&mut clock);
            let answered = match step {
                Step::Again => continue,
                Step::Close(reason) => {
                    return Box::pin(close_by_core(
                        conn,
                        io,
                        reason,
                        write_timeout,
                        drain_grace,
                        &counters,
                        &mut clock,
                    ))
                    .await;
                }
                // Core's reader took inbound body: on a session that multiplexes, the credit that reopens
                // the stream window is given when the driver says it is due.
                Step::Took(stream, len) => match io.ledger().taken(stream, len) {
                    Some(count) if conn.is_live() => conn.consumed(stream, count, now).map(|_| ()),
                    _ => continue,
                },
                // The owner stops its answer: E_RESET, unless the transport already ended the stream. The
                // verdict is still what the socket took; the transport owes the stream end mark.
                Step::Control(DeliveryControl::Cancel { stream, reason }) => {
                    task.slots.by_stream.remove(&stream);
                    if io.ledger().stop(stream, reason, now) && conn.is_live() {
                        conn.emit(stream, wire::E_RESET, 0, &[], now).map(|_| ())
                    } else {
                        continue;
                    }
                }
                Step::Tick => {
                    // A stream the engine reset has no end mark after the write timeout: the engine closes
                    // the connection, which is the one way left to make its verdict final.
                    if io.ledger().overdue(now, write_timeout) {
                        return Box::pin(close_by_core(
                            conn,
                            io,
                            wire::CR_NORMAL,
                            write_timeout,
                            drain_grace,
                            &counters,
                            &mut clock,
                        ))
                        .await;
                    }
                    // One turn's answers, gathered in the session's array: the stall's resets, then a due timer's.
                    conn.actions().clear();
                    let mut gathered = false;
                    if conn.next_stall().is_some_and(|due| due <= now) {
                        match conn.stall(now) {
                            Ok((stalled, _)) => {
                                for &stream in stalled {
                                    io.ledger().stalled(stream, now);
                                    task.slots.by_stream.remove(&stream);
                                    task.pending.push_back(Inbound::Stalled(stream));
                                    counters.stalled.fetch_add(1, Ordering::Relaxed);
                                }
                                gathered = true;
                            }
                            Err(ended) => return over(&mut io, ended),
                        }
                    }
                    if task.wake_at.is_some_and(|due| due <= now) {
                        task.wake_at = None;
                        let timed = if gathered {
                            conn.timer_gathered(now)
                        } else {
                            conn.timer(now).map(|_| ())
                        };
                        if let Err(ended) = timed {
                            return over(&mut io, ended);
                        }
                    }
                    Ok(())
                }
                // Ingested in the read itself, the bytes already wiped (EOF ingested as no bytes).
                Step::Read(Ok(ingested)) => {
                    eof |= ingested.eof;
                    ingested.answered
                }
                Step::Read(Err(error)) => {
                    conn.mark_lost();
                    return Outcome::Lost(error);
                }
                Step::Feed(Next::Piece(stream, Some(piece))) => {
                    if io.ledger().takes_pieces(stream) {
                        // The piece and every piece of the stream already queued behind it: one turn,
                        // one write.
                        let flow = Box::pin(async {
                            match task
                                .feed(
                                    &mut conn,
                                    &mut io,
                                    (stream, piece),
                                    write_timeout,
                                    &mut clock,
                                )
                                .await
                            {
                                Flow::Go => {
                                    owed(&mut task, &mut conn, &mut io, write_timeout, &mut clock)
                                        .await
                                }
                                flow => flow,
                            }
                        })
                        .await;
                        match flow {
                            Flow::Go => continue,
                            flow => {
                                return Box::pin(finished_handing_up(
                                    flow,
                                    conn,
                                    io,
                                    &mut task,
                                    &mut lanes,
                                    &mut close,
                                    drain_grace,
                                ))
                                .await
                            }
                        }
                    } else {
                        // The stream output is over (its end mark, a reset), or the transport never
                        // announced it: nothing is emitted on it.
                        task.slots.by_stream.remove(&stream);
                        continue;
                    }
                }
                Step::Feed(Next::Piece(stream, None)) => {
                    if let Some(reason) = feed_end.as_ref().and_then(|policy| policy(stream)) {
                        return Box::pin(close_by_core(
                            conn,
                            io,
                            reason,
                            write_timeout,
                            drain_grace,
                            &counters,
                            &mut clock,
                        ))
                        .await;
                    }
                    // Core's feed ended before the stream did: end it refused, in core's words. The
                    // owner's answer was cut: its record is what stood, never `whole`.
                    let head_sent = task
                        .slots
                        .by_stream
                        .remove(&stream)
                        .is_some_and(|slot| slot.head_sent);
                    if !io.ledger().takes_pieces(stream) {
                        continue;
                    }
                    io.ledger().cut(stream);
                    io.ledger().emitting(stream, wire::E_REFUSE, 0);
                    conn.refuse(stream, FEED_GONE_STATUS, head_sent, FEED_GONE_TEXT, now)
                        .map(|_| ())
                }
                Step::Feed(Next::Opening(piece)) => {
                    open_stream(&mut conn, &mut task.slots, piece, now)
                }
            };
            if let Err(ended) = answered {
                return over(&mut io, ended);
            }
            match turn(&mut task, &mut conn, &mut io, write_timeout, &mut clock).await {
                Flow::Go => {}
                flow => {
                    return Box::pin(finished_handing_up(
                        flow,
                        conn,
                        io,
                        &mut task,
                        &mut lanes,
                        &mut close,
                        drain_grace,
                    ))
                    .await
                }
            }
        }
    }
}

/// One turn of the loop.
enum Step {
    Again,
    Close(u32),
    Tick,
    Read(std::io::Result<Ingested>),
    Feed(Next),
    Control(DeliveryControl),
    /// Core took this many inbound body bytes of this stream.
    Took(u64, u64),
}

/// One socket read, already handed to the framer.
struct Ingested {
    /// The read found the end of the stream (it was ingested as no bytes).
    eof: bool,
    /// The framer's answer to the ingest.
    answered: Result<(), Ended>,
}

/// THE ONE KEEP-OR-RELEASE DECISION (owner's ruling: keep while active, release when idle), taken
/// for each connection that holds a read block, at the housekeeping tick ([`ReadHolders::walk`]):
/// keep it if bytes arrived since the previous tick, otherwise ask the connection to let it go
/// (which it does unless a request is still in flight). So a block lives one to two ticks after its
/// connection goes quiet; nothing is armed per request and the request path does no timer work.
pub(crate) fn keep_read_block(bytes_since_last_tick: bool) -> bool {
    bytes_since_last_tick
}

/// The connections of one listener in the housekeeping tick's list, for the tick to walk. A
/// connection that has read bytes is listed by its own [`ReadKeep`], added by its first bytes and
/// removed by the walk when it asks for what the connection holds, or when the connection is gone.
/// A connection that has read nothing since accept (owner's allocation ruling: it has made nothing)
/// is counted, not listed: [`QuietCount`] and the [`Notify`](tokio::sync::Notify) the walk wakes it
/// by hold no block of its own.
#[derive(Default)]
pub struct ReadHolders {
    pub(crate) held: std::sync::Mutex<Vec<Arc<ReadKeep>>>,
    pub(crate) quiet: std::sync::Mutex<QuietCount>,
    pub(crate) ticked: tokio::sync::Notify,
}

/// The accepted connections that have read nothing, by the tick they joined at: those that joined
/// since the last tick, and those that joined in the spell before it (asked at the next tick).
#[derive(Default)]
pub(crate) struct QuietCount {
    /// Ticks walked so far.
    pub(crate) tick: u64,
    pub(crate) since_last: usize,
    pub(crate) before_last: usize,
}

/// What the tick and one connection share about its read block.
#[derive(Default)]
pub struct ReadKeep {
    /// Bytes arrived since the previous tick (set by each read, taken by the walk).
    pub(crate) active: std::sync::atomic::AtomicBool,
    /// The walk asked for the block back.
    pub(crate) release: std::sync::atomic::AtomicBool,
    /// The connection's task, woken to act on `release`.
    pub(crate) wake: futures::task::AtomicWaker,
}

impl std::fmt::Debug for ReadHolders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadHolders")
            .field("holding", &self.len())
            .finish()
    }
}

impl std::fmt::Debug for ReadKeep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadKeep").finish_non_exhaustive()
    }
}

// The housekeeping tick's walk (`ReadHolders::walk`) runs once per tick, never per request: it is
// in `off_path::framing`.
impl ReadHolders {
    fn hold(&self, keep: &Arc<ReadKeep>) {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(keep));
    }

    fn quiet(&self) -> std::sync::MutexGuard<'_, QuietCount> {
        self.quiet
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A connection that has read nothing joins the count; the tick it joined at.
    fn join_quiet(&self) -> u64 {
        let mut quiet = self.quiet();
        quiet.since_last = quiet.since_last.saturating_add(1);
        quiet.tick
    }

    /// The connection that joined at `joined` read bytes, or is gone: out of the count, unless the
    /// walk already asked it (and so took it out).
    fn leave_quiet(&self, joined: u64) {
        let mut quiet = self.quiet();
        match quiet.tick.wrapping_sub(joined) {
            0 => quiet.since_last = quiet.since_last.saturating_sub(1),
            1 => quiet.before_last = quiet.before_last.saturating_sub(1),
            _ => {}
        }
    }

    /// Whether the walk asked the connection that joined at `joined`: a tick counted its accept,
    /// then one saw no byte.
    fn quiet_asked(&self, joined: u64) -> bool {
        self.quiet().tick.wrapping_sub(joined) >= 2
    }

    /// How many connections are in the tick's list now (listed or counted).
    #[must_use]
    pub fn len(&self) -> usize {
        let listed = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let quiet = self.quiet();
        listed
            .saturating_add(quiet.since_last)
            .saturating_add(quiet.before_last)
    }

    /// Whether no connection is in the tick's list.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// WHERE THE SESSION READS (owner's allocation ruling). Nothing is made at accept: a read goes into
/// [`FIRST_READ`] bytes the task holds in itself, never zero-filled (the reader writes them). When one
/// read fills them, input is arriving in a burst and a [`READ_CHUNK`] block is made for the reads
/// that follow (charged to the connection's account first; never zero-filled: the read is lent its
/// spare capacity, a fixed slice, so the block can never reallocate and free an unwiped copy; a
/// block the account cannot fund is not made and the reads stay small). The block is kept across
/// requests and let go by [`keep_read_block`] alone, at the housekeeping tick of the listener's
/// [`ReadHolders`]; a session given none keeps it until the connection ends.
///
/// THE WIPE: each room records how far reads have written into it since its last wipe (a read that
/// does not return counts the whole room). [`ReadRoom::wipe_used`] zeroes exactly that, in one block
/// store per room; the session calls it after the answer's bytes are flushed, off the request's
/// path. Releasing the block, the end of the connection and dropping the task wipe what is left.
///
/// THE IDLE POINT (owner's ruling: keep while active, release when idle): the connection is in the
/// tick's list from accept, and again from the first bytes read after it was last released (not
/// only while it holds a block: what an answer leaves, the session's output buffer and arrays, is
/// let go at the same point, and what the transport made at `begin` with the idle notice), so a
/// connection that never filled [`FIRST_READ`], or never sent a byte, is walked and released too.
/// Until its first byte it is counted, not listed, so accept makes nothing; the first bytes make
/// its entry. The walk takes the entry out of its list when it asks, and the next bytes put it
/// back: one list entry per idle spell, none per request (the entry itself, once made, is kept).
struct ReadRoom {
    first: [MaybeUninit<u8>; FIRST_READ],
    first_used: usize,
    block: Option<ReadBlock>,
    /// Where the connection is registered for the tick, and its entry (in the list from the first
    /// bytes read after accept or after a release, out of it by the release).
    holders: Option<Arc<ReadHolders>>,
    keep: Option<Arc<ReadKeep>>,
    /// The entry is in the tick's list now.
    registered: bool,
    /// Counted in the tick's list from accept, not listed: the tick it joined at.
    quiet: Option<u64>,
    storage: busbar_contract::storage::StorageSource,
}

/// The read block and its charge; the block drops (wiped first) before the charge is let go.
struct ReadBlock {
    bytes: Vec<u8>,
    used: usize,
    _credit: busbar_contract::storage::StorageCredit,
}

/// One block store over what a read wrote, then the barrier that keeps the store.
fn wipe_read(bytes: &mut [MaybeUninit<u8>]) {
    bytes.fill(MaybeUninit::new(0));
    zeroize::optimization_barrier(&*bytes);
}

impl ReadRoom {
    fn new(
        storage: busbar_contract::storage::StorageSource,
        holders: Option<Arc<ReadHolders>>,
    ) -> Self {
        Self {
            first: [MaybeUninit::uninit(); FIRST_READ],
            first_used: 0,
            block: None,
            holders,
            keep: None,
            registered: false,
            quiet: None,
            storage,
        }
    }

    /// At accept: the connection is counted in the tick's list (its accept counts as activity for
    /// the first tick), and nothing is made for it.
    fn join(&mut self) {
        if let Some(holders) = &self.holders {
            self.quiet = Some(holders.join_quiet());
        }
    }

    /// Out of the count: the connection read bytes, or is gone.
    fn leave_quiet(&mut self) {
        if let (Some(joined), Some(holders)) = (self.quiet.take(), &self.holders) {
            holders.leave_quiet(joined);
        }
    }

    /// The listener's list, while the connection is counted in it: the walk wakes it by the list's
    /// notice.
    fn quiet_holders(&self) -> Option<Arc<ReadHolders>> {
        self.quiet.and_then(|_| self.holders.clone())
    }

    /// Whether the walk asked the counted connection to let go.
    fn quiet_asked(&self) -> bool {
        match (self.quiet, &self.holders) {
            (Some(joined), Some(holders)) => holders.quiet_asked(joined),
            _ => false,
        }
    }

    /// The connection is in the tick's list (once per idle spell, not per request): marked active
    /// now.
    fn register(&mut self) {
        let Some(holders) = &self.holders else {
            return;
        };
        let keep = self.keep.get_or_insert_with(Arc::default);
        keep.release.store(false, Ordering::Release);
        keep.active.store(true, Ordering::Release);
        holders.hold(keep);
        self.registered = true;
    }

    /// Bytes arrived: the tick keeps what the connection holds. The first bytes after a release
    /// put the connection in the tick's list again.
    fn mark_active(&mut self) {
        self.leave_quiet();
        if !self.registered {
            self.register();
            return;
        }
        if let Some(keep) = &self.keep {
            keep.active.store(true, Ordering::Relaxed);
        }
    }

    /// Whether the tick asked for what the connection holds (the task's waker registered for it
    /// first).
    fn release_asked(&self, cx: &mut std::task::Context<'_>) -> bool {
        match (self.registered, &self.keep) {
            (true, Some(keep)) => {
                keep.wake.register(cx.waker());
                keep.release.load(Ordering::Acquire)
            }
            _ => false,
        }
    }

    /// THE IDLE POINT. The tick asked for what the connection holds: unless a request is still in
    /// flight (then it is registered again for the next tick), the read block goes, wiped first,
    /// the entry with it, and `true` tells the session to let go of the rest
    /// ([`TransportConn::release_idle`]). `false`: nothing was asked, or something is in flight.
    fn answer_release(&mut self, in_flight: bool) -> bool {
        if self.quiet.is_some() {
            if !self.quiet_asked() {
                return false;
            }
            // The walk took the count out of its list when it asked.
            self.quiet = None;
            if in_flight {
                self.join();
                return false;
            }
            self.release();
            return true;
        }
        let asked = self
            .keep
            .as_ref()
            .is_some_and(|keep| keep.release.swap(false, Ordering::AcqRel));
        if !asked {
            return false;
        }
        // The walk took the entry out of its list when it asked.
        self.registered = false;
        if in_flight {
            self.register();
            return false;
        }
        self.release();
        true
    }

    /// A read block, charged before it is made; `None` when the account or the allocator says no.
    fn make_block(&self) -> Option<ReadBlock> {
        let credit = self.storage.try_reserve(READ_CHUNK).ok()?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(READ_CHUNK).ok()?;
        (bytes.capacity() <= credit.len()).then_some(ReadBlock {
            bytes,
            used: 0,
            _credit: credit,
        })
    }

    /// Every byte a read wrote since the last wipe is zeroed, one block store per room.
    fn wipe_used(&mut self) {
        if let Some(used) = self.first.get_mut(..self.first_used) {
            wipe_read(used);
        }
        self.first_used = 0;
        if let Some(block) = &mut self.block {
            if let Some(used) = block.bytes.spare_capacity_mut().get_mut(..block.used) {
                wipe_read(used);
            }
            block.used = 0;
        }
    }

    /// The block is let go, wiped first.
    fn release(&mut self) {
        self.wipe_used();
        self.block = None;
    }

    /// One read, ingested by `conn` at the wake's clock (EOF ingested as no bytes).
    fn poll_ingest<S: AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
        conn: &mut TransportConn,
        clock: &mut Option<(Instant, u64)>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<Ingested>> {
        let in_block = self.block.is_some();
        let (lent, used) = match &mut self.block {
            Some(block) => (
                &mut block.bytes.spare_capacity_mut()[..READ_CHUNK],
                &mut block.used,
            ),
            None => (&mut self.first[..], &mut self.first_used),
        };
        let room = lent.len();
        let before = *used;
        // Until the read returns, all of the room counts as written: a reader that unwinds
        // leaves the whole of it to the wipe.
        *used = room;
        let mut read = ReadBuf::uninit(lent);
        let polled = Pin::new(&mut *io).poll_read(cx, &mut read);
        let outcome = match polled {
            Poll::Ready(Ok(())) => {
                let bytes = read.filled();
                let (now, _) = wake_clock(clock);
                Poll::Ready(Ok((bytes.len(), conn.ingest(bytes, now).map(|_| ()))))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        };
        *used = before.max(read.initialized().len());
        match outcome {
            Poll::Ready(Ok((0, answered))) => {
                self.release();
                Poll::Ready(Ok(Ingested {
                    eof: true,
                    answered,
                }))
            }
            Poll::Ready(Ok((read, answered))) => {
                // In the tick's list from here (registered by the first bytes), block or none.
                self.mark_active();
                if read == room && !in_block {
                    self.block = self.make_block();
                }
                Poll::Ready(Ok(Ingested {
                    eof: false,
                    answered,
                }))
            }
            Poll::Ready(Err(error)) => {
                self.release();
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// The end of the task, however it ends: what reads wrote is wiped before the memory goes.
impl Drop for ReadRoom {
    fn drop(&mut self) {
        self.wipe_used();
        self.leave_quiet();
    }
}

async fn next_io<S: AsyncRead + Unpin>(
    io: &mut DeliveryIo<S>,
    room: &mut ReadRoom,
    conn: &mut TransportConn,
    clock: &mut Option<(Instant, u64)>,
    can_read: bool,
    deadline: Option<tokio::time::Instant>,
) -> Step {
    let mut sleep = std::pin::pin!(deadline.map(tokio::time::sleep_until));
    // A connection counted in the tick's list (nothing read yet) is woken by the list's notice; the
    // notice is taken before the count is asked, so a tick between the two is not missed.
    let quiet = room.quiet_holders();
    let mut ticked = std::pin::pin!(quiet.as_deref().map(|holders| holders.ticked.notified()));
    poll_fn(|cx| {
        if let Poll::Ready(control) = io.poll_control(cx) {
            return Poll::Ready(Step::Control(control));
        }
        if sleep
            .as_mut()
            .as_pin_mut()
            .is_some_and(|sleep| std::future::Future::poll(sleep, cx).is_ready())
        {
            return Poll::Ready(Step::Tick);
        }
        // The housekeeping tick asked for what the connection holds: the loop answers it. A notice
        // is spent once taken, so any notice goes back to the loop, which takes the next one.
        let notice = ticked
            .as_mut()
            .as_pin_mut()
            .is_some_and(|ticked| std::future::Future::poll(ticked, cx).is_ready());
        if notice || room.release_asked(cx) || room.quiet_asked() {
            return Poll::Ready(Step::Again);
        }
        if can_read {
            room.poll_ingest(io, conn, clock, cx).map(Step::Read)
        } else {
            Poll::Pending
        }
    })
    .await
}

fn attach(slots: &mut Slots, feed: Feed) {
    if feed.stream == 0 {
        slots.opening.push_back((feed.pieces, feed.opened));
    } else {
        slots.by_stream.insert(
            feed.stream,
            Slot {
                pieces: feed.pieces,
                ahead: None,
                held: false,
                head_sent: false,
            },
        );
    }
}

/// The pieces an `emit` set may carry together (transport 1.0), in the contract's order.
const SET_PIECES: u32 = wire::E_HEAD | wire::E_BODY | wire::E_TRAILERS | wire::E_END;

/// The most bytes a body piece may carry to cross in a set with other pieces. A small answer's body
/// crosses with its head and its end; a larger piece crosses on its own, as it always did, so a
/// transport's STREAM_FULL holds the stream before core has handed it the end, and a reader that
/// stops is still reset at its stall deadline.
const SET_BODY_MAX: usize = 16 * 1024;

/// Whether a head's records state an interim status (1xx, the 101 an upgrade answers among them):
/// such a head crosses alone, since what follows it may be a new owner's. A head whose status
/// cannot be read is no upgrade (the transport refuses it), so what follows it may join it.
fn interim_head(head: &[u8]) -> bool {
    busbar_plugin_sdk::host_side::codec::head::first_status(head).is_some_and(|status| status < 200)
}

/// SMALL ANSWER, ONE CROSSING: the pieces of `stream` core has already queued that join `set` (its
/// first piece, already taken) are taken into it, for the turn to send in ONE `emit`: each of E_HEAD,
/// E_BODY, E_TRAILERS and E_END at most once, in that order, nothing past the end. A body joins only
/// when it is small ([`SET_BODY_MAX`]) and, after a head, only when the head states no flag (the
/// set's `arg` is then the body's); after a head that states one, only the end joins. Nothing joins
/// an interim head ([`interim_head`]), a reset or a refusal, and the turn never waits for a piece.
/// Returns a piece taken that did not join: it is the stream next.
fn gather(
    slots: &mut Slots,
    stream: u64,
    set: &mut smallvec::SmallVec<[Piece; 4]>,
) -> Option<Piece> {
    let slot = slots.by_stream.get_mut(&stream)?;
    let first = set.first()?;
    if first.piece & SET_PIECES == 0
        || (first.piece == wire::E_HEAD && interim_head(&first.bytes))
        || (first.piece == wire::E_BODY && first.bytes.len() > SET_BODY_MAX)
    {
        return None;
    }
    let flagged_head = first.piece == wire::E_HEAD && first.arg != 0;
    let mut have = first.piece;
    while have & wire::E_END == 0 {
        let next = slot.ahead.take().or_else(|| slot.pieces.try_recv().ok())?;
        let joins = next.piece & SET_PIECES != 0
            && next.piece > have
            && match next.piece {
                wire::E_BODY => !flagged_head && next.bytes.len() <= SET_BODY_MAX,
                wire::E_TRAILERS => !flagged_head,
                _ => next.bytes.is_empty(),
            };
        if !joins {
            return Some(next);
        }
        have |= next.piece;
        set.push(next);
    }
    None
}

/// Pieces of a stream that is not held, crossing as one call ([`TransportConn::emit_set`]). The
/// delivery driver is told what the engine asks before the transport is, piece by piece: a body's
/// bytes, an end, a refusal, a reset (what L5 and L6 are judged against). `gathered`: the answer
/// goes after the turn's answers already in the session's array.
fn emit_pieces(
    conn: &mut TransportConn,
    slots: &mut Slots,
    ledger: &mut DeliveryLedger,
    stream: u64,
    set: &[Piece],
    now: Instant,
    gathered: bool,
) -> Result<(), Ended> {
    let mut pieces = 0;
    for piece in set {
        ledger.emitting(stream, piece.piece, piece.bytes.len() as u64);
        pieces |= piece.piece;
    }
    conn.emit_set(stream, set, now, gathered)?;
    if pieces & (wire::E_END | wire::E_RESET | wire::E_REFUSE) != 0 {
        slots.by_stream.remove(&stream);
    } else if let Some(slot) = slots.by_stream.get_mut(&stream) {
        if pieces & wire::E_HEAD != 0 {
            slot.head_sent = true;
        }
        slot.held = conn.is_held(stream);
    }
    Ok(())
}

/// The first piece of a ROLE_CLIENT opening: `emit(0, E_HEAD, ..)`, whose answer names the new stream. The
/// feed is then kept under that id and its opener told.
fn open_stream(
    conn: &mut TransportConn,
    slots: &mut Slots,
    piece: Option<Piece>,
    now: Instant,
) -> Result<(), Ended> {
    let Some((pieces, opened)) = slots.opening.pop_front() else {
        conn.actions().clear();
        return Ok(());
    };
    let Some(piece) = piece else {
        // The opener gave up before sending its head: nothing was opened.
        conn.actions().clear();
        return Ok(());
    };
    if piece.piece != wire::E_HEAD {
        return Err(Ended::Misuse(
            "a stream opening whose first piece is not E_HEAD",
        ));
    }
    conn.emit(0, wire::E_HEAD, piece.arg, &piece.bytes, now)?;
    let id = conn.actions().iter().find_map(|act| match act {
        Act::Opened(id) => Some(*id),
        _ => None,
    });
    if let Some(id) = id {
        slots.by_stream.insert(
            id,
            Slot {
                pieces,
                ahead: None,
                held: conn.is_held(id),
                head_sent: true,
            },
        );
        if let Some(opened) = opened {
            let _ = opened.send(id);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/transport_session_tests.rs"]
mod tests;
