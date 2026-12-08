// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Drives [`NativeConnection`] through address selection, socket connection, proxy tunneling
//! and TLS. Once connected, it applies the outbound session’s delivery, sealing, credit and
//! reuse state to the connection’s socket and transport session.

use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::records::tag::{H_SEALED_PAIR, H_SEALED_QUERY};
use busbar_plugin_sdk::records::{record_size, Fixed, Writer};
// The head vocabulary's sealed record (contract: `vocab::head1`): the name's length and the value's
// length, then the name. No value bytes, ever.
use busbar_plugin_sdk::transport as wire;
use busbar_plugin_sdk::vocab::head1::SealedPairRec;

use super::{stage, timer_at, NativeConnection, NativeFailure, NativeHead, Phase};
use crate::outbound::connect::{Lane, Step as RaceStep};
use crate::outbound::delivery::Reason;
use crate::outbound::records::Out;
use crate::outbound::redial::Ended;
use crate::outbound::seal::{Place, Slots};
use crate::outbound::tunnel::{ProxyFailure, Step, CAUSE_PROXY};
use crate::outbound::wire::{Fault, Outcome};

/// A DIAL THROUGH THE OPERATOR'S PROXY: the new `NativeDial::tunnel` (`None` = straight to the
/// target). `native_dial.rs` re-exports it (`pub use drive::Tunnel;`). The socket connects to the
/// proxy (`NativeDial::addr` and `also` are then the proxy's judged addresses); TLS to the target,
/// inside the tunnel, still names the target.
pub struct Tunnel {
    hop: std::sync::Arc<crate::proxy_route::ProxyHop>,
    target: crate::outbound::tunnel::Target,
    trust: Option<std::sync::Arc<rustls::ClientConfig>>,
}

impl Tunnel {
    /// The CONNECT names the target's judged address (the engine resolved the name: the
    /// standard). `trust` = the client TLS settings for the proxy's own host, read only when the
    /// proxy is reached over TLS.
    #[must_use]
    pub fn to_address(
        hop: std::sync::Arc<crate::proxy_route::ProxyHop>,
        target: SocketAddr,
        trust: Option<std::sync::Arc<rustls::ClientConfig>>,
    ) -> Self {
        Self::planned(hop, crate::outbound::tunnel::Target::Addr(target), trust)
    }

    /// The CONNECT names the target by name (`outbound.proxy_resolution: proxy`, the operator's
    /// deliberate choice). The judged `authority` is moved in, not copied.
    #[must_use]
    pub fn to_name(
        hop: std::sync::Arc<crate::proxy_route::ProxyHop>,
        authority: String,
        trust: Option<std::sync::Arc<rustls::ClientConfig>>,
    ) -> Self {
        Self::planned(hop, crate::outbound::tunnel::Target::Name(authority), trust)
    }

    pub(crate) fn planned(
        hop: std::sync::Arc<crate::proxy_route::ProxyHop>,
        target: crate::outbound::tunnel::Target,
        trust: Option<std::sync::Arc<rustls::ClientConfig>>,
    ) -> Self {
        Self { hop, target, trust }
    }
}

/// CALLED by `NativeConnection::dial` to make the connection's `dialling` field from
/// `NativeDial::tunnel`.
///
/// # Errors
/// A proxy reached over TLS with no trust to verify it by, or its name is not a server name:
/// stage `CAUSE_PROXY`, before any socket.
pub(super) fn dialling_for(
    tunnel: Option<Tunnel>,
    secure_target: bool,
) -> Result<crate::outbound::tunnel::Dialling, NativeFailure> {
    match tunnel {
        None => Ok(crate::outbound::tunnel::Dialling::direct(secure_target)),
        Some(Tunnel { hop, target, trust }) => {
            crate::outbound::tunnel::Dialling::through(hop, target, secure_target, trust.as_ref())
                .map_err(proxy_failure)
        }
    }
}

/// A failure at the operator's proxy, as the dial reports it: its own stage, never `outbound`.
pub(super) fn proxy_failure(failure: ProxyFailure) -> NativeFailure {
    NativeFailure::at(CAUSE_PROXY, failure.0)
}

/// A fault of the transport's answer, in words for the cause (no value, no length of a value).
/// The words that name a value of the fault are spelled out of line (`cold::conns`), only as the
/// connection fails.
fn fault_text(fault: Fault) -> std::borrow::Cow<'static, str> {
    match fault {
        Fault::Queue => {
            std::borrow::Cow::Borrowed("the write buffer refused the transport's output")
        }
        fault => crate::cold::conns::transport_fault(fault),
    }
}

/// How a failed attempt ended, for [`crate::outbound::redial::decide`]: read from the failure's
/// stage, and from the far end's own reset where there was one. `began` = the transport's session
/// had begun on this connection (a failure before that is the dial's).
pub(crate) fn ended_of(failure: &NativeFailure, far_end: Option<Ended>, began: bool) -> Ended {
    if failure.cause.outbound {
        return Ended::Local;
    }
    match failure.cause.stage {
        CAUSE_PROXY => Ended::Proxy,
        stage::DEADLINE if began => Ended::Deadline,
        stage::CONNECT | stage::SECURITY | stage::DEADLINE if !began => Ended::Dial,
        _ => far_end.unwrap_or(Ended::Connection),
    }
}

impl NativeConnection {
    /// The race's clock: nanoseconds since the dial began, on the drive's one reading.
    fn race_now(&mut self) -> u64 {
        let now = self.now().0;
        u64::try_from(now.saturating_duration_since(self.started).as_nanos()).unwrap_or(u64::MAX)
    }

    /// Begin the connect the race asked for. A socket the system refuses at once is the race's
    /// failure like any other.
    fn begin_connect(&mut self, lane: Lane, addr: SocketAddr, now: u64) {
        match crate::socket::connect(addr).and_then(crate::io::register) {
            Ok(sock) => match lane {
                Lane::First => {
                    self.sock = sock;
                    self.peer = addr;
                    self.first_live = true;
                }
                Lane::Second => self.second = Some((sock, addr)),
            },
            Err(error) => {
                self.last_connect_error = Some(error);
                self.race.failed(lane, now);
            }
        }
    }

    /// REPLACES the `Phase::Connecting` block of `progress_inner` (the `poll_connected` match and
    /// its fallback): the race over the name's addresses, then the first step below the session.
    /// Returns with `self.phase` moved on when a socket connected.
    pub(super) fn progress_connect(&mut self, cx: &mut Context<'_>) -> Result<(), NativeFailure> {
        if self.phase != Phase::Connecting || self.dialling.step() != Step::Connecting {
            return Ok(());
        }
        let now = self.race_now();
        // Check each lane's share before polling. Readiness and the race's timer can wake
        // the same drive, and an expired attempt must not displace an eligible one.
        self.first_live &= self.race.can_win(Lane::First, now);
        if !self.race.can_win(Lane::Second, now) {
            self.second = None;
        }
        let mut won = None;
        if self.first_live {
            match crate::socket::poll_connected(&self.sock, cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => won = Some(Lane::First),
                Poll::Ready(Err(error)) => {
                    self.first_live = false;
                    self.last_connect_error = Some(error);
                    self.race.failed(Lane::First, now);
                }
            }
        }
        if won.is_none() {
            if let Some((sock, _)) = self.second.as_ref() {
                match crate::socket::poll_connected(sock, cx) {
                    Poll::Pending => {}
                    Poll::Ready(Ok(())) => won = Some(Lane::Second),
                    Poll::Ready(Err(error)) => {
                        self.second = None;
                        self.last_connect_error = Some(error);
                        self.race.failed(Lane::Second, now);
                    }
                }
            }
        }
        if let Some(lane) = won {
            if lane == Lane::Second {
                if let Some((sock, addr)) = self.second.take() {
                    // The first lane's socket is closed by the drop.
                    self.sock = sock;
                    self.peer = addr;
                }
            }
            // The other lane's socket, if any, is closed by the drop.
            let _loser = self.race.connected(lane);
            self.second = None;
            self.first_live = false;
            self.race_timer = None;
            let step = self
                .dialling
                .connected(&mut self.out)
                .map_err(proxy_failure)?;
            self.phase = match step {
                Step::Open => {
                    self.open_deadline = None;
                    Phase::Open
                }
                Step::Handshaking => Phase::Handshaking,
                // The proxy's steps run while the dial is still, to its caller, connecting.
                Step::Connecting | Step::ProxyHandshake | Step::Tunnelling => Phase::Connecting,
            };
            return Ok(());
        }
        loop {
            match self.race.step(now) {
                RaceStep::Connect(lane, addr) => {
                    if lane == Lane::First {
                        self.first_live = false;
                    } else {
                        self.second = None;
                    }
                    self.begin_connect(lane, addr, now);
                    // The new socket has no waker yet: poll again at once.
                    cx.waker().wake_by_ref();
                }
                RaceStep::Wait(at) => {
                    // `at` is on the race's clock: that far past the dial's own reading.
                    let mut timer = timer_at(self.started, Duration::from_nanos(at));
                    // Registers this task for the race's next wake.
                    let _ = std::future::Future::poll(timer.as_mut(), cx);
                    self.race_timer = Some(timer);
                    return Ok(());
                }
                RaceStep::Failed => {
                    let error = self
                        .last_connect_error
                        .take()
                        .unwrap_or_else(|| io::Error::other("no address answered the connect"));
                    // Through a proxy the addresses are the proxy's: the failure is the proxy's, and no
                    // provider is charged for it.
                    let stage = if self.dialling.tunnelled() {
                        CAUSE_PROXY
                    } else {
                        stage::CONNECT
                    };
                    return Err(crate::cold::conns::native_failed(stage, &error));
                }
            }
        }
    }

    /// CALLED FIRST in `feed`, with the bytes the socket read: the steps below the session take
    /// them while the tunnel is being made, and a tunnel through a TLS proxy unwraps every later
    /// read. Returns the bytes for the layer above (the target's TLS, or the transport): `None` =
    /// `bytes` itself, unchanged.
    pub(super) fn below_session(
        &mut self,
        bytes: &[u8],
    ) -> Result<Option<SecureVec>, NativeFailure> {
        match self.dialling.step() {
            Step::ProxyHandshake | Step::Tunnelling => {
                let mut inner = std::mem::take(&mut self.tunnelled);
                let step = self
                    .dialling
                    .feed(bytes, &mut self.out, &mut inner)
                    .map_err(proxy_failure)?;
                match step {
                    Step::Handshaking => self.phase = Phase::Handshaking,
                    Step::Open => {
                        self.open_deadline = None;
                        self.phase = Phase::Open;
                    }
                    Step::Connecting | Step::ProxyHandshake | Step::Tunnelling => {}
                }
                // What the proxy sent past its answer's head is the tunnel's first bytes.
                Ok(Some(inner))
            }
            Step::Connecting | Step::Handshaking | Step::Open if self.dialling.wraps() => {
                let mut inner = SecureVec::new();
                self.dialling
                    .read_socket(bytes, &mut self.out, &mut inner)
                    .map_err(proxy_failure)?;
                Ok(Some(inner))
            }
            Step::Connecting | Step::Handshaking | Step::Open => Ok(None),
        }
    }

    /// REPLACES, in `apply_last`, the arms `Write`, `WirePart`, `WireEnd`, `Abort`, `Quiescent`,
    /// `Close`, `Opened`, `Pause` and `Resume`: the whole answer goes through the outbound driver
    /// first (checked, then queued for the socket as one run with the sealed values in place);
    /// `apply_last` then runs its inbound arms (`Head`, `Body`, `Trailers`, `End`, `Reset`,
    /// `Wake`, `Upgrade`, `Full`, `Writable`) exactly as before.
    pub(super) fn apply_outbound(&mut self) -> Result<Outcome, NativeFailure> {
        let Self {
            session,
            tls,
            out,
            wire,
            dialling,
            flushed,
            closing,
            handed_back,
            ..
        } = self;
        let Some(session) = session.as_mut() else {
            return Ok(Outcome::default());
        };
        let acts = session.actions();
        let mut items: smallvec::SmallVec<[Out; 16]> = smallvec::SmallVec::new();
        let mut spans: smallvec::SmallVec<[Option<crate::framed_stream::session::Span>; 16]> =
            smallvec::SmallVec::new();
        for act in acts.iter() {
            if let Some((item, span)) = act.driven() {
                items.push(item);
                spans.push(span);
            }
        }
        let answered = wire.answer(
            &items,
            |index| spans[index].map_or(&[][..], |span| acts.bytes(span)),
            tls.as_mut(),
            dialling,
            out,
            *flushed,
        );
        let mut outcome = match answered {
            Ok(outcome) => outcome,
            Err(fault) => {
                if fault.charged() {
                    wire.faulted();
                } else {
                    wire.gone(Reason::CallerGone);
                }
                return Err(NativeFailure::at(stage::FRAMER, fault_text(fault)));
            }
        };
        if outcome.closing {
            *closing = true;
        }
        if let Some(slots) = outcome.busy.take() {
            // Kept for the exchange: it offers the same head on another connection.
            *handed_back = Some(slots);
            outcome.busy = Some(Slots::default());
        }
        Ok(outcome)
    }

    /// CALLED in `write_ready` before the socket is given the queue: a head whose sealed values are
    /// not all covered yet stays in the queue (a refused head sends nothing).
    pub(super) fn head_open(&self) -> bool {
        self.wire.head_open()
    }

    /// CALLED in `write_ready` after the socket took bytes (`self.flushed` moved): the delivery
    /// ledger learns what the operating system accepted.
    pub(super) fn socket_took(&mut self) {
        // `flushed` counts what the socket took; what is still queued is not accepted.
        self.wire.accepted(self.flushed);
    }

    /// The open deadline passed. While the proxy's own steps were still running (its connect, its TLS, its
    /// answer to the CONNECT) the failure is the proxy's; after the tunnel is open it is the target's.
    pub(super) fn open_deadline_passed(&self) -> NativeFailure {
        let at_proxy = self.dialling.tunnelled()
            && matches!(
                self.dialling.step(),
                Step::Connecting | Step::ProxyHandshake | Step::Tunnelling
            );
        if at_proxy {
            NativeFailure::at(
                CAUSE_PROXY,
                "the proxy did not open the tunnel before the open deadline",
            )
        } else {
            NativeFailure::at(stage::DEADLINE, "the connection's open deadline passed")
        }
    }

    /// The socket has not connected yet (the race over the name's addresses is still running): nothing is
    /// read or written.
    pub(super) fn socket_connecting(&self) -> bool {
        self.dialling.step() == Step::Connecting
    }

    /// The target's TLS records that no run carries (its handshake, its close), queued for the socket
    /// through the proxy's layer where there is one. Nothing is written before the tunnel under the
    /// target's TLS is open.
    pub(super) fn drain_target(&mut self) -> Result<(), NativeFailure> {
        if !matches!(self.dialling.step(), Step::Handshaking | Step::Open) {
            return Ok(());
        }
        let Some(tls) = self.tls.as_mut() else {
            return Ok(());
        };
        self.dialling
            .drain_target(tls, &mut self.out)
            .map_err(|error| crate::cold::conns::native_failed(stage::SECURITY, &error))
    }

    /// CALLED in `fail`: the delivery verdict of every open request is frozen with the reason the
    /// connection failed for. The sealed values stay for the exchanges that may send again.
    pub(super) fn wire_failed(&mut self, failure: &NativeFailure) {
        let reason = if failure.cause.stage == stage::DEADLINE {
            Reason::Deadline
        } else {
            Reason::CallerGone
        };
        self.wire.failed(reason);
    }

    /// CALLED in `poll_read` when the reader took `len` body bytes of `stream`: on a multiplexed
    /// session, the credit that reopens the stream window, given as `emit(stream, E_CONSUMED)`.
    pub(super) fn give_credit(&mut self, stream: u64, len: usize) -> Result<(), NativeFailure> {
        let Some(count) = self.reader_took(stream, len) else {
            return Ok(());
        };
        let at = self.now().0;
        let Some(session) = self.session.as_mut().filter(|session| session.is_live()) else {
            return Ok(());
        };
        session
            .consumed(stream, count, at)
            .map_err(|ended| super::session_failure(&ended))?;
        self.apply_outbound().map(|_| ())
    }

    /// CALLED LAST in `apply_last`, once the answer's own items are acted on: the credit owed for
    /// inbound body bytes of lanes the engine has left ([`Outcome::left`]), given as
    /// `emit(stream, E_CONSUMED)` with the count in the call's `credit`. Nobody reads those bytes,
    /// so the whole of each is owed at once; a multiplexing session reopens the connection's
    /// window by exactly that and no more. The transport's answer (a window update) is queued
    /// through the outbound driver like any other.
    pub(super) fn credit_left(&mut self, left: &[(u64, u64)]) -> Result<(), NativeFailure> {
        for &(stream, count) in left {
            let at = self.now().0;
            let Some(session) = self.session.as_mut().filter(|session| session.is_live()) else {
                return Ok(());
            };
            session
                .consumed(stream, count, at)
                .map_err(|ended| super::session_failure(&ended))?;
            self.apply_outbound()?;
        }
        Ok(())
    }

    /// CALLED in `fail` and in `Drop`: every open request's verdict is frozen and every sealed
    /// value wiped.
    pub(super) fn outbound_gone(&mut self, reason: Reason) {
        self.wire.gone(reason);
        self.tunnelled.clear();
        self.handed_back = None;
    }

    /// The sealed values a `STREAM_BUSY` handed back, for the exchange to offer elsewhere.
    pub(crate) fn take_handed_back(&mut self) -> Option<Slots> {
        self.handed_back.take()
    }

    /// REPLACES the body of `poll_send_head` between `begin_session` and the `emit(0, E_HEAD)`:
    /// the head's sealed values leave its fields, the plaintext rule is applied before any byte
    /// exists outside the engine, the records are written (pairs, then the sealed records, then
    /// the engine's own two), and the slots are offered to the driver. `destination_accepts` =
    /// the route's own judged acceptance or an exact per-destination entry, never the app-wide
    /// acceptance.
    ///
    /// `handed_back` = the sealed values of this same head, returned by a `STREAM_BUSY` or by a
    /// failed attempt that is being sent again: the head's fields no longer hold them, so they
    /// are offered as they are and nothing is taken from the fields a second time.
    ///
    /// # Errors
    /// A refusal that is the engine's own (`outbound`): unreadable sealing metadata, or a sealed
    /// value that would cross a connection in the clear. Nothing was emitted.
    pub(super) fn seal_and_encode(
        &mut self,
        head: &mut NativeHead,
        handed_back: Option<Slots>,
        destination_accepts: bool,
    ) -> Result<SecureVec, NativeFailure> {
        crate::outbound::upgraded::drop_owned_lines(&self.carrier.owned_head, &mut head.fields);
        let slots = match handed_back {
            Some(slots) => slots,
            None => Slots::take_from(&mut head.fields).map_err(NativeFailure::outbound)?,
        };
        slots
            .admit(self.tls.is_some(), destination_accepts)
            .map_err(NativeFailure::outbound)?;
        // What remains of the request's deadline as the head goes, on this drive's one clock reading.
        let budget = head
            .budget
            .map(|deadline| deadline.saturating_duration_since(self.now().0));
        let records = self.head_records_with(head, &slots, budget)?;
        self.wire.offer(slots);
        Ok(records)
    }

    /// `head_records` with the sealed records: the existing sizing and writing, plus one
    /// `H_SEALED_PAIR` or `H_SEALED_QUERY` per slot, in slot order, after the pairs and before
    /// `H_BUDGET_NS` / `H_BODY_LEN`.
    fn head_records_with(
        &self,
        head: &NativeHead,
        slots: &Slots,
        budget: Option<Duration>,
    ) -> Result<SecureVec, NativeFailure> {
        let plain = self.head_records(head, budget)?;
        if slots.is_empty() {
            return Ok(plain);
        }
        let fixed = std::mem::size_of::<SealedPairRec>();
        let mut extent = Some(plain.len());
        for declared in slots.declared() {
            extent = extent.and_then(|sum| {
                record_size(fixed + declared.name.len()).and_then(|n| sum.checked_add(n))
            });
        }
        let extent = extent
            .ok_or_else(|| NativeFailure::outbound("the request head is too large to encode"))?;
        // The engine's own two records (`H_BUDGET_NS`, `H_BODY_LEN`) end the head: the sealed
        // records go before them. `head_records` wrote them last, so the head is re-encoded with
        // the sealed records in their place.
        let tail = self.own_records_len(head)?;
        let pairs_end = plain.len() - tail;
        let mut records = SecureVec::zeroed(extent);
        records[..pairs_end].copy_from_slice(&plain[..pairs_end]);
        let written = {
            let mut writer = Fixed::new(&mut records[pairs_end..extent - tail]);
            for declared in slots.declared() {
                let rec = SealedPairRec {
                    name_len: declared.name.len() as u32,
                    len: declared.len,
                };
                let tag = match declared.place {
                    Place::Header => H_SEALED_PAIR,
                    Place::Query => H_SEALED_QUERY,
                };
                writer
                    .put_pod_tail(tag, &rec, declared.name.as_bytes())
                    .map_err(|_| {
                        NativeFailure::outbound("the request head did not fit its own size")
                    })?;
            }
            writer.len()
        };
        let sealed_end = pairs_end + written;
        records[sealed_end..sealed_end + tail].copy_from_slice(&plain[pairs_end..]);
        records.truncate(sealed_end + tail);
        Ok(records)
    }

    /// The encoded length of the engine's own trailing records of `head` (`H_BUDGET_NS`,
    /// `H_BODY_LEN`), as `head_records` writes them.
    fn own_records_len(&self, head: &NativeHead) -> Result<usize, NativeFailure> {
        let pod = record_size(std::mem::size_of::<busbar_plugin_sdk::records::U64Rec>())
            .ok_or_else(|| NativeFailure::outbound("the request head is too large to encode"))?;
        Ok(pod * (usize::from(head.body_len.is_some()) + usize::from(head.budget.is_some())))
    }

    /// REPLACES `multiplexes()`: the session's own statement, never the protocol's name.
    pub(crate) fn session_multiplexes(&self) -> bool {
        self.wire.in_use().shares()
    }

    /// The upstream transport declares that it frames messages (`D_MESSAGES`): its opening is an upgrade and
    /// its connection is never kept.
    pub(crate) fn frames_messages(&self) -> bool {
        self.carrier.messages
    }

    /// REPLACES `reusable()`: live, no stream open, nothing queued, and the session has said
    /// neither `CLOSE` nor `NO_NEW_STREAMS`. A message-framing connection is never kept.
    pub(super) fn session_reusable(&self) -> bool {
        self.live()
            && self.phase == Phase::Open
            && self.out.is_empty()
            && self.wire.in_use().idle()
            && !self.frames_messages()
    }

    /// REPLACES the `self.inbox_held() >= INBOX_HELD_MAX` and `self.paused` tests of
    /// `read_ready`: the session's windows decide, or for a session with one stream, its reader.
    pub(super) fn reads_socket(&self) -> bool {
        self.wire.reads_socket()
    }

    /// REPLACES `WRITE_HELD_MAX - self.out.len()` in `poll_send_body`: how many body bytes may be
    /// emitted on `stream` now.
    pub(super) fn body_room(&self, stream: u64) -> usize {
        usize::try_from(
            self.wire
                .write_room(stream, self.flushed, self.out.len() as u64),
        )
        .unwrap_or(usize::MAX)
    }

    /// CALLED by `take_piece` when the reader took `len` body bytes of `stream`: the credit to
    /// give the transport, emitted as `CONSUMED` by the caller (`emit(stream, E_CONSUMED)` with
    /// the count in the call's `credit`).
    pub(super) fn reader_took(&mut self, stream: u64, len: usize) -> Option<u64> {
        self.wire.taken(stream, len as u64)
    }

    /// The delivery state of `stream` request as the record words it: `none`, `part` or `whole`.
    #[must_use]
    pub fn sent_word(&self, stream: u64) -> &'static str {
        self.wire.state_of(stream).as_str()
    }

    /// How much of `stream` request the operating system accepted, as it stands.
    pub(crate) fn sent_state(&self, stream: u64) -> crate::outbound::delivery::State {
        self.wire.state_of(stream)
    }

    /// How the far end itself ended `stream`, where it said so (a reset, with or without its
    /// statement that it did not act on the stream).
    pub(crate) fn far_end_ended(&self, stream: u64) -> Option<Ended> {
        self.wire.ended_how(stream)
    }

    /// What the connection has said about taking lanes (`crate::outbound::lend::choose` reads it).
    pub(crate) fn lending(&self) -> crate::outbound::lend::InUse {
        self.wire.in_use()
    }

    /// A piece of `stream` is waiting for its reader.
    pub(crate) fn has_piece(&self, stream: u64) -> bool {
        self.take_piece_ready(stream)
    }

    /// The transport's session has begun on this connection.
    pub(crate) fn session_began(&self) -> bool {
        self.session.is_some()
    }

    /// The answer's head of `stream` was handed up.
    pub(crate) fn answered(&self, stream: u64) -> bool {
        self.lanes.get(&stream).is_some_and(|one| one.answered)
    }

    /// The engine can no longer send `stream` head again: its sealed values are wiped now.
    pub(crate) fn release_head(&mut self, stream: u64) {
        self.wire.release_head(stream);
    }

    /// The engine is done with `stream` on this connection. With `resend`, its sealed values come
    /// back rewound for the next head; the credit the stream still owed is given to the transport
    /// so the connection's window is not left closed behind it. REPLACES the bookkeeping half of
    /// `finish` and `reset` (which keep their `emit(E_RESET)` and their `lanes` removal).
    pub(crate) fn stream_over(&mut self, stream: u64, resend: bool) -> Option<Slots> {
        // An operation of its own: its own drive.
        self.drive();
        self.over(stream, resend)
    }

    /// [`Self::stream_over`] inside a drive already under way (`reset`, `finish`).
    pub(super) fn over(&mut self, stream: u64, resend: bool) -> Option<Slots> {
        let (slots, credit) = self.wire.over(stream, resend);
        if let Some(count) = credit {
            let at = self.now().0;
            if let Some(session) = self.session.as_mut().filter(|session| session.is_live()) {
                // `emit(stream, E_CONSUMED)` with `count` in the call's `credit`: nothing is
                // written for it but what the transport answers (a window update).
                if session.consumed(stream, count, at).is_ok() {
                    let _ = self.apply_outbound();
                }
            }
        }
        slots
    }
}

/// MESSAGES ON A MESSAGE-FRAMING UPSTREAM (`native_conns/messages.rs` is the exchange's side).
impl NativeConnection {
    /// One piece of a message on `stream`: `emit(stream, E_BODY)` with the message's flags.
    /// Ready with the bytes taken (`0` while the stream is held or the socket queue is not
    /// drained: the wake comes with the next readiness). A message piece is taken whole or not
    /// at all, so a frame is never split by the engine.
    pub fn poll_send_message(
        &mut self,
        cx: &mut Context<'_>,
        stream: u64,
        bytes: &[u8],
        flags: u32,
    ) -> Poll<Result<usize, NativeFailure>> {
        self.drive();
        let progressed = self.progress(cx);
        // C-45: the far end's close is in hand, so the message goes nowhere. It is taken, never failed: a failure
        // would drop what its reader has yet to read, the far end's last messages and the code it closed with.
        if self.far_end_closed(Some(stream)) {
            return Poll::Ready(Ok(bytes.len()));
        }
        if let Err(failure) = progressed {
            return Poll::Ready(Err(failure));
        }
        let Some(open) = self.lanes.get(&stream) else {
            return Poll::Ready(Err(NativeFailure::outbound(
                "a message for a stream that is not open",
            )));
        };
        if open.full || self.body_room(stream) < bytes.len() {
            return Poll::Pending;
        }
        self.wire.emitting_body(stream, bytes.len() as u64);
        if let Err(failure) = self.emit(stream, wire::E_BODY, flags, bytes) {
            return Poll::Ready(Err(self.fail(failure)));
        }
        if let Err(failure) = self.progress(cx) {
            return Poll::Ready(Err(failure));
        }
        Poll::Ready(Ok(bytes.len()))
    }

    /// The engine's close of the session on `stream`: `emit(stream, E_END)`. The transport writes
    /// its close frame; the session's delivery verdict is `whole` once that frame is accepted and
    /// flushed.
    pub fn poll_close_stream(
        &mut self,
        cx: &mut Context<'_>,
        stream: u64,
    ) -> Poll<Result<(), NativeFailure>> {
        self.drive();
        let progressed = self.progress(cx);
        // C-45: as for a message, the far end's close in hand ends the session: nothing is emitted, nothing fails.
        if self.far_end_closed(Some(stream)) {
            return Poll::Ready(Ok(()));
        }
        if let Err(failure) = progressed {
            return Poll::Ready(Err(failure));
        }
        self.wire.emitting_end(stream);
        if let Err(failure) = self.emit(stream, wire::E_END, 0, &[]) {
            return Poll::Ready(Err(self.fail(failure)));
        }
        match self.progress(cx) {
            Err(failure) => Poll::Ready(Err(failure)),
            Ok(_) => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_contract::conn::ConnCause;

    fn failure(stage: u64, outbound: bool) -> NativeFailure {
        NativeFailure {
            cause: ConnCause {
                stage,
                text: std::borrow::Cow::Borrowed(""),
                outbound,
                untrusted: None,
            },
        }
    }

    #[test]
    fn a_failure_is_read_into_how_the_attempt_ended() {
        assert_eq!(
            ended_of(&failure(stage::FRAMER, true), None, true),
            Ended::Local
        );
        assert_eq!(
            ended_of(&failure(CAUSE_PROXY, false), None, false),
            Ended::Proxy
        );
        assert_eq!(
            ended_of(&failure(stage::CONNECT, false), None, false),
            Ended::Dial
        );
        assert_eq!(
            ended_of(&failure(stage::SECURITY, false), None, false),
            Ended::Dial
        );
        assert_eq!(
            ended_of(&failure(stage::DEADLINE, false), None, false),
            Ended::Dial
        );
        assert_eq!(
            ended_of(&failure(stage::DEADLINE, false), None, true),
            Ended::Deadline
        );
        assert_eq!(
            ended_of(&failure(stage::CONNECT, false), None, true),
            Ended::Connection,
            "a kept connection that turned out closed"
        );
        assert_eq!(
            ended_of(
                &failure(stage::FRAMER, false),
                Some(Ended::NotProcessed),
                true
            ),
            Ended::NotProcessed
        );
    }

    #[test]
    fn a_proxy_failure_has_its_own_stage_and_is_never_the_engines_own_head() {
        let failed = proxy_failure(ProxyFailure(
            "the proxy refused the tunnel (status 403)".into(),
        ));
        assert_eq!(failed.cause.stage, CAUSE_PROXY);
        assert!(!failed.cause.outbound);
    }

    /// The published proxy stage is cause stage 9 (`stage::PROXY` = `CAUSE_PROXY`): a proxy failure
    /// is reported at exactly 9 and read as the proxy's; stage 10 is not the proxy's, and no other
    /// published stage shares 9.
    #[test]
    fn proxy_stage_is_cause_nine_and_only_nine_is_the_proxys() {
        assert_eq!(super::super::stage::PROXY, 9);
        assert_eq!(CAUSE_PROXY, 9);
        let failed = proxy_failure(ProxyFailure("the proxy refused the tunnel".into()));
        assert_eq!(failed.cause.stage, 9);
        assert_eq!(ended_of(&failed, None, false), Ended::Proxy);
        assert_eq!(ended_of(&failure(9, false), None, true), Ended::Proxy);
        assert_eq!(
            ended_of(&failure(10, false), None, true),
            Ended::Connection,
            "stage 10 is not the proxy's"
        );
        for other in [
            stage::CONNECT,
            stage::SECURITY,
            stage::DEADLINE,
            stage::FRAMER,
        ] {
            assert_ne!(other, 9, "no other published stage is 9");
        }
    }

    /// THE DIAL DRIVEN TO A REAL FAR END (P095-36): a native dial of a loopback far end with a framer whose
    /// answers the test states (`TransportConn::lean`) in place of the session `begin` makes.
    mod far_end {
        use std::io::{Read as _, Write as _};
        use std::sync::Arc;
        use std::time::Instant;

        use busbar_ports::transport::{
            ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
        };
        use busbar_ports::PortError;

        use super::super::super::{locate, NativeCarrier, NativeDial};
        use super::super::*;
        use crate::framed_stream::session::{Call, TransportConn};
        use crate::outbound::records::{END_FLUSH, END_NO_BODY};
        use crate::outbound::redial::{decide, Recorded};

        /// How long any one step may take before it is a hang.
        const HANG: Duration = Duration::from_secs(10);

        /// The request head the framer writes.
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

        /// A transport port no session is begun on: the test states the session itself.
        struct Stated;

        fn refused() -> PortError {
            PortError::Refused {
                code: 0,
                text: Box::from("the test states the session itself"),
                error: None,
            }
        }

        impl TransportPort for Stated {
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
                wire::FB_CLIENT
            }
            fn begin(
                &self,
                _: &ConnIn<'_>,
                _: &mut dyn FnMut(TransportOut<'_>),
            ) -> Result<TransportSession, PortError> {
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

        /// The plain dial of the far end at `addr`.
        pub(super) fn dial(addr: SocketAddr) -> NativeConnection {
            use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
            NativeConnection::dial(
                NativeCarrier {
                    instance: Arc::from("stated"),
                    port: Arc::new(Stated),
                    carrier: busbar_ports::plane::core_carrier::HTTP,
                    stall_ms: None,
                    messages: false,
                    owned_head: Arc::from([]),
                },
                NativeDial {
                    located: locate(&format!("http://{addr}/")).expect("a dialled scheme"),
                    addr,
                    also: Vec::new(),
                    tls: None,
                    anchors: None,
                    open_timeout: HANG,
                    storage: ProcessAdmission::new(1).connection_storage(AdmissionClass::Data),
                    tunnel: None,
                },
            )
            .expect("the connect begins")
        }

        /// The head the framer opens stream 1 for.
        fn head() -> NativeHead {
            NativeHead {
                method: b"GET".to_vec(),
                target: b"/".to_vec(),
                fields: Vec::new(),
                body_len: None,
                budget: None,
                sealed_in_clear: false,
            }
        }

        /// The framer's answers to the engine's own output: a head opens stream 1 and is written as
        /// [`REQUEST`], the request's end is flushed.
        fn writes_the_request(call: &Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
            match *call {
                Call::Emit {
                    stream: 0, piece, ..
                } if piece & wire::E_HEAD != 0 => {
                    sink(TransportOut::StreamOpened(1));
                    sink(TransportOut::WirePart {
                        stream: 1,
                        payload: false,
                        bytes: REQUEST,
                    });
                }
                Call::Emit { stream, piece, .. } if piece & wire::E_END != 0 => {
                    sink(TransportOut::WireEnd {
                        stream,
                        how: END_FLUSH,
                        arg: END_NO_BODY,
                    });
                }
                Call::Ingest(_) | Call::Emit { .. } | Call::Timer => {}
            }
        }

        /// A framer that hands the far end's bytes up as stream 1's body.
        pub(super) fn answering(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
            match call {
                Call::Ingest(bytes) if !bytes.is_empty() => sink(TransportOut::StreamBody {
                    stream: 1,
                    flags: 0,
                    bytes,
                }),
                other => writes_the_request(&other, sink),
            }
        }

        /// A framer that REJECTS the far end's bytes: its answer to their ingest breaks its grammar
        /// (`STREAM_FULL` answers only an `emit`), so the session ends on the ingest.
        fn rejecting(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
            match call {
                Call::Ingest(bytes) if !bytes.is_empty() => sink(TransportOut::StreamFull(1)),
                other => writes_the_request(&other, sink),
            }
        }

        /// `drive` polled until it is ready, within [`HANG`].
        pub(super) async fn until<T>(drive: impl FnMut(&mut Context<'_>) -> Poll<T>) -> T {
            tokio::time::timeout(HANG, std::future::poll_fn(drive))
                .await
                .expect("the connection answers, never waited on forever")
        }

        /// `conn` connected, `framer` in place of the session, and the head sent: its stream.
        pub(super) async fn exchanging(
            conn: &mut NativeConnection,
            framer: crate::need::net::Framer,
        ) -> u64 {
            until(|cx| conn.poll_flushed(cx))
                .await
                .expect("the connect lands");
            conn.session = Some(TransportConn::lean(framer, false, Instant::now()));
            conn.apply_last().expect("the session's statement");
            let mut head = Some(head());
            until(|cx| conn.poll_send_head(cx, &mut head, false))
                .await
                .expect("the head goes")
        }

        /// The far end's request head, read to its blank line and no further.
        pub(super) fn read_head(from: &mut impl std::io::Read) -> Vec<u8> {
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                from.read_exact(&mut byte).expect("the request head");
                head.push(byte[0]);
            }
            head
        }

        /// PROOF-093-B:10 (cut/TESTS.tsv:195): a framer that rejects the FAR END'S bytes fails the
        /// exchange at stage FRAMER with `outbound` = false, and the attempt is read as the member's
        /// failure (`Ended::Connection`, charged), never as the engine's own (`Ended::Local`).
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_framer_rejecting_the_far_ends_bytes_is_never_named_an_outbound_fault() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a far end");
            let addr = listener.local_addr().expect("its address");
            // The far end answers only once the head's send has returned: the drive that writes
            // the head also reads, so an answer racing it would fail the send, not the read.
            let (head_sent, sent) = std::sync::mpsc::channel::<()>();
            let far = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().expect("the dial");
                assert_eq!(read_head(&mut tcp), REQUEST);
                sent.recv_timeout(HANG).expect("the head's send returned");
                tcp.write_all(b"\x00 not an answer the framer reads")
                    .expect("the far end's bytes");
                let mut rest = [0_u8; 256];
                while matches!(tcp.read(&mut rest), Ok(1..)) {}
            });
            let mut conn = dial(addr);
            let stream = exchanging(&mut conn, rejecting).await;
            head_sent.send(()).expect("the far end waits on the head");
            let mut buf = [0_u8; 64];
            let failure = until(|cx| match conn.poll_read(cx, stream, &mut buf) {
                Poll::Ready(Err(failure)) => Poll::Ready(failure),
                Poll::Ready(Ok(piece)) => panic!("the framer handed nothing up: {piece:?}"),
                Poll::Pending => Poll::Pending,
            })
            .await;
            assert_eq!(failure.cause.stage, stage::FRAMER, "{failure}");
            assert!(
                !failure.cause.outbound,
                "an ingest of the far end's bytes is never the host's outbound emit: {failure}"
            );
            let ended = ended_of(&failure, conn.far_end_ended(stream), conn.session_began());
            assert_ne!(ended, Ended::Local, "never the engine's own fault");
            assert!(
                matches!(ended, Ended::Connection | Ended::Dial),
                "the member's failure: {ended:?}"
            );
            let decision = decide(conn.sent_state(stream), ended, false, false);
            assert!(decision.charge, "the member is charged: {decision:?}");
            assert_ne!(decision.record, Recorded::Local);
            drop(conn);
            far.join().expect("the far end");
        }

        /// PD-LIM1: HANG is the open bound this module dials its far end with; it stands for the dial's
        /// default open bound (`DEFAULT_OPEN_TIMEOUT`, 10 s). A TLS dial held to it whose far end never answers
        /// is pending one millisecond short of it on the paused clock and fails at its deadline just past it.
        #[tokio::test(start_paused = true)]
        async fn hang_drive_fires_at_its_published_value() {
            assert_eq!(HANG, Duration::from_secs(10));
            assert_eq!(HANG, crate::conns::DEFAULT_OPEN_TIMEOUT);
            super::super::super::USE_TOKIO_DIAL_CLOCK
                .scope((), async {
                    use busbar_kernel::limits::process_admission::{
                        AdmissionClass, ProcessAdmission,
                    };
                    // Listening, never accepted from: the connect lands in its backlog and no TLS answer comes.
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a far end");
                    let addr = listener.local_addr().expect("its address");
                    let tls = Arc::new(
                        crate::tls::client::build_client_config(
                            &busbar_contract::transport::trust::EgressTrust::default(),
                        )
                        .expect("a usable client config"),
                    );
                    let mut conn = NativeConnection::dial(
                        NativeCarrier {
                            instance: Arc::from("stated"),
                            port: Arc::new(Stated),
                            carrier: busbar_ports::plane::core_carrier::HTTP,
                            stall_ms: None,
                            messages: false,
                            owned_head: Arc::from([]),
                        },
                        NativeDial {
                            located: locate(&format!("https://localhost:{}/", addr.port()))
                                .expect("a dialled scheme"),
                            addr,
                            also: Vec::new(),
                            tls: Some(tls),
                            anchors: None,
                            open_timeout: HANG,
                            storage: ProcessAdmission::new(1)
                                .connection_storage(AdmissionClass::Data),
                            tunnel: None,
                        },
                    )
                    .expect("the connect begins");
                    let mut cx = Context::from_waker(std::task::Waker::noop());
                    for _ in 0..16 {
                        assert!(conn.poll_flushed(&mut cx).is_pending());
                        tokio::task::yield_now().await;
                    }
                    tokio::time::advance(HANG - Duration::from_millis(1)).await;
                    assert!(conn.poll_flushed(&mut cx).is_pending(), "not before HANG");
                    tokio::time::advance(Duration::from_millis(2)).await;
                    let Poll::Ready(Err(failure)) = conn.poll_flushed(&mut cx) else {
                        panic!("the open bound ends the unanswered dial");
                    };
                    assert_eq!(failure.cause.stage, stage::DEADLINE);
                    drop(listener);
                })
                .await;
        }
    }

    /// NO THREAD PER CONNECTION (P095-36): many native dials open, move bytes and close on the runtime's own
    /// threads. The count is of the whole process's threads, so each test runs in a fresh process of this
    /// test binary, where nothing else runs beside it.
    mod threads {
        use std::io::Write as _;
        use std::sync::mpsc;

        use super::far_end::{answering, dial, exchanging, read_head, until};
        use super::*;

        /// How many connections are open at once when the threads are counted.
        const DIALS: usize = 64;

        /// The process's threads now (Linux `/proc`).
        #[cfg(not(target_os = "macos"))]
        fn threads() -> usize {
            std::fs::read_dir("/proc/self/task")
                .expect("the process's threads")
                .count()
        }

        /// The process's threads now (macOS): `ps -M` prints a header and then one row per thread of the
        /// process. `unsafe` is frozen outside busbar-ffi (unsafe.yaml), so this reads the OS's own tool
        /// rather than calling `proc_pidinfo` here.
        #[cfg(target_os = "macos")]
        fn threads() -> usize {
            let output = std::process::Command::new("/bin/ps")
                .args(["-M", "-p", &std::process::id().to_string()])
                .output()
                .expect("run ps for the process's threads");
            assert!(output.status.success(), "ps -M: {}", output.status);
            let rows = String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count();
            rows.checked_sub(1)
                .filter(|threads| *threads > 0)
                .expect("ps -M lists a header and the process's threads")
        }
        /// Run the calling test alone in a fresh process of this binary; `true` = this is that process.
        fn in_own_process() -> bool {
            const CHILD: &str = "BUSBAR_CONNECTOR_THREAD_COUNT_CHILD";
            let name = std::thread::current()
                .name()
                .expect("the test's name")
                .to_owned();
            if std::env::var(CHILD).as_deref() == Ok(name.as_str()) {
                return true;
            }
            let output =
                std::process::Command::new(std::env::current_exe().expect("this test binary"))
                    .args(["--exact", &name, "--nocapture"])
                    .env(CHILD, &name)
                    .output()
                    .expect("run this test in its own process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
                "{name} in its own process: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            false
        }

        /// [`DIALS`] native dials to one far end, all open at once, each moving bytes both ways; with
        /// `thread_each`, a thread is also held for each connection while it is open (the shape this count
        /// must catch). The process's threads before the dials and while all are open.
        fn counted(thread_each: bool) -> (usize, usize) {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("a runtime");
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a far end");
            let addr = listener.local_addr().expect("its address");
            // The far end is ONE thread, alive until the count is done: it takes every connection, answers
            // each request, and keeps them all.
            let (stop, stopped) = mpsc::channel::<()>();
            let far = std::thread::spawn(move || {
                let mut kept = Vec::new();
                for _ in 0..=DIALS {
                    let (mut tcp, _) = listener.accept().expect("a dial");
                    read_head(&mut tcp);
                    tcp.write_all(b"pong").expect("the answer");
                    kept.push(tcp);
                }
                let _ = stopped.recv();
                kept
            });
            let counts = runtime.block_on(async {
                // One whole exchange first: whatever the runtime starts once is started before the count.
                let mut warm = dial(addr);
                one(&mut warm).await;
                let before = threads();
                let (release, released) = mpsc::channel::<()>();
                let released = std::sync::Arc::new(std::sync::Mutex::new(released));
                let mut conns = Vec::with_capacity(DIALS);
                let mut held = Vec::new();
                for _ in 0..DIALS {
                    let mut conn = dial(addr);
                    one(&mut conn).await;
                    conns.push(conn);
                    if thread_each {
                        let released = std::sync::Arc::clone(&released);
                        held.push(std::thread::spawn(move || {
                            let _ = released.lock().expect("the release").recv();
                        }));
                    }
                }
                let during = threads();
                drop(conns);
                drop(warm);
                drop(release);
                for thread in held {
                    thread.join().expect("a held thread");
                }
                (before, during)
            });
            drop(stop);
            drop(far.join().expect("the far end"));
            counts
        }

        /// One exchange on `conn`: the request sent and the far end's answer read.
        async fn one(conn: &mut NativeConnection) {
            let stream = exchanging(conn, answering).await;
            let mut buf = [0_u8; 16];
            let piece = until(|cx| conn.poll_read(cx, stream, &mut buf))
                .await
                .expect("the far end's answer");
            assert_eq!(&buf[..piece.len], b"pong");
        }

        /// PROOF-093-B:141 (cut/TESTS.tsv:326): [`DIALS`] native dials (`NativeConnection::dial`) open, move
        /// bytes and close with no thread per connection: the process has no more threads with all of them
        /// open than it had before the first.
        #[test]
        fn no_thread_per_connection() {
            if !in_own_process() {
                return;
            }
            let (before, during) = counted(false);
            assert!(
                during <= before,
                "{DIALS} open connections grew the process from {before} to {during} threads"
            );
        }

        /// PROOF-093-B:140 (cut/TESTS.tsv:325): the red arm of that count. A thread held per connection is
        /// seen by it: the process grows by at least one thread per connection.
        #[test]
        fn a_thread_per_connection_is_seen_by_the_count() {
            if !in_own_process() {
                return;
            }
            let (before, during) = counted(true);
            assert!(
                during >= before + DIALS,
                "a thread per connection grew the process only from {before} to {during} threads"
            );
        }
    }

    #[test]
    fn a_fault_text_names_the_rule_and_no_value() {
        use crate::outbound::delivery::Breach;
        use crate::outbound::seal::SealBreach;
        assert!(fault_text(Fault::Output(Breach::L6)).contains("L6"));
        let sealed = fault_text(Fault::Sealed(SealBreach::Uncovered));
        assert!(sealed.contains("Uncovered"));
    }
}
