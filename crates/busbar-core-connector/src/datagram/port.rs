// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One UDP port per datagram session (G1) and the one task that owns it. The port is bound fresh for the
//! session on the route's media listen address, port 0; core reads no byte of what arrives on it (no
//! demultiplexing key, no packet parsing): every datagram goes to the session, whole, with its source.
//!
//! The session task owns the socket and drives the session: a datagram in is one `datagram` call, its next
//! wake one `timer` call, and what the session asks for is applied as it says: `Send` goes out of the port,
//! the description, settled lines, pieces, writable streams and the end go to the leg's waiters. Pieces the
//! plane has not taken are bounded ([`PIECES_MAX`], [`PIECE_BYTES_MAX`]): at the bound the session closes
//! with [`LINE_MEMORY_EXHAUSTED`], never unbounded memory.
//!
//! Everything else a session queues is bounded too: datagrams for the port at [`OUTBOX_MAX`] (the newest
//! dropped, counted), and the leg's waiters read one slot each (the latest description, the latest settled
//! lines, a writable epoch, the end), each replaced, never queued. The sessions one carrier holds at once are
//! bounded by [`Sessions`]: a session's [`Slot`] is taken before its port is bound and given back by its task
//! after the port is closed (or with the call, when the session never started).

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Instant;

use busbar_kernel::media::{LegPiece, Lines};
use busbar_kernel::plugin_records::RecordsDenied;
use socket2::{Domain, Protocol, Socket, Type};

use super::session::{DatagramSession, Effect};
use super::DatagramAudit;

/// The largest datagram a read takes: the whole UDP payload range (one buffer per session task).
pub const MAX_DATAGRAM: usize = 65_536;

/// The kernel buffer the port asks for each way.
const SOCKET_BUFFER: usize = 1 << 20;

/// The most pieces one session holds for the plane before it has taken them.
pub const PIECES_MAX: usize = 1024;

/// The most bytes of pieces one session holds for the plane before it has taken them.
pub const PIECE_BYTES_MAX: usize = 4 << 20;

/// The most datagrams queued for the port between two wakes of its task; past it a datagram is dropped
/// (a datagram is never held: the far end's own retransmission is the recovery).
pub const OUTBOX_MAX: usize = 256;

/// The end reason when the plane has not taken the session's pieces and the bound is reached.
pub const LINE_MEMORY_EXHAUSTED: &str = "line_memory_exhausted";

/// The end reason when the session's port failed.
pub const SOCKET_FAILED: &str = "socket_failed";

/// The end reason when core or the plane closed the session (the leg's `close`, or the leg dropped).
pub const CLOSED: &str = "closed";

/// The datagram sessions one carrier holds at once, against its bound ([`super::MAX_DATAGRAM_SESSIONS`]).
pub(crate) struct Sessions {
    held: AtomicUsize,
    max: usize,
}

impl Sessions {
    /// No session held yet; at most `max` at once.
    pub(crate) fn new(max: usize) -> Arc<Sessions> {
        Arc::new(Sessions {
            held: AtomicUsize::new(0),
            max,
        })
    }

    /// One more session's slot, or `None` when `max` are held (refused as capacity).
    pub(crate) fn admit(self: &Arc<Self>) -> Option<Slot> {
        self.held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                if held < self.max {
                    held.checked_add(1)
                } else {
                    None
                }
            })
            .ok()?;
        Some(Slot(Arc::clone(self)))
    }
}

/// One session's place in its carrier's [`Sessions`]: given back when dropped (the session task ended after
/// closing the port, or the session never started).
pub(crate) struct Slot(Arc<Sessions>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bind a fresh non-blocking UDP port on `ip`, port 0 (the system picks a free one). A wildcard address is
/// refused: a session's port binds one concrete address, the one its description can state.
pub(crate) fn bind(ip: IpAddr) -> io::Result<UdpSocket> {
    if ip.is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a datagram session's port binds a concrete address, never a wildcard",
        ));
    }
    let addr = SocketAddr::new(ip, 0);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// One datagram session as its task drives it: the session row's [`DatagramSession`] (a fake in tests).
pub(crate) trait Engine: Send + 'static {
    fn rendezvous(
        &mut self,
        description: &str,
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<(), RecordsDenied>;
    fn datagram(
        &mut self,
        from: SocketAddr,
        bytes: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    );
    fn timer(&mut self, now: Instant, mono_ns: u64, fx: &mut Vec<Effect>);
    fn deadline(&self) -> Option<Instant>;
    fn send(
        &mut self,
        stream: u64,
        flags: u32,
        payload: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<bool, RecordsDenied>;
    fn stream_kind(&self, stream: u64) -> Option<u32>;
    fn close(&mut self, now: Instant, mono_ns: u64, fx: &mut Vec<Effect>);
    fn is_closed(&self) -> bool;
}

impl Engine for DatagramSession {
    fn rendezvous(
        &mut self,
        description: &str,
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<(), RecordsDenied> {
        DatagramSession::rendezvous(self, description, now, mono_ns, fx)
    }
    fn datagram(
        &mut self,
        from: SocketAddr,
        bytes: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) {
        DatagramSession::datagram(self, from, bytes, now, mono_ns, fx);
    }
    fn timer(&mut self, now: Instant, mono_ns: u64, fx: &mut Vec<Effect>) {
        DatagramSession::timer(self, now, mono_ns, fx);
    }
    fn deadline(&self) -> Option<Instant> {
        DatagramSession::deadline(self)
    }
    fn send(
        &mut self,
        stream: u64,
        flags: u32,
        payload: &[u8],
        now: Instant,
        mono_ns: u64,
        fx: &mut Vec<Effect>,
    ) -> Result<bool, RecordsDenied> {
        DatagramSession::send(self, stream, flags, payload, now, mono_ns, fx)
    }
    fn stream_kind(&self, stream: u64) -> Option<u32> {
        DatagramSession::stream_kind(self, stream)
    }
    fn close(&mut self, now: Instant, mono_ns: u64, fx: &mut Vec<Effect>) {
        DatagramSession::close(self, now, mono_ns, fx);
    }
    fn is_closed(&self) -> bool {
        DatagramSession::is_closed(self)
    }
}

/// The session's state, under its one lock.
pub(crate) struct State {
    engine: Box<dyn Engine>,
    /// The effects of one call, reused.
    fx: Vec<Effect>,
    route: u32,
    /// Datagrams the session asked to send from a call off the task, sent by the task at its next wake.
    outbox: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Datagrams dropped because the outbox was full (the newest, never one already queued).
    pub(crate) outbox_dropped: u64,
    /// Pieces for the plane, in the order the session said them.
    pieces: VecDeque<LegPiece>,
    piece_bytes: usize,
    /// The session's latest description (offer or answer), taken by the carrier.
    pub(crate) rendezvous: Option<Box<str>>,
    /// The leg's settled lines.
    pub(crate) settled: Option<Lines>,
    /// Bumped on every `Writable`: a held send retries when it moved.
    pub(crate) writable: u64,
    /// Why the session ended; `Some` = ended.
    pub(crate) ended: Option<&'static str>,
    /// The task has ended and the port is closed.
    pub(crate) task_done: bool,
}

impl State {
    /// One effect; true = the piece bound is reached.
    fn take(&mut self, effect: Effect) -> bool {
        match effect {
            Effect::Send { to, bytes } => {
                if self.outbox.len() < OUTBOX_MAX {
                    self.outbox.push_back((to, bytes));
                } else {
                    self.outbox_dropped = self.outbox_dropped.saturating_add(1);
                }
                false
            }
            Effect::Rendezvous(text) => {
                self.rendezvous = Some(text);
                false
            }
            Effect::Piece(piece) => {
                if self.ended.is_some() {
                    return false;
                }
                let bytes = self.piece_bytes.saturating_add(piece.bytes.len());
                if self.pieces.len() >= PIECES_MAX || bytes > PIECE_BYTES_MAX {
                    return true;
                }
                self.piece_bytes = bytes;
                self.pieces.push_back(piece);
                false
            }
            Effect::Settled(lines) => {
                self.settled = Some(lines);
                false
            }
            Effect::Writable(_) => {
                self.writable = self.writable.wrapping_add(1);
                false
            }
            Effect::Closed(reason) => {
                if self.ended.is_none() {
                    self.ended = Some(reason);
                }
                false
            }
        }
    }

    /// Apply the effects of the call just made; at the piece bound, close the session with its reason.
    fn settle(&mut self, audit: &dyn DatagramAudit, now: Instant, mono_ns: u64) {
        let mut fx = std::mem::take(&mut self.fx);
        let mut exhausted = false;
        for effect in fx.drain(..) {
            exhausted |= self.take(effect);
        }
        if exhausted && self.ended.is_none() {
            self.ended = Some(LINE_MEMORY_EXHAUSTED);
            audit.session_ended(self.route, LINE_MEMORY_EXHAUSTED);
            self.engine.close(now, mono_ns, &mut fx);
            for effect in fx.drain(..) {
                let _ = self.take(effect);
            }
        }
        if self.ended.is_none() && self.engine.is_closed() {
            self.ended = Some(CLOSED);
        }
        self.fx = fx;
    }

    /// The next piece for the plane, taken.
    pub(crate) fn pop_piece(&mut self) -> Option<LegPiece> {
        let piece = self.pieces.pop_front()?;
        self.piece_bytes = self.piece_bytes.saturating_sub(piece.bytes.len());
        Some(piece)
    }

    /// The session's stream kind lookup.
    pub(crate) fn stream_kind(&self, stream: u64) -> Option<u32> {
        self.engine.stream_kind(stream)
    }

    /// Datagrams queued for the port now (tests).
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.outbox.len()
    }

    /// Pieces held now (tests).
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.pieces.len()
    }
}

/// What the session task and the leg share.
pub(crate) struct Shared {
    state: Mutex<State>,
    audit: Arc<dyn DatagramAudit>,
    /// Woken after every call into the session: a waiter re-reads the state.
    changed: tokio::sync::Notify,
    /// The task, woken when a call off it queued datagrams, moved the deadline or ended the session.
    kick: futures::task::AtomicWaker,
    kicked: AtomicBool,
}

impl Shared {
    /// The state of a session just begun, with `fx` (what `begin` said) applied.
    pub(crate) fn new(
        route: u32,
        engine: Box<dyn Engine>,
        fx: Vec<Effect>,
        audit: Arc<dyn DatagramAudit>,
        now: Instant,
        mono_ns: u64,
    ) -> Arc<Shared> {
        let mut state = State {
            engine,
            fx,
            route,
            outbox: VecDeque::new(),
            outbox_dropped: 0,
            pieces: VecDeque::new(),
            piece_bytes: 0,
            rendezvous: None,
            settled: None,
            writable: 0,
            ended: None,
            task_done: false,
        };
        state.settle(&*audit, now, mono_ns);
        Arc::new(Shared {
            state: Mutex::new(state),
            audit,
            changed: tokio::sync::Notify::new(),
            kick: futures::task::AtomicWaker::new(),
            kicked: AtomicBool::new(false),
        })
    }

    /// The state, under its lock.
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wake_task(&self) {
        self.kicked.store(true, Ordering::Release);
        self.kick.wake();
    }

    /// One call into the session: one clock reading, the call, its effects applied, the waiters woken (and
    /// the task, when the call is not the task's own). `None` = the session has ended (no call made).
    fn call<R>(
        &self,
        from_task: bool,
        f: impl FnOnce(&mut dyn Engine, Instant, u64, &mut Vec<Effect>) -> R,
    ) -> Option<R> {
        let got = {
            let mut guard = self.lock();
            let state = &mut *guard;
            if state.ended.is_some() {
                return None;
            }
            let mono_ns = crate::clock::now_ns();
            let now = crate::clock::instant_of(mono_ns);
            let got = f(&mut *state.engine, now, mono_ns, &mut state.fx);
            state.settle(&*self.audit, now, mono_ns);
            got
        };
        self.changed.notify_waiters();
        if !from_task {
            self.wake_task();
        }
        Some(got)
    }

    /// A call off the session task (the carrier or the leg).
    pub(crate) fn step<R>(
        &self,
        f: impl FnOnce(&mut dyn Engine, Instant, u64, &mut Vec<Effect>) -> R,
    ) -> Option<R> {
        self.call(false, f)
    }

    /// End the session now with `reason` (audited when core itself ended it for that reason). Idempotent.
    pub(crate) fn finish(&self, reason: &'static str, audited: bool) {
        {
            let mut guard = self.lock();
            let state = &mut *guard;
            if state.ended.is_some() {
                return;
            }
            if audited {
                self.audit.session_ended(state.route, reason);
            }
            // Set first: the session's own `Closed` does not replace the reason core ended it for.
            state.ended = Some(reason);
            let mono_ns = crate::clock::now_ns();
            let now = crate::clock::instant_of(mono_ns);
            state.engine.close(now, mono_ns, &mut state.fx);
            state.settle(&*self.audit, now, mono_ns);
        }
        self.changed.notify_waiters();
        self.wake_task();
    }

    /// Wait until `ready` answers, re-reading the state after every change. Cancel safe: `ready` runs under
    /// the lock and what it takes is returned at once.
    pub(crate) async fn wait<T>(&self, mut ready: impl FnMut(&mut State) -> Option<T>) -> T {
        loop {
            let notified = self.changed.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();
            let got = {
                let mut state = self.lock();
                ready(&mut state)
            };
            if let Some(got) = got {
                return got;
            }
            notified.await;
        }
    }
}

/// What woke the session task.
enum Wake {
    Kick,
    Timer,
    Datagram(io::Result<(usize, SocketAddr)>),
}

/// A receive error that is not the port failing (an earlier send's far end refused it, a signal).
fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

/// The session task: owns the port; datagrams in, the session's deadline, datagrams out. Ends when the
/// session ends; the port is closed and the session's `slot` given back before `task_done` is told.
pub(crate) async fn run(shared: Arc<Shared>, socket: crate::io::Registered<UdpSocket>, slot: Slot) {
    let mut buf = vec![0_u8; MAX_DATAGRAM];
    let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    let mut sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
    loop {
        let (ended, deadline) = {
            let mut state = shared.lock();
            out.extend(state.outbox.drain(..));
            (state.ended.is_some(), state.engine.deadline())
        };
        for (to, bytes) in out.drain(..) {
            // A full send buffer drops the datagram: the far end's own retransmission is the recovery.
            let _ = socket.socket().send_to(&bytes, &to.into());
        }
        if ended {
            break;
        }
        match deadline {
            Some(at) => {
                let at = tokio::time::Instant::from_std(at);
                match sleep.as_mut() {
                    Some(timer) => timer.as_mut().reset(at),
                    None => sleep = Some(Box::pin(tokio::time::sleep_until(at))),
                }
            }
            None => sleep = None,
        }
        let wake = std::future::poll_fn(|cx| {
            shared.kick.register(cx.waker());
            if shared.kicked.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Wake::Kick);
            }
            if let Poll::Ready(got) = socket.poll_recv_from(cx, &mut buf) {
                return Poll::Ready(Wake::Datagram(got));
            }
            if let Some(timer) = sleep.as_mut() {
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Timer);
                }
            }
            Poll::Pending
        })
        .await;
        match wake {
            Wake::Kick => {}
            Wake::Timer => {
                let _ = shared.call(true, |engine, now, mono_ns, fx| {
                    engine.timer(now, mono_ns, fx);
                });
            }
            Wake::Datagram(Ok((n, from))) => {
                let bytes = buf.get(..n).unwrap_or(&[]);
                let _ = shared.call(true, |engine, now, mono_ns, fx| {
                    engine.datagram(from, bytes, now, mono_ns, fx);
                });
            }
            Wake::Datagram(Err(error)) if transient(&error) => {}
            Wake::Datagram(Err(_)) => shared.finish(SOCKET_FAILED, true),
        }
    }
    drop(socket);
    drop(slot);
    let (route, dropped) = {
        let mut state = shared.lock();
        state.task_done = true;
        (state.route, state.outbox_dropped)
    };
    if dropped > 0 {
        tracing::debug!(
            route,
            dropped,
            "datagram session ended; datagrams dropped at the outbox bound"
        );
    }
    shared.changed.notify_waiters();
}
