// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LISTEN: the host's own listening socket for the root's binds. Each socket it admits under the
//! listener's cap is handed up whole to the kernel's serving loop; nothing here reads or writes it.

use std::future::Future;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::io::{self as reactor, Registered};
use crate::socket;

/// A listener's connection cap when its settings name none, read once from the process: half of
/// what the soft open-files limit (`RLIMIT_NOFILE`) leaves past the descriptors open when it is
/// first read (at boot, as the listeners are planned). Each admitted connection may hold one
/// upstream socket while it is proxied, so the half keeps a descriptor for that dial. No limit (or
/// no such limit on this platform): no derived cap, as 1.5.5 capped no connections (an accept that
/// runs out of descriptors backs off, [`AcceptBackoff`]). The operator raises it by raising
/// `ulimit -n` / `LimitNOFILE` (PERF-3: 1.6.0 had a fixed 1,024; 1.5.5 held 10,000 idle
/// keep-alive connections).
#[must_use]
pub fn default_max_conns() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| match crate::child_job::open_files_limit() {
        None => usize::MAX,
        Some(soft) => (soft.saturating_sub(open_descriptors()) / 2).max(1),
    })
}

/// The descriptors this process holds now (the listing's own descriptor not counted); 0 when they
/// cannot be listed.
fn open_descriptors() -> usize {
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    std::fs::read_dir(dir).map_or(0, |entries| entries.count().saturating_sub(1))
}

/// What the listeners of one bind hold between them: the connections they admitted, one cap for
/// all of them (each per-core data listener takes its slots here), and the connections refused past
/// it, each also handed to the meter it was made with.
#[derive(Debug)]
pub struct ConnCount {
    live: AtomicUsize,
    refused: AtomicU64,
    meter: fn(),
}

impl Default for ConnCount {
    fn default() -> Self {
        Self::new(|| {})
    }
}

impl ConnCount {
    /// A count no connection holds yet; `meter` is called once for each connection refused.
    #[must_use]
    pub fn new(meter: fn()) -> Self {
        Self {
            live: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            meter,
        }
    }

    /// The connections held now.
    #[must_use]
    pub fn live(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    /// The connections refused past the cap so far.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Acquire)
    }

    fn refuse(&self) {
        self.refused.fetch_add(1, Ordering::AcqRel);
        (self.meter)();
    }
}

/// A TLS handshake's bound when its settings name none: 1.5.5's `limits.tls_handshake_timeout_secs`
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 1.5.5's accept-error backoff, on backon: 5 ms doubling to a 250 ms cap, no jitter, no retry
/// limit. `next_delay` answers `None` (retry now) for an aborted or interrupted accept, which also
/// starts the sequence over, and the next delay for anything else (fd exhaustion and the like).
/// The root listener and the connector's `Listening` share this one.
#[derive(Debug, Default)]
pub struct AcceptBackoff(Option<backon::ExponentialBackoff>);

impl AcceptBackoff {
    /// The first delay.
    pub const FIRST: Duration = Duration::from_millis(5);
    /// The cap.
    pub const CAP: Duration = Duration::from_millis(250);
    const DELAYS: backon::ExponentialBuilder = backon::ExponentialBuilder::new()
        .with_min_delay(Self::FIRST)
        .with_max_delay(Self::CAP)
        .without_max_times();

    /// Start the sequence over (an accept succeeded).
    pub fn reset(&mut self) {
        self.0 = None;
    }

    /// `None` = retry now; otherwise how long to wait before accepting again.
    pub fn next_delay(&mut self, e: &std::io::Error) -> Option<Duration> {
        use backon::BackoffBuilder as _;
        if matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
        ) {
            self.0 = None;
            return None;
        }
        self.0.get_or_insert_with(|| Self::DELAYS.build()).next()
    }
}

/// The bounds one listener keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptLimits {
    /// The most connections held at once.
    pub max_conns: usize,
    /// The bound on a TLS handshake.
    pub handshake_timeout: Duration,
}

impl Default for AcceptLimits {
    fn default() -> Self {
        Self {
            max_conns: default_max_conns(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

/// One of a listener's connection slots, held by the connection it admitted and freed on drop.
#[derive(Debug)]
pub struct Slot(Arc<ConnCount>);

impl Slot {
    /// Take a slot of `count` when fewer than `max` are held; `None` = the listener is full.
    // `fetch_update`, not `try_update`: this crate's MSRV floor predates `try_update`. (The
    // toolchain this tree builds with raises no deprecation on it, so nothing is allowed here.)
    #[must_use]
    pub fn take(count: &Arc<ConnCount>, max: usize) -> Option<Self> {
        count
            .live
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(count)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::AcqRel);
    }
}

/// ONE CONNECTION AN INBOUND LISTENER ADMITTED: the accepted socket, not yet on any worker's reactor
pub struct Admitted {
    /// Socket admission time, preserved across the worker handoff.
    pub accepted_at: std::time::Instant,
    /// The accepted socket, non-blocking.
    pub stream: std::net::TcpStream,
    /// The far end.
    pub peer: SocketAddr,
    /// Held for as long as the connection is served.
    pub hold: Option<Box<dyn Send>>,
}

/// AN INBOUND LISTENER, as the accept loop drains it: the next admitted connection. Accept errors,
pub trait Admits: Send {
    /// The next admitted connection.
    fn admit(&mut self) -> impl Future<Output = Admitted> + Send + '_;
}

/// The root's stream listener as the root's accept source (`busbar::root::listener`): each
/// admitted socket is handed up with the slot it holds.
impl Admits for Listening {
    async fn admit(&mut self) -> Admitted {
        let (stream, peer, slot) = futures::future::poll_fn(|cx| self.poll_accept_stream(cx)).await;
        Admitted {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "the accept stamp: one clock read per admitted connection, taken before any operation exists to share a reading with"
                )
            )]
            accepted_at: std::time::Instant::now(),
            stream,
            peer,
            hold: Some(Box::new(slot)),
        }
    }
}

/// A LISTENER'S STOP, held off its worker: [`ListenStop::stop`] takes the listener out of service from any thread,
/// including while its worker is held (a plugin entry that never returns). Its socket is shut down (a second
/// descriptor of it, held here), so it leaves its `SO_REUSEPORT` group and the kernel sends new connections to the
/// group's other listeners; the ones already queued on it are reset unless `net.ipv4.tcp_migrate_req` is 1. Its
/// accept loop admits nothing more. [`ListenStop::resume`] puts it back: its own task binds a new socket on its own
/// worker, which joins the group (the shut one is closed).
#[derive(Clone)]
pub struct ListenStop {
    state: Arc<StopState>,
}

/// What a listener and its stop share.
#[derive(Default)]
struct StopState {
    stopped: AtomicBool,
    /// A resume asked for, taken by the listener's own task.
    resume: AtomicBool,
    /// The listener's task while stopped, woken by a resume.
    waker: futures::task::AtomicWaker,
    /// A second descriptor of the socket in service. Its lock serializes stop and resume
    /// requests with the worker's replacement of the socket.
    socket: std::sync::Mutex<Option<socket2::Socket>>,
}

impl StopState {
    fn socket(&self) -> std::sync::MutexGuard<'_, Option<socket2::Socket>> {
        self.socket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl ListenStop {
    /// True from watchdog stop until the listener successfully rejoins its bind.
    pub fn is_stopped(&self) -> bool {
        self.state.stopped.load(Ordering::Acquire)
    }

    /// Stop the listener (idempotent).
    pub fn stop(&self) {
        let socket = self.state.socket();
        self.state.resume.store(false, Ordering::Release);
        self.state.stopped.store(true, Ordering::Release);
        if let Some(socket) = socket.as_ref() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Put a stopped listener back in service: its task, woken here, rejoins at its next poll.
    pub fn resume(&self) {
        {
            let _socket = self.state.socket();
            if !self.is_stopped() {
                return;
            }
            self.state.resume.store(true, Ordering::Release);
        }
        self.state.waker.wake();
    }
}

/// One STREAM listener: the host's own listening socket on the calling worker's reactor, its cap
/// and its accept backoff.
pub struct Listening {
    sock: Registered<TcpListener>,
    local: SocketAddr,
    max_conns: usize,
    count: Arc<ConnCount>,
    backoff: AcceptBackoff,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Shared with this listener's [`ListenStop`].
    stop: Arc<StopState>,
}

/// A DROPPED LISTENER leaves its port: the stop's second descriptor of its socket is closed with it, under the
/// stop's lock, so the socket (its own descriptor closed right after, with `sock`) leaves `LISTEN` and its
/// `SO_REUSEPORT` group. A new connection is refused and one queued unaccepted is reset, never held in a backlog
/// nobody accepts from while a stop outlives its listener (the root keeps every data core's stop for the whole
/// process). The stop reads the listener as out of service from here on, so no balancer hands it a connection; a
/// later stop finds no socket and a resume has no task to take it: both are no-ops.
impl Drop for Listening {
    fn drop(&mut self) {
        let mut socket = self.stop.socket();
        self.stop.resume.store(false, Ordering::Release);
        self.stop.stopped.store(true, Ordering::Release);
        drop(socket.take());
    }
}

impl std::fmt::Debug for Listening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listening")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl Listening {
    /// A STREAM LISTENER, for the root's own binds: `bind` (`ip:port`) on the calling worker's
    /// reactor, address and port reused.
    pub fn bind_stream(bind: &str, limits: AcceptLimits) -> std::io::Result<Self> {
        Self::bind_stream_counted(bind, limits, Arc::default())
    }

    /// A STREAM LISTENER as [`Listening::bind_stream`] binds it, whose slots are taken from `count`:
    /// the per-core listeners of one bind share one count, so its cap is held across all of them, and
    /// each connection refused past it is counted there.
    pub fn bind_stream_counted(
        bind: &str,
        limits: AcceptLimits,
        count: Arc<ConnCount>,
    ) -> std::io::Result<Self> {
        let l = socket::listen(bind)?;
        let local = l.local_addr()?;
        Ok(Self {
            sock: reactor::register(l)?,
            local,
            max_conns: limits.max_conns,
            count,
            backoff: AcceptBackoff::default(),
            sleep: None,
            stop: Arc::default(),
        })
    }

    /// The address bound.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// How many connections this listener (and the others of its bind) hold now.
    #[must_use]
    pub fn live(&self) -> usize {
        self.count.live()
    }

    /// This listener's stop, to be held off its worker.
    ///
    /// Returns an error if the listener's socket cannot be duplicated.
    pub fn stopper(&self) -> std::io::Result<ListenStop> {
        let mut socket = self.stop.socket();
        if socket.is_none() {
            *socket = Some(self.sock.socket().try_clone()?);
        }
        Ok(ListenStop {
            state: Arc::clone(&self.stop),
        })
    }

    /// A stopped listener back in service, on its own worker: it binds a new socket at the same address, which
    /// joins the `SO_REUSEPORT` group (the shut socket is closed with the old handle).
    fn rejoin(&mut self) -> std::io::Result<bool> {
        let mut socket = self.stop.socket();
        if !self.stop.resume.swap(false, Ordering::AcqRel) {
            return Ok(false);
        }
        let local = crate::StackText::<{ crate::SOCKET_TEXT }>::of(&self.local);
        let fresh = reactor::register(socket::listen(local.as_str())?)?;
        *socket = Some(fresh.socket().try_clone()?);
        self.sock = fresh;
        self.stop.stopped.store(false, Ordering::Release);
        Ok(true)
    }

    /// The next admitted socket, as it arrived, non-blocking: one past the cap is accepted and
    /// closed at once, no byte read or written.
    pub(crate) fn poll_accept_stream(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<(TcpStream, SocketAddr, Slot)> {
        loop {
            if self.stop.stopped.load(Ordering::Acquire) {
                // Stopped: nothing is admitted until a resume, which wakes this task to rejoin. A rejoin that
                // cannot bind leaves it stopped; the next resume tries again.
                self.stop.waker.register(cx.waker());
                if !matches!(self.rejoin(), Ok(true)) {
                    return Poll::Pending;
                }
            }
            if let Some(sleep) = self.sleep.as_mut() {
                std::task::ready!(sleep.as_mut().poll(cx));
                self.sleep = None;
            }
            match std::task::ready!(self.sock.poll_accept(cx)) {
                Ok((stream, peer)) => {
                    let Some(slot) = Slot::take(&self.count, self.max_conns) else {
                        // Past the cap: closed unanswered, never in silence. The listener backs off
                        // as for a failing accept (its AcceptBackoff, 5 ms doubling to 250 ms, reset
                        // only by a connection it admits), so what arrives meanwhile waits in the
                        // backlog for a freed slot instead of being closed too, and each connection
                        // closed here is said: one line per backoff window, and counted (each one).
                        drop(stream);
                        self.count.refuse();
                        let full = std::io::Error::other("the listener holds its connection cap");
                        if let Some(d) = self.backoff.next_delay(&full) {
                            tracing::warn!(
                                listen = %self.local,
                                %peer,
                                max_conns = self.max_conns,
                                backoff_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
                                "listen: a connection past the listener's cap was closed \
                                 unanswered; accepting again after the backoff"
                            );
                            self.sleep = Some(Box::pin(tokio::time::sleep(d)));
                        }
                        continue;
                    };
                    self.backoff.reset();
                    // TCP_NODELAY on every accepted connection, as 1.5.5 set it: an answer that leaves in
                    // more than one segment is never held behind the peer's delayed ACK. A socket that
                    // refuses it is served anyway, as 1.5.5 served it.
                    if let Err(e) = stream.set_nodelay(true) {
                        tracing::debug!(error = %e, %peer, "listen: set_nodelay failed; continuing");
                    }
                    if stream.set_nonblocking(true).is_ok() {
                        return Poll::Ready((stream, peer, slot));
                    }
                }
                Err(e) => {
                    if let Some(d) = self.next_delay(&e) {
                        self.sleep = Some(Box::pin(tokio::time::sleep(d)));
                    }
                }
            }
        }
    }

    /// The listener's [`AcceptBackoff`] for a failing accept: `None` = retry now. Each backoff is said
    /// as BUSBAR-9002 (the delay bounds the cadence); the cap's own backoff is said by its refusal.
    fn next_delay(&mut self, e: &std::io::Error) -> Option<Duration> {
        self.backoff.next_delay(e).inspect(|d| busbar_kernel::diag_warn!(busbar_kernel::diagnostics::TLS_ACCEPT_PERSISTENT_FAILURE, listen = %self.local, error = %e, backoff_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX), "listen: accept is failing persistently (fd exhaustion?); backing off"))
    }
}

#[cfg(test)]
#[path = "tests/listen_tests.rs"]
mod tests;

#[cfg(test)]
mod limit_bounds {
    use super::*;

    #[test]
    fn cap_listen_holds_at_its_boundary() {
        assert_eq!(AcceptBackoff::CAP, Duration::from_millis(250));
        let mut backoff = AcceptBackoff::default();
        let emfile = std::io::Error::other("descriptors exhausted");
        let delays: Vec<Duration> = (0..12)
            .map(|_| backoff.next_delay(&emfile).expect("a delay"))
            .collect();
        // 5 ms doubling: the last step below the cap is 160 ms, then the cap itself, never above it. backon
        // doubles in f32, so the step reads 159.999996 ms: read on whole-millisecond ticks (rounded up), as
        // the sequence's own pin (`the_accept_backoff_sequence_is_5ms_doubling_to_a_250ms_cap`) reads it.
        assert_eq!(delays[5].as_nanos().div_ceil(1_000_000), 160);
        assert!(delays[5] > Duration::from_millis(159));
        assert!(delays[5] < AcceptBackoff::CAP);
        assert_eq!(delays[6], AcceptBackoff::CAP, "320 ms is held at the cap");
        assert!(delays.iter().all(|d| *d <= AcceptBackoff::CAP));
        assert!(delays[6..].iter().all(|d| *d == AcceptBackoff::CAP));
    }

    #[test]
    fn default_handshake_timeout_holds_at_its_boundary() {
        assert_eq!(DEFAULT_HANDSHAKE_TIMEOUT, Duration::from_secs(10));
        // The listener's bound when its settings name none is the configuration's own default.
        assert_eq!(
            DEFAULT_HANDSHAKE_TIMEOUT,
            Duration::from_secs(
                busbar_kernel::config::limits::default_tls_handshake_timeout_secs()
            )
        );
        let limits = AcceptLimits::default();
        assert_eq!(limits.handshake_timeout, DEFAULT_HANDSHAKE_TIMEOUT);
    }
}
