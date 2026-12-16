// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The listeners and the upstream dials (RC3-DESIGN §1.1 `carriers.rs`, §1.5): thread-per-core. Each worker is one
//! thread with its own current-thread runtime and its own `SO_REUSEPORT` socket per listener; a connection lives
//! on the worker that accepted it, and every plugin call (`begin`, `ingest`, `emit`, the plane's calls) runs
//! inline on it: no thread hop around a plugin entry. The engine answers each request through [`Exchange`]; an
//! upstream exchange rides an [`Upstream`] (one client session of the same transport). The transport frames.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::net::{SocketAddr, ToSocketAddrs as _};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use busbar_errors::Refusal;
use busbar_plugin_sdk::host_side::vt;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as t;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio_rustls::TlsAcceptor;

use crate::image::Image;
use crate::kinds::{Conn, Event, Flow, Session, Transport, ROLE_CLIENT, ROLE_SERVER};

/// rc1's BOOT_FATAL_ERROR: a listener that cannot be bound or served stops the boot.
const BOOT_FATAL: u16 = 9007;
/// The bytes one read takes from a connection.
const READ: usize = 16 * 1024;
/// The accept backlog of each socket.
const BACKLOG: i32 = 1024;
/// rc1's request body cap (`limits.request_body_max_bytes` default, 32 MiB): a longer body is not kept and its
/// request is answered 413 by the engine.
pub const BODY_MAX: usize = 32 * 1024 * 1024;

/// One request the transport framed, read to its end.
#[derive(Debug, Default)]
pub struct Request {
    pub stream: u64,
    /// The head's records (H_METHOD, H_PATH, H_AUTHORITY?, PAIR*), as the transport wrote them.
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    /// The body passed [`BODY_MAX`]: it was not kept.
    pub over: bool,
    /// The connection's peer address.
    pub peer: Option<std::net::IpAddr>,
    /// The client's leaf TLS certificate DER bytes when mTLS authenticated the connection.
    pub tls_peer_cert: Option<Arc<[u8]>>,
}

/// Where the engine writes one request's answer: the request's stream of the accepted connection.
pub trait Respond {
    /// Frames `pieces` of the answer (see [`Session::emit`]); the bytes go out at the next [`Respond::flush`].
    fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String>;
    /// Whether framed wire bytes are waiting for [`Respond::flush`].
    fn has_pending(&self) -> bool {
        true
    }
    /// Writes what was framed.
    fn flush(&mut self) -> impl Future<Output = Result<(), String>>;
    /// The answer cannot be finished: the connection ends once what was framed is written.
    fn cut(&mut self);
    /// The answer waited `upstream` on an upstream round trip (from the dial to the upstream's head):
    /// `Server-Timing` states busbar's own time without it. Ignored by default.
    fn waited(&mut self, upstream: Duration) {
        let _ = upstream;
    }
    /// The answer's 101 was flushed: the connection now carries the message session the listener's transport
    /// upgraded it to (true), or it carries none (false, the default).
    fn upgrade(&mut self) -> bool {
        false
    }
    /// The caller's next message on an upgraded connection ([`Msg::Gone`] where there is none).
    fn message(&mut self) -> impl Future<Output = Msg> {
        std::future::ready(Msg::Gone)
    }
    /// Core ends the connection itself, for `reason` (CR_*): the transport writes its goodbye (E_CLOSE).
    fn close(&mut self, reason: u32) {
        let _ = reason;
        self.cut();
    }
}

/// What the caller's side of an upgraded connection did, as the relay is told it.
#[derive(Debug, PartialEq, Eq)]
pub enum Msg {
    /// One piece of a message: MSG_TEXT or MSG_BINARY on every piece, MSG_FIN on its last.
    Message { flags: u32, bytes: Vec<u8> },
    /// The caller closed in order.
    Closed,
    /// The caller is gone without closing.
    Gone,
    /// The node drains: the session ends as a restart.
    Draining,
}

/// The engine's side of a request.
pub trait Exchange: Send + Sync + 'static {
    fn serve<R: Respond>(&self, request: &Request, out: &mut R) -> impl Future<Output = ()>;
}

/// What a listener terminates TLS with: the server config's acceptor and the bound its handshake must finish in.
#[derive(Clone)]
pub struct Tls {
    acceptor: TlsAcceptor,
    handshake: Duration,
}

impl Tls {
    /// Terminates TLS with `config`; a handshake past `handshake` is dropped.
    pub fn new(config: Arc<rustls::ServerConfig>, handshake: Duration) -> Self {
        Self {
            acceptor: TlsAcceptor::from(config),
            handshake,
        }
    }
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tls(..)")
    }
}

/// Standard security response headers (`telemetry.response_headers`: HSTS over TLS, `nosniff`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityHeaders {
    /// Pre-formatted `Strict-Transport-Security` value; `None` when disabled.
    pub hsts: Option<Arc<str>>,
    /// Whether to stamp `X-Content-Type-Options: nosniff`.
    pub nosniff: bool,
}

impl Default for SecurityHeaders {
    fn default() -> Self {
        Self {
            hsts: Some(Arc::from("max-age=31536000")),
            nosniff: true,
        }
    }
}

impl SecurityHeaders {
    /// Stamps configured security headers onto one response head without replacing headers already set.
    /// Skips `101 Switching Protocols`; sends `Strict-Transport-Security` only when `tls` is true.
    pub fn stamp(&self, head: &[u8], tls: bool) -> Option<Vec<u8>> {
        let want_hsts = tls && self.hsts.is_some();
        if !want_hsts && !self.nosniff {
            return None;
        }
        let (mut has_hsts, mut has_nosniff) = (false, false);
        for rec in Records::new(head).flatten() {
            if rec.tag == g::H_STATUS && rec.pod::<U32Rec>().is_ok_and(|c| c.value == 101) {
                return None;
            }
            if rec.tag == g::PAIR {
                if let Ok((name, _)) = rec.pair() {
                    has_hsts |= name.eq_ignore_ascii_case("strict-transport-security");
                    has_nosniff |= name.eq_ignore_ascii_case("x-content-type-options");
                }
            }
        }
        let (add_hsts, add_nosniff) = (want_hsts && !has_hsts, self.nosniff && !has_nosniff);
        if !add_hsts && !add_nosniff {
            return None;
        }
        let mut extra = Reply::new();
        if let Some(hsts) = add_hsts.then_some(self.hsts.as_deref()).flatten() {
            let _ = extra.put_pair(g::PAIR, "strict-transport-security", hsts.as_bytes());
        }
        if add_nosniff {
            let _ = extra.put_pair(g::PAIR, "x-content-type-options", b"nosniff");
        }
        let mut out = Vec::with_capacity(head.len() + extra.len());
        out.extend_from_slice(head);
        out.extend_from_slice(extra.as_bytes());
        Some(out)
    }
}

/// A bound listener: one socket per worker on one address, and the transport its sessions begin on.
#[derive(Debug)]
pub struct Listener {
    addr: SocketAddr,
    transport: Arc<Transport>,
    upgrades: Arc<[(String, Arc<Transport>)]>,
    sockets: Vec<std::net::TcpListener>,
    tls: Option<Tls>,
    gate: Arc<Gate>,
    security: SecurityHeaders,
    max_body: usize,
}

impl Listener {
    /// Registers transports that can adopt upgraded connections by `D_UPGRADE_WORD`.
    #[must_use]
    pub fn with_upgrades(mut self, upgrades: Vec<(String, Arc<Transport>)>) -> Self {
        self.upgrades = upgrades.into();
        self
    }

    /// Sets the security response header policy stamped on answers from this listener.
    #[must_use]
    pub fn with_security_headers(mut self, security: SecurityHeaders) -> Self {
        self.security = security;
        self
    }

    /// Sets the per-request/connection body cap (`limits.request_body_max_bytes`, default [`BODY_MAX`]).
    #[must_use]
    pub fn with_max_body(mut self, max_body: usize) -> Self {
        if max_body > 0 {
            self.max_body = max_body;
        }
        self
    }

    /// The address it is bound to.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The connections this listener closed unanswered past its cap, counted each.
    pub fn refused(&self) -> u64 {
        self.gate.refused.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// The workers the data plane runs: one per core.
pub fn workers() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// The one linked transport that declares listener slot `slot` (D_LISTENER_SLOT): exactly one must.
pub fn supplier<'a>(images: &'a [Image], slot: &str) -> Result<&'a Image, Refusal> {
    let mut found = images
        .iter()
        .filter(|image| image.listener_slots().iter().any(|s| &**s == slot));
    match (found.next(), found.next()) {
        (Some(image), None) => Ok(image),
        (None, _) => Err(Refusal::new(
            BOOT_FATAL,
            format!("no linked transport serves the `{slot}` listener"),
        )),
        (Some(_), Some(_)) => Err(Refusal::new(
            BOOT_FATAL,
            format!("more than one linked transport offers the `{slot}` listener"),
        )),
    }
}

/// Binds `text` (`host:port`) once per worker, every socket with `SO_REUSEPORT`, for `transport`'s sessions.
pub fn bind(
    text: &str,
    transport: Arc<Transport>,
    workers: usize,
    tls: Option<Tls>,
) -> Result<Listener, Refusal> {
    let refuse = |why: String| {
        Refusal::new(
            BOOT_FATAL,
            format!("cannot bind listen address '{text}': {why}"),
        )
    };
    let addr = text
        .to_socket_addrs()
        .map_err(|e| refuse(e.to_string()))?
        .next()
        .ok_or_else(|| refuse("it names no address".into()))?;
    // Without SO_REUSEPORT a second socket on the address is refused: one socket, one worker.
    let count = if cfg!(unix) { workers.max(1) } else { 1 };
    let mut sockets = Vec::with_capacity(count);
    let mut addr = addr;
    for _ in 0..count {
        let bound = socket(addr).map_err(|e| refuse(e.to_string()))?;
        // Port 0 is the kernel's choice: every later socket joins the port the first one got.
        addr = bound.local_addr().map_err(|e| refuse(e.to_string()))?;
        sockets.push(bound);
    }
    Ok(Listener {
        addr,
        transport,
        upgrades: Arc::from([]),
        sockets,
        tls,
        gate: Arc::new(Gate::default()),
        security: SecurityHeaders::default(),
        max_body: BODY_MAX,
    })
}

fn socket(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// The serving workers.
#[derive(Debug)]
pub struct Running {
    accept_stop: Option<watch::Sender<bool>>,
    listeners_open: Option<Arc<std::sync::atomic::AtomicUsize>>,
    stop: watch::Sender<bool>,
    threads: Vec<JoinHandle<()>>,
}

impl Running {
    /// Phase 1 of shutdown: closes all listening sockets and waits for accept loops to exit.
    pub fn stop_accepting(&mut self) {
        if let Some(accept_stop) = self.accept_stop.take() {
            let _ = accept_stop.send(true);
            if let Some(open) = self.listeners_open.take() {
                let deadline = Instant::now() + Duration::from_secs(5);
                while open.load(std::sync::atomic::Ordering::Acquire) > 0
                    && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }

    /// Stops every worker: closes all listening sockets first, then drains open sessions/requests.
    pub fn stop(mut self) {
        self.stop_accepting();
        let _ = self.stop.send(true);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

type Upgrades = Arc<[(String, Arc<Transport>)]>;
type Share = Vec<(
    std::net::TcpListener,
    Arc<Transport>,
    Upgrades,
    Option<Tls>,
    Arc<Gate>,
    SecurityHeaders,
    usize,
)>;

/// Starts the workers: worker `n` serves socket `n` of every listener.
pub fn serve<E: Exchange>(listeners: Vec<Listener>, exchange: Arc<E>) -> Result<Running, Refusal> {
    let workers = listeners.iter().map(|l| l.sockets.len()).max().unwrap_or(0);
    let mut shares: Vec<Share> = std::iter::repeat_with(Vec::new).take(workers).collect();
    for listener in listeners {
        for (socket, share) in listener.sockets.into_iter().zip(shares.iter_mut()) {
            share.push((
                socket,
                Arc::clone(&listener.transport),
                Arc::clone(&listener.upgrades),
                listener.tls.clone(),
                Arc::clone(&listener.gate),
                listener.security.clone(),
                listener.max_body,
            ));
        }
    }
    let (accept_stop, accept_stopped) = watch::channel(false);
    let (stop, stopped) = watch::channel(false);
    let listeners_open = Arc::new(std::sync::atomic::AtomicUsize::new(workers));
    let mut threads = Vec::with_capacity(workers);
    for (n, share) in shares.into_iter().enumerate() {
        let (exchange, accept_stopped, stopped, open) = (
            Arc::clone(&exchange),
            accept_stopped.clone(),
            stopped.clone(),
            Arc::clone(&listeners_open),
        );
        let thread = std::thread::Builder::new()
            .name(format!("busbar-worker-{n}"))
            .spawn(move || worker(share, exchange, accept_stopped, stopped, open))
            .map_err(|e| Refusal::new(BOOT_FATAL, format!("cannot start a worker: {e}")))?;
        threads.push(thread);
    }
    Ok(Running {
        accept_stop: Some(accept_stop),
        listeners_open: Some(listeners_open),
        stop,
        threads,
    })
}

/// A background task the node runs off the data path (the health probers): one thread `name` with its own
/// current-thread runtime, every future `tasks` makes there run on it until the stop.
pub fn background<F>(name: &str, tasks: F) -> Result<Running, Refusal>
where
    F: FnOnce() -> Vec<std::pin::Pin<Box<dyn Future<Output = ()>>>> + Send + 'static,
{
    let (stop, mut stopped) = watch::channel(false);
    let thread = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let Ok(runtime) = crate::rt::current_thread() else {
                return;
            };
            let local = tokio::task::LocalSet::new();
            local.block_on(&runtime, async move {
                for task in tasks() {
                    tokio::task::spawn_local(task);
                }
                let _ = stopped.wait_for(|stop| *stop).await;
            });
        })
        .map_err(|e| Refusal::new(BOOT_FATAL, format!("cannot start {name}: {e}")))?;
    Ok(Running {
        accept_stop: None,
        listeners_open: None,
        stop,
        threads: vec![thread],
    })
}

/// `task` run to its end on a runtime of its own, before anything is served (boot's one-off store reads).
pub fn complete<T>(task: impl Future<Output = T>) -> Result<T, Refusal> {
    let runtime = crate::rt::current_thread()
        .map_err(|e| Refusal::new(BOOT_FATAL, format!("cannot start a boot runtime: {e}")))?;
    Ok(runtime.block_on(task))
}

/// Waits `due` on the running task's runtime.
pub async fn sleep(due: Duration) {
    tokio::time::sleep(due).await;
}

/// `task`'s output, unless `due` passes first (the task is then dropped).
pub async fn within<T>(due: Duration, task: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(due, task).await.ok()
}

struct ConnGuard {
    active: Rc<Cell<usize>>,
    drained: Rc<tokio::sync::Notify>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let next = self.active.get().saturating_sub(1);
        self.active.set(next);
        if next == 0 {
            self.drained.notify_waiters();
        }
    }
}

/// One worker: its runtime, its sockets, until the stop, draining open connections cleanly.
fn worker<E: Exchange>(
    share: Share,
    exchange: Arc<E>,
    mut accept_stopped: watch::Receiver<bool>,
    mut stopped: watch::Receiver<bool>,
    listeners_open: Arc<std::sync::atomic::AtomicUsize>,
) {
    let Ok(runtime) = crate::rt::current_thread() else {
        listeners_open.fetch_sub(1, std::sync::atomic::Ordering::Release);
        return;
    };
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let active = Rc::new(Cell::new(0usize));
        let drained = Rc::new(tokio::sync::Notify::new());
        let mut accept_handles = Vec::with_capacity(share.len());
        for (socket, transport, upgrades, tls, gate, security, max_body) in share {
            if let Ok(listener) = TcpListener::from_std(socket) {
                let door = Door {
                    transport,
                    upgrades,
                    tls,
                    gate,
                    security,
                    max_body,
                };
                accept_handles.push(tokio::task::spawn_local(accept(
                    listener,
                    door,
                    Arc::clone(&exchange),
                    accept_stopped.clone(),
                    stopped.clone(),
                    Rc::clone(&active),
                    Rc::clone(&drained),
                )));
            }
        }
        let _ = accept_stopped.wait_for(|stop| *stop).await;
        for handle in accept_handles {
            handle.abort();
            let _ = handle.await;
        }
        listeners_open.fetch_sub(1, std::sync::atomic::Ordering::Release);
        let _ = stopped.wait_for(|stop| *stop).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while active.get() > 0 {
            if tokio::time::timeout_at(deadline, drained.notified())
                .await
                .is_err()
            {
                break;
            }
        }
    });
}

async fn accept<E: Exchange>(
    listener: TcpListener,
    door: Door,
    exchange: Arc<E>,
    mut accept_stopped: watch::Receiver<bool>,
    stopped: watch::Receiver<bool>,
    active: Rc<Cell<usize>>,
    drained: Rc<tokio::sync::Notify>,
) {
    let mut backoff = Duration::ZERO;
    loop {
        let accepted = tokio::select! {
            biased;
            _ = accept_stopped.wait_for(|s| *s) => return,
            res = listener.accept() => res,
        };
        match accepted {
            Ok((stream, peer)) => {
                let Some(slot) = Slot::take(&door.gate) else {
                    drop(stream);
                    door.gate
                        .refused
                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    backoff = (backoff * 2).clamp(BACKOFF_FIRST, BACKOFF_CAP);
                    let at = listener
                        .local_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_default();
                    eprintln!(
                        " WARN busbar: listen: a connection past the listener's cap was closed unanswered; accepting again after the backoff listen={at} peer={peer} max_conns={} backoff_ms={}",
                        door.gate.max,
                        backoff.as_millis()
                    );
                    tokio::time::sleep(backoff).await;
                    continue;
                };
                backoff = Duration::ZERO;
                active.set(active.get() + 1);
                let guard = ConnGuard {
                    active: Rc::clone(&active),
                    drained: Rc::clone(&drained),
                };
                tokio::task::spawn_local(conn(
                    stream,
                    peer,
                    (
                        Arc::clone(&door.transport),
                        Arc::clone(&door.upgrades),
                        door.tls.clone(),
                        door.security.clone(),
                        door.max_body,
                    ),
                    (slot, guard),
                    Arc::clone(&exchange),
                    stopped.clone(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {}
            Err(_) => {
                backoff = (backoff * 2).clamp(BACKOFF_FIRST, BACKOFF_CAP);
                tokio::time::sleep(backoff).await;
            }
        }
    }
}

/// What one accept loop serves: the transport its sessions begin on, its upgrades, TLS, and connection gate.
struct Door {
    transport: Arc<Transport>,
    upgrades: Upgrades,
    tls: Option<Tls>,
    gate: Arc<Gate>,
    security: SecurityHeaders,
    max_body: usize,
}

/// rc1's accept-error backoff: 5 ms doubling to 250 ms.
const BACKOFF_FIRST: Duration = Duration::from_millis(5);
const BACKOFF_CAP: Duration = Duration::from_millis(250);

/// The connections one listener holds at once: the descriptors this process may open, less those it holds, halved
/// (each connection may hold one upstream socket while proxied); no cap where the limit cannot be read.
#[derive(Debug)]
struct Gate {
    live: std::sync::atomic::AtomicUsize,
    /// The connections closed past the cap, counted each.
    refused: std::sync::atomic::AtomicU64,
    max: usize,
}

impl Default for Gate {
    fn default() -> Self {
        let read = || -> Option<usize> {
            let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
            let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
            let soft: usize = line.split_whitespace().nth(3)?.parse().ok()?;
            let open = std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count);
            Some((soft.saturating_sub(open) / 2).max(1))
        };
        Self {
            live: std::sync::atomic::AtomicUsize::new(0),
            refused: std::sync::atomic::AtomicU64::new(0),
            max: read().unwrap_or(usize::MAX),
        }
    }
}

/// One held connection: the gate's count, released when it ends.
struct Slot(Arc<Gate>);

impl Slot {
    fn take(gate: &Arc<Gate>) -> Option<Self> {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        gate.live
            .fetch_update(AcqRel, Acquire, |n| (n < gate.max).then_some(n + 1))
            .ok()
            .map(|_| Self(Arc::clone(gate)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0
            .live
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The requests of one connection: those being read, and those read to their end, in order.
/// Keeps one spare `Request` to recycle `head` and `body` allocations across keep-alive requests.
#[derive(Default)]
struct Inbox {
    open: Vec<Request>,
    open_body_bytes: usize,
    held_body_bytes: Rc<Cell<usize>>,
    done: VecDeque<Request>,
    resets: Vec<u64>,
    credits: Vec<(u64, u64)>,
    peer: Option<std::net::IpAddr>,
    peer_cert: Option<Arc<[u8]>>,
    spare: Option<Request>,
    max_body: usize,
}

impl Inbox {
    fn release_held(&self, len: usize) {
        self.held_body_bytes
            .set(self.held_body_bytes.get().saturating_sub(len));
    }

    fn recycle(&mut self, mut request: Request) {
        if self.spare.is_none()
            && request.head.capacity() <= 8 * 1024
            && request.body.capacity() <= 64 * 1024
        {
            request.head.clear();
            request.body.clear();
            request.over = false;
            self.spare = Some(request);
        }
    }

    fn take(&mut self, event: Event<'_>) {
        match event {
            Event::Head { stream, end, head } => {
                let mut request = self.spare.take().unwrap_or_default();
                request.stream = stream;
                request.head.clear();
                request.head.extend_from_slice(head.rest());
                request.body.clear();
                request.over = false;
                request.peer = self.peer;
                request.tls_peer_cert.clone_from(&self.peer_cert);
                if end {
                    self.done.push_back(request);
                } else {
                    self.open.push(request);
                }
            }
            Event::Body { stream, bytes, .. } => {
                if !bytes.is_empty() {
                    let credit = bytes.len() as u64;
                    if let Some((_, existing)) =
                        self.credits.last_mut().filter(|(s, _)| *s == stream)
                    {
                        *existing = existing.saturating_add(credit);
                    } else {
                        self.credits.push((stream, credit));
                    }
                }
                let cap = if self.max_body > 0 {
                    self.max_body
                } else {
                    BODY_MAX
                };
                if let Some(request) = self.open.iter_mut().find(|r| r.stream == stream) {
                    let total_body = self
                        .open_body_bytes
                        .saturating_add(self.held_body_bytes.get());
                    if request.over
                        || request.body.len().saturating_add(bytes.len()) > cap
                        || total_body.saturating_add(bytes.len()) > cap
                    {
                        self.open_body_bytes =
                            self.open_body_bytes.saturating_sub(request.body.len());
                        request.over = true;
                        request.body = Vec::new();
                    } else {
                        request.body.extend_from_slice(bytes);
                        self.open_body_bytes = self.open_body_bytes.saturating_add(bytes.len());
                    }
                }
            }
            Event::End(stream) => {
                if let Some(at) = self.open.iter().position(|r| r.stream == stream) {
                    let req = self.open.swap_remove(at);
                    let len = req.body.len();
                    self.open_body_bytes = self.open_body_bytes.saturating_sub(len);
                    self.held_body_bytes
                        .set(self.held_body_bytes.get().saturating_add(len));
                    self.done.push_back(req);
                }
            }
            Event::Reset(stream) => {
                self.open.retain(|r| {
                    if r.stream == stream {
                        self.open_body_bytes = self.open_body_bytes.saturating_sub(r.body.len());
                        false
                    } else {
                        true
                    }
                });
                let held = &self.held_body_bytes;
                self.done.retain(|r| {
                    if r.stream == stream {
                        held.set(held.get().saturating_sub(r.body.len()));
                        false
                    } else {
                        true
                    }
                });
                self.resets.push(stream);
            }
            Event::Trailers { .. } | Event::Opened(_) | Event::Upgrade(_) | Event::Leftover(_) => {}
        }
    }
}

fn take_ws_event(
    event: Event<'_>,
    queue: &mut VecDeque<Msg>,
    ws_closed: &mut bool,
    ws_gone: &mut bool,
) {
    match event {
        Event::Body { flags, bytes, .. } => queue.push_back(Msg::Message {
            flags,
            bytes: bytes.to_vec(),
        }),
        Event::End(_) => *ws_closed = true,
        Event::Reset(_) => *ws_gone = true,
        _ => {}
    }
}

/// One request's answer on an accepted connection.
struct Answer<'c, S> {
    tcp: &'c mut S,
    session: &'c mut Session,
    stream: u64,
    out: &'c mut Vec<u8>,
    close: bool,
    wake: Option<u64>,
    upgrades: &'c [(String, Arc<Transport>)],
    req_head: &'c [u8],
    peer: &'c str,
    local: &'c str,
    alpn: &'c str,
    tls: bool,
    security: &'c SecurityHeaders,
    stopped: &'c mut watch::Receiver<bool>,
    sleep: &'c mut Timer,
    upgraded: bool,
    msg_queue: VecDeque<Msg>,
    msg_input: Vec<u8>,
    msg_chunk: Vec<u8>,
    ws_closed: bool,
    ws_gone: bool,
}

/// Feeds `buf` (buffered in `input` across partial frames) to `step`, which returns bytes consumed.
fn feed_chunks<E>(
    input: &mut Vec<u8>,
    buf: &[u8],
    mut step: impl FnMut(&[u8]) -> Result<usize, E>,
) -> Result<(), E> {
    let mut off = 0usize;
    if !input.is_empty() {
        input.extend_from_slice(buf);
        off = buf.len();
    }
    loop {
        let slice = if input.is_empty() {
            buf.get(off..).unwrap_or_default()
        } else {
            input.as_slice()
        };
        if slice.is_empty() {
            return Ok(());
        }
        let taken = step(slice)?.min(slice.len());
        if input.is_empty() {
            off += taken;
        } else if taken == input.len() {
            input.clear();
        } else {
            input.drain(..taken);
        }
        if taken == 0 {
            if input.is_empty() && off < buf.len() {
                input.extend_from_slice(buf.get(off..).unwrap_or_default());
            }
            return Ok(());
        }
    }
}

impl<S> Answer<'_, S> {
    fn next_msg(&mut self) -> Option<Msg> {
        if let Some(m) = self.msg_queue.pop_front() {
            return Some(m);
        }
        if self.ws_closed {
            return Some(Msg::Closed);
        }
        if self.ws_gone {
            return Some(Msg::Gone);
        }
        None
    }

    fn ingest_ws_chunk(&mut self, n: usize) {
        let buf = self.msg_chunk.get(..n).unwrap_or_default();
        let (session, out, wake, queue, ws_closed, ws_gone) = (
            &mut *self.session,
            &mut *self.out,
            &mut self.wake,
            &mut self.msg_queue,
            &mut self.ws_closed,
            &mut self.ws_gone,
        );
        if feed_chunks(&mut self.msg_input, buf, |slice| {
            let flow = session.ingest(slice, out, &mut |ev| {
                take_ws_event(ev, queue, ws_closed, ws_gone);
            })?;
            *wake = sooner(*wake, flow.wake);
            *ws_gone |= flow.close;
            Ok::<usize, String>(flow.taken)
        })
        .is_err()
        {
            *ws_gone = true;
        }
    }
}

/// Stamps security response headers onto `parts[0]` when `pieces` includes `E_HEAD`, calling `f` with the slice.
fn with_stamped_head<T>(
    security: &SecurityHeaders,
    tls: bool,
    pieces: u32,
    parts: &[&[u8]],
    f: impl FnOnce(&[&[u8]]) -> T,
) -> T {
    let stamped = (pieces & t::E_HEAD != 0)
        .then(|| parts.first().and_then(|h| security.stamp(h, tls)))
        .flatten();
    if let Some(head) = stamped.as_deref() {
        let mut adjusted = Vec::with_capacity(parts.len());
        adjusted.push(head);
        adjusted.extend_from_slice(&parts[1..]);
        f(&adjusted)
    } else {
        f(parts)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Respond for Answer<'_, S> {
    fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let (mut up_proto, mut leftover) = (None::<String>, Vec::new());
        let flow = with_stamped_head(self.security, self.tls, pieces, parts, |effective| {
            self.session.emit(
                self.stream,
                pieces,
                arg,
                effective,
                self.out,
                &mut |ev| match ev {
                    Event::Upgrade(proto) => up_proto = Some(proto.to_owned()),
                    Event::Leftover(bytes) => leftover.extend_from_slice(bytes),
                    _ => {}
                },
            )
        })?;
        self.close |= flow.close;
        self.wake = sooner(self.wake, flow.wake);
        if let Some(proto) = up_proto {
            let Some((_, tr)) = self
                .upgrades
                .iter()
                .find(|(w, _)| w.eq_ignore_ascii_case(&proto))
            else {
                return Err(format!("no transport serves upgrade protocol `{proto}`"));
            };
            let resp_head = if pieces & t::E_HEAD != 0 {
                parts.first().copied().unwrap_or_default()
            } else {
                &[]
            };
            let mut adopted_head = Vec::with_capacity(self.req_head.len() + resp_head.len());
            adopted_head.extend_from_slice(self.req_head);
            adopted_head.extend_from_slice(resp_head);
            let conn = Conn {
                role: ROLE_SERVER,
                flags: t::CONN_UPGRADED,
                peer: self.peer,
                local: self.local,
                alpn: self.alpn,
                head: &adopted_head,
                leftover: &leftover,
                ..Conn::default()
            };
            let (mut q, mut closed, mut gone) = (VecDeque::new(), false, false);
            let (ws_session, ws_flow) = Session::begin(tr, &conn, self.out, &mut |ev| {
                take_ws_event(ev, &mut q, &mut closed, &mut gone);
            })?;
            *self.session = ws_session;
            self.stream = 1;
            self.upgraded = true;
            self.close = true;
            self.wake = sooner(self.wake, ws_flow.wake);
            self.msg_queue.extend(q);
            self.ws_closed |= closed;
            self.ws_gone |= gone;
        }
        Ok(())
    }

    fn has_pending(&self) -> bool {
        !self.out.is_empty()
    }

    async fn flush(&mut self) -> Result<(), String> {
        write(&mut *self.tcp, &mut *self.out).await
    }

    fn cut(&mut self) {
        self.close = true;
    }

    fn upgrade(&mut self) -> bool {
        self.upgraded
    }

    async fn message(&mut self) -> Msg {
        if !self.upgraded {
            return Msg::Gone;
        }
        if let Some(m) = self.next_msg() {
            return m;
        }
        if write(&mut *self.tcp, &mut *self.out).await.is_err() {
            self.ws_gone = true;
            return Msg::Gone;
        }
        if self.msg_chunk.is_empty() {
            self.msg_chunk.resize(READ, 0);
        }
        loop {
            if *self.stopped.borrow() {
                return Msg::Draining;
            }
            let read = tokio::select! {
                biased;
                _ = self.stopped.changed() => {
                    if *self.stopped.borrow() {
                        return Msg::Draining;
                    }
                    continue;
                }
                res = read_or_wake(&mut *self.tcp, &mut self.msg_chunk, self.wake, self.sleep) => res,
            };
            let Some(read) = read else {
                self.wake = None;
                let flow = self.session.timer(self.out, &mut |ev| {
                    take_ws_event(
                        ev,
                        &mut self.msg_queue,
                        &mut self.ws_closed,
                        &mut self.ws_gone,
                    );
                });
                let _ = write(&mut *self.tcp, &mut *self.out).await;
                match flow {
                    Ok(f) => {
                        self.wake = f.wake;
                        self.ws_gone |= f.close;
                    }
                    Err(_) => self.ws_gone = true,
                }
                if let Some(m) = self.next_msg() {
                    return m;
                }
                continue;
            };
            let Ok(n) = read else {
                self.ws_gone = true;
                return Msg::Gone;
            };
            if n == 0 {
                let _ = self.session.ingest(&[], self.out, &mut |ev| {
                    take_ws_event(
                        ev,
                        &mut self.msg_queue,
                        &mut self.ws_closed,
                        &mut self.ws_gone,
                    );
                });
                let _ = write(&mut *self.tcp, &mut *self.out).await;
                return self.next_msg().unwrap_or(Msg::Gone);
            }
            self.ingest_ws_chunk(n);
            if write(&mut *self.tcp, &mut *self.out).await.is_err() {
                self.ws_gone = true;
                return Msg::Gone;
            }
            if let Some(m) = self.next_msg() {
                return m;
            }
        }
    }

    fn close(&mut self, reason: u32) {
        if self.upgraded {
            let _ = self
                .session
                .emit(0, t::E_CLOSE, reason, &[], self.out, &mut |_| {});
        }
        self.close = true;
    }
}

async fn write<S: AsyncWrite + Unpin + ?Sized>(
    tcp: &mut S,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    struct Cursor<'a>(&'a mut Vec<u8>, usize);
    impl Drop for Cursor<'_> {
        fn drop(&mut self) {
            if self.1 >= self.0.len() {
                self.0.clear();
            } else if self.1 > 0 {
                self.0.drain(..self.1);
            }
        }
    }
    let mut c = Cursor(out, 0);
    while c.1 < c.0.len() {
        let n = tcp
            .write(&c.0[c.1..])
            .await
            .map_err(|e| format!("write: {e}"))?;
        if n == 0 {
            return Err("write: zero bytes".into());
        }
        c.1 += n;
    }
    if c.1 > 0 {
        tcp.flush().await.map_err(|e| format!("flush: {e}"))?;
    }
    Ok(())
}

fn alpn_str(raw: Option<&[u8]>, fallback: &str) -> String {
    raw.and_then(|p| std::str::from_utf8(p).ok())
        .unwrap_or(fallback)
        .to_owned()
}

/// A failed server handshake's close: follows tokio-rustls's alert with a FIN and discards the
/// peer's remaining bytes until EOF (bounded by the listener's handshake timeout), avoiding a
/// TCP RST that races ahead of the fatal alert.
async fn linger(mut carrier: TcpStream) {
    if carrier.shutdown().await.is_ok() {
        let _ = tokio::io::copy(&mut carrier, &mut tokio::io::sink()).await;
    }
}

/// Server TLS stream wrapper that flushes control records rustls queues during reads
/// (`no_renegotiation` warnings, `KeyUpdate` answers, and fatal alerts).
struct TlsConn(tokio_rustls::server::TlsStream<TcpStream>);

impl AsyncRead for TlsConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let read = Pin::new(&mut self.0).poll_read(cx, buf);
        busbar_crypto::tls::write_progress::queue_key_update_answer(&mut **self.0.get_mut().1);
        if !self.0.get_ref().1.wants_write() {
            return read;
        }
        match (read, Pin::new(&mut self.0).poll_flush(cx)) {
            (Poll::Pending, Poll::Ready(Err(err))) => Poll::Ready(Err(err)),
            (read, _) => read,
        }
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// One accepted connection: secured first when its listener terminates TLS (a handshake that fails, or does not
/// finish within the bound, ends the connection before any byte reaches the transport), then served.
async fn conn<E: Exchange>(
    tcp: TcpStream,
    peer: SocketAddr,
    (transport, upgrades, tls, security, max_body): (
        Arc<Transport>,
        Upgrades,
        Option<Tls>,
        SecurityHeaders,
        usize,
    ),
    (_slot, _guard): (Slot, ConnGuard),
    exchange: Arc<E>,
    stopped: watch::Receiver<bool>,
) {
    let _ = tcp.set_nodelay(true);
    let local = tcp.local_addr().map(|a| a.to_string()).unwrap_or_default();
    let meta = |peer_cert, alpn, is_tls| ServeConnMeta {
        peer,
        peer_cert,
        local: &local,
        alpn,
        is_tls,
        security: &security,
        max_body,
    };
    let Some(tls) = tls else {
        return serve_conn(
            tcp,
            meta(None, "", false),
            (transport, upgrades),
            exchange,
            stopped,
        )
        .await;
    };
    let accepted = tokio::time::timeout(tls.handshake, async {
        match tls.acceptor.accept(tcp).into_fallible().await {
            Ok(stream) => Ok(stream),
            Err((err, carrier)) => {
                linger(carrier).await;
                Err(err)
            }
        }
    })
    .await;
    if let Ok(Ok(secured)) = accepted {
        let alpn = alpn_str(secured.get_ref().1.alpn_protocol(), "");
        let peer_cert = secured
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| Arc::<[u8]>::from(c.as_ref()));
        serve_conn(
            TlsConn(secured),
            meta(peer_cert, &alpn, true),
            (transport, upgrades),
            exchange,
            stopped,
        )
        .await;
    }
}

/// Per-connection metadata passed from `accept` into `serve_conn`.
struct ServeConnMeta<'a> {
    peer: SocketAddr,
    peer_cert: Option<Arc<[u8]>>,
    local: &'a str,
    alpn: &'a str,
    is_tls: bool,
    security: &'a SecurityHeaders,
    max_body: usize,
}

/// One connection's bytes: its session begins, then every read is ingested and every request it frames answered.
async fn serve_conn<E: Exchange, S: AsyncRead + AsyncWrite + Unpin>(
    mut tcp: S,
    meta_in: ServeConnMeta<'_>,
    (transport, upgrades): (Arc<Transport>, Upgrades),
    exchange: Arc<E>,
    mut stopped: watch::Receiver<bool>,
) {
    let ServeConnMeta {
        peer,
        peer_cert,
        local,
        alpn,
        is_tls,
        security,
        max_body,
    } = meta_in;
    let (mut out, mut inbox) = (
        Vec::with_capacity(2048),
        Inbox {
            peer: Some(peer.ip()),
            peer_cert,
            max_body,
            ..Inbox::default()
        },
    );
    let peer_text = peer.to_string();
    let conn = Conn {
        role: ROLE_SERVER,
        peer: &peer_text,
        local,
        alpn,
        ..Conn::default()
    };
    let (mut session, flow) =
        match Session::begin(&transport, &conn, &mut out, &mut |e| inbox.take(e)) {
            Ok(begun) => begun,
            Err(e) => return warn("session", &e),
        };
    if alpn == "h2" {
        serve_conn_h2(
            tcp,
            (session, out, inbox, flow, None),
            (is_tls, security.clone()),
            exchange,
            stopped,
        )
        .await;
        return;
    }
    let mut sleep = new_timer();
    let meta = (
        &*upgrades,
        peer_text.as_str(),
        local,
        alpn,
        is_tls,
        security,
    );
    let Some(mut wake) = settle(
        (&mut tcp, &mut session, &mut out),
        (&mut inbox, &*exchange, &mut stopped, &mut sleep),
        meta,
        flow,
    )
    .await
    else {
        return;
    };
    let (mut input, mut chunk, mut first_read) = (Vec::new(), vec![0u8; READ], true);
    loop {
        if *stopped.borrow() {
            return;
        }
        let read = tokio::select! {
            biased;
            _ = stopped.wait_for(|s| *s) => return,
            res = read_or_wake(&mut tcp, &mut chunk, wake, &mut sleep) => res,
        };
        let Some(read) = read else {
            let flow = match session.timer(&mut out, &mut |e| inbox.take(e)) {
                Ok(flow) => flow,
                Err(e) => return warn("timer", &e),
            };
            let Some(next) = settle(
                (&mut tcp, &mut session, &mut out),
                (&mut inbox, &*exchange, &mut stopped, &mut sleep),
                meta,
                flow,
            )
            .await
            else {
                return;
            };
            wake = next;
            continue;
        };
        let Ok(n) = read else {
            return;
        };
        if n == 0 {
            let _ = session.ingest(&[], &mut out, &mut |_| {});
            let _ = write(&mut tcp, &mut out).await;
            return;
        }
        if first_read {
            first_read = false;
            if !is_tls && chunk.get(..n).is_some_and(|b| b.starts_with(H2_PREFACE)) {
                serve_conn_h2(
                    tcp,
                    (session, out, inbox, Flow::default(), Some(&chunk[..n])),
                    (is_tls, security.clone()),
                    exchange,
                    stopped,
                )
                .await;
                return;
            }
        }
        let mut off = 0usize;
        if !input.is_empty() {
            input.extend_from_slice(chunk.get(..n).unwrap_or_default());
            off = n;
        }
        loop {
            let slice = if input.is_empty() {
                chunk.get(off..n).unwrap_or_default()
            } else {
                &input
            };
            if slice.is_empty() {
                break;
            }
            let flow = match session.ingest(slice, &mut out, &mut |e| inbox.take(e)) {
                Ok(flow) => flow,
                Err(e) => return warn("ingest", &e),
            };
            let taken = flow.taken.min(slice.len());
            if input.is_empty() {
                off += taken;
            } else if taken == input.len() {
                input.clear();
            } else {
                input.drain(..taken);
            }
            let Some(next) = settle(
                (&mut tcp, &mut session, &mut out),
                (&mut inbox, &*exchange, &mut stopped, &mut sleep),
                meta,
                flow,
            )
            .await
            else {
                return;
            };
            wake = next;
            if taken == 0 {
                if input.is_empty() && off < n {
                    input.extend_from_slice(chunk.get(off..n).unwrap_or_default());
                }
                break;
            }
        }
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_MAX_CONCURRENT: usize = 256;

struct H2Shared {
    session: Session,
    out: Vec<u8>,
    close: bool,
    wake: Option<u64>,
    taken_gen: u64,
    flushed_gen: u64,
    write_err: bool,
    reset_streams: std::collections::HashSet<u64>,
}

impl H2Shared {
    fn drain_credits(&mut self, inbox: &mut Inbox) {
        for (stream, credit) in inbox.credits.drain(..) {
            self.session.consumed(stream, credit, &mut self.out);
        }
    }
    fn note(&mut self, flow: Flow) {
        self.close |= flow.close;
        self.wake = sooner(self.wake, flow.wake);
    }
}

struct H2Drop<F: FnMut()>(F);
impl<F: FnMut()> Drop for H2Drop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

struct H2Answer {
    shared: Rc<RefCell<H2Shared>>,
    stream: u64,
    tls: bool,
    security: SecurityHeaders,
    flush_notify: Rc<Notify>,
    flushed_notify: Rc<Notify>,
}

impl Respond for H2Answer {
    fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let has_out = with_stamped_head(&self.security, self.tls, pieces, parts, |effective| {
            let st = &mut *self.shared.borrow_mut();
            if st.write_err || st.reset_streams.contains(&self.stream) {
                return Err("connection closed".to_owned());
            }
            let flow = st.session.emit(
                self.stream,
                pieces,
                arg,
                effective,
                &mut st.out,
                &mut |_| {},
            )?;
            st.note(flow);
            Ok(!st.out.is_empty())
        })?;
        if has_out {
            self.flush_notify.notify_one();
        }
        Ok(())
    }

    fn has_pending(&self) -> bool {
        !self.shared.borrow().out.is_empty()
    }

    async fn flush(&mut self) -> Result<(), String> {
        let target = {
            let st = self.shared.borrow();
            if st.write_err || st.reset_streams.contains(&self.stream) {
                return Err("connection closed".to_owned());
            }
            st.taken_gen.saturating_add(u64::from(!st.out.is_empty()))
        };
        loop {
            let wait = self.flushed_notify.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            {
                let st = self.shared.borrow();
                if st.write_err || st.reset_streams.contains(&self.stream) {
                    return Err("connection closed".into());
                }
                if st.flushed_gen >= target {
                    return Ok(());
                }
            }
            self.flush_notify.notify_one();
            wait.await;
        }
    }

    fn cut(&mut self) {
        self.shared.borrow_mut().close = true;
        self.flush_notify.notify_one();
    }
}

/// Concurrent HTTP/2 connection driver on the worker's `LocalSet`: each completed stream runs in its own
/// local task while the driver continuously ingests peer frames and flushes outbound bytes without head-of-line stalls.
async fn serve_conn_h2<E: Exchange, S: AsyncRead + AsyncWrite + Unpin>(
    tcp: S,
    (session, out, mut inbox, flow, initial): (Session, Vec<u8>, Inbox, Flow, Option<&[u8]>),
    (is_tls, security): (bool, SecurityHeaders),
    exchange: Arc<E>,
    mut stopped: watch::Receiver<bool>,
) {
    let (mut rd, mut wr) = tokio::io::split(tcp);
    let shared = Rc::new(RefCell::new(H2Shared {
        session,
        out,
        close: flow.close,
        wake: flow.wake,
        taken_gen: 0,
        flushed_gen: 0,
        write_err: false,
        reset_streams: std::collections::HashSet::new(),
    }));
    let (flush_notify, flushed_notify, done_notify) = (
        Rc::new(Notify::new()),
        Rc::new(Notify::new()),
        Rc::new(Notify::new()),
    );
    let active_tasks: Rc<RefCell<std::collections::HashSet<u64>>> =
        Rc::new(RefCell::new(std::collections::HashSet::new()));
    let _close_guard = H2Drop({
        let (s, f) = (Rc::clone(&shared), Rc::clone(&flushed_notify));
        move || {
            s.borrow_mut().write_err = true;
            f.notify_waiters();
        }
    });
    let mark_resets = |inbox: &mut Inbox| {
        if inbox.resets.is_empty() {
            return;
        }
        {
            let mut st = shared.borrow_mut();
            let tasks = active_tasks.borrow();
            for stream in inbox.resets.drain(..) {
                inbox.done.retain(|req| {
                    let drop_it = req.stream == stream;
                    if drop_it {
                        let held = inbox.held_body_bytes.get().saturating_sub(req.body.len());
                        inbox.held_body_bytes.set(held);
                    }
                    !drop_it
                });
                if tasks.contains(&stream) {
                    st.reset_streams.insert(stream);
                }
            }
        }
        flushed_notify.notify_waiters();
    };
    let (mut input, mut chunk, mut sleep, mut rd_eof, mut draining) =
        (Vec::new(), vec![0u8; READ], new_timer(), false, false);
    let spawn_ready = |inbox: &mut Inbox, draining: bool| {
        mark_resets(inbox);
        if draining {
            return;
        }
        while active_tasks.borrow().len() < H2_MAX_CONCURRENT {
            let Some(request) = inbox.done.pop_front() else {
                break;
            };
            let stream = request.stream;
            let body_len = request.body.len();
            let (t_drop, d, ex, s_drop, held) = (
                Rc::clone(&active_tasks),
                Rc::clone(&done_notify),
                Arc::clone(&exchange),
                Rc::clone(&shared),
                Rc::clone(&inbox.held_body_bytes),
            );
            let mut answer = H2Answer {
                shared: Rc::clone(&shared),
                stream,
                tls: is_tls,
                security: security.clone(),
                flush_notify: Rc::clone(&flush_notify),
                flushed_notify: Rc::clone(&flushed_notify),
            };
            let guard = H2Drop(move || {
                s_drop.borrow_mut().reset_streams.remove(&stream);
                t_drop.borrow_mut().remove(&stream);
                held.set(held.get().saturating_sub(body_len));
                d.notify_one();
            });
            active_tasks.borrow_mut().insert(stream);
            drop(tokio::task::spawn_local(async move {
                let _g = guard;
                ex.serve(&request, &mut answer).await;
                let _ = answer.flush().await;
            }));
        }
    };
    let ingest = |inbox: &mut Inbox, input: &mut Vec<u8>, buf: &[u8]| -> Result<(), String> {
        feed_chunks(input, buf, |slice| {
            let st = &mut *shared.borrow_mut();
            let flow = st
                .session
                .ingest(slice, &mut st.out, &mut |e| inbox.take(e))?;
            st.drain_credits(inbox);
            st.note(flow);
            Ok(flow.taken)
        })
    };
    shared.borrow_mut().drain_credits(&mut inbox);
    if let Some(first) = initial {
        if let Err(e) = ingest(&mut inbox, &mut input, first) {
            return warn("ingest", &e);
        }
    }
    spawn_ready(&mut inbox, draining);
    loop {
        if !draining && *stopped.borrow() {
            draining = true;
            inbox.done.clear();
            inbox.held_body_bytes.set(0);
        }
        if !shared.borrow().out.is_empty() {
            let (batch, mut bytes) = {
                let st = &mut *shared.borrow_mut();
                st.taken_gen = st.taken_gen.saturating_add(1);
                (st.taken_gen, std::mem::take(&mut st.out))
            };
            if write(&mut wr, &mut bytes).await.is_err() {
                break;
            }
            shared.borrow_mut().flushed_gen = batch;
            flushed_notify.notify_waiters();
            continue;
        }
        spawn_ready(&mut inbox, draining);
        if (draining || rd_eof || shared.borrow().close)
            && active_tasks.borrow().is_empty()
            && (draining || inbox.done.is_empty())
        {
            let _ = wr.shutdown().await;
            return;
        }
        let can_read = !draining && !rd_eof && inbox.done.len() < H2_MAX_CONCURRENT;
        let cur_wake = shared.borrow().wake;
        let wait_done = !active_tasks.borrow().is_empty() || !inbox.done.is_empty();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|s| *s), if !draining => {
                draining = true;
                inbox.done.clear();
                inbox.held_body_bytes.set(0);
            }
            () = flush_notify.notified() => {}
            () = done_notify.notified(), if wait_done => spawn_ready(&mut inbox, draining),
            read = read_or_wake(&mut rd, &mut chunk, cur_wake, &mut sleep), if can_read => {
                let Some(read) = read else {
                    let res = {
                        let st = &mut *shared.borrow_mut();
                        st.wake = None;
                        st.session.timer(&mut st.out, &mut |e| inbox.take(e)).map(|f| {
                            st.drain_credits(&mut inbox);
                            st.note(f);
                        })
                    };
                    if let Err(e) = res {
                        warn("timer", &e);
                        break;
                    }
                    spawn_ready(&mut inbox, draining);
                    continue;
                };
                let Ok(n) = read else { break };
                if n == 0 {
                    rd_eof = true;
                    let st = &mut *shared.borrow_mut();
                    let _ = st.session.ingest(&[], &mut st.out, &mut |e| inbox.take(e));
                    st.drain_credits(&mut inbox);
                } else if let Err(e) = ingest(&mut inbox, &mut input, chunk.get(..n).unwrap_or_default()) {
                    warn("ingest", &e);
                    break;
                }
                spawn_ready(&mut inbox, draining);
            }
        }
    }
    shared.borrow_mut().write_err = true;
    flushed_notify.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(15), async {
        while !active_tasks.borrow().is_empty() {
            done_notify.notified().await;
        }
    })
    .await;
}

type ConnMeta<'a> = (
    &'a [(String, Arc<Transport>)],
    &'a str,
    &'a str,
    &'a str,
    bool,
    &'a SecurityHeaders,
);

type Timer = Pin<Box<tokio::time::Sleep>>;

fn new_timer() -> Timer {
    Box::pin(tokio::time::sleep(Duration::ZERO))
}

/// After one session call: its bytes are written and the requests it completed answered in order. `None`: the
/// connection is over (closed here). `Some(wake)`: it waits for its next read or for its WAKE_AT time.
async fn settle<E: Exchange, S: AsyncRead + AsyncWrite + Unpin>(
    (tcp, session, out): (&mut S, &mut Session, &mut Vec<u8>),
    (inbox, exchange, stopped, sleep): (&mut Inbox, &E, &mut watch::Receiver<bool>, &mut Timer),
    (upgrades, peer, local, alpn, tls, security): ConnMeta<'_>,
    flow: Flow,
) -> Option<Option<u64>> {
    for (stream, credit) in inbox.credits.drain(..) {
        session.consumed(stream, credit, out);
    }
    if write(tcp, out).await.is_err() {
        return None;
    }
    let (mut close, mut wake) = (flow.close, flow.wake);
    while let Some(request) = inbox.done.pop_front() {
        let mut answer = Answer {
            tcp: &mut *tcp,
            session: &mut *session,
            stream: request.stream,
            out: &mut *out,
            close: false,
            wake: None,
            upgrades,
            req_head: &request.head,
            peer,
            local,
            alpn,
            tls,
            security,
            stopped: &mut *stopped,
            sleep: &mut *sleep,
            upgraded: false,
            msg_queue: VecDeque::new(),
            msg_input: Vec::new(),
            msg_chunk: Vec::new(),
            ws_closed: false,
            ws_gone: false,
        };
        let body_len = request.body.len();
        exchange.serve(&request, &mut answer).await;
        close |= answer.close;
        wake = sooner(wake, answer.wake);
        let flushed = answer.flush().await;
        inbox.release_held(body_len);
        inbox.recycle(request);
        if flushed.is_err() {
            return None;
        }
    }
    if close {
        let _ = tcp.shutdown().await;
        return None;
    }
    Some(wake)
}

/// One read of `tcp` into `chunk`, or `None` once the session's WAKE_AT time `wake` (the SDK host clock) passes
/// first. A read cut short by the timer takes no bytes (tokio's read is cancel safe).
async fn read_or_wake<S: AsyncRead + Unpin + ?Sized>(
    tcp: &mut S,
    chunk: &mut [u8],
    wake: Option<u64>,
    sleep: &mut Timer,
) -> Option<std::io::Result<usize>> {
    let Some(at) = wake else {
        return Some(tcp.read(chunk).await);
    };
    let due = Duration::from_nanos(at.saturating_sub(vt::mono()));
    sleep.as_mut().reset(tokio::time::Instant::now() + due);
    tokio::select! {
        biased;
        () = sleep.as_mut() => None,
        read = tcp.read(chunk) => Some(read),
    }
}

/// The earlier of two WAKE_AT times (a timer call before its time is harmless; one after it stalls the session).
fn sooner(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => a.or(b),
    }
}

/// The byte stream an upstream session rides: the dialled socket, or the TLS session over it.
trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

/// Why an upstream was not dialled.
#[derive(Debug)]
pub enum DialError {
    /// It could not be reached: resolved, connected, its TLS handshake finished or its session begun.
    Unreachable(String),
    /// Its certificate is not one the destination's configured trust accepts (rc1's `R_NOT_TRUSTED`).
    Untrusted(String),
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(why) | Self::Untrusted(why) => f.write_str(why),
        }
    }
}

impl From<String> for DialError {
    fn from(why: String) -> Self {
        Self::Unreachable(why)
    }
}

/// One upstream connection: a dialled socket (TLS over it for an `https` member) and its client transport
/// session, carrying one exchange (one stream) at a time.
pub struct Upstream {
    tcp: Box<dyn Wire>,
    session: Session,
    out: Vec<u8>,
    input: Vec<u8>,
    chunk: Vec<u8>,
    stream: u64,
    ended: bool,
    closed: bool,
    /// The session's WAKE_AT: its `timer` is due then (the SDK host clock).
    wake: Option<u64>,
    sleep: Timer,
    /// Decoded events buffered across `flush_out` awaits so `read_events` is cancellation-safe under `select!`.
    pending_events: Vec<UpEvent>,
}

/// Idle keep-alive limits per `(transport, host, port, tls, reach)` key on one worker (rc1 parity).
const CACHE_PER_KEY: usize = 8192;
const CACHE_MAX: usize = 8192;
const CACHE_IDLE_TTL: Duration = Duration::from_secs(300);
const UPSTREAM_READ: usize = 8 * 1024;

type CacheKey = (usize, String, u16, u64, crate::egress::Reach);
type CacheRef<'a> = (usize, &'a str, u16, u64, crate::egress::Reach);

#[derive(Default)]
struct UpstreamCache {
    buckets: Vec<(CacheKey, Vec<(Upstream, Instant)>)>,
    total: usize,
}

impl UpstreamCache {
    fn take(&mut self, key: CacheRef<'_>) -> Option<Upstream> {
        let now = Instant::now();
        let (_, list) = self
            .buckets
            .iter_mut()
            .find(|((t, h, p, tid, r), _)| (*t, h.as_str(), *p, *tid, *r) == key)?;
        while let Some((up, since)) = list.pop() {
            self.total = self.total.saturating_sub(1);
            if now.saturating_duration_since(since) <= CACHE_IDLE_TTL && up.reusable() {
                return Some(up);
            }
        }
        None
    }

    fn put(&mut self, key: CacheRef<'_>, up: Upstream) {
        if !up.reusable() {
            return;
        }
        let now = Instant::now();
        if self.total >= CACHE_MAX {
            let mut kept = 0usize;
            self.buckets.retain_mut(|(_, list)| {
                list.retain(|(u, s)| {
                    now.saturating_duration_since(*s) <= CACHE_IDLE_TTL && u.reusable()
                });
                kept += list.len();
                !list.is_empty()
            });
            self.total = kept;
            if self.total >= CACHE_MAX {
                if let Some((_, list)) = self
                    .buckets
                    .iter_mut()
                    .filter(|(_, l)| !l.is_empty())
                    .min_by_key(|(_, l)| l[0].1)
                {
                    list.remove(0);
                    self.total = self.total.saturating_sub(1);
                }
            }
        }
        if let Some((_, list)) = self
            .buckets
            .iter_mut()
            .find(|((t, h, p, tid, r), _)| (*t, h.as_str(), *p, *tid, *r) == key)
        {
            if list.len() >= CACHE_PER_KEY {
                list.remove(0);
                self.total = self.total.saturating_sub(1);
            }
            list.push((up, now));
        } else {
            if self.buckets.len() >= CACHE_MAX {
                self.buckets.retain(|(_, list)| !list.is_empty());
            }
            self.buckets.push((
                (key.0, key.1.to_owned(), key.2, key.3, key.4),
                vec![(up, now)],
            ));
        }
        self.total += 1;
    }
}

thread_local! {
    static UPSTREAM_CACHE: RefCell<UpstreamCache> = RefCell::new(UpstreamCache::default());
}

fn cache_ref<'a>(
    t: &Transport,
    h: &'a str,
    p: u16,
    tls: Option<&crate::tls::Client>,
    r: crate::egress::Reach,
) -> CacheRef<'a> {
    (
        std::ptr::from_ref(t) as usize,
        h,
        p,
        tls.map_or(0, crate::tls::Client::id),
        r,
    )
}

/// Owned upstream session event for borrow-free `select!` in duplex relay loops.
#[derive(Debug)]
pub enum UpEvent {
    Head { end: bool, head: Vec<u8> },
    Body { flags: u32, bytes: Vec<u8> },
    Trailers(Vec<u8>),
    End,
    Reset,
}

impl Upstream {
    /// Checks out a cached keep-alive connection on this worker, or dials a fresh one judged under `reach`.
    pub async fn checkout_judged(
        t: &Transport,
        h: &str,
        p: u16,
        tls: Option<&crate::tls::Client>,
        r: crate::egress::Reach,
    ) -> Result<(Self, bool), DialError> {
        let hit = UPSTREAM_CACHE.with(|c| c.borrow_mut().take(cache_ref(t, h, p, tls, r)));
        match hit {
            Some(up) => Ok((up, true)),
            None => Self::dial_judged(t, h, p, tls, r, None)
                .await
                .map(|up| (up, false)),
        }
    }

    /// Returns a clean, reusable upstream connection to this worker's keep-alive cache under `reach`.
    pub fn release_judged(
        self,
        t: &Transport,
        h: &str,
        p: u16,
        tls: Option<&crate::tls::Client>,
        r: crate::egress::Reach,
    ) {
        if self.reusable() {
            UPSTREAM_CACHE.with(|c| c.borrow_mut().put(cache_ref(t, h, p, tls, r), self));
        }
    }

    /// Whether this connection completed its exchange cleanly and can carry another request.
    pub fn reusable(&self) -> bool {
        !self.closed && self.ended && self.input.is_empty() && self.out.is_empty()
    }

    /// Dials `host:port` under `reach` (with optional explicit wire protocol `h2c`/`h2`).
    pub async fn dial_judged(
        transport: &Transport,
        host: &str,
        port: u16,
        tls: Option<&crate::tls::Client>,
        reach: crate::egress::Reach,
        proto: Option<&str>,
    ) -> Result<Self, DialError> {
        let socket = crate::needs::judged_dial(host, port, reach).await?;
        Self::over(transport, host, socket, tls, proto).await
    }

    /// A client session over `socket`, secured with `tls` against `host`.
    pub async fn over(
        transport: &Transport,
        host: &str,
        socket: tokio::net::TcpStream,
        tls: Option<&crate::tls::Client>,
        proto: Option<&str>,
    ) -> Result<Self, DialError> {
        let peer = socket
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let p = proto.unwrap_or_default();
        let (alpn, mut tcp): (String, Box<dyn Wire>) = match tls {
            Some(client) => {
                let offered = (!p.is_empty() && p != "h2c").then(|| client.with_alpn(p));
                match crate::tls::connect(offered.as_ref().unwrap_or(client), host, socket).await {
                    Ok(s) => {
                        let negotiated = s.get_ref().1.alpn_protocol();
                        if p == "h2" && negotiated != Some(b"h2".as_slice()) {
                            return Err(DialError::Unreachable(
                                "TLS peer did not negotiate ALPN h2".into(),
                            ));
                        }
                        (alpn_str(negotiated, p), Box::new(s))
                    }
                    Err(f) if f.untrusted => return Err(DialError::Untrusted(f.why)),
                    Err(f) => return Err(DialError::Unreachable(f.why)),
                }
            }
            None => (
                if p == "h2c" { "h2" } else { p }.to_owned(),
                Box::new(socket),
            ),
        };
        let mut out = Vec::with_capacity(1024);
        let conn = Conn {
            role: ROLE_CLIENT,
            peer: &peer,
            alpn: &alpn,
            ..Conn::default()
        };
        let (session, flow) = Session::begin(transport, &conn, &mut out, &mut |_| {})?;
        write(&mut tcp, &mut out).await?;
        Ok(Self {
            tcp,
            session,
            out,
            input: Vec::new(),
            chunk: vec![0u8; UPSTREAM_READ],
            stream: 0,
            ended: false,
            closed: flow.close || flow.no_new,
            wake: flow.wake,
            sleep: new_timer(),
            pending_events: Vec::new(),
        })
    }

    fn apply_flow(&mut self, flow: Flow) {
        self.wake = sooner(self.wake, flow.wake);
        self.closed |= flow.close || flow.no_new;
    }

    async fn emit_open(&mut self, bits: u32, parts: &[&[u8]]) -> Result<(), String> {
        self.ended = false;
        self.stream = 0;
        let mut opened = None;
        let flow = self
            .session
            .emit(0, bits, 0, parts, &mut self.out, &mut |e| {
                if let Event::Opened(stream) = e {
                    opened = Some(stream);
                }
            })?;
        self.apply_flow(flow);
        self.stream = opened.ok_or("the upstream dial opened no stream")?;
        self.flush_out().await
    }

    async fn emit_on(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let flow =
            self.session
                .emit(self.stream, pieces, arg, parts, &mut self.out, &mut |_| {})?;
        self.apply_flow(flow);
        self.flush_out().await
    }

    /// Opens a stream with `E_HEAD` alone (leaving request body / message stream open).
    pub async fn open(&mut self, head: &[u8]) -> Result<(), String> {
        self.emit_open(t::E_HEAD, &[head]).await
    }

    /// Sends one body chunk or framed message (`flags` = MSG_* for message transports, 0 for streams).
    pub async fn send_body(&mut self, flags: u32, bytes: &[u8]) -> Result<(), String> {
        self.emit_on(t::E_BODY, flags, &[bytes]).await
    }

    /// Ends the open request body cleanly (`E_END`).
    pub async fn end_stream(&mut self) -> Result<(), String> {
        self.emit_on(t::E_END, 0, &[&[]]).await
    }

    /// Whether the upstream transport session declared `S_MULTIPLEX`.
    #[must_use]
    pub fn is_multiplex(&self) -> bool {
        self.session.multiplex()
    }

    /// Sends `E_CLOSE` with `reason` (CR_*) on stream 0 and closes the connection.
    pub async fn close(&mut self, reason: u32) {
        let _ = self
            .session
            .emit(0, t::E_CLOSE, reason, &[], &mut self.out, &mut |_| {});
        self.closed = true;
        let _ = self.flush_out().await;
    }

    /// Resets the open upstream stream (`E_RESET`) without `E_END` (for `UP_CUT`).
    pub async fn cut(&mut self) {
        if self.stream != 0 {
            let _ = self
                .session
                .emit(self.stream, t::E_RESET, 0, &[], &mut self.out, &mut |_| {});
        }
        self.closed = true;
        let _ = self.flush_out().await;
    }

    /// Sends one request in a single coalesced `emit` (`HEAD | [BODY |] END`).
    pub async fn send(&mut self, head: &[u8], body: &[u8]) -> Result<(), String> {
        if body.is_empty() {
            self.emit_open(t::E_HEAD | t::E_END, &[head, &[]]).await
        } else {
            self.emit_open(t::E_HEAD | t::E_BODY | t::E_END, &[head, body, &[]])
                .await
        }
    }

    async fn flush_out(&mut self) -> Result<(), String> {
        write(&mut self.tcp, &mut self.out)
            .await
            .inspect_err(|_| self.closed = true)
    }

    /// Reads one chunk and returns owned [`UpEvent`]s without borrowing caller/relay state during the await.
    /// Cancellation-safe under `tokio::select!`: events are buffered on `self` before any write flush.
    pub async fn read_events(&mut self) -> Result<(bool, Vec<UpEvent>), String> {
        if !self.out.is_empty() {
            self.flush_out().await?;
        }
        if !self.pending_events.is_empty() {
            return Ok((
                !self.ended && !self.closed,
                std::mem::take(&mut self.pending_events),
            ));
        }
        let mut events = Vec::new();
        let more = self
            .read_step(&mut |event| match event {
                Event::Head { end, head, .. } => events.push(UpEvent::Head {
                    end,
                    head: head.rest().to_vec(),
                }),
                Event::Body { flags, bytes, .. } => events.push(UpEvent::Body {
                    flags,
                    bytes: bytes.to_vec(),
                }),
                Event::Trailers { pairs, .. } => {
                    events.push(UpEvent::Trailers(pairs.rest().to_vec()));
                }
                Event::End(_) => events.push(UpEvent::End),
                Event::Reset(_) => events.push(UpEvent::Reset),
                Event::Opened(_) | Event::Upgrade(_) | Event::Leftover(_) => {}
            })
            .await?;
        self.pending_events = events;
        if more || !self.out.is_empty() {
            self.flush_out().await?;
        }
        Ok((more, std::mem::take(&mut self.pending_events)))
    }

    /// Reads once (or runs the session's `timer` once its WAKE_AT passes first) and hands the session's events to
    /// `on`. False once the answer ended or the far end closed.
    pub async fn read<F: FnMut(Event<'_>) + ?Sized>(&mut self, on: &mut F) -> Result<bool, String> {
        let more = self.read_step(on).await?;
        if more || !self.out.is_empty() {
            self.flush_out().await?;
        }
        Ok(more)
    }

    async fn read_step<F: FnMut(Event<'_>) + ?Sized>(
        &mut self,
        on: &mut F,
    ) -> Result<bool, String> {
        let read = read_or_wake(&mut self.tcp, &mut self.chunk, self.wake, &mut self.sleep).await;
        let stream = self.stream;
        let (mut ended, mut reset) = (self.ended, false);
        let mut credits = 0u64;
        let mut seen = |event: Event<'_>| {
            if let Event::Body {
                stream: s, bytes, ..
            } = &event
            {
                if *s == stream {
                    credits = credits.saturating_add(bytes.len() as u64);
                }
            }
            if matches!(event, Event::End(s) | Event::Reset(s) if s == stream)
                || matches!(event, Event::Head { stream: s, end: true, .. } if s == stream)
            {
                ended = true;
            }
            reset |= matches!(event, Event::Reset(s) if s == stream);
            on(event);
        };
        let Some(read) = read else {
            self.wake = None;
            let flow = self.session.timer(&mut self.out, &mut seen)?;
            self.ended = ended;
            self.closed |= flow.close || flow.no_new || reset;
            self.wake = flow.wake;
            return Ok(!self.ended && !flow.close);
        };
        let n = read.map_err(|e| {
            self.closed = true;
            format!("read: {e}")
        })?;
        if n == 0 {
            self.closed = true;
            let _ = self.session.ingest(&[], &mut self.out, &mut seen)?;
            self.ended = ended;
            return Ok(false);
        }
        let mut closed = false;
        let (session, out, wake) = (&mut self.session, &mut self.out, &mut self.wake);
        feed_chunks(
            &mut self.input,
            self.chunk.get(..n).unwrap_or_default(),
            |slice| {
                let flow = session.ingest(slice, out, &mut seen)?;
                *wake = flow.wake;
                closed |= flow.close || flow.no_new;
                Ok::<usize, String>(flow.taken)
            },
        )?;
        if n == self.chunk.len() && self.chunk.len() < 64 * 1024 {
            self.chunk.resize((self.chunk.len() * 2).min(64 * 1024), 0);
        }
        if credits > 0 {
            self.session.consumed(stream, credits, &mut self.out);
        }
        self.ended = ended;
        self.closed |= closed || reset;
        Ok(!self.ended)
    }
}

static SHUTDOWN_TRIGGER: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

/// Triggers graceful process shutdown from in-process control paths (such as `POST /api/v1/admin/restart`).
pub fn request_shutdown() {
    SHUTDOWN_TRIGGER.notify_waiters();
}

/// Blocks until SIGTERM, SIGINT, or [`request_shutdown`]. `ready` runs once the handlers are installed, so a signal
/// sent after it has returned is never the default (fatal) action.
pub fn until_signal(ready: impl FnOnce() -> Result<(), Refusal>) -> Result<(), Refusal> {
    let fatal = |why: String| Refusal::new(BOOT_FATAL, why);
    let runtime = crate::rt::current_thread()
        .map_err(|e| fatal(format!("cannot start the control runtime: {e}")))?;
    runtime.block_on(async move {
        let mut signals =
            Signals::new().map_err(|e| fatal(format!("cannot watch for signals: {e}")))?;
        let shutdown = SHUTDOWN_TRIGGER.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        ready()?;
        tokio::select! {
            () = signals.recv() => {}
            () = &mut shutdown => {}
        }
        Ok(())
    })
}

/// Completes on the next process stop signal (SIGTERM/SIGINT on Unix, Ctrl-C elsewhere).
pub async fn wait_signal() -> std::io::Result<()> {
    let mut signals = Signals::new()?;
    signals.recv().await;
    Ok(())
}

#[cfg(unix)]
struct Signals(tokio::signal::unix::Signal, tokio::signal::unix::Signal);

#[cfg(unix)]
impl Signals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self(
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        ))
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.0.recv() => {}
            _ = self.1.recv() => {}
        }
    }
}

#[cfg(not(unix))]
struct Signals;

#[cfg(not(unix))]
impl Signals {
    fn new() -> std::io::Result<Self> {
        Ok(Self)
    }

    async fn recv(&mut self) {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// A connection the transport could not carry on: one line on stderr, rc1's log shape.
fn warn(what: &str, why: &str) {
    eprintln!(" WARN busbar: connection {what} failed: {why}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_listener_binds_one_socket_per_worker_on_one_address() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        let addr = probe.local_addr().expect("its address");
        drop(probe);
        let sockets: Vec<_> = (0..2).map(|_| socket(addr)).collect();
        for socket in sockets {
            let socket = socket.expect("SO_REUSEPORT lets every worker bind the address");
            assert_eq!(socket.local_addr().expect("bound"), addr);
        }
    }

    #[test]
    fn upstream_cache_holds_full_concurrency_burst_without_evicting() {
        let per_key = std::hint::black_box(CACHE_PER_KEY);
        let max_idle = std::hint::black_box(CACHE_MAX);
        assert!(per_key >= 32, "CACHE_PER_KEY must cover c=32 bursts");
        assert!(max_idle >= 64, "CACHE_MAX must cover multi-upstream bursts");
    }

    #[test]
    fn write_flushes_buffered_stream_after_draining_bytes() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct RecordingSink {
            written: Vec<u8>,
            flushes: usize,
        }

        impl AsyncWrite for RecordingSink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let take = buf.len().min(4);
                self.written.extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let rt = crate::rt::current_thread().expect("rt");
        rt.block_on(async {
            let mut sink = RecordingSink {
                written: Vec::new(),
                flushes: 0,
            };
            let mut out = b"hello world".to_vec();
            write(&mut sink, &mut out).await.expect("write succeeds");
            assert!(out.is_empty());
            assert_eq!(sink.written, b"hello world");
            assert_eq!(sink.flushes, 1, "write must flush buffered TLS writes");
        });
    }

    #[test]
    fn security_headers_stamp_nosniff_and_hsts_over_tls_only() {
        let policy = SecurityHeaders {
            hsts: Some(Arc::from("max-age=63072000; includeSubDomains; preload")),
            nosniff: true,
        };
        let mut head = Reply::new();
        head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .expect("status");
        let plain = policy.stamp(head.as_bytes(), false).expect("stamped");
        let pairs: Vec<_> = Records::new(&plain)
            .flatten()
            .filter_map(|r| (r.tag == g::PAIR).then(|| r.pair().ok()).flatten())
            .collect();
        assert_eq!(
            pairs,
            vec![("x-content-type-options", b"nosniff".as_slice())]
        );
        let secured = policy.stamp(head.as_bytes(), true).expect("stamped");
        let pairs: Vec<_> = Records::new(&secured)
            .flatten()
            .filter_map(|r| (r.tag == g::PAIR).then(|| r.pair().ok()).flatten())
            .collect();
        assert_eq!(
            pairs,
            vec![
                (
                    "strict-transport-security",
                    b"max-age=63072000; includeSubDomains; preload".as_slice()
                ),
                ("x-content-type-options", b"nosniff".as_slice()),
            ]
        );
        assert!(policy.stamp(&secured, true).is_none());
        let mut switching = Reply::new();
        switching
            .put_pod(g::H_STATUS, &U32Rec { value: 101, _r: 0 })
            .expect("101");
        assert!(policy.stamp(switching.as_bytes(), true).is_none());
    }

    #[test]
    fn inbox_honors_custom_max_body_above_32mib_and_default_caps_at_32mib() {
        let chunk = vec![b'a'; 1024 * 1024];
        let mut custom = Inbox {
            max_body: 40 * 1024 * 1024,
            ..Inbox::default()
        };
        custom.take(Event::Head {
            stream: 1,
            end: false,
            head: Records::new(&[]),
        });
        for _ in 0..35 {
            custom.take(Event::Body {
                stream: 1,
                flags: 0,
                bytes: &chunk,
            });
        }
        custom.take(Event::End(1));
        let req = custom.done.pop_front().expect("request completed");
        assert!(!req.over, "35 MiB body must pass under 40 MiB cap");
        assert_eq!(req.body.len(), 35 * 1024 * 1024);

        let mut def = Inbox::default();
        def.take(Event::Head {
            stream: 2,
            end: false,
            head: Records::new(&[]),
        });
        for _ in 0..33 {
            def.take(Event::Body {
                stream: 2,
                flags: 0,
                bytes: &chunk,
            });
        }
        def.take(Event::End(2));
        let req2 = def.done.pop_front().expect("default request completed");
        assert!(req2.over, "33 MiB body must be capped under default 32 MiB");
        assert_eq!(custom.open_body_bytes, 0);
        assert_eq!(def.open_body_bytes, 0);
        assert_eq!(
            custom.credits,
            vec![(1, 35 * 1024 * 1024)],
            "consecutive body chunks on same stream must coalesce credits"
        );
    }

    #[test]
    fn feed_chunks_buffers_partial_frames_and_drains_complete_frames() {
        let mut input = Vec::new();
        let mut seen = Vec::new();
        let take4 = |seen: &mut Vec<Vec<u8>>, slice: &[u8]| -> Result<usize, ()> {
            if slice.len() < 4 {
                return Ok(0);
            }
            seen.push(slice[..4].to_vec());
            Ok(4)
        };
        feed_chunks(&mut input, b"ab", |s| take4(&mut seen, s)).expect("ok");
        assert!(seen.is_empty());
        assert_eq!(input, b"ab");
        feed_chunks(&mut input, b"cdefghij", |s| take4(&mut seen, s)).expect("ok");
        assert_eq!(seen, vec![b"abcd".to_vec(), b"efgh".to_vec()]);
        assert_eq!(input, b"ij");
    }
}

#[cfg(test)]
#[path = "carriers_tests.rs"]
mod carriers_tests;
