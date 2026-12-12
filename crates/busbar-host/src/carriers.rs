// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The listeners and the upstream dials (RC3-DESIGN §1.1 `carriers.rs`, §1.5): thread-per-core. Each worker is one
//! thread with its own current-thread runtime and its own `SO_REUSEPORT` socket per listener; a connection lives
//! on the worker that accepted it, and every plugin call (`begin`, `ingest`, `emit`, the plane's calls) runs
//! inline on it: no thread hop around a plugin entry. The engine answers each request through [`Exchange`]; an
//! upstream exchange rides an [`Upstream`] (one client session of the same transport). The transport frames.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::net::{SocketAddr, ToSocketAddrs as _};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use busbar_errors::Refusal;
use busbar_plugin_sdk::host_side::vt;
use busbar_plugin_sdk::transport as t;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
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
}

/// Where the engine writes one request's answer: the request's stream of the accepted connection.
pub trait Respond {
    /// Frames `pieces` of the answer (see [`Session::emit`]); the bytes go out at the next [`Respond::flush`].
    fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String>;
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

/// A bound listener: one socket per worker on one address, and the transport its sessions begin on.
#[derive(Debug)]
pub struct Listener {
    addr: SocketAddr,
    transport: Arc<Transport>,
    sockets: Vec<std::net::TcpListener>,
    tls: Option<Tls>,
    gate: Arc<Gate>,
}

impl Listener {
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
        sockets,
        tls,
        gate: Arc::new(Gate::default()),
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
    stop: watch::Sender<bool>,
    threads: Vec<JoinHandle<()>>,
}

impl Running {
    /// Stops every worker: no new connection is accepted, the open ones end with their worker.
    pub fn stop(self) {
        let _ = self.stop.send(true);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

type Share = Vec<(
    std::net::TcpListener,
    Arc<Transport>,
    Option<Tls>,
    Arc<Gate>,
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
                listener.tls.clone(),
                Arc::clone(&listener.gate),
            ));
        }
    }
    let (stop, stopped) = watch::channel(false);
    let mut threads = Vec::with_capacity(workers);
    for (n, share) in shares.into_iter().enumerate() {
        let (exchange, stopped) = (Arc::clone(&exchange), stopped.clone());
        let thread = std::thread::Builder::new()
            .name(format!("busbar-worker-{n}"))
            .spawn(move || worker(share, exchange, stopped))
            .map_err(|e| Refusal::new(BOOT_FATAL, format!("cannot start a worker: {e}")))?;
        threads.push(thread);
    }
    Ok(Running { stop, threads })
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
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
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
        stop,
        threads: vec![thread],
    })
}

/// `task` run to its end on a runtime of its own, before anything is served (boot's one-off store reads).
pub fn complete<T>(task: impl Future<Output = T>) -> Result<T, Refusal> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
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

/// One worker: its runtime, its sockets, until the stop.
fn worker<E: Exchange>(share: Share, exchange: Arc<E>, mut stopped: watch::Receiver<bool>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        for (socket, transport, tls, gate) in share {
            if let Ok(listener) = TcpListener::from_std(socket) {
                let door = Door {
                    transport,
                    tls,
                    gate,
                };
                tokio::task::spawn_local(accept(listener, door, Arc::clone(&exchange)));
            }
        }
        let _ = stopped.wait_for(|stop| *stop).await;
    });
}

async fn accept<E: Exchange>(listener: TcpListener, door: Door, exchange: Arc<E>) {
    let mut backoff = Duration::ZERO;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Some(slot) = Slot::take(&door.gate) else {
                    // Past the listener's cap: closed unanswered, and the listener backs off so what arrives
                    // meanwhile waits in the backlog for a freed slot (rc1's AcceptBackoff).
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
                let (transport, tls) = (Arc::clone(&door.transport), door.tls.clone());
                tokio::task::spawn_local(conn(
                    stream,
                    peer,
                    transport,
                    tls,
                    slot,
                    Arc::clone(&exchange),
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

/// What one accept loop serves: the transport its sessions begin on, its TLS and its listener's connection gate.
struct Door {
    transport: Arc<Transport>,
    tls: Option<Tls>,
    gate: Arc<Gate>,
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
    done: VecDeque<Request>,
    credits: Vec<(u64, u64)>,
    peer: Option<std::net::IpAddr>,
    spare: Option<Request>,
}

impl Inbox {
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
                if end {
                    self.done.push_back(request);
                } else {
                    self.open.push(request);
                }
            }
            Event::Body { stream, bytes } => {
                if !bytes.is_empty() {
                    self.credits.push((stream, bytes.len() as u64));
                }
                let conn_bytes: usize = self.open.iter().map(|r| r.body.len()).sum();
                if let Some(request) = self.open.iter_mut().find(|r| r.stream == stream) {
                    if request.over
                        || request.body.len().saturating_add(bytes.len()) > BODY_MAX
                        || conn_bytes.saturating_add(bytes.len()) > BODY_MAX
                    {
                        request.over = true;
                        request.body = Vec::new();
                    } else {
                        request.body.extend_from_slice(bytes);
                    }
                }
            }
            Event::End(stream) => {
                if let Some(at) = self.open.iter().position(|r| r.stream == stream) {
                    self.done.push_back(self.open.swap_remove(at));
                }
            }
            Event::Reset(stream) => {
                self.open.retain(|r| r.stream != stream);
            }
            Event::Trailers { .. } | Event::Opened(_) => {}
        }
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
}

impl<S: AsyncWrite + Unpin> Respond for Answer<'_, S> {
    fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let flow = self
            .session
            .emit(self.stream, pieces, arg, parts, self.out, &mut |_| {})?;
        self.close |= flow.close;
        self.wake = sooner(self.wake, flow.wake);
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        write(&mut *self.tcp, &mut *self.out).await
    }

    fn cut(&mut self) {
        self.close = true;
    }
}

async fn write<S: AsyncWrite + Unpin + ?Sized>(
    tcp: &mut S,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if out.is_empty() {
        return Ok(());
    }
    let wrote = tcp.write_all(out).await;
    out.clear();
    wrote.map_err(|e| format!("write: {e}"))
}

fn alpn_str(raw: Option<&[u8]>, fallback: &str) -> String {
    raw.and_then(|p| std::str::from_utf8(p).ok())
        .unwrap_or(fallback)
        .to_owned()
}

/// One accepted connection: secured first when its listener terminates TLS (a handshake that fails, or does not
/// finish within the bound, ends the connection before any byte reaches the transport), then served.
async fn conn<E: Exchange>(
    tcp: TcpStream,
    peer: SocketAddr,
    transport: Arc<Transport>,
    tls: Option<Tls>,
    _slot: Slot,
    exchange: Arc<E>,
) {
    let _ = tcp.set_nodelay(true);
    let local = tcp.local_addr().map(|a| a.to_string()).unwrap_or_default();
    match tls {
        None => serve_conn(tcp, peer, &local, "", transport, exchange).await,
        Some(tls) => {
            if let Ok(Ok(secured)) =
                tokio::time::timeout(tls.handshake, tls.acceptor.accept(tcp)).await
            {
                let alpn = alpn_str(secured.get_ref().1.alpn_protocol(), "");
                serve_conn(secured, peer, &local, &alpn, transport, exchange).await;
            }
        }
    }
}

/// One connection's bytes: its session begins, then every read is ingested and every request it frames answered.
async fn serve_conn<E: Exchange, S: AsyncRead + AsyncWrite + Unpin>(
    mut tcp: S,
    peer: SocketAddr,
    local: &str,
    alpn: &str,
    transport: Arc<Transport>,
    exchange: Arc<E>,
) {
    let (mut out, mut inbox) = (
        Vec::with_capacity(2048),
        Inbox {
            peer: Some(peer.ip()),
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
    let Some(mut wake) = settle(
        &mut tcp,
        &mut session,
        &mut out,
        &mut inbox,
        &*exchange,
        flow,
    )
    .await
    else {
        return;
    };
    let (mut input, mut chunk) = (Vec::new(), vec![0u8; READ]);
    loop {
        let Some(read) = read_or_wake(&mut tcp, &mut chunk, wake).await else {
            let flow = match session.timer(&mut out, &mut |e| inbox.take(e)) {
                Ok(flow) => flow,
                Err(e) => return warn("timer", &e),
            };
            let Some(next) = settle(
                &mut tcp,
                &mut session,
                &mut out,
                &mut inbox,
                &*exchange,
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
            } else {
                input.drain(..taken);
            }
            let Some(next) = settle(
                &mut tcp,
                &mut session,
                &mut out,
                &mut inbox,
                &*exchange,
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

/// After one session call: its bytes are written and the requests it completed answered in order. `None`: the
/// connection is over (closed here). `Some(wake)`: it waits for its next read or for its WAKE_AT time.
async fn settle<E: Exchange, S: AsyncRead + AsyncWrite + Unpin>(
    tcp: &mut S,
    session: &mut Session,
    out: &mut Vec<u8>,
    inbox: &mut Inbox,
    exchange: &E,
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
        };
        exchange.serve(&request, &mut answer).await;
        close |= answer.close;
        wake = sooner(wake, answer.wake);
        inbox.recycle(request);
        if answer.flush().await.is_err() {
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
) -> Option<std::io::Result<usize>> {
    let Some(at) = wake else {
        return Some(tcp.read(chunk).await);
    };
    let due = Duration::from_nanos(at.saturating_sub(vt::mono()));
    tokio::select! {
        biased;
        () = tokio::time::sleep(due) => None,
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
}

/// Maximum idle pooled upstream connections retained per `(transport, host, port, tls, reach)` key on one worker.
const POOL_PER_KEY: usize = 8;
/// Maximum total idle pooled upstream connections retained on one worker.
const POOL_MAX: usize = 16;
/// Maximum idle lifetime before a pooled upstream connection is discarded.
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);
/// Per-connection upstream read scratch buffer size (8 KiB keeps idle pooled connections lean).
const UPSTREAM_READ: usize = 8 * 1024;

type PoolKey = (usize, String, u16, u64, crate::egress::Reach);
type PoolRef<'a> = (usize, &'a str, u16, u64, crate::egress::Reach);

#[derive(Default)]
struct UpstreamPool {
    buckets: Vec<(PoolKey, Vec<(Upstream, Instant)>)>,
    total: usize,
}

impl UpstreamPool {
    fn take(&mut self, key: PoolRef<'_>) -> Option<Upstream> {
        let now = Instant::now();
        let at = self
            .buckets
            .iter()
            .position(|((t, h, p, tid, r), _)| (*t, h.as_str(), *p, *tid, *r) == key)?;
        let mut found = None;
        if let Some((_, list)) = self.buckets.get_mut(at) {
            while let Some((up, since)) = list.pop() {
                self.total = self.total.saturating_sub(1);
                if now.saturating_duration_since(since) <= POOL_IDLE_TTL && up.reusable() {
                    found = Some(up);
                    break;
                }
            }
            if list.is_empty() {
                self.buckets.swap_remove(at);
            }
        }
        found
    }

    fn put(&mut self, key: PoolRef<'_>, up: Upstream) {
        if !up.reusable() {
            return;
        }
        let now = Instant::now();
        if self.total >= POOL_MAX {
            let mut kept = 0usize;
            self.buckets.retain_mut(|(_, list)| {
                list.retain(|(u, s)| {
                    now.saturating_duration_since(*s) <= POOL_IDLE_TTL && u.reusable()
                });
                kept += list.len();
                !list.is_empty()
            });
            self.total = kept;
            if self.total >= POOL_MAX {
                let oldest = self
                    .buckets
                    .iter()
                    .enumerate()
                    .filter_map(|(i, (_, l))| l.first().map(|(_, s)| (i, *s)))
                    .min_by_key(|(_, s)| *s)
                    .map(|(i, _)| i);
                if let Some(at) = oldest {
                    let empty = self.buckets.get_mut(at).is_some_and(|(_, list)| {
                        if !list.is_empty() {
                            list.remove(0);
                            self.total = self.total.saturating_sub(1);
                        }
                        list.is_empty()
                    });
                    if empty {
                        self.buckets.swap_remove(at);
                    }
                }
            }
        }
        if let Some((_, list)) = self
            .buckets
            .iter_mut()
            .find(|((t, h, p, tid, r), _)| (*t, h.as_str(), *p, *tid, *r) == key)
        {
            if list.len() >= POOL_PER_KEY {
                list.remove(0);
                self.total = self.total.saturating_sub(1);
            }
            list.push((up, now));
        } else {
            self.buckets.push((
                (key.0, key.1.to_owned(), key.2, key.3, key.4),
                vec![(up, now)],
            ));
        }
        self.total += 1;
    }
}

thread_local! {
    static UPSTREAM_POOL: RefCell<UpstreamPool> = RefCell::new(UpstreamPool::default());
}

fn pool_ref<'a>(
    t: &Transport,
    h: &'a str,
    p: u16,
    tls: Option<&crate::tls::Client>,
    r: crate::egress::Reach,
) -> PoolRef<'a> {
    (
        std::ptr::from_ref(t) as usize,
        h,
        p,
        tls.map_or(0, crate::tls::Client::id),
        r,
    )
}

impl Upstream {
    /// Checks out a pooled keep-alive connection on this worker, or dials a fresh one judged under `reach`.
    pub async fn checkout_judged(
        t: &Transport,
        h: &str,
        p: u16,
        tls: Option<&crate::tls::Client>,
        r: crate::egress::Reach,
    ) -> Result<(Self, bool), DialError> {
        if let Some(up) =
            UPSTREAM_POOL.with(|pool| pool.borrow_mut().take(pool_ref(t, h, p, tls, r)))
        {
            return Ok((up, true));
        }
        Self::dial_judged(t, h, p, tls, r, None)
            .await
            .map(|up| (up, false))
    }

    /// Returns a clean, reusable upstream connection to this worker's keep-alive pool under `reach`.
    pub fn release_judged(
        self,
        t: &Transport,
        h: &str,
        p: u16,
        tls: Option<&crate::tls::Client>,
        r: crate::egress::Reach,
    ) {
        if self.reusable() {
            UPSTREAM_POOL.with(|pool| pool.borrow_mut().put(pool_ref(t, h, p, tls, r), self));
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
        let p = match proto {
            Some("websocket") => "http/1.1",
            Some("grpc") => "h2",
            Some(p) => p,
            None => "",
        };
        let (alpn, mut tcp): (String, Box<dyn Wire>) = match tls {
            Some(client) => {
                let offered = (!p.is_empty() && p != "h2c").then(|| client.with_alpn(p));
                match crate::tls::connect(offered.as_ref().unwrap_or(client), host, socket).await {
                    Ok(s) => (alpn_str(s.get_ref().1.alpn_protocol(), p), Box::new(s)),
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
        })
    }

    /// Sends one request: its head records (H_METHOD, H_PATH, H_AUTHORITY, H_SCHEME, PAIR*, H_BODY_LEN?), then
    /// its body, then its end, each its own `emit` as rc1 sends them.
    pub async fn send(&mut self, head: &[u8], body: &[u8]) -> Result<(), String> {
        self.ended = false;
        self.stream = 0;
        let mut opened = None;
        let flow = self.session.emit(
            0,
            t::E_HEAD,
            0,
            &[head],
            &mut self.out,
            &mut |event: Event<'_>| {
                if let Event::Opened(stream) = event {
                    opened = Some(stream);
                }
            },
        )?;
        self.wake = sooner(self.wake, flow.wake);
        self.closed |= flow.close || flow.no_new;
        self.stream = opened.ok_or("the upstream dial opened no stream")?;
        let (bits, parts): (u32, &[&[u8]]) = if body.is_empty() {
            (t::E_END, &[&[]])
        } else {
            (t::E_BODY | t::E_END, &[body, &[]])
        };
        let flow = self
            .session
            .emit(self.stream, bits, 0, parts, &mut self.out, &mut |_| {})?;
        self.wake = sooner(self.wake, flow.wake);
        self.closed |= flow.close || flow.no_new;
        self.flush_out().await
    }

    async fn flush_out(&mut self) -> Result<(), String> {
        write(&mut self.tcp, &mut self.out)
            .await
            .inspect_err(|_| self.closed = true)
    }

    /// Reads once (or runs the session's `timer` once its WAKE_AT passes first) and hands the session's events to
    /// `on`. False once the answer ended or the far end closed.
    pub async fn read<F: FnMut(Event<'_>) + ?Sized>(&mut self, on: &mut F) -> Result<bool, String> {
        let read = read_or_wake(&mut self.tcp, &mut self.chunk, self.wake.take()).await;
        let stream = self.stream;
        let (mut ended, mut reset) = (self.ended, false);
        let mut seen = |event: Event<'_>| {
            if matches!(event, Event::End(s) | Event::Reset(s) if s == stream)
                || matches!(event, Event::Head { stream: s, end: true, .. } if s == stream)
            {
                ended = true;
            }
            reset |= matches!(event, Event::Reset(s) if s == stream);
            on(event);
        };
        let Some(read) = read else {
            let flow = self.session.timer(&mut self.out, &mut seen)?;
            self.ended = ended;
            self.closed |= flow.close || flow.no_new || reset;
            self.wake = flow.wake;
            self.flush_out().await?;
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
        let data: &[u8] = if self.input.is_empty() {
            self.chunk.get(..n).unwrap_or_default()
        } else {
            self.input
                .extend_from_slice(self.chunk.get(..n).unwrap_or_default());
            &self.input
        };
        let mut offset = 0usize;
        while offset < data.len() {
            let slice = data.get(offset..).unwrap_or_default();
            let flow = self.session.ingest(slice, &mut self.out, &mut seen)?;
            self.wake = flow.wake;
            closed |= flow.close || flow.no_new;
            let taken = flow.taken.min(slice.len());
            offset += taken;
            if taken == 0 {
                break;
            }
        }
        if self.input.is_empty() {
            if offset < n {
                self.input
                    .extend_from_slice(self.chunk.get(offset..n).unwrap_or_default());
            }
        } else {
            self.input.drain(..offset);
        }
        self.ended = ended;
        self.closed |= closed || reset;
        self.flush_out().await?;
        Ok(!self.ended)
    }
}

/// Blocks until SIGTERM or SIGINT (Ctrl-C off unix). `ready` runs once the handlers are installed, so a signal
/// sent after it has returned is never the default (fatal) action.
pub fn until_signal(ready: impl FnOnce() -> Result<(), Refusal>) -> Result<(), Refusal> {
    let fatal = |why: String| Refusal::new(BOOT_FATAL, why);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| fatal(format!("cannot start the control runtime: {e}")))?;
    runtime.block_on(async move {
        let mut signals =
            Signals::new().map_err(|e| fatal(format!("cannot watch for signals: {e}")))?;
        ready()?;
        signals.recv().await;
        Ok(())
    })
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
}

#[cfg(test)]
#[path = "carriers_tests.rs"]
mod carriers_tests;
