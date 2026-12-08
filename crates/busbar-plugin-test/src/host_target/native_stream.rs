// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native message-stream conformance (WS-NATIVE-SUBJECT r2).
//! This is a bounded host target, not the production listener or a protocol implementation.
//! Signed packages use the production parser and admission boundary, with explicit trust and build identity.

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use busbar_plugin_loader::admit::{self, Admitted};
use busbar_plugin_loader::host_fns::HOST;
use busbar_plugin_sdk::host::HostExt;
use busbar_plugin_sdk::plugin::__rt::LinkedPlugin;
use busbar_plugin_sdk::records::{tag, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::{
    CONN_UPGRADED, CR_DRAIN, END_SHUTDOWN, E_BODY, E_CLOSE, E_CONSUMED, E_HEAD, MSG_BINARY,
    MSG_FIN, MSG_TEXT, ROLE_CLIENT, ROLE_SERVER,
};
use busbar_ports::transport::{ConnIn, EmitParts, TransportOut, TransportPort, TransportSession};

// Plain producer vocabulary: callers supply their authenticated trust facts. No test key is inferred.
pub use busbar_plugin_loader::admit::TrustConfig;
pub use busbar_plugin_loader::sign::{public_key_from_hex, FirstPartyKey, TrustInput};

use crate::fake_needs::FakeNeeds;
use crate::suites::harness::Harness;

const READ_BYTES: usize = 64 * 1024;
const TIMER_TURN: usize = 64;
const SHUTDOWN_TICK: Duration = Duration::from_millis(100);

#[cfg(target_os = "linux")]
fn unpack_package(
    archive: &[u8],
) -> Result<busbar_plugin_loader::tarball::UnpackedPlugin, Failure> {
    use busbar_plugin_loader::{sign, supported_abi, tarball};

    let package = tarball::unpack(archive).map_err(|_| Failure::Admission)?;
    // Match Registry's package boundary before invoking native admission. Its lower-level
    // stamp/signature checks do not authorize manifest host, alias or operational metadata.
    sign::validate_structure(
        &package.manifest,
        &package.lib_bytes,
        &supported_abi,
        sign::HOST_IDENTITY,
    )
    .map_err(|_| Failure::Admission)?;
    Ok(package)
}

#[cfg(any(target_os = "linux", test))]
fn build_digest(expected: &str) -> Result<[u8; 32], Failure> {
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Failure::Admission);
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&expected[index * 2..index * 2 + 2], 16)
            .map_err(|_| Failure::Admission)?;
    }
    Ok(digest)
}

// Rust cannot interrupt an arbitrary synchronous plugin callback. At the deadline detach its
// owner rather than blocking the judge; that thread retains its resources until it returns.
fn join_until(thread: JoinHandle<()>, deadline: Instant) -> Result<(), Failure> {
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            return Err(Failure::Deadline);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    thread.join().map_err(|_| Failure::Thread)
}

/// Failure categories never include client payload or credential text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    UnsupportedBodyMode,
    Framing,
    Limit,
    Shape,
    TimerNoProgress,
    Deadline,
    Admission,
    Port,
    Io,
    Thread,
    MutationMissing,
}

/// Explicit host-target limits; no production configuration is inferred.
#[derive(Clone, Debug)]
pub struct StreamLimits {
    pub header_bytes: usize,
    pub header_fields: usize,
    pub stream_count: usize,
    pub messages: usize,
    pub message_bytes: usize,
    pub assembly_bytes: usize,
    pub queued_bytes: usize,
    pub output_records: usize,
    pub output_bytes: usize,
    pub wire_records: usize,
    pub wire_bytes: usize,
    pub connections: usize,
    pub io_timeout: Duration,
    pub run_timeout: Duration,
}

impl StreamLimits {
    fn validate(&self) -> Result<(), Failure> {
        let counts = [
            self.header_bytes,
            self.header_fields,
            self.stream_count,
            self.messages,
            self.message_bytes,
            self.assembly_bytes,
            self.queued_bytes,
            self.output_records,
            self.output_bytes,
            self.wire_records,
            self.wire_bytes,
            self.connections,
        ];
        if counts.contains(&0) || self.io_timeout.is_zero() || self.run_timeout.is_zero() {
            return Err(Failure::Limit);
        }
        // Allocation sizes and the aggregate per-image bound must be representable.
        counts
            .iter()
            .try_fold(0usize, |sum, &n| sum.checked_add(n))
            .and_then(|sum| sum.checked_mul(self.connections))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or(Failure::Limit)?;
        for (count, width) in [
            (
                self.header_fields,
                std::mem::size_of::<httparse::Header<'_>>(),
            ),
            (self.stream_count, std::mem::size_of::<(u64, Stream)>()),
            (self.messages, std::mem::size_of::<Message>()),
            (self.output_records, std::mem::size_of::<Output>()),
            (self.wire_records, std::mem::size_of::<Wire>()),
            (self.connections, std::mem::size_of::<JoinHandle<()>>()),
        ] {
            count
                .checked_mul(width)
                .filter(|&bytes| bytes <= isize::MAX as usize)
                .ok_or(Failure::Limit)?;
        }
        Instant::now()
            .checked_add(self.run_timeout)
            .ok_or(Failure::Limit)?;
        Instant::now()
            .checked_add(self.io_timeout)
            .ok_or(Failure::Limit)?;
        Ok(())
    }
}

/// A bounded report, deliberately identifying the limited coverage of this arm.
#[derive(Clone, Debug)]
pub struct Report {
    pub subject: &'static str,
    pub image: &'static str,
    pub canonical_name: String,
    /// Exact library digest bound to the independently supplied build digest; absent for linked code.
    pub library_sha256: Option<String>,
    pub package_sha256: Option<String>,
    pub connections: u64,
    pub mutations: u64,
    pub first_failure: Option<Failure>,
}

struct Shared {
    stop: AtomicBool,
    report: Mutex<Report>,
}
impl Shared {
    fn fail(&self, failure: Failure) {
        let mut report = self
            .report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        report.first_failure.get_or_insert(failure);
        self.stop.store(true, Ordering::Release);
    }
    fn snapshot(&self) -> Report {
        self.report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn count(&self, mutation: bool) {
        let mut report = self
            .report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = if mutation {
            &mut report.mutations
        } else {
            &mut report.connections
        };
        if let Some(n) = count.checked_add(1) {
            *count = n;
        } else {
            report.first_failure.get_or_insert(Failure::Limit);
            self.stop.store(true, Ordering::Release);
        }
    }
}

/// Message echo through a native transport's adopted HTTP upgrade.
/// Byte-stream bodies (flags zero) are explicitly unsupported.
pub struct MessageStreamSubject {
    /// The linked image; `None` for a subject built over an image the caller admits itself ([`Self::over_admitted`]).
    plugin: Option<&'static LinkedPlugin>,
    config: Vec<u8>,
    limits: StreamLimits,
    mutant: bool,
}
impl MessageStreamSubject {
    pub fn http_upgrade(
        plugin: &'static LinkedPlugin,
        config: &[u8],
        limits: StreamLimits,
    ) -> Result<Self, Failure> {
        limits.validate()?;
        if config.len() > limits.header_bytes {
            return Err(Failure::Limit);
        }
        Ok(Self {
            plugin: Some(plugin),
            config: config.to_vec(),
            limits,
            mutant: false,
        })
    }
    /// The same subject for an image the caller admits through the loader itself (a dropped-in library, as
    /// `busbar-plugin-conformance` admits the image under test); serve it with [`Self::serve_admitted`].
    pub fn over_admitted(config: &[u8], limits: StreamLimits) -> Result<Self, Failure> {
        limits.validate()?;
        if config.len() > limits.header_bytes {
            return Err(Failure::Limit);
        }
        Ok(Self {
            plugin: None,
            config: config.to_vec(),
            limits,
            mutant: false,
        })
    }

    /// Serve `image`, already admitted through the loader's own `admit` (stamp, fingerprints, trust), on a numeric
    /// loopback listener. The report names it a signed drop-in with its library digest.
    pub fn serve_admitted(self, image: Admitted) -> Result<Served, Failure> {
        let digest = image
            .sha256()
            .map(|sha| sha.iter().map(|b| format!("{b:02x}")).collect::<String>())
            .ok_or(Failure::Admission)?;
        self.start(image, Some(digest), None)
    }

    /// Drive one HTTP upgrade exchange over loopback using the admitted transport's client role.
    /// For a report-control exchange, capture the first complete text message instead of echoing it.
    pub fn dial_admitted(
        self,
        image: Admitted,
        destination: SocketAddr,
        path: &str,
        capture: bool,
    ) -> Result<Option<Vec<u8>>, Failure> {
        if !destination.ip().is_loopback()
            || !path.starts_with('/')
            || path.len() > self.limits.header_bytes
            || path
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(Failure::Framing);
        }
        let harness =
            Harness::admit_admitted(image, FakeNeeds::new()).map_err(|_| Failure::Admission)?;
        let port = harness
            .open_transport("native-stream", &self.config)
            .map_err(|_| Failure::Admission)?;
        let end = Instant::now()
            .checked_add(self.limits.run_timeout)
            .ok_or(Failure::Limit)?;
        let mut socket = TcpStream::connect_timeout(&destination, self.limits.io_timeout)
            .map_err(|_| Failure::Io)?;
        let peer = destination.to_string();
        let local = socket.local_addr().map_err(|_| Failure::Io)?.to_string();
        let conn = ConnIn {
            role: ROLE_CLIENT,
            flags: 0,
            alpn: "http/1.1",
            sni: "",
            peer: &peer,
            local: &local,
            tls_peer_cert: &[],
            leftover: &[],
            head: &[],
            local_fingerprint: "",
            mono_ns: HOST.mono_ns(),
        };
        let mut head = Reply::new();
        head.put_text(tag::H_METHOD, "GET")
            .and_then(|()| head.put_text(tag::H_PATH, path))
            .and_then(|()| head.put_text(tag::H_AUTHORITY, &peer))
            .and_then(|()| head.put_text(tag::H_SCHEME, "http"))
            .map_err(|_| Failure::Framing)?;
        let mut driver = Driver::new(&self.limits);
        let mut session = start_session(&*port, &conn, &mut driver, &self.limits, end)?;
        let batch = invoke(
            &*port,
            &mut session,
            Call::Open,
            head.as_bytes(),
            0,
            &self.limits,
        )?;
        driver.batch(batch, Call::Open, &self.limits, end)?;
        if driver.opened.is_none() {
            return Err(Failure::Shape);
        }
        driver.capture_text = capture;
        drive(
            &mut socket,
            &*port,
            session,
            &mut driver,
            &self.limits,
            end,
            None,
        )?;
        Ok(driver.response)
    }

    /// Corrupt the first nonempty complete echo on each connection, after the real plugin decoded it.
    pub fn mutant(mut self) -> Self {
        self.mutant = true;
        self
    }

    /// Serve only the linked image on a numeric loopback listener. This cannot stand in for drop-in proof.
    pub fn serve_linked(self) -> Result<Served, Failure> {
        let plugin = self.plugin.ok_or(Failure::Admission)?;
        let image = admit::admit_linked(plugin).map_err(|_| Failure::Admission)?;
        self.start(image, None, None)
    }

    /// Serve the exact signed package produced by the native self-pack route. The expected digest must
    /// come from the separate unseeded build artifact, never from hashing this package as its own expectation.
    /// No listener is opened before signature, trust, image digest and canonical linked identity agree.
    #[cfg(target_os = "linux")]
    pub fn serve_signed_package(
        self,
        archive: &[u8],
        expected_sha256: &str,
        trust: &TrustConfig,
    ) -> Result<Served, Failure> {
        use busbar_plugin_loader::{sign, tarball};

        let expected = build_digest(expected_sha256)?;
        if trust.allow_untrusted || archive.len() as u64 > tarball::MAX_TARBALL_FILE_BYTES {
            return Err(Failure::Admission);
        }
        let package = unpack_package(archive)?;
        if package.manifest.sha256 != expected_sha256
            || sign::sha256_hex(&package.lib_bytes) != expected_sha256
        {
            return Err(Failure::Admission);
        }
        let plugin = self.plugin.ok_or(Failure::Admission)?;
        let own_image = admit::admit_linked(plugin).map_err(|_| Failure::Admission)?;
        let image = admit::admit_bytes(&package.lib_bytes, &package.manifest, trust)
            .map_err(|_| Failure::Admission)?;
        if image.sha256() != Some(&expected)
            || image.identity() != own_image.identity()
            || image.kind() != own_image.kind()
        {
            return Err(Failure::Admission);
        }
        self.start(
            image,
            Some(expected_sha256.to_owned()),
            Some(sign::sha256_hex(archive)),
        )
    }

    fn start(
        self,
        image: Admitted,
        library_sha256: Option<String>,
        package_sha256: Option<String>,
    ) -> Result<Served, Failure> {
        let image_label = if library_sha256.is_some() {
            "signed-drop-in"
        } else {
            "linked"
        };
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            report: Mutex::new(Report {
                subject: "host target; kernel not present",
                image: image_label,
                canonical_name: image.identity().to_owned(),
                library_sha256,
                package_sha256,
                connections: 0,
                mutations: 0,
                first_failure: None,
            }),
        });
        let deadline = Instant::now()
            .checked_add(self.limits.run_timeout)
            .ok_or(Failure::Limit)?;
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let owner_shared = Arc::clone(&shared);
        let require_mutation = self.mutant;
        let owner = std::thread::Builder::new()
            .name(format!("native-stream-{image_label}"))
            .spawn(move || {
                if let Err(failure) = self.serve(image, &owner_shared, &ready_tx, deadline) {
                    owner_shared.fail(failure);
                    let _ = ready_tx.try_send(Err(failure));
                }
            })
            .map_err(|_| Failure::Thread)?;
        match ready_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(addr)) => Ok(Served {
                addr,
                shared,
                owner: Some(owner),
                require_mutation,
                deadline,
            }),
            result => {
                shared.stop.store(true, Ordering::Release);
                let failure = match result {
                    Ok(Err(failure)) => failure,
                    Err(mpsc::RecvTimeoutError::Timeout) => Failure::Deadline,
                    _ => Failure::Thread,
                };
                let _ = join_until(owner, deadline);
                Err(failure)
            }
        }
    }

    fn serve(
        self,
        image: Admitted,
        shared: &Arc<Shared>,
        ready: &mpsc::SyncSender<Result<SocketAddr, Failure>>,
        end: Instant,
    ) -> Result<(), Failure> {
        // Harness's subscriber guard and runtime are created and dropped on this owner thread.
        let harness =
            Harness::admit_admitted(image, FakeNeeds::new()).map_err(|_| Failure::Admission)?;
        let port = harness
            .open_transport("native-stream", &self.config)
            .map_err(|_| Failure::Admission)?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| Failure::Io)?;
        listener.set_nonblocking(true).map_err(|_| Failure::Io)?;
        ready
            .send(Ok(listener.local_addr().map_err(|_| Failure::Io)?))
            .map_err(|_| Failure::Thread)?;
        let mut live: Vec<JoinHandle<()>> = Vec::new();
        while !shared.stop.load(Ordering::Acquire) {
            if Instant::now() >= end {
                shared.fail(Failure::Deadline);
                break;
            }
            let mut index = 0;
            while index < live.len() {
                if live[index].is_finished() {
                    if live.swap_remove(index).join().is_err() {
                        shared.fail(Failure::Thread);
                    }
                } else {
                    index += 1;
                }
            }
            if shared.stop.load(Ordering::Acquire) {
                break;
            }
            if live.len() < self.limits.connections {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let serving = Arc::clone(shared);
                        let connection_port = Arc::clone(&port);
                        let limits = self.limits.clone();
                        let mutant = self.mutant;
                        // A slot is reserved by the owner before spawning. Finished handles also occupy slots.
                        match std::thread::Builder::new()
                            .name("native-stream-conn".into())
                            .spawn(move || {
                                serving.count(false);
                                if let Err(failure) = serve_connection(
                                    socket,
                                    &*connection_port,
                                    &limits,
                                    end,
                                    &serving,
                                    mutant,
                                ) {
                                    serving.fail(failure);
                                }
                            }) {
                            Ok(thread) => live.push(thread),
                            Err(_) => shared.fail(Failure::Thread),
                        }
                        continue;
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => {
                        shared.fail(Failure::Io);
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(listener);
        shared.stop.store(true, Ordering::Release);
        for thread in live {
            if let Err(failure) = join_until(thread, end) {
                shared.fail(failure);
            }
        }
        drop(port);
        drop(harness);
        Ok(())
    }
}

/// A live linked target. Finish waits for connections only until the run deadline.
/// A blocked synchronous plugin callback is reported as a deadline failure; its owner retains
/// resources until that callback returns, because safe Rust cannot forcibly cancel a thread.
pub struct Served {
    addr: SocketAddr,
    shared: Arc<Shared>,
    owner: Option<JoinHandle<()>>,
    require_mutation: bool,
    deadline: Instant,
}
impl Served {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn report(&self) -> Report {
        self.shared.snapshot()
    }
    /// The run's report: `Ok` when nothing failed, else the report (boxed: it is the large side).
    pub fn finish(mut self) -> Result<Report, Box<Report>> {
        self.join();
        let report = self.report();
        if report.first_failure.is_some() {
            Err(Box::new(report))
        } else {
            Ok(report)
        }
    }
    fn join(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(owner) = self.owner.take() {
            if let Err(failure) = join_until(owner, self.deadline) {
                self.shared.fail(failure);
            }
            if self.require_mutation && self.shared.snapshot().mutations == 0 {
                self.shared.fail(Failure::MutationMissing);
            }
        }
    }
}
impl Drop for Served {
    fn drop(&mut self) {
        if self.owner.is_none() {
            return;
        }
        self.join();
        assert!(
            self.report().first_failure.is_none() || std::thread::panicking(),
            "unfinished native stream target failed: {:?}",
            self.report()
        );
    }
}

fn upgrade_head(bytes: &[u8], max_fields: usize) -> Result<Option<(Reply, usize)>, Failure> {
    let mut fields = vec![httparse::EMPTY_HEADER; max_fields];
    let mut request = httparse::Request::new(&mut fields);
    let used = match request.parse(bytes).map_err(|_| Failure::Framing)? {
        httparse::Status::Partial => return Ok(None),
        httparse::Status::Complete(used) => used,
    };
    if request.version != Some(1) {
        return Err(Failure::Framing);
    }
    let mut host = None;
    let mut length = false;
    for field in request.headers.iter() {
        if field.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Failure::Framing);
        }
        if field.name.eq_ignore_ascii_case("content-length") {
            let value = field.value;
            let start = value
                .iter()
                .position(|b| !matches!(b, b' ' | b'\t'))
                .unwrap_or(value.len());
            let end = value
                .iter()
                .rposition(|b| !matches!(b, b' ' | b'\t'))
                .map_or(start, |i| i + 1);
            let value = &value[start..end];
            if length || value.is_empty() || value.iter().any(|&b| b != b'0') {
                return Err(Failure::Framing);
            }
            length = true;
        }
        if field.name.eq_ignore_ascii_case("host") {
            if host.is_some() || field.value.is_empty() {
                return Err(Failure::Framing);
            }
            host = Some(std::str::from_utf8(field.value).map_err(|_| Failure::Framing)?);
        }
    }
    let mut head = Reply::new();
    let write = |_: busbar_plugin_sdk::records::Full| Failure::Limit;
    head.put_text(tag::H_METHOD, request.method.ok_or(Failure::Framing)?)
        .map_err(write)?;
    head.put_text(tag::H_PATH, request.path.ok_or(Failure::Framing)?)
        .map_err(write)?;
    head.put_text(tag::H_AUTHORITY, host.ok_or(Failure::Framing)?)
        .map_err(write)?;
    head.put_text(tag::H_SCHEME, "http").map_err(write)?;
    for field in request.headers.iter() {
        head.put_pair(tag::PAIR, &field.name.to_ascii_lowercase(), field.value)
            .map_err(write)?;
    }
    head.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .map_err(write)?;
    Ok(Some((head, used)))
}

#[derive(Debug, PartialEq, Eq)]
struct Message {
    stream: u64,
    flags: u32,
    bytes: Vec<u8>,
}
#[derive(Default)]
struct Stream {
    kind: Option<u32>,
    bytes: Vec<u8>,
    held: bool,
    /// The session ended the output of this stream (WIRE_END): nothing more is emitted on it, and what the
    /// far end still sends for it is read and dropped.
    ended: bool,
}
struct EchoState {
    open: HashMap<u64, Stream>,
    queue: VecDeque<Message>,
    max_open: usize,
    max_messages: usize,
    max_message: usize,
    max_assembly: usize,
    max_queued: usize,
    assembly: usize,
    queued: usize,
}
impl EchoState {
    fn new(stream_count: usize, messages: usize, bytes: usize) -> Self {
        Self {
            open: HashMap::new(),
            queue: VecDeque::new(),
            max_open: stream_count,
            max_messages: messages,
            max_message: bytes,
            max_assembly: bytes,
            max_queued: bytes,
            assembly: 0,
            queued: 0,
        }
    }
    fn stream(&mut self, id: u64) -> Result<&mut Stream, Failure> {
        if id == 0 {
            return Err(Failure::Shape);
        }
        if !self.open.contains_key(&id) && self.open.len() >= self.max_open {
            return Err(Failure::Limit);
        }
        Ok(self.open.entry(id).or_default())
    }
    fn body(&mut self, stream: u64, flags: u32, bytes: &[u8]) -> Result<(), Failure> {
        if flags == 0 {
            return Err(Failure::UnsupportedBodyMode);
        }
        let kind = flags & (MSG_TEXT | MSG_BINARY);
        if !matches!(kind, MSG_TEXT | MSG_BINARY) || flags & !(MSG_TEXT | MSG_BINARY | MSG_FIN) != 0
        {
            return Err(Failure::Shape);
        }
        if self.open.get(&stream).is_some_and(|s| s.ended) {
            return Ok(());
        }
        let existing = self.open.get(&stream).map_or(0, |s| s.bytes.len());
        let total = existing.checked_add(bytes.len()).ok_or(Failure::Limit)?;
        let assembly = self
            .assembly
            .checked_add(bytes.len())
            .ok_or(Failure::Limit)?;
        if total > self.max_message || assembly > self.max_assembly {
            return Err(Failure::Limit);
        }
        let complete = flags & MSG_FIN != 0;
        let queued = if complete {
            self.queued.checked_add(total).ok_or(Failure::Limit)?
        } else {
            self.queued
        };
        if complete && (self.queue.len() >= self.max_messages || queued > self.max_queued) {
            return Err(Failure::Limit);
        }
        let s = self.stream(stream)?;
        if s.kind.is_some_and(|prior| prior != kind) {
            return Err(Failure::Shape);
        }
        s.kind = Some(kind);
        s.bytes.extend_from_slice(bytes);
        if complete {
            let bytes = std::mem::take(&mut s.bytes);
            s.kind = None;
            self.queue.push_back(Message {
                stream,
                flags: kind | MSG_FIN,
                bytes,
            });
            self.assembly = assembly - total;
            self.queued = queued;
        } else {
            self.assembly = assembly;
        }
        Ok(())
    }
    fn full(&mut self, stream: u64) -> Result<(), Failure> {
        self.stream(stream)?.held = true;
        Ok(())
    }
    fn writable(&mut self, stream: u64) {
        if let Some(s) = self.open.get_mut(&stream) {
            s.held = false;
        }
    }
    /// The session ended the output of `stream`: its queued and half-assembled messages can no longer be
    /// echoed, so they go; the stream stays known until the far end's side of it ends too. A stream this
    /// host has seen nothing of yet (an adopted upgrade's stream before its first message) is noted the
    /// same way, within the stream bound: past it the next body for the stream is refused as over the limit.
    fn output_ended(&mut self, stream: u64) {
        if stream == 0 || (!self.open.contains_key(&stream) && self.open.len() >= self.max_open) {
            return;
        }
        self.end(stream);
        self.open.insert(
            stream,
            Stream {
                ended: true,
                ..Stream::default()
            },
        );
    }
    fn next(&mut self) -> Option<Message> {
        let i = self
            .queue
            .iter()
            .position(|m| self.open.get(&m.stream).is_some_and(|s| !s.held))?;
        let m = self.queue.remove(i)?;
        self.queued -= m.bytes.len();
        Some(m)
    }
    fn end(&mut self, stream: u64) {
        if let Some(s) = self.open.remove(&stream) {
            self.assembly -= s.bytes.len();
        }
        self.queue.retain(|m| {
            if m.stream == stream {
                self.queued -= m.bytes.len();
                false
            } else {
                true
            }
        });
    }
}

enum Output {
    /// A WIRE_PART's bytes, in wire order. The stream and class it states were judged by the session's
    /// validator before the sink saw the record (rules L1 to L7).
    Write(Vec<u8>),
    Wake(u64),
    Close,
    Opened(u64),
    Head(u64, bool),
    Body(u64, u32, Vec<u8>),
    End(u64),
    /// WIRE_END: nothing more will name the stream; `true` = END_SHUTDOWN (the connection ends with it).
    WireEnd(u64, bool),
    /// `begin`'s SESSION statement; `true` = the session multiplexes and is owed credit.
    Session(bool),
    Full(u64),
    Writable(u64),
}
#[derive(Default)]
struct Batch {
    records: Vec<Output>,
    bytes: usize,
    failure: Option<Failure>,
}
impl Batch {
    fn capture(&mut self, out: TransportOut<'_>, records: usize, bytes: usize) {
        if self.failure.is_some() {
            return;
        }
        let size = match &out {
            TransportOut::WirePart { bytes: b, .. } | TransportOut::StreamBody { bytes: b, .. } => {
                b.len()
            }
            TransportOut::StreamHead { head, .. } => head.rest().len(),
            _ => 0,
        };
        let Some(total) = self.bytes.checked_add(size) else {
            self.failure = Some(Failure::Limit);
            return;
        };
        if self.records.len() >= records || total > bytes {
            self.failure = Some(Failure::Limit);
            return;
        }
        let owned = match out {
            TransportOut::WirePart { bytes, .. } => Output::Write(bytes.to_vec()),
            TransportOut::WireEnd { stream, how, .. } => {
                Output::WireEnd(stream, how == END_SHUTDOWN)
            }
            TransportOut::Session { multiplex, .. } => Output::Session(multiplex),
            TransportOut::Close { .. } => Output::Close,
            TransportOut::StreamOpened(s) => Output::Opened(s),
            TransportOut::WakeAt(t) => Output::Wake(t),
            TransportOut::StreamHead {
                stream, end_stream, ..
            } => Output::Head(stream, end_stream),
            TransportOut::StreamBody {
                stream,
                flags,
                bytes,
            } => Output::Body(stream, flags, bytes.to_vec()),
            TransportOut::StreamEnd(id) | TransportOut::StreamReset { stream: id, .. } => {
                Output::End(id)
            }
            TransportOut::StreamFull(s) => Output::Full(s),
            TransportOut::StreamWritable(s) => Output::Writable(s),
            // Row 18: what the session consumed of its input (the adapter judged it); this host does
            // not act on a leftover.
            TransportOut::Taken(_) => return,
            // WIRE_SEALED included: this host gives no sealed value, so no part can name one.
            _ => {
                self.failure = Some(Failure::Shape);
                return;
            }
        };
        self.bytes = total;
        self.records.push(owned);
    }
}

#[derive(Clone, Copy)]
enum Call {
    Begin,
    Open,
    Ingest,
    Timer,
    Emit(u64),
    /// `emit(E_CONSUMED)`: the host took this many body bytes of the stream.
    Consumed(u64, u64),
    Close,
}
struct Wire {
    bytes: Vec<u8>,
    offset: usize,
    deadline: Instant,
}
struct Driver {
    echoes: EchoState,
    wire: VecDeque<Wire>,
    wire_bytes: usize,
    wake: Option<u64>,
    closed: bool,
    /// A stream ended END_SHUTDOWN: what is queued is flushed, then the connection ends. No part follows.
    shutdown: bool,
    /// `begin` stated its SESSION.
    stated: bool,
    opened: Option<u64>,
    capture_text: bool,
    response: Option<Vec<u8>>,
    /// The session multiplexes: it reopens a window only by the credit this host gives.
    multiplex: bool,
    /// Body bytes taken per stream and not yet given back as credit.
    owed: VecDeque<(u64, u64)>,
    progress: u64,
}
impl Driver {
    fn new(limits: &StreamLimits) -> Self {
        let mut echoes = EchoState::new(limits.stream_count, limits.messages, limits.message_bytes);
        echoes.max_assembly = limits.assembly_bytes;
        echoes.max_queued = limits.queued_bytes;
        Self {
            echoes,
            wire: VecDeque::new(),
            wire_bytes: 0,
            wake: None,
            closed: false,
            shutdown: false,
            stated: false,
            opened: None,
            capture_text: false,
            response: None,
            multiplex: false,
            owed: VecDeque::new(),
            progress: 0,
        }
    }
    fn batch(
        &mut self,
        batch: Batch,
        call: Call,
        limits: &StreamLimits,
        end: Instant,
    ) -> Result<(), Failure> {
        if let Some(failure) = batch.failure {
            return Err(failure);
        }
        for out in batch.records {
            if self.closed {
                return Err(Failure::Shape);
            }
            // The E_CLOSE answer: parts, the end mark of each stream the close ends, then at most one
            // CLOSE.
            if matches!(call, Call::Close)
                && !matches!(out, Output::Write(_) | Output::WireEnd(..) | Output::Close)
            {
                return Err(Failure::Shape);
            }
            match out {
                Output::Write(bytes) => {
                    // Rule L7: after END_SHUTDOWN no part follows in the session.
                    if self.shutdown {
                        return Err(Failure::Shape);
                    }
                    let total = self
                        .wire_bytes
                        .checked_add(bytes.len())
                        .ok_or(Failure::Limit)?;
                    if self.wire.len() >= limits.wire_records || total > limits.wire_bytes {
                        return Err(Failure::Limit);
                    }
                    self.wire_bytes = total;
                    self.progress = self.progress.saturating_add(bytes.len() as u64);
                    self.wire.push_back(Wire {
                        bytes,
                        offset: 0,
                        deadline: operation_end(limits.io_timeout, end),
                    });
                }
                Output::Wake(at) => self.wake = Some(self.wake.map_or(at, |prior| prior.min(at))),
                Output::Close => {
                    self.closed = true;
                    self.progress = self.progress.saturating_add(1);
                }
                Output::Opened(id) => {
                    if !matches!(call, Call::Open) || id == 0 || self.opened.replace(id).is_some() {
                        return Err(Failure::Shape);
                    }
                }
                Output::Head(id, ended) => {
                    self.echoes.stream(id)?;
                    if ended {
                        self.echoes.end(id);
                    }
                }
                Output::Body(s, flags, bytes) => {
                    self.echoes.body(s, flags, &bytes)?;
                    let control_message = if self.capture_text {
                        self.echoes.next()
                    } else {
                        None
                    };
                    if let Some(message) = control_message {
                        if self.response.is_some()
                            || message.flags & MSG_TEXT == 0
                            || message.bytes.len() > 32
                        {
                            return Err(Failure::Framing);
                        }
                        self.response = Some(message.bytes);
                    }
                    self.progress = self.progress.saturating_add(bytes.len() as u64);
                    // The bytes are taken (held for the echo within this host's own bounds, or dropped):
                    // a multiplexing session is owed that much credit, the tail of an ended stream included.
                    if self.multiplex && !bytes.is_empty() {
                        let taken = bytes.len() as u64;
                        match self.owed.iter_mut().find(|(id, _)| *id == s) {
                            Some((_, credit)) => *credit = credit.saturating_add(taken),
                            None => self.owed.push_back((s, taken)),
                        }
                    }
                }
                Output::End(s) => {
                    if self.echoes.open.contains_key(&s) {
                        self.progress = self.progress.saturating_add(1);
                    }
                    self.echoes.end(s);
                }
                Output::WireEnd(s, shutdown) => {
                    self.echoes.output_ended(s);
                    self.shutdown |= shutdown;
                    self.progress = self.progress.saturating_add(1);
                }
                Output::Session(multiplex) => {
                    // Exactly one, in `begin`'s answer.
                    if !matches!(call, Call::Begin) || self.stated {
                        return Err(Failure::Shape);
                    }
                    self.stated = true;
                    self.multiplex = multiplex;
                }
                Output::Full(s) => {
                    if !matches!(call, Call::Emit(id) if id == s) {
                        return Err(Failure::Shape);
                    }
                    self.echoes.full(s)?;
                }
                Output::Writable(s) => {
                    if !matches!(call, Call::Ingest | Call::Timer) {
                        return Err(Failure::Shape);
                    }
                    self.echoes.writable(s);
                }
            }
        }
        Ok(())
    }
}

fn operation_end(budget: Duration, end: Instant) -> Instant {
    Instant::now().checked_add(budget).unwrap_or(end).min(end)
}

fn due(deadline: Instant) -> Result<(), Failure> {
    if Instant::now() >= deadline {
        Err(Failure::Deadline)
    } else {
        Ok(())
    }
}
fn wait_for(operation: Instant, end: Instant, wake: Option<u64>) -> Result<Duration, Failure> {
    let now = Instant::now();
    let mut duration = operation
        .min(end)
        .checked_duration_since(now)
        .ok_or(Failure::Deadline)?
        .min(SHUTDOWN_TICK);
    if let Some(wake) = wake {
        duration = duration.min(Duration::from_nanos(wake.saturating_sub(HOST.mono_ns())));
    }
    Ok(duration.max(Duration::from_micros(1)))
}
fn transient(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
    )
}

fn collect_head(
    socket: &mut TcpStream,
    limits: &StreamLimits,
    end: Instant,
    shared: &Shared,
) -> Result<Option<(Reply, Vec<u8>)>, Failure> {
    let deadline = operation_end(limits.io_timeout, end);
    let mut input = Vec::new();
    let mut read = vec![0u8; READ_BYTES];
    loop {
        due(end)?;
        if shared.stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        if let Some((head, used)) = upgrade_head(&input, limits.header_fields)? {
            if used > limits.header_bytes {
                return Err(Failure::Limit);
            }
            return Ok(Some((head, input[used..].to_vec())));
        }
        if input.len() >= limits.header_bytes {
            return Err(Failure::Limit);
        }
        socket
            .set_read_timeout(Some(wait_for(deadline, end, None)?))
            .map_err(|_| Failure::Io)?;
        match socket.read(&mut read) {
            Ok(0) => return Ok(None),
            Ok(n) => {
                due(deadline)?;
                input.extend_from_slice(&read[..n]);
            }
            Err(e) if transient(&e) => {}
            Err(_) => return Ok(None),
        }
    }
}

fn invoke(
    port: &dyn TransportPort,
    session: &mut TransportSession,
    call: Call,
    bytes: &[u8],
    flags: u32,
    limits: &StreamLimits,
) -> Result<Batch, Failure> {
    let mut batch = Batch::default();
    let mut sink = |out: TransportOut<'_>| {
        batch.capture(out, limits.output_records, limits.output_bytes);
    };
    let result = match call {
        Call::Open => port.emit(
            session,
            0,
            E_HEAD,
            0,
            0,
            EmitParts {
                head: Some(bytes),
                ..EmitParts::default()
            },
            &mut sink,
        ),
        Call::Ingest => port.ingest(session, bytes, &mut sink),
        Call::Timer => port.timer(session, &mut sink),
        Call::Emit(stream) => port.emit(
            session,
            stream,
            E_BODY,
            flags,
            0,
            EmitParts {
                body: Some(bytes),
                ..EmitParts::default()
            },
            &mut sink,
        ),
        Call::Consumed(stream, credit) => port.emit(
            session,
            stream,
            E_CONSUMED,
            0,
            credit,
            EmitParts::default(),
            &mut sink,
        ),
        Call::Close => port.emit(
            session,
            0,
            E_CLOSE,
            CR_DRAIN,
            0,
            EmitParts::default(),
            &mut sink,
        ),
        Call::Begin => return Err(Failure::Shape),
    };
    result.map_err(|_| Failure::Port)?;
    Ok(batch)
}

// Returns false on an ordinary peer/socket termination: no later call (including E_CLOSE) is legal.
fn write_step(
    socket: &mut TcpStream,
    driver: &mut Driver,
    end: Instant,
    timers: bool,
) -> Result<bool, Failure> {
    let Some(front) = driver.wire.front_mut() else {
        return Ok(true);
    };
    due(front.deadline)?;
    if front.offset < front.bytes.len() {
        socket
            .set_write_timeout(Some(wait_for(
                front.deadline,
                end,
                if timers { driver.wake } else { None },
            )?))
            .map_err(|_| Failure::Io)?;
        match socket.write(&front.bytes[front.offset..]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                front.offset += n;
                due(front.deadline)?;
            }
            Err(error) if transient(&error) => return Ok(true),
            Err(_) => return Ok(false),
        }
    }
    if front.offset == front.bytes.len() {
        driver.wire_bytes -= front.bytes.len();
        driver.wire.pop_front();
    }
    Ok(true)
}

fn serve_connection(
    mut socket: TcpStream,
    port: &dyn TransportPort,
    limits: &StreamLimits,
    end: Instant,
    shared: &Shared,
    mutant: bool,
) -> Result<(), Failure> {
    let result = connection(&mut socket, port, limits, end, shared, mutant);
    let _ = socket.shutdown(Shutdown::Both);
    result
}

fn connection(
    socket: &mut TcpStream,
    port: &dyn TransportPort,
    limits: &StreamLimits,
    end: Instant,
    shared: &Shared,
    mutant: bool,
) -> Result<(), Failure> {
    let Some((head, leftover)) = collect_head(socket, limits, end, shared)? else {
        return Ok(());
    };
    let peer = socket.peer_addr().map_err(|_| Failure::Io)?.to_string();
    let local = socket.local_addr().map_err(|_| Failure::Io)?.to_string();
    let conn = ConnIn {
        role: ROLE_SERVER,
        flags: CONN_UPGRADED,
        alpn: "http/1.1",
        sni: "",
        peer: &peer,
        local: &local,
        tls_peer_cert: &[],
        leftover: &leftover,
        head: head.as_bytes(),
        local_fingerprint: "",
        mono_ns: HOST.mono_ns(),
    };
    let mut driver = Driver::new(limits);
    let session = start_session(port, &conn, &mut driver, limits, end)?;
    drive(
        socket,
        port,
        session,
        &mut driver,
        limits,
        end,
        Some((shared, mutant)),
    )
}

fn start_session(
    port: &dyn TransportPort,
    conn: &ConnIn<'_>,
    driver: &mut Driver,
    limits: &StreamLimits,
    end: Instant,
) -> Result<TransportSession, Failure> {
    let mut batch = Batch::default();
    due(end)?;
    let session = port
        .begin(conn, &mut |o| {
            batch.capture(o, limits.output_records, limits.output_bytes)
        })
        .map_err(|_| Failure::Port)?;
    due(end)?;
    driver.batch(batch, Call::Begin, limits, end)?;
    Ok(session)
}

fn drive(
    socket: &mut TcpStream,
    port: &dyn TransportPort,
    mut session: TransportSession,
    driver: &mut Driver,
    limits: &StreamLimits,
    end: Instant,
    server: Option<(&Shared, bool)>,
) -> Result<(), Failure> {
    let stopping = || server.is_some_and(|(shared, _)| shared.stop.load(Ordering::Acquire));
    let mut read = vec![0u8; READ_BYTES];
    let mut read_deadline = operation_end(limits.io_timeout, end);
    let mut mutated = false;
    let mut no_progress = 0;
    loop {
        due(end)?;
        // CLOSE, or a stream ended END_SHUTDOWN: flush what is queued, then the connection ends.
        if driver.closed || driver.shutdown {
            while !driver.wire.is_empty() {
                if !write_step(socket, driver, end, false)? {
                    break;
                }
            }
            return Ok(());
        }
        if let Some((shared, _)) = server.filter(|_| stopping()) {
            // A sibling host fault quarantines the run; do not invoke any further plugin operation.
            if shared.snapshot().first_failure.is_some() {
                return Ok(());
            }
            let goodbye = invoke(port, &mut session, Call::Close, &[], 0, limits)?;
            due(end)?;
            driver.batch(goodbye, Call::Close, limits, end)?;
            while !driver.wire.is_empty() {
                if !write_step(socket, driver, end, false)? {
                    break;
                }
            }
            return Ok(());
        }
        if !write_step(socket, driver, end, true)? {
            return Ok(());
        }
        if !driver.wake.is_some_and(|at| at <= HOST.mono_ns()) {
            no_progress = 0;
        }
        // Bound each turn even when a plugin makes immediate progress indefinitely.
        for _ in 0..TIMER_TURN {
            if stopping() || !driver.wake.is_some_and(|at| at <= HOST.mono_ns()) {
                break;
            }
            due(end)?;
            let before = driver.progress;
            driver.wake = None;
            let batch = invoke(port, &mut session, Call::Timer, &[], 0, limits)?;
            due(end)?;
            driver.batch(batch, Call::Timer, limits, end)?;
            if driver.progress == before {
                no_progress += 1;
            } else {
                no_progress = 0;
            }
            if no_progress >= TIMER_TURN {
                return Err(Failure::TimerNoProgress);
            }
            if driver.closed || driver.shutdown {
                break;
            }
            if !write_step(socket, driver, end, true)? {
                return Ok(());
            }
        }
        if driver.closed || driver.shutdown || stopping() {
            continue;
        }
        // Credit before anything more is read or echoed: a multiplexing session reopens its far end's
        // window only by what it is given here (PAUSE and RESUME are retired; a session with one stream is
        // bounded by this host not reading the socket while it has work).
        if let Some((stream, credit)) = driver.owed.pop_front() {
            let call = Call::Consumed(stream, credit);
            let batch = invoke(port, &mut session, call, &[], 0, limits)?;
            due(end)?;
            driver.batch(batch, call, limits, end)?;
            continue;
        }
        // One message per turn; STREAM_FULL consumes it whole, and only subsequent messages remain queued.
        if driver.wire.is_empty() {
            if let Some(mut message) = driver.echoes.next() {
                if let Some((shared, _)) =
                    server.filter(|(_, mutant)| *mutant && !mutated && !message.bytes.is_empty())
                {
                    message.bytes[0] ^= 1;
                    mutated = true;
                    shared.count(true);
                }
                let call = Call::Emit(message.stream);
                let batch = invoke(
                    port,
                    &mut session,
                    call,
                    &message.bytes,
                    message.flags,
                    limits,
                )?;
                due(end)?;
                driver.batch(batch, call, limits, end)?;
                continue;
            }
        }
        if !driver.wire.is_empty() {
            // write_step performs the bounded socket wait; keep its pending offset in order.
            continue;
        }
        socket
            .set_read_timeout(Some(wait_for(read_deadline, end, driver.wake)?))
            .map_err(|_| Failure::Io)?;
        match socket.read(&mut read) {
            Ok(n) => {
                due(read_deadline)?;
                let batch = invoke(port, &mut session, Call::Ingest, &read[..n], 0, limits)?;
                due(end)?;
                driver.batch(batch, Call::Ingest, limits, end)?;
                if n == 0 {
                    // EOF is delivered once. Ignore timer/echo intentions afterward; only its wire is drained.
                    while !driver.wire.is_empty() {
                        if !write_step(socket, driver, end, false)? {
                            break;
                        }
                    }
                    return Ok(());
                }
                read_deadline = operation_end(limits.io_timeout, end);
            }
            Err(error) if transient(&error) => {}
            Err(_) => return Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "native_stream_tests.rs"]
mod tests;

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn blocked_owner_does_not_block_deadline_and_can_finish_after_release() {
        let (release, blocked) = mpsc::channel();
        let (finished, done) = mpsc::channel();
        let owner = std::thread::spawn(move || {
            let _ = blocked.recv();
            let _ = finished.send(());
        });
        assert_eq!(join_until(owner, Instant::now()), Err(Failure::Deadline));
        release.send(()).expect("release owned test thread");
        done.recv_timeout(Duration::from_secs(1))
            .expect("detached owner finishes");
    }
}
